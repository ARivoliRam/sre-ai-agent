import pytest

from collector.collect import (
    REPORTS,
    Config,
    RunningImages,
    classify,
    ecosystem,
    exposed_workloads,
    image_reports,
    newest_reports,
    normalise_ref,
    package_class,
    reduce_report,
    run_pass,
    workload_of,
)
from collector.kube import KubeClient, KubeError

DIGEST = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
CONFIG = Config(cluster="eks-demo", engine_url="http://engine", namespaces_include=("payments", "kube-system"), namespaces_exclude=("kube-*-test",), own_registries=("1234.dkr.ecr.*.amazonaws.com",))


def pod(name="api-7d9f8-abcde", namespace="payments", image="1234.dkr.ecr.us-east-1.amazonaws.com/api:1.0", digest=DIGEST, owner=("ReplicaSet", "api-7d9f8"), labels=None, phase="Running", init=()):
    meta = {"name": name, "namespace": namespace, "labels": {"app": "api", "pod-template-hash": "7d9f8", **(labels or {})}}
    if owner:
        meta["ownerReferences"] = [{"kind": owner[0], "name": owner[1], "controller": True}]
    states = [{"name": "app", "image": image, "imageID": f"docker-pullable://{image.split(':')[0]}@{digest}" if digest else ""}]
    inits = [{"name": "init", "image": ref, "imageID": ""} for ref in init]
    return {"metadata": meta, "status": {"phase": phase, "containerStatuses": states, "initContainerStatuses": inits}}


def vulnerability(cve, severity="CRITICAL", score=9.8, **extra):
    return {"vulnerabilityID": cve, "severity": severity, "resource": "openssl", "installedVersion": "3.0.1", "fixedVersion": "3.0.8", "score": score, "title": f"{cve} title", "primaryLink": f"https://avd.example/{cve}", **extra}


def trivy_report(repository="api", tag="1.0", digest=DIGEST, server="1234.dkr.ecr.us-east-1.amazonaws.com", updated="2026-10-21T09:00:00Z", vulns=(), **summary):
    artifact = {"repository": repository, "tag": tag, **({"digest": digest} if digest else {})}
    return {
        "metadata": {"creationTimestamp": "2026-10-20T00:00:00Z"},
        "report": {
            "artifact": artifact, "registry": {"server": server}, "updateTimestamp": updated, "vulnerabilities": list(vulns),
            "summary": {"criticalCount": 1, "highCount": 2, "mediumCount": 30, "lowCount": 4, "unknownCount": 0, **summary},
        },
    }


class FakeKube:
    def __init__(self, **lists):
        self.lists, self.fail = lists, set()

    def pages(self, path, page=200):
        if path in self.fail:
            raise KubeError(f"boom {path}")
        return iter([self.lists.get(path, [])])


def kube(pods=(), reports=(), services=(), ingresses=()):
    return FakeKube(**{"/api/v1/pods": list(pods), REPORTS: list(reports), "/api/v1/services": list(services), "/apis/networking.k8s.io/v1/ingresses": list(ingresses)})


class Recorder:
    def __init__(self):
        self.calls, self.fail_images = [], False

    def __call__(self, path, body):
        self.calls.append((path, body))
        if self.fail_images and path.endswith("/images"):
            raise RuntimeError("engine down")
        return {"status": "stored"}


# ------------------------------------------------------------------- identity


def test_the_same_image_is_recognised_across_spellings():
    assert normalise_ref("docker.io/library/nginx:1.25") == normalise_ref("nginx:1.25") == normalise_ref("index.docker.io/library/nginx:1.25@sha256:" + "c" * 64) == "nginx:1.25"
    assert normalise_ref("quay.io/org/app") == "quay.io/org/app:latest"


def test_a_pod_belongs_to_the_deployment_or_cronjob_that_made_it():
    assert workload_of(pod()) == ("payments", "Deployment", "api")
    assert workload_of(pod(owner=("StatefulSet", "db"), labels={"pod-template-hash": "x"})) == ("payments", "StatefulSet", "db")
    assert workload_of(pod(owner=("Job", "nightly-29012345"))) == ("payments", "CronJob", "nightly")
    assert workload_of(pod(name="lonely", owner=None)) == ("payments", "Pod", "lonely")


def test_only_live_pods_in_scope_define_what_runs():
    running = RunningImages(CONFIG)
    running.add(pod())
    running.add(pod(name="api-7d9f8-zzzzz"))
    running.add(pod(namespace="other"))
    running.add(pod(namespace="kube-system-test"))
    running.add(pod(phase="Succeeded", digest=OTHER))
    running.add(pod(name="web-1", owner=("Deployment", "web"), image="nginx:1.25", digest="", init=("busybox:1.36",)))
    assert sorted(running.images) == ["busybox:1.36", "nginx:1.25", DIGEST]
    assert running.images[DIGEST]["workloads"] == {("payments", "Deployment", "api")} and running.images[DIGEST]["digest"] == DIGEST


def test_images_are_classified_by_registry_and_by_where_they_come_from():
    def image(ref, *namespaces):
        return {"ref": ref, "workloads": {(ns, "Deployment", "x") for ns in namespaces}}

    assert classify(image("1234.dkr.ecr.us-east-1.amazonaws.com/api:1", "payments"), CONFIG) == "own"
    assert classify(image("602401143452.dkr.ecr.us-east-1.amazonaws.com/eks/coredns:v1", "kube-system"), CONFIG) == "addon"
    assert classify(image("quay.io/jetstack/cert-manager:v1", "kube-system"), CONFIG) == "addon"
    assert classify(image("quay.io/jetstack/cert-manager:v1", "payments"), CONFIG) == "third_party"
    assert classify(image("nginx:1.25", "payments"), CONFIG) == "third_party"
    assert classify(image("team/app:1", "payments"), CONFIG) == "third_party"


def test_workloads_behind_a_load_balancer_or_an_ingress_are_exposed():
    labels = {("payments", "Deployment", "api"): {"app": "api"}, ("payments", "Deployment", "web"): {"app": "web"}, ("payments", "Deployment", "db"): {"app": "db"}}
    services = [
        {"metadata": {"namespace": "payments", "name": "api"}, "spec": {"type": "LoadBalancer", "selector": {"app": "api"}}},
        {"metadata": {"namespace": "payments", "name": "web"}, "spec": {"type": "ClusterIP", "selector": {"app": "web"}}},
        {"metadata": {"namespace": "payments", "name": "db"}, "spec": {"type": "ClusterIP", "selector": {"app": "db"}}},
        {"metadata": {"namespace": "payments", "name": "headless"}, "spec": {"type": "NodePort"}},
    ]
    ingresses = [{"metadata": {"namespace": "payments"}, "spec": {"rules": [{"http": {"paths": [{"backend": {"service": {"name": "web"}}}]}}]}}]
    assert exposed_workloads(services, ingresses, labels) == {("payments", "Deployment", "api"), ("payments", "Deployment", "web")}


# -------------------------------------------------------------------- reports


def test_a_report_keeps_findings_from_the_floor_up_and_counts_everything():
    reduced = reduce_report(trivy_report(vulns=[vulnerability("CVE-1"), vulnerability("CVE-2", "HIGH", 7.5), vulnerability("CVE-3", "MEDIUM", 5.0), {"severity": "CRITICAL"}]), CONFIG)
    assert [f["id"] for f in reduced["findings"]] == ["CVE-1", "CVE-2"]
    assert reduced["counts"] == {"unknown": 0, "low": 4, "medium": 30, "high": 2, "critical": 1}
    assert reduced["findings"][0] == {"id": "CVE-1", "severity": "critical", "package": "openssl", "installed": "3.0.1", "fixed": "3.0.8", "cvss": 9.8, "title": "CVE-1 title", "url": "https://avd.example/CVE-1", "package_class": "", "ecosystem": ""}
    assert reduced["scanned_at"] == "2026-10-21T09:00:00Z"


def test_the_package_class_comes_from_the_package_url():
    assert package_class("pkg:deb/debian/libssl3@3.0.11?arch=amd64") == "os"
    assert package_class("pkg:apk/alpine/musl@1.2.4") == "os" and package_class("pkg:rpm/redhat/glibc@2.34") == "os"
    assert package_class("pkg:pypi/certifi@2024.2.2") == "library" and package_class("pkg:golang/golang.org/x/crypto@0.17.0") == "library"
    assert package_class("") == package_class(None) == package_class("not a purl") == ""
    reduced = reduce_report(trivy_report(vulns=[vulnerability("CVE-1", packagePURL="pkg:pypi/certifi@1")]), CONFIG)
    assert reduced["findings"][0]["package_class"] == "library"


def test_the_ecosystem_is_the_package_url_type_because_the_report_names_no_file():
    assert ecosystem("pkg:golang/stdlib@1.22.4") == "golang" and ecosystem("pkg:pypi/certifi@2024.2.2") == "pypi" and ecosystem("pkg:deb/debian/libssl3@3.0.11") == "deb"
    assert ecosystem("") == ecosystem(None) == ecosystem("not a purl") == ecosystem("pkg:" + "x" * 30 + "/a") == ""
    reduced = reduce_report(trivy_report(vulns=[vulnerability("CVE-1", packagePURL="pkg:golang/stdlib@1.22.4")]), CONFIG)
    assert reduced["findings"][0]["ecosystem"] == "golang"


def test_reports_are_matched_to_running_images_and_the_newest_wins():
    running = RunningImages(CONFIG)
    running.add(pod())
    running.add(pod(name="web-1", owner=("Deployment", "web"), image="nginx:1.25", digest=""))
    pages = [
        [
            trivy_report(vulns=[vulnerability("CVE-OLD")], updated="2026-10-20T09:00:00Z"),
            trivy_report(vulns=[vulnerability("CVE-NEW")], updated="2026-10-21T09:00:00Z"),
            trivy_report(repository="library/nginx", tag="1.25", digest="", server="index.docker.io", vulns=[vulnerability("CVE-NGINX")]),
            trivy_report(repository="gone", digest=OTHER, vulns=[vulnerability("CVE-GONE")]),
        ],
        [trivy_report(vulns=[vulnerability("CVE-STALE")], updated="2026-10-19T09:00:00Z")],
    ]
    best = newest_reports(pages, running)
    assert sorted(best) == ["nginx:1.25", DIGEST]
    assert [f["id"] for f in best[DIGEST]["findings"]] == ["CVE-NEW"] and [f["id"] for f in best["nginx:1.25"]["findings"]] == ["CVE-NGINX"]


# ----------------------------------------------------------------------- pass


def staging_cluster():
    return kube(
        pods=[pod(), pod(name="web-1", owner=("Deployment", "web"), image="nginx:1.25", digest="", labels={"app": "web"}), pod(name="unscanned", owner=("Deployment", "u"), image="redis:7", digest="")],
        reports=[trivy_report(vulns=[vulnerability("CVE-1")]), trivy_report(repository="library/nginx", tag="1.25", digest="", server="index.docker.io", vulns=[vulnerability("CVE-2", "HIGH", 7.0)])],
        services=[{"metadata": {"namespace": "payments", "name": "web"}, "spec": {"type": "LoadBalancer", "selector": {"app": "web"}}}],
    )


def test_a_pass_sends_every_scanned_running_image_then_sweeps():
    post = Recorder()
    result = run_pass(staging_cluster(), post, CONFIG)
    paths = [p for p, _ in post.calls]
    assert paths == ["/v1/vulnerabilities/images", "/v1/vulnerabilities/images", "/v1/vulnerabilities/sweep"]
    bodies = {b["image"]["ref"]: b for p, b in post.calls[:2]}
    api = bodies["1234.dkr.ecr.us-east-1.amazonaws.com/api:1.0"]
    assert api["cluster"] == "eks-demo" and api["image"]["class"] == "own" and api["image"]["digest"] == DIGEST
    assert api["image"]["workloads"] == [{"namespace": "payments", "kind": "Deployment", "name": "api", "exposed": False}]
    assert bodies["nginx:1.25"]["image"]["workloads"][0]["exposed"] is True and bodies["nginx:1.25"]["image"]["class"] == "third_party"
    sweep = post.calls[-1][1]
    assert sweep["complete"] is True and sweep["images_running"] == 3 and sweep["images_scanned"] == 2
    assert sweep["running"] == sorted(["redis:7", "nginx:1.25", DIGEST])  # the unscanned image still counts as running
    assert result["images_sent"] == 2 and result["images_failed"] == 0


def test_a_pass_that_could_not_deliver_everything_does_not_claim_to_be_complete():
    post = Recorder()
    post.fail_images = True
    result = run_pass(staging_cluster(), post, CONFIG)
    assert post.calls[-1][1]["complete"] is False and result["images_failed"] == 2


@pytest.mark.parametrize("path", ["/api/v1/pods", REPORTS, "/api/v1/services"])
def test_a_list_that_fails_sends_nothing_at_all(path):
    cluster, post = staging_cluster(), Recorder()
    cluster.fail.add(path)
    with pytest.raises(KubeError):
        run_pass(cluster, post, CONFIG)
    assert not any(p.endswith("/sweep") for p, _ in post.calls)


def test_nothing_is_in_scope_without_an_include_list():
    empty = Config(cluster="c", engine_url="http://engine")
    running = RunningImages(empty)
    running.add(pod())
    assert not running.images and image_reports(running, {}, set()) == []


def test_the_client_pages_through_a_large_list():
    calls = []

    def transport(method, path, headers, body, timeout):
        calls.append(path)
        import json

        token = "next" if "continue" not in path else ""
        return 200, json.dumps({"items": [{"n": len(calls)}], "metadata": {"continue": token}}).encode()

    pages = list(KubeClient(transport).pages("/api/v1/pods", 2))
    assert len(pages) == 2 and calls[0].endswith("limit=2") and "continue=next" in calls[1]


def test_the_client_reports_api_errors_without_the_response_body():
    client = KubeClient(lambda *a: (403, b'{"message": "pods is forbidden"}'))
    with pytest.raises(KubeError, match="403.*forbidden"):
        client.get_json("/api/v1/pods")
