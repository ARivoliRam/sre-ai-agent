"""What runs, what Trivy found in it, who can reach it: the collector's pure logic. No network here; app.py wires the clients."""
from __future__ import annotations

import re
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Callable, Iterable

SEVERITIES = ("unknown", "low", "medium", "high", "critical")
RANK = {name: i for i, name in enumerate(SEVERITIES)}
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_JOB_SUFFIX = re.compile(r"-\d{6,}$")
_ROUTED_TYPES = ("LoadBalancer", "NodePort")
REPORTS = "/apis/aquasecurity.github.io/v1alpha1/vulnerabilityreports"

Workload = tuple[str, str, str]  # namespace, kind, name


@dataclass(frozen=True)
class Config:
    cluster: str
    engine_url: str
    namespaces_include: tuple[str, ...] = ()
    namespaces_exclude: tuple[str, ...] = ()
    register_min_severity: str = "high"
    own_registries: tuple[str, ...] = ()
    addon_namespaces: tuple[str, ...] = ("kube-system",)
    interval_seconds: int = 600

    def in_scope(self, namespace: str) -> bool:
        if any(fnmatchcase(namespace, p) for p in self.namespaces_exclude):
            return False
        return any(fnmatchcase(namespace, p) for p in self.namespaces_include)


def normalise_ref(ref: str) -> str:
    """Compare image references across the spellings Kubernetes and Trivy use for the same image."""
    ref = ref.lower().split("@")[0]
    for prefix in ("index.docker.io/", "docker.io/", "registry-1.docker.io/"):
        ref = ref.removeprefix(prefix)
    ref = ref.removeprefix("library/")
    return ref if ":" in ref.rsplit("/", 1)[-1] else f"{ref}:latest"


def workload_of(pod: dict) -> Workload:
    meta = pod.get("metadata") or {}
    ns, name, labels = meta.get("namespace", ""), meta.get("name", ""), meta.get("labels") or {}
    owners = meta.get("ownerReferences") or []
    owner = next((o for o in owners if o.get("controller")), owners[0] if owners else None)
    if not owner:
        return ns, "Pod", name
    kind, owner_name = owner.get("kind", ""), owner.get("name", "")
    if kind == "ReplicaSet" and "pod-template-hash" in labels and "-" in owner_name:
        return ns, "Deployment", owner_name.rsplit("-", 1)[0]
    if kind == "Job" and _JOB_SUFFIX.search(owner_name):
        return ns, "CronJob", _JOB_SUFFIX.sub("", owner_name)
    return ns, kind, owner_name


class RunningImages:
    """The images of live pods, each with the workloads that run it; this, not the reports, says what is running."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.images: dict[str, dict] = {}
        self.labels: dict[Workload, dict] = {}

    def add(self, pod: dict) -> None:
        meta, status = pod.get("metadata") or {}, pod.get("status") or {}
        if status.get("phase") in ("Succeeded", "Failed") or not self.config.in_scope(meta.get("namespace", "")):
            return
        workload = workload_of(pod)
        self.labels.setdefault(workload, {k: v for k, v in (meta.get("labels") or {}).items() if k != "pod-template-hash"})
        for state in (status.get("containerStatuses") or []) + (status.get("initContainerStatuses") or []):
            ref = str(state.get("image") or "")
            if not ref:
                continue
            found = _DIGEST.search(str(state.get("imageID") or "")) or _DIGEST.search(ref)
            digest = found.group(0) if found else ""
            key = digest or ref
            image = self.images.setdefault(key, {"key": key, "ref": ref, "digest": digest, "workloads": set()})
            image["workloads"].add(workload)

    def match(self) -> tuple[dict[str, str], dict[str, str]]:
        by_digest = {i["digest"]: k for k, i in self.images.items() if i["digest"]}
        by_ref = {normalise_ref(i["ref"]): k for k, i in self.images.items()}
        return by_digest, by_ref


def exposed_workloads(services: Iterable[dict], ingresses: Iterable[dict], labels: dict[Workload, dict]) -> set[Workload]:
    """Workloads behind a LoadBalancer or NodePort service, or a service an ingress routes to."""
    routed: set[tuple[str, str]] = set()
    for ingress in ingresses:
        ns, spec = (ingress.get("metadata") or {}).get("namespace", ""), ingress.get("spec") or {}
        backends = [(spec.get("defaultBackend") or {})] + [p.get("backend") or {} for r in spec.get("rules") or [] for p in (r.get("http") or {}).get("paths") or []]
        routed |= {(ns, b["service"]["name"]) for b in backends if (b.get("service") or {}).get("name")}
    exposed: set[Workload] = set()
    for service in services:
        meta, spec = service.get("metadata") or {}, service.get("spec") or {}
        ns, selector = meta.get("namespace", ""), spec.get("selector") or {}
        if not selector or not (spec.get("type") in _ROUTED_TYPES or (ns, meta.get("name", "")) in routed):
            continue
        exposed |= {w for w, wl in labels.items() if w[0] == ns and all(wl.get(k) == v for k, v in selector.items())}
    return exposed


def classify(image: dict, config: Config) -> str:
    """own: from one of the operator's registries; addon: shipped with the cluster; third_party: anything else."""
    first = image["ref"].split("/")[0]
    host = first if ("." in first or ":" in first or first == "localhost") and "/" in image["ref"] else "docker.io"
    if any(fnmatchcase(host, p) for p in config.own_registries):
        return "own"
    namespaces = {w[0] for w in image["workloads"]}
    if (host.endswith(".amazonaws.com") and "/eks/" in image["ref"]) or (namespaces and namespaces <= set(config.addon_namespaces)):
        return "addon"
    return "third_party"


def _timestamp(report: dict) -> str:
    return str((report.get("report") or {}).get("updateTimestamp") or (report.get("metadata") or {}).get("creationTimestamp") or "")


_OS_PURL_TYPES = frozenset({"deb", "apk", "rpm", "alpm"})


def package_class(purl: object) -> str:
    """`os` for a package of the image's operating system (fixed by a patched base image), `library` for any other; empty when unknown."""
    match = re.match(r"^pkg:([a-z0-9.+-]+)/", str(purl or ""))
    if not match:
        return ""
    return "os" if match.group(1) in _OS_PURL_TYPES else "library"


def ecosystem(purl: object) -> str:
    """The package URL type (pypi, golang, npm, deb, ...): what kind of thing the package is, since the report names no file for it."""
    match = re.match(r"^pkg:([a-z0-9.+-]{1,20})/", str(purl or ""))
    return match.group(1) if match else ""


def reduce_report(item: dict, config: Config) -> dict:
    """The part of a Trivy report the register keeps: findings from the register floor up, and counts of everything."""
    body = item.get("report") or {}
    floor = RANK[config.register_min_severity]
    findings = []
    for v in body.get("vulnerabilities") or []:
        severity = str(v.get("severity") or "").lower()
        severity = severity if severity in RANK else "unknown"
        if RANK[severity] < floor or not v.get("vulnerabilityID"):
            continue
        findings.append(
            {
                "id": v["vulnerabilityID"], "severity": severity, "package": v.get("resource") or "", "installed": v.get("installedVersion") or "",
                "fixed": v.get("fixedVersion") or "", "cvss": v.get("score"), "title": v.get("title") or "", "url": v.get("primaryLink") or "",
                "package_class": package_class(v.get("packagePURL")), "ecosystem": ecosystem(v.get("packagePURL")),
            }
        )
    summary = body.get("summary") or {}
    counts = {s: int(summary.get(f"{s}Count") or 0) for s in SEVERITIES}
    return {"findings": findings, "counts": counts, "scanned_at": _timestamp(item)}


def newest_reports(pages: Iterable[list[dict]], running: RunningImages) -> dict[str, dict]:
    """For every running image the reduced newest report about it; reports of images that no longer run are dropped as they stream by."""
    by_digest, by_ref = running.match()
    best: dict[str, dict] = {}
    for page in pages:
        for item in page:
            artifact = (item.get("report") or {}).get("artifact") or {}
            server = ((item.get("report") or {}).get("registry") or {}).get("server") or ""
            repository, tag = artifact.get("repository") or "", artifact.get("tag") or ""
            ref = normalise_ref(f"{server}/{repository}:{tag}" if server else f"{repository}:{tag}") if repository else ""
            key = by_digest.get(str(artifact.get("digest") or "")) or by_ref.get(ref)
            if key is None or (key in best and _timestamp(item) <= best[key]["scanned_at"]):
                continue
            best[key] = reduce_report(item, running.config)
    return best


def image_reports(running: RunningImages, reports: dict[str, dict], exposed: set[Workload]) -> list[dict]:
    """One body per scanned running image, in the shape POST /v1/vulnerabilities/images takes."""
    bodies = []
    for key, report in sorted(reports.items()):
        image = running.images[key]
        bodies.append(
            {
                "cluster": running.config.cluster,
                "image": {
                    "ref": image["ref"], "digest": image["digest"], "class": classify(image, running.config),
                    "scanned_at": report["scanned_at"] or None, "counts": report["counts"],
                    "workloads": [{"namespace": ns, "kind": kind, "name": name, "exposed": (ns, kind, name) in exposed} for ns, kind, name in sorted(image["workloads"])],
                },
                "findings": report["findings"],
            }
        )
    return bodies


def run_pass(kube, post: Callable[[str, dict], dict], config: Config, beat: Callable[[], None] = lambda: None) -> dict:
    """List pods and reports, send each scanned running image, then close the pass with a sweep. A failed list sends nothing."""
    running = RunningImages(config)
    for page in kube.pages("/api/v1/pods", 500):
        for pod in page:
            running.add(pod)
        beat()
    services = [s for page in kube.pages("/api/v1/services", 500) for s in page]
    ingresses = [i for page in kube.pages("/apis/networking.k8s.io/v1/ingresses", 500) for i in page]
    exposed = exposed_workloads(services, ingresses, running.labels)
    reports = newest_reports(kube.pages(REPORTS, 10), running)  # a failure here raises: nothing is swept on partial knowledge
    beat()
    sent = failed = 0
    for body in image_reports(running, reports, exposed):
        try:
            post("/v1/vulnerabilities/images", body)
            sent += 1
        except Exception:
            failed += 1
        beat()
    sweep = {
        "cluster": config.cluster,
        "complete": failed == 0,
        "running": sorted(running.images),
        "images_running": len(running.images),
        "images_scanned": len(reports),
    }
    result = post("/v1/vulnerabilities/sweep", sweep)
    return {"images_running": len(running.images), "images_scanned": len(reports), "images_sent": sent, "images_failed": failed, "sweep": result}
