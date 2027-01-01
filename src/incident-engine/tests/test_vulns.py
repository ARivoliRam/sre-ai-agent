import dataclasses

import pytest
from fastapi.testclient import TestClient
from test_api import SETTINGS
from test_engine import actions, only_incident, set_ado
from test_outbox import FakeAdo

from app import create_app
from engine.ado import render_description
from engine.bus import InlineBus
from engine.events import Event
from engine.outbox import OutboxWorker, WorkerSettings
from engine.vuln_config import parse_config
from engine.vulns import VulnerabilityService, label_of, repo_of, tag_of

CLUSTER = "eks-demo"


def config(**over):
    doc = {
        "enabled": True,
        "dry_run": False,
        "scope": {"namespaces_include": ["payments", "orders"], "namespaces_exclude": ["orders-test"]},
        "tickets": {"max_new_per_day": 10, "max_open": 50},
    }
    for key, value in over.items():
        doc[key] = {**doc.get(key, {}), **value} if isinstance(value, dict) else value
    return parse_config(doc)


@pytest.fixture
def service(active_engine):
    return VulnerabilityService(active_engine, config(), cluster=CLUSTER, environment="staging")


def make_service(engine, **over):
    return VulnerabilityService(engine, config(**over), cluster=CLUSTER, environment="staging")


def finding(cve, severity="critical", fixed="3.0.8", cvss=9.8, package="openssl", **extra):
    return {"id": cve, "severity": severity, "package": package, "installed": "3.0.1", "fixed": fixed, "cvss": cvss, "title": f"{cve} in {package}", **extra}


def report(ref, findings, namespace="payments", workload="api", klass="own", exposed=False, **image):
    return {
        "image": {
            "ref": ref, "digest": f"sha256:{ref}", "class": klass, "scanned_at": "2026-10-21T09:00:00Z",
            "workloads": [{"namespace": namespace, "kind": "Deployment", "name": workload, "exposed": exposed}], **image,
        },
        "findings": findings,
    }


def running(service, *refs, complete=True):
    return service.sweep({"complete": complete, "running": [f"sha256:{r}" for r in refs], "images_running": len(refs), "images_scanned": len(refs)})


def timers(engine, clock, seconds=31):
    clock.advance(seconds)
    engine.evaluate_due()


def incidents(store):
    return sorted(store.list_incidents(), key=lambda i: i.workload)


def states(service):
    return {a["key"]: a["ticket"]["state"] for a in service.apps_listing()["applications"]}


def worker_for(store, clock, service, ado=None):
    ado = ado or FakeAdo()
    return OutboxWorker(store, ado=ado, clock=clock, settings=WorkerSettings(), vulnerability=service), ado


# --------------------------------------------------------------------- helpers


def test_an_application_is_an_image_repository_whatever_tag_or_digest_it_runs_with():
    assert repo_of("registry.example/team/app:1.2.3") == "registry.example/team/app"
    assert repo_of("registry.example:5000/team/app:1.2@sha256:abc123") == "registry.example:5000/team/app"
    assert repo_of("sha256:abc123") == "sha256:abc123" and repo_of("img-a") == "img-a"
    assert label_of("524377979140.dkr.ecr.us-east-1.amazonaws.com/azure-devops-mcp") == "azure-devops-mcp"
    assert label_of("docker.io/emberstack/azure-pipelines-agent") == "emberstack/azure-pipelines-agent"
    assert label_of("sha256:" + "a" * 64) == "sha256:" + "a" * 12
    assert tag_of("team/app:1.2.3") == "1.2.3" and tag_of("team/app") == "" and tag_of("sha256:abc") == ""


# --------------------------------------------------------------------- config


def test_the_default_config_is_off_and_a_bad_one_is_refused():
    assert not parse_config(None).enabled and not parse_config("").enabled
    with pytest.raises(ValueError, match="namespaces_include"):
        parse_config({"enabled": True})
    with pytest.raises(ValueError, match="max_new_per_day"):
        parse_config({"tickets": {"max_new_per_day": -1}})
    with pytest.raises(ValueError, match="min_severity"):
        parse_config({"tickets": {"min_severity": "urgent"}})
    with pytest.raises(ValueError, match="image_classes"):
        parse_config({"scope": {"image_classes": ["alien"]}})
    with pytest.raises(ValueError, match="owners"):
        parse_config({"tickets": {"owners": {"payments": ""}}})
    with pytest.raises(ValueError, match="owners"):
        parse_config({"tickets": {"owners": ["payments"]}})


def test_the_exclude_list_wins_and_the_ticket_scope_can_only_narrow():
    cfg = parse_config({"enabled": True, "scope": {"namespaces_include": ["pay*", "orders"], "namespaces_exclude": ["pay-test"]}, "tickets": {"namespaces": ["payments"]}})
    assert cfg.in_scope("payments") and cfg.in_scope("orders") and not cfg.in_scope("pay-test") and not cfg.in_scope("kube-system")
    assert cfg.ticket_scope("payments") and not cfg.ticket_scope("orders") and not cfg.ticket_scope("kube-system")


def test_the_most_specific_owner_pattern_that_matches_a_namespace_or_an_image_names_the_team():
    owners = {"payments": "Payments Team", "*/api": "API  Guild", "mon*": "Platform"}
    cfg = parse_config({"enabled": True, "scope": {"namespaces_include": ["*"]}, "tickets": {"owners": owners}})
    assert cfg.tickets.owner_of(["payments", "reg/api"]) == "Payments Team"
    assert cfg.tickets.owner_of(["orders", "reg/api"]) == "API Guild"
    assert cfg.tickets.owner_of(["monitoring"]) == "Platform" and cfg.tickets.owner_of(["orders", "reg/web"]) == ""
    # the order the map arrives in does not matter (Terraform and Helm sort it by key)
    backwards = parse_config({"tickets": {"owners": dict(reversed(list(owners.items())))}})
    assert backwards.tickets.owner_of(["payments", "reg/api"]) == "Payments Team"
    broad = parse_config({"tickets": {"owners": {"*": "Everyone", "payments*": "Payments Team"}}})
    assert broad.tickets.owner_of(["payments"]) == "Payments Team" and broad.tickets.owner_of(["orders"]) == "Everyone"


def test_the_vulnerability_policy_ticket_at_once_never_analyse_and_never_go_stale(policy):
    vuln = policy.resolve("", "reg/app", "vulnerability")
    assert vuln.for_severity("critical").ticket_after_seconds == 0 and vuln.investigation.max_per_incident == 0
    assert vuln.recurrence.reopen_window_seconds == 7776000 and vuln.stale_seconds("trivy") == 0
    assert policy.resolve("payments", "api", "oom").for_severity("critical").ticket_after_seconds == 180


# --------------------------------------------------------------------- register


def test_only_in_scope_workloads_images_and_findings_enter_the_register(service, store):
    body = report("img-a", [finding("CVE-2026-0001"), finding("CVE-2026-0002", severity="medium"), finding("not an id"), finding("CVE-2026-0003", url="http://plain")])
    body["image"]["workloads"].append({"namespace": "kube-system", "kind": "DaemonSet", "name": "agent"})
    stored = service.ingest_image(body)
    assert stored["status"] == "stored" and stored["total"] == 2 and stored["below_register_severity"] == 1
    rows = store.vuln_rows(CLUSTER)
    assert {r["cve_id"] for r in rows} == {"CVE-2026-0001", "CVE-2026-0003"}
    assert [w["namespace"] for w in rows[0]["workloads"]] == ["payments"]
    assert {r["cve_id"]: r["url"] for r in rows}["CVE-2026-0003"] == ""

    assert service.ingest_image(report("img-b", [finding("CVE-2026-0009")], namespace="kube-system"))["status"] == "out_of_scope"
    assert service.ingest_image(report("img-c", [finding("CVE-2026-0009")], namespace="orders-test"))["status"] == "out_of_scope"
    assert service.ingest_image(report("img-d", [finding("CVE-2026-0009")], klass="addon", ))["status"] == "stored"
    narrow = make_service(service.engine, scope={"image_classes": ["own"]})
    assert narrow.ingest_image(report("img-e", [finding("CVE-2026-0009")], klass="third_party"))["status"] == "out_of_scope"


def test_the_package_class_is_kept_and_only_os_or_library_are_believed(service, store):
    service.ingest_image(report("img-a", [finding("CVE-2026-0001", package_class="os"), finding("CVE-2026-0002", package="certifi", package_class="library"), finding("CVE-2026-0003", package="x", package_class="weird")]))
    assert {r["cve_id"]: r["package_class"] for r in store.vuln_rows(CLUSTER)} == {"CVE-2026-0001": "os", "CVE-2026-0002": "library", "CVE-2026-0003": ""}


def test_an_image_that_moves_out_of_scope_leaves_the_register(service, store):
    service.ingest_image(report("img-a", [finding("CVE-2026-0001")]))
    assert store.vuln_rows(CLUSTER)
    assert service.ingest_image(report("img-a", [finding("CVE-2026-0001")], namespace="kube-system")) == {"status": "out_of_scope", "removed": True}
    assert not store.vuln_rows(CLUSTER)


def test_the_register_is_off_without_the_config(active_engine, store):
    off = VulnerabilityService(active_engine, parse_config(None), cluster=CLUSTER)
    assert off.ingest_image(report("img-a", [finding("CVE-2026-0001")])) == {"status": "disabled"}
    assert off.dispatch() == {"enabled": False} and not store.vuln_rows(CLUSTER)


def test_a_finding_keeps_its_first_seen_and_a_fixed_one_disappears(service, store, clock):
    service.ingest_image(report("img-a", [finding("CVE-2026-0001"), finding("CVE-2026-0002")]))
    first = {r["cve_id"]: r["first_seen"] for r in store.vuln_rows(CLUSTER)}
    clock.advance(3600)
    service.ingest_image(report("img-a", [finding("CVE-2026-0001"), finding("CVE-2026-0003")]))
    rows = {r["cve_id"]: r for r in store.vuln_rows(CLUSTER)}
    assert set(rows) == {"CVE-2026-0001", "CVE-2026-0003"}
    assert rows["CVE-2026-0001"]["first_seen"] == first["CVE-2026-0001"] and rows["CVE-2026-0003"]["first_seen"] == clock()


def test_an_image_that_no_longer_runs_is_forgotten_only_after_a_complete_sweep(service, store):
    service.ingest_image(report("img-a", [finding("CVE-2026-0001")]))
    service.ingest_image(report("img-b", [finding("CVE-2026-0002")], workload="web"))
    assert running(service, "img-a", complete=False)["removed_images"] == 0
    assert service.sweep({"complete": True, "running": []})["removed_images"] == 0  # an empty list is never believed
    assert running(service, "img-a")["removed_images"] == 1
    assert {r["cve_id"] for r in store.vuln_rows(CLUSTER)} == {"CVE-2026-0001"}


# ------------------------------------------------------------------ applications


def test_every_tag_of_an_image_repository_is_one_application_with_all_its_cves(service):
    service.ingest_image(report("reg/app:1.0", [finding("CVE-2026-0001"), finding("CVE-2026-0002", severity="high", cvss=7.5)]))
    service.ingest_image(report("reg/app:2.0", [finding("CVE-2026-0001")], workload="web"))
    service.ingest_image(report("reg/other:1", [finding("CVE-2026-0003")], workload="jobs"))
    listing = service.apps_listing()
    assert listing["total"] == 2
    app = next(a for a in listing["applications"] if a["key"] == "reg/app")
    assert (app["label"], app["images_total"], app["workloads_total"], app["cves_total"], app["tags"]) == ("reg/app", 2, 2, 2, ["1.0", "2.0"])
    assert app["counts"] == {"critical": 1, "high": 1} and [c["cve_id"] for c in app["cves"]] == ["CVE-2026-0001", "CVE-2026-0002"]
    assert service.app_detail("reg/app")["key"] == "reg/app" and service.app_detail("reg/nothing") is None
    assert [a["key"] for a in service.apps_listing(q="0003")["applications"]] == ["reg/other"]
    assert service.apps_listing(severity="high")["total"] == 0


def test_the_tasks_of_an_own_image_are_one_base_image_rebuild_and_one_upgrade_per_library(service):
    service.ingest_image(
        report(
            "reg/api:1.0",
            [
                finding("CVE-2026-0001", package="libssl3", package_class="os"),
                finding("CVE-2026-0002", severity="high", package="libc6", package_class="os", fixed="2.36-9", cvss=7.0),
                finding("CVE-2026-0003", package="certifi", fixed="2026.10.18", package_class="library"),
                finding("CVE-2026-0004", package="certifi", fixed="2026.10.20", package_class="library"),
                finding("CVE-2026-0005", severity="high", package="zlib", package_class="os", fixed="", cvss=7.2),
            ],
        )
    )
    tasks = {t["key"]: t for t in service.app_detail("reg/api")["tasks"]}
    assert set(tasks) == {"os:base", "pkg:certifi"}  # zlib has no fixed version: no task
    assert tasks["os:base"]["title"] == "Upgrade the base image of reg/api (OS packages)" and tasks["os:base"]["cves"] == ["CVE-2026-0001", "CVE-2026-0002"]
    assert tasks["pkg:certifi"]["title"] == "Upgrade certifi to 2026.10.20" and tasks["pkg:certifi"]["cves_total"] == 2
    assert tasks["pkg:certifi"]["packages"] == {"certifi": "2026.10.20"}


def test_the_task_of_a_third_party_image_is_to_update_it(service):
    service.ingest_image(report("quay.io/kiwigrid/k8s-sidecar:1.0", [finding("CVE-2026-0001", package="certifi", package_class="library"), finding("CVE-2026-0002", package="libssl3", package_class="os")], klass="third_party"))
    [task] = service.app_detail("quay.io/kiwigrid/k8s-sidecar")["tasks"]
    assert task["key"] == "image:update" and task["title"] == "Update kiwigrid/k8s-sidecar to a release that fixes these CVEs" and task["cves_total"] == 2


def test_the_cve_view_shows_the_tickets_of_the_applications_that_run_it(service):
    service.ingest_image(report("reg/app:1", [finding("CVE-2026-0001")]))
    service.ingest_image(report("reg/web:1", [finding("CVE-2026-0001")], workload="web"))
    item = service.detail("CVE-2026-0001")
    assert [t["app"] for t in item["tickets"]] == ["reg/app", "reg/web"] and item["ticket"]["state"] == "pending"


# --------------------------------------------------------------------- tickets


def test_one_application_across_many_images_and_passes_is_one_incident_and_one_ticket(service, active_engine, store, clock):
    for ref, workload in (("reg/app:1", "api"), ("reg/app:2", "web"), ("reg/app:3", "jobs")):
        service.ingest_image(report(ref, [finding("CVE-2026-0001")], workload=workload))
    service.ingest_image(report("reg/app:4", [finding("CVE-2026-0002", severity="high", cvss=7.5)], workload="batch"))
    for _ in range(3):
        running(service, "reg/app:1", "reg/app:2", "reg/app:3", "reg/app:4")
        timers(active_engine, clock)
    inc = only_incident(store)
    assert (inc.workload, inc.failure_family, inc.state, inc.sev, inc.namespace) == ("reg/app", "vulnerability", "ACTIVE", "SEV2", "")
    assert inc.findings["vulnerability_app"] == "reg/app"
    assert len(actions(store, "ado_create")) == 1 and not actions(store, "investigate") and not actions(store, "code_change")
    assert "2 CVE(s)" in inc.summary and "4 image(s)" in inc.summary


def test_dry_run_opens_nothing_and_says_what_it_would_open(active_engine, store):
    service = make_service(active_engine, dry_run=True)
    service.ingest_image(report("img-a", [finding("CVE-2026-0001")]))
    result = running(service, "img-a")["dispatch"]
    assert result["would_open"] == 1 and result["opened"] == 0 and not store.list_incidents()
    assert service.summary()["tickets"]["by_state"] == {"dry_run": 1}


def test_disabled_tickets_below_threshold_and_ticket_scope_are_reported_not_opened(active_engine, store):
    service = make_service(active_engine, tickets={"enabled": False})
    service.ingest_image(report("img-a", [finding("CVE-2026-0001")]))
    running(service, "img-a")
    assert not store.list_incidents() and states(service) == {"img-a": "disabled"}
    assert service.listing()["vulnerabilities"][0]["ticket"]["state"] == "disabled"

    service = make_service(active_engine, tickets={"namespaces": ["payments"]})
    service.ingest_image(report("img-b", [finding("CVE-2026-0002", severity="high")], workload="web"))
    service.ingest_image(report("img-c", [finding("CVE-2026-0003")], namespace="orders", workload="shop"))
    running(service, "img-a", "img-b", "img-c")
    assert states(service) == {"img-a": "ticketing", "img-b": "below_threshold", "img-c": "out_of_scope"}


def test_the_daily_budget_opens_the_most_important_applications_first_and_defers_the_rest(active_engine, store, clock):
    service = make_service(active_engine, tickets={"max_new_per_day": 2})
    service.ingest_image(report("app-a", [finding("CVE-2026-0001"), finding("CVE-2026-0002")], workload="a"))
    service.ingest_image(report("app-b", [finding("CVE-2026-0003")], workload="b", exposed=True))
    service.ingest_image(report("app-c", [finding("CVE-2026-0004", fixed="")], workload="c"))
    service.ingest_image(report("app-d", [finding("CVE-2026-0005", severity="high", cvss=7.5)], workload="d"))
    refs = ["app-a", "app-b", "app-c", "app-d"]
    result = running(service, *refs)["dispatch"]
    assert result["opened"] == 2 and result["deferred"] == 1
    assert [i.workload for i in incidents(store)] == ["app-a", "app-b"]  # exposed first, then the most Critical CVEs
    budget = service.summary()["tickets"]
    assert budget["created_24h"] == 2 and budget["remaining"] == 0 and budget["by_state"] == {"ticketing": 2, "deferred_budget": 1, "below_threshold": 1}

    assert running(service, *refs)["dispatch"]["opened"] == 0  # a second pass opens nothing more today
    clock.advance(25 * 3600)
    assert service.dispatch()["opened"] == 1  # the window moved on
    assert {i.workload for i in incidents(store)} == {"app-a", "app-b", "app-c"}


def test_the_budget_counts_in_the_store_not_in_memory(active_engine, store, clock):
    first = make_service(active_engine, tickets={"max_new_per_day": 1})
    first.ingest_image(report("img-1", [finding("CVE-2026-0001")]))
    first.ingest_image(report("img-2", [finding("CVE-2026-0002", cvss=5.0)], workload="web"))
    assert running(first, "img-1", "img-2")["dispatch"]["opened"] == 1
    restarted = make_service(active_engine, tickets={"max_new_per_day": 1})  # a new process has no memory of the first
    assert restarted.dispatch()["opened"] == 0 and len(store.list_incidents()) == 1


def test_the_open_limit_caps_simultaneous_tickets(active_engine, store):
    service = make_service(active_engine, tickets={"max_open": 1})
    service.ingest_image(report("img-1", [finding("CVE-2026-0001")]))
    service.ingest_image(report("img-2", [finding("CVE-2026-0002", cvss=5.0)], workload="web"))
    assert running(service, "img-1", "img-2")["dispatch"]["opened"] == 1


def test_an_application_without_a_critical_cve_left_recovers_and_resolves_the_ticket(service, active_engine, store, clock):
    service.ingest_image(report("img-a", [finding("CVE-2026-0001"), finding("CVE-2026-0002", severity="high", cvss=7.5)]))
    running(service, "img-a")
    timers(active_engine, clock)
    assert only_incident(store).state == "ACTIVE"
    service.ingest_image(report("img-a", [finding("CVE-2026-0002", severity="high", cvss=7.5)]))  # the Critical CVE is fixed, a High one remains
    running(service, "img-a")
    assert only_incident(store).state == "VERIFYING"
    timers(active_engine, clock, 21600 + 31)
    assert only_incident(store).state == "RESOLVED" and len(actions(store, "ado_resolve")) == 1


def test_a_register_that_went_quiet_never_closes_a_ticket(service, active_engine, store, clock):
    service.ingest_image(report("img-a", [finding("CVE-2026-0001")]))
    running(service, "img-a")
    timers(active_engine, clock)
    service.ingest_image(report("img-a", []))
    clock.advance(2 * 3600)  # no sweep since: the collector may be down, the gap proves nothing
    frozen = service.dispatch()
    assert frozen["recovered"] == 0 and "recoveries_frozen" in frozen and only_incident(store).state == "ACTIVE"
    timers(active_engine, clock, 24 * 3600)
    assert only_incident(store).state == "ACTIVE"  # not pruned as stale either
    running(service, "img-a")
    assert only_incident(store).state == "VERIFYING"


def test_an_application_that_returns_reopens_its_own_ticket_and_spends_no_budget(service, active_engine, store, clock):
    service.ingest_image(report("img-a", [finding("CVE-2026-0001")]))
    running(service, "img-a")
    timers(active_engine, clock)
    service.ingest_image(report("img-a", []))
    running(service, "img-a")
    timers(active_engine, clock, 21600 + 31)
    assert only_incident(store).state == "RESOLVED"
    service.ingest_image(report("img-a", [finding("CVE-2026-0007")]))  # a different CVE: it is the same application
    result = running(service, "img-a")["dispatch"]
    inc = only_incident(store)
    assert result["reopened"] == 1 and result["opened"] == 0 and inc.reopen_count == 1 and inc.state == "ACTIVE"
    assert len(actions(store, "ado_reopen")) == 1 and len(actions(store, "ado_create")) == 1


def test_a_ticket_hears_once_when_the_application_changes(service, active_engine, store, clock):
    service.ingest_image(report("img-a", [finding("CVE-2026-0001")]))
    running(service, "img-a")
    timers(active_engine, clock)
    set_ado(store, only_incident(store).id, "1001")
    assert not actions(store, "ado_comment")
    service.ingest_image(report("img-a", [finding("CVE-2026-0001"), finding("CVE-2026-0002", severity="high", cvss=7.5)]))
    assert running(service, "img-a")["dispatch"]["scope_comments"] == 1
    assert running(service, "img-a")["dispatch"]["scope_comments"] == 0
    [comment] = actions(store, "ado_comment")
    assert comment["payload"]["kind"] == "vulnerability_app" and comment["payload"]["cves_total"] == 2 and comment["payload"]["high"] == 1


def test_the_pbi_is_written_from_the_register_with_its_owner_and_escapes_what_scanners_say(active_engine, store, clock):
    service = make_service(active_engine, tickets={"owners": {"payments": "Payments Team"}})
    service.ingest_image(
        report(
            "registry.example/team/app:1.0",
            [
                finding("CVE-2026-0001", title="<script>alert(1)</script> overflow", url="https://nvd.example/CVE-2026-0001", package="libssl3", package_class="os"),
                finding("CVE-2026-0002", package="certifi", fixed="2026.10.18", package_class="library", severity="high", cvss=7.5),
                finding("CVE-2026-0003", package="zlib", fixed="", package_class="os", severity="high", cvss=7.1),
            ],
        )
    )
    running(service, "registry.example/team/app:1.0")
    timers(active_engine, clock)
    worker, ado = worker_for(store, clock, service)
    worker.run_once("ado")
    [pbi] = ado.items.values()
    assert pbi["type"] == "PBI" and pbi["severity"] is None
    assert pbi["title"] == "[SEV2][staging] team/app vulnerability remediation"
    assert {"sre-incident", "sre-vulnerability", "app:team/app", "owner:Payments Team"} <= set(pbi["tags"])
    body = pbi["description"]
    assert "Application owner: Payments Team" in body and "registry.example/team/app:1.0" in body and "payments/api" in body
    assert "Upgrade the base image of team/app (OS packages): resolves 1 CVE(s)" in body and "Upgrade certifi to 2026.10.18: resolves 1 CVE(s)" in body
    assert 'href="https://nvd.example/CVE-2026-0001"' in body and "CVE-2026-0003" in body and "no fix yet" in body
    assert "<script>" not in body and "&lt;script&gt;" in body


def test_a_ticket_without_register_data_still_renders():
    body = render_description({"failure_family": "vulnerability", "workload": "team/app", "summary": "gone", "cluster": CLUSTER})
    assert "team/app" in body and "not assigned" in body and "no CVE for it any more" in body


def test_every_remediation_task_is_a_child_of_the_pbi_and_follows_the_register(service, active_engine, store, clock):
    service.ingest_image(
        report("reg/api:1.0", [finding("CVE-2026-0001", package="libssl3", package_class="os"), finding("CVE-2026-0002", package="certifi", fixed="2026.10.18", package_class="library")])
    )
    running(service, "reg/api:1.0")
    timers(active_engine, clock)
    worker, ado = worker_for(store, clock, service)
    worker.run_once("ado")
    [pbi_id] = ado.items
    assert not actions(store, "ado_task_create")  # the application's work item has to exist first
    assert running(service, "reg/api:1.0")["dispatch"]["task_actions"] == 2
    worker.run_once("ado")
    tasks = {i["title"]: i for i in ado.items.values() if i["type"] == "Task"}
    assert set(tasks) == {"Upgrade the base image of reg/api (OS packages)", "Upgrade certifi to 2026.10.18"}
    assert all(t["parent"] == pbi_id and t["state"] == "To Do" for t in tasks.values())
    assert "Resolves 1 CVE(s)" in tasks["Upgrade certifi to 2026.10.18"]["description"] and "Application owner: not assigned" in tasks["Upgrade certifi to 2026.10.18"]["description"]
    certifi_body = tasks["Upgrade certifi to 2026.10.18"]["description"]
    assert "<td>certifi</td><td>2026.10.18</td>" in certifi_body and "no fix yet" not in certifi_body
    assert {r["task_key"]: r["state"] for r in store.task_list(CLUSTER)} == {"os:base": "open", "pkg:certifi": "open"}
    assert running(service, "reg/api:1.0")["dispatch"]["task_actions"] == 0  # nothing to say twice

    service.ingest_image(
        report(
            "reg/api:1.0",
            [finding("CVE-2026-0001", package="libssl3", package_class="os"), finding("CVE-2026-0002", package="certifi", fixed="2026.10.18", package_class="library"),
             finding("CVE-2026-0008", package="certifi", fixed="2026.10.19", package_class="library")],
        )
    )
    assert running(service, "reg/api:1.0")["dispatch"]["task_actions"] == 1
    worker.run_once("ado")
    certifi = tasks["Upgrade certifi to 2026.10.18"]
    assert "now resolves 2 CVE(s)" in certifi["comments"][-1] and certifi["state"] == "To Do"

    service.ingest_image(report("reg/api:1.0", [finding("CVE-2026-0001", package="libssl3", package_class="os")]))  # certifi is fixed
    assert running(service, "reg/api:1.0")["dispatch"]["task_actions"] == 1
    worker.run_once("ado")
    assert certifi["state"] == "Done" and "no CVE of this task is reported any more" in certifi["comments"][-1]
    assert {r["task_key"]: r["state"] for r in store.task_list(CLUSTER)} == {"os:base": "open", "pkg:certifi": "done"}
    assert running(service, "reg/api:1.0")["dispatch"]["task_actions"] == 0

    service.ingest_image(report("reg/api:1.0", [finding("CVE-2026-0001", package="libssl3", package_class="os"), finding("CVE-2026-0009", package="certifi", fixed="2026.10.30", package_class="library")]))
    assert running(service, "reg/api:1.0")["dispatch"]["task_actions"] == 1  # it came back
    worker.run_once("ado")
    assert certifi["state"] == "To Do"


def test_the_ticket_closes_as_a_pbi_without_a_resolution(service, active_engine, store, clock):
    service.ingest_image(report("img-a", [finding("CVE-2026-0001")]))
    running(service, "img-a")
    timers(active_engine, clock)
    worker, ado = worker_for(store, clock, service)
    worker.run_once("ado")
    service.ingest_image(report("img-a", []))
    running(service, "img-a")
    timers(active_engine, clock, 21600 + 31)
    worker.run_once("ado")
    [pbi] = ado.items.values()
    assert pbi["state"] == "Done" and "Closed." in pbi["comments"][-1]


# ------------------------------------------------------- the earlier per-CVE design


def test_a_ticket_of_the_per_cve_design_is_pointed_at_the_applications_once_and_does_not_count(service, active_engine, store, clock):
    active_engine.ingest(
        Event(
            source="trivy", source_id="legacy-1", source_key="cve:CVE-2026-0001", cluster=CLUSTER, environment="staging", workload="CVE-2026-0001",
            failure_family="vulnerability", severity="critical", summary="legacy", dependency_id="CVE-2026-0001", event_time=clock(),
        )
    )
    timers(active_engine, clock)
    legacy = only_incident(store)
    set_ado(store, legacy.id, "900")
    service.ingest_image(report("img-a", [finding("CVE-2026-0001")]))
    result = running(service, "img-a")["dispatch"]
    assert result["opened"] == 1 and result["superseded"] == 1  # the legacy incident used none of today's budget
    [pointer] = [r for r in actions(store, "ado_comment") if r["payload"].get("kind") == "vulnerability_superseded"]
    assert pointer["incident_id"] == legacy.id and pointer["payload"]["applications"][0]["label"] == "img-a"
    assert running(service, "img-a")["dispatch"]["superseded"] == 0
    assert not next(i for i in store.list_incidents() if i.id == legacy.id).active_sources  # no application lists its key: it recovers on its own
    assert service.summary()["tickets"]["created_24h"] == 1


# ------------------------------------------------------------------------- API


@pytest.fixture
def api(active_engine):
    settings = dataclasses.replace(SETTINGS, mode="active", vulnerability=config())
    return TestClient(create_app(active_engine, InlineBus(active_engine), settings)), active_engine


def test_the_api_takes_reports_and_serves_the_register(api):
    client, engine = api
    assert client.post("/v1/vulnerabilities/images", json=report("img-a", [finding("CVE-2026-0001"), finding("CVE-2026-0002", severity="high", cvss=7.0)])).json()["status"] == "stored"
    sweep = client.post("/v1/vulnerabilities/sweep", json={"complete": True, "running": ["sha256:img-a"], "images_running": 1, "images_scanned": 1}).json()
    assert sweep["dispatch"]["opened"] == 1
    summary = client.get("/v1/vulnerabilities/summary").json()
    assert summary["cluster"] == CLUSTER and summary["cves_by_severity"] == {"critical": 1, "high": 1} and summary["freshness"]["coverage"] == 1.0
    assert summary["tickets"]["by_state"] == {"ticketing": 1} and summary["applications"]["total"] == 1

    listing = client.get("/v1/vulnerabilities", params={"severity": "critical"}).json()
    assert listing["total"] == 1 and listing["vulnerabilities"][0]["images"][0]["ref"] == "img-a"
    assert client.get("/v1/vulnerabilities", params={"status": "ticketing"}).json()["total"] == 2
    assert client.get("/v1/vulnerabilities", params={"q": "OPENSSL", "limit": 1}).json()["next_cursor"] == 1
    item = client.get("/v1/vulnerabilities/CVE-2026-0001").json()
    assert item["ticket"]["incident_state"] == "OBSERVED" and item["tickets"][0]["app"] == "img-a"
    assert client.get("/v1/vulnerabilities/images").json()[0]["findings_in_register"] == 2

    apps = client.get("/v1/vulnerabilities/apps").json()
    assert apps["total"] == 1 and apps["applications"][0]["ticket"]["state"] == "ticketing" and apps["applications"][0]["cves_total"] == 2
    assert [t["key"] for t in apps["applications"][0]["tasks"]] == ["pkg:openssl"]
    assert "cves" not in client.get("/v1/vulnerabilities/apps", params={"cves": "false"}).json()["applications"][0]
    assert client.get("/v1/vulnerabilities/apps/detail", params={"key": "img-a"}).json()["label"] == "img-a"
    assert client.get("/v1/vulnerabilities/apps", params={"status": "pending"}).json()["total"] == 0


def test_the_api_refuses_what_it_cannot_serve(api):
    client, _ = api
    assert client.get("/v1/vulnerabilities/CVE-2026-9999").status_code == 404
    assert client.get("/v1/vulnerabilities/apps/detail", params={"key": "nothing"}).status_code == 404
    assert client.get("/v1/vulnerabilities", params={"cluster": "somewhere-else"}).status_code == 409
    assert client.get("/v1/vulnerabilities/apps", params={"cluster": "somewhere-else"}).status_code == 409
    assert client.post("/v1/vulnerabilities/images", json={**report("img-a", []), "cluster": "somewhere-else"}).status_code == 409
    assert client.post("/v1/vulnerabilities/images", json={"image": "nope"}).status_code == 422
    assert client.post("/v1/vulnerabilities/images", json={"image": {"workloads": []}}).status_code == 422
    assert client.post("/v1/vulnerabilities/images", json={"image": {"ref": "x", "workloads": ["payments"]}}).status_code == 422
    assert client.post("/v1/vulnerabilities/images", json={"image": {"ref": "x", "workloads": []}, "findings": ["CVE-1"]}).status_code == 422
