import asyncio
import dataclasses
import io
import json

import pytest
from fastapi.testclient import TestClient
from test_api import SETTINGS
from test_engine import actions, set_ado
from test_outbox import FakeAdo
from test_vulns import CLUSTER, config, finding, report, running, timers

from app import create_app
from engine.ado import DeliveryError, render_code_change
from engine.bus import InlineBus
from engine.mcp_server import build_mcp
from engine.outbox import CodeAnalyserClient, OutboxWorker, WorkerSettings
from engine.vuln_config import parse_config
from engine.vulns import VulnerabilityService, repo_of

PR = {"status": "pr_open", "pr_id": 42, "pr_url": "https://dev.azure.com/o/p/_git/app/pullrequest/42", "repository": "app", "branch": "sre-agent/x", "recipe": "image-bump"}


class FakeCode:
    def __init__(self):
        self.requests, self.answer, self.pr_state = [], dict(PR), {}

    def request_change(self, payload):
        self.requests.append(payload)
        return dict(self.answer)

    def pull_request(self, pr_id, repository=None):
        return {"status": self.pr_state.get(pr_id, "active")}


def fix_service(engine, **over):
    over["remediation"] = {"enabled": True, **over.get("remediation", {})}
    return VulnerabilityService(engine, config(**over), cluster=CLUSTER, environment="staging")


def ticketed(service, engine, store, clock, cve="CVE-2026-0001", images=(("img-a", "api"),), **finding_kw):
    for ref, workload in images:
        service.ingest_image(report(ref, [finding(cve, **finding_kw)], workload=workload))
    running(service, *[ref for ref, _ in images])
    timers(engine, clock)
    app = repo_of(images[0][0])
    inc = next(i for i in store.list_incidents() if (i.findings or {}).get("vulnerability_app") == app)
    set_ado(store, inc.id, "1001")
    return inc


def worker(store, clock, service, code, ado=None):
    return OutboxWorker(store, ado=ado or FakeAdo(), code=code, clock=clock, settings=WorkerSettings(), vulnerability=service)


TASK = "pkg:openssl"


# ---------------------------------------------------------------------- config


def test_the_pull_request_limits_default_to_off_and_small():
    cfg = parse_config({"enabled": True, "scope": {"namespaces_include": ["payments"]}})
    assert cfg.remediation.enabled is False and (cfg.remediation.max_prs_per_day, cfg.remediation.max_open_prs) == (3, 3)
    assert cfg.remediation.cooldown_days_after_abandon == 7
    with pytest.raises(ValueError, match="max_prs_per_day"):
        parse_config({"remediation": {"max_prs_per_day": -1}})
    narrow = parse_config({"enabled": True, "scope": {"namespaces_include": ["payments", "orders"]}, "remediation": {"namespaces": ["payments"]}})
    assert narrow.remediation_scope("payments") and not narrow.remediation_scope("orders") and not narrow.remediation_scope("kube-system")


# ------------------------------------------------------------------ requesting


def test_a_fix_is_refused_without_the_feature_a_ticket_or_a_task(active_engine, store, clock):
    off = VulnerabilityService(active_engine, config(), cluster=CLUSTER)
    assert off.request_fix("img-a", TASK)["status"] == "disabled"
    service = fix_service(active_engine)
    assert service.request_fix("img-z", TASK)["status"] == "not_found"
    service.ingest_image(report("img-a", [finding("CVE-2026-0001")]))
    assert service.request_fix("img-a", "pkg:nothing")["status"] == "not_found"
    assert service.request_fix("img-a", TASK)["status"] == "no_ticket"  # not an application with a ticket yet
    ticketed(service, active_engine, store, clock, cve="CVE-2026-0002", images=(("img-b", "web"),), fixed="")
    assert service.request_fix("img-b", TASK)["status"] == "not_found"  # no fixed version: no task to carry out
    shadow = VulnerabilityService(type(active_engine)(store, active_engine.policy, mode="shadow", clock=clock), config(remediation={"enabled": True}), cluster=CLUSTER)
    assert shadow.request_fix("img-b", TASK)["detail"] == "the incident engine is not in active mode"


def test_a_request_carries_the_facts_of_the_task_and_is_asked_only_once(active_engine, store, clock):
    service = fix_service(active_engine)
    inc = ticketed(service, active_engine, store, clock)
    first = service.request_fix("img-a", TASK, requested_by="anna@example.com", instruction="keep the python 3.12 base")
    assert first["status"] == "requested" and first["requests"][0]["image"] == "img-a"
    [row] = actions(store, "vuln_fix")
    assert (row["payload"]["app"], row["payload"]["task_key"]) == ("img-a", TASK)
    change = row["payload"]["change"]
    assert (change["incident_id"], change["ado_id"], change["namespace"], change["workload"], change["failure_family"]) == (inc.id, "1001", "payments", "api", "vulnerability")
    assert len(change["evidence_hash"]) == 16 and change["findings"]["confidence"] == "high"
    assert "1 CVE(s)" in change["findings"]["evidence"][0]["finding"] and "CVE-2026-0001" in change["findings"]["root_causes"][0] and "fixed in 3.0.8" in change["findings"]["root_causes"][0]
    assert change["summary"].startswith("Upgrade openssl to 3.0.8") and change["findings"]["recommendations"][0] == "Requested by anna@example.com: keep the python 3.12 base"
    assert "Upgrade openssl to 3.0.8" in change["findings"]["recommendations"][1]
    assert service.request_fix("img-a", TASK)["requests"][0]["status"] == "exists" and len(actions(store, "vuln_fix")) == 1


def test_the_request_of_a_base_image_task_names_every_os_package(active_engine, store, clock):
    service = fix_service(active_engine)
    service.ingest_image(report("img-a", [finding("CVE-2026-0001", package="libssl3", package_class="os"), finding("CVE-2026-0002", package="libc6", package_class="os", fixed="2.36-9")]))
    running(service, "img-a")
    timers(active_engine, clock)
    set_ado(store, next(i.id for i in store.list_incidents()), "1001")
    assert service.request_fix("img-a", "os:base")["status"] == "requested"
    change = actions(store, "vuln_fix")[0]["payload"]["change"]
    assert [c.split(" ")[0] for c in change["findings"]["root_causes"]] == ["CVE-2026-0001", "CVE-2026-0002"]
    assert "base image" in change["findings"]["recommendations"][0] and "libc6 2.36-9" in change["findings"]["recommendations"][0] and "libssl3 3.0.8" in change["findings"]["recommendations"][0]


def test_the_worker_asks_the_analyser_and_records_what_it_opened(active_engine, store, clock):
    service, code = fix_service(active_engine), FakeCode()
    ticketed(service, active_engine, store, clock)
    service.request_fix("img-a", TASK, requested_by="anna@example.com")
    assert worker(store, clock, service, code).run_once("code") == 1
    [fix] = service.fix_requests()["fix_requests"]
    assert (fix["status"], fix["pr_id"], fix["repository"], fix["recipe"], fix["requested_by"], fix["app"], fix["task"]) == ("pr_open", 42, "app", "image-bump", "anna@example.com", "img-a", TASK)
    assert code.requests[0]["workload"] == "api"
    [comment] = [r for r in actions(store, "ado_comment") if r["payload"].get("kind") == "code_change"]
    assert comment["payload"]["pr_id"] == 42 and comment["payload"]["status"] == "pr_open"
    assert service.detail("CVE-2026-0001")["fixes"][0]["pr_url"] == PR["pr_url"] and service.summary()["fixes"]["by_status"] == {"pr_open": 1}
    [app] = service.apps_listing()["applications"]
    assert app["tasks"][0]["fixes"][0]["pr_id"] == 42


SIDECAR = "quay.io/kiwigrid/k8s-sidecar:2.14.1"
PROPOSAL = "Raise image quay.io/kiwigrid/k8s-sidecar from 2.14.1 to 2.15.2 (newest of its major, patch-level); clears the certifi CVE. No breaking change expected."


class FakeStrands:
    def __init__(self, answer=None, error=None):
        self.asked, self.answer, self.error = [], answer or {"status": "proposed", "proposal": PROPOSAL}, error

    def propose_fix(self, payload):
        self.asked.append(payload)
        if self.error:
            raise self.error
        return dict(self.answer)


def third_party_ticket(active_engine, store, clock, service):
    service.ingest_image(report(SIDECAR, [finding("CVE-2026-0001", package="certifi", package_class="library")], klass="third_party"))
    running(service, SIDECAR)
    timers(active_engine, clock)
    set_ado(store, next(i.id for i in store.list_incidents()), "1001")


def proposing(active_engine, store, clock, **over):
    service = fix_service(active_engine, **over)
    service.proposals = True
    third_party_ticket(active_engine, store, clock, service)
    return service


def flow(store, clock, service, code, strands):
    return OutboxWorker(store, ado=FakeAdo(), strands=strands, code=code, clock=clock, settings=WorkerSettings(max_attempts=2), vulnerability=service)


def fix_of(service):
    [fix] = service.fix_requests()["fix_requests"]
    return fix


def test_a_fix_request_is_first_a_proposal_of_the_agent_and_a_second_request_waits_for_it(active_engine, store, clock):
    service = proposing(active_engine, store, clock)
    asked = service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update", requested_by="anna@example.com", instruction="stay on major 2")
    assert asked["status"] == "requested" and "CVE Remediation Agent" in asked["requests"][0]["detail"]
    [row] = actions(store, "vuln_propose")
    assert not actions(store, "vuln_fix") and row["payload"]["kind"] == "image" and row["payload"]["image"] == SIDECAR and row["payload"]["image_class"] == "third_party"
    assert fix_of(service)["status"] == "proposing"
    assert service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update")["requests"][0]["status"] == "exists"
    assert service.fixes_budget()["open"] == 1


def test_the_proposal_goes_to_the_analyser_after_the_persons_words_and_stays_on_the_ticket(active_engine, store, clock):
    service, code, strands = proposing(active_engine, store, clock), FakeCode(), FakeStrands()
    service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update", requested_by="anna@example.com", instruction="stay on major 2")
    runner = flow(store, clock, service, code, strands)
    assert runner.run_once("ai") == 1 and code.requests == []
    assert strands.asked[0]["change"]["findings"]["root_causes"][0].startswith("CVE-2026-0001") and strands.asked[0]["label"] == "kiwigrid/k8s-sidecar"
    assert fix_of(service)["status"] == "requested" and fix_of(service)["proposal"] == PROPOSAL
    assert runner.run_once("code") == 1
    [change] = code.requests
    advice = change["findings"]["recommendations"]
    assert advice[0] == "Requested by anna@example.com: stay on major 2" and advice[1] == f"Proposed fix (CVE Remediation Agent): {PROPOSAL}"
    assert "Update kiwigrid/k8s-sidecar" in advice[2] and len(advice[1]) <= 400
    assert (fix_of(service)["status"], fix_of(service)["pr_id"]) == ("pr_open", 42)
    [comment] = [r for r in actions(store, "ado_comment") if r["payload"].get("kind") == "code_change"]
    assert comment["payload"]["proposal"] == PROPOSAL and comment["payload"]["status"] == "pr_open"


def test_a_proposal_is_cut_to_what_the_analyser_reads(active_engine, store, clock):
    service, code = proposing(active_engine, store, clock), FakeCode()
    service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update")
    runner = flow(store, clock, service, code, FakeStrands({"status": "proposed", "proposal": "x " * 600}))
    runner.run_once("ai")
    runner.run_once("code")
    assert len(fix_of(service)["proposal"]) <= 340 and all(len(r) <= 400 for r in code.requests[0]["findings"]["recommendations"])


def test_a_task_the_agent_has_no_fix_for_ends_there_and_the_analyser_is_not_asked(active_engine, store, clock):
    service, code = proposing(active_engine, store, clock), FakeCode()
    service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update")
    runner = flow(store, clock, service, code, FakeStrands({"status": "none", "detail": "the newest release of the image does not contain the fix"}))
    runner.run_once("ai")
    assert runner.run_once("code") == 0 and code.requests == []
    assert (fix_of(service)["status"], fix_of(service)["detail"]) == ("no_proposal", "the newest release of the image does not contain the fix")
    [comment] = [r for r in actions(store, "ado_comment") if r["payload"].get("kind") == "code_change"]
    assert comment["payload"]["status"] == "no_proposal"
    assert service.fixes_budget()["open"] == 0 and service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update")["requests"][0]["status"] == "requested"


def test_an_image_the_agent_cannot_reach_the_registry_of_is_a_remote_source(active_engine, store, clock):
    service, code = proposing(active_engine, store, clock), FakeCode()
    service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update")
    runner = flow(store, clock, service, code, FakeStrands({"status": "remote", "detail": "served from registry.example.com, a private registry the newest release cannot be read from"}))
    runner.run_once("ai")
    assert code.requests == [] and fix_of(service)["status"] == "source_remote" and "registry.example.com" in fix_of(service)["detail"]
    [comment] = [r for r in actions(store, "ado_comment") if r["payload"].get("kind") == "code_change"]
    assert comment["payload"]["status"] == "source_remote"


def test_a_version_the_analyser_finds_in_no_file_it_may_change_is_recorded_as_a_remote_source(active_engine, store, clock):
    service, code = proposing(active_engine, store, clock), FakeCode()
    code.answer = {"status": "source_remote", "recipe": "vulnerability-image-bump", "detail": "chart kube-prometheus-stack 92.3.0 from oci://registry.example.com/demo-infra-eks-addons (eks/observability.tf:107)"}
    service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update")
    runner = flow(store, clock, service, code, FakeStrands())
    runner.run_once("ai")
    runner.run_once("code")
    assert (fix_of(service)["status"], fix_of(service)["pr_id"], fix_of(service)["proposal"]) == ("source_remote", None, PROPOSAL)
    [comment] = [r for r in actions(store, "ado_comment") if r["payload"].get("kind") == "code_change"]
    assert comment["payload"]["status"] == "source_remote" and comment["payload"]["proposal"] == PROPOSAL and "kube-prometheus-stack" in comment["payload"]["detail"]


def test_a_proposal_that_cannot_be_made_is_retried_and_then_frees_the_task(active_engine, store, clock):
    service, code = proposing(active_engine, store, clock), FakeCode()
    service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update")
    runner = flow(store, clock, service, code, FakeStrands(error=DeliveryError("strands /vulnerability-proposals returned 502", status=502, retriable=True)))
    runner.run_once("ai")
    assert fix_of(service)["status"] == "proposing"  # a retry is due
    clock.advance(3600)
    runner.run_once("ai")  # the second attempt is the last one
    assert fix_of(service)["status"] == "error" and "gave up after 2 attempts" in fix_of(service)["detail"] and code.requests == []
    assert service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update")["requests"][0]["status"] == "requested"


def test_an_analyser_that_stays_down_ends_the_request_instead_of_holding_a_slot(active_engine, store, clock):
    class Down(FakeCode):
        def request_change(self, payload):
            raise DeliveryError("code analyser /v1/changes returned 502", status=502, retriable=True)

    service = proposing(active_engine, store, clock, remediation={"max_open_prs": 1})
    service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update")
    runner = flow(store, clock, service, Down(), FakeStrands())
    runner.run_once("ai")
    runner.run_once("code")
    assert fix_of(service)["status"] == "requested" and service.fixes_budget()["open"] == 1  # a retry is due, the slot is held meanwhile
    assert service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update")["requests"][0]["status"] == "exists"
    clock.advance(3600)
    runner.run_once("code")  # the second attempt is the last one
    assert fix_of(service)["status"] == "error" and "gave up after 2 attempts" in fix_of(service)["detail"] and service.fixes_budget()["open"] == 0
    assert service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update")["requests"][0]["status"] == "requested"


def test_without_strands_the_task_goes_straight_to_the_analyser(active_engine, store, clock):
    service, code = fix_service(active_engine), FakeCode()
    third_party_ticket(active_engine, store, clock, service)
    service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update")
    assert not actions(store, "vuln_propose") and len(actions(store, "vuln_fix")) == 1 and fix_of(service)["status"] == "requested"
    worker(store, clock, service, code).run_once("code")
    assert "Proposed fix" not in " ".join(code.requests[0]["findings"]["recommendations"])


def test_a_raised_pull_request_moves_its_task_to_in_progress(active_engine, store, clock):
    service, code, ado = fix_service(active_engine), FakeCode(), FakeAdo()
    ticketed(service, active_engine, store, clock)
    # the application's work item exists (ticketed() recorded it as #1001) before somebody asks for a fix
    ado.items["1001"] = {"type": "PBI", "title": "x", "description": "", "tags": [], "severity": None, "state": "New", "comments": [], "related": [], "children": []}
    flow = worker(store, clock, service, code, ado)
    running(service, "img-a")
    flow.run_once("ado")
    [task_id] = [i for i, item in ado.items.items() if item["type"] == "Task"]
    service.request_fix("img-a", TASK)
    flow.run_once("code")
    flow.run_once("ado")
    assert ado.items[task_id]["state"] == "In Progress" and "Pull request raised" in ado.items[task_id]["comments"][-1] and "#42" in ado.items[task_id]["comments"][-1]
    assert {r["task_key"]: r["state"] for r in store.task_list(CLUSTER)} == {TASK: "active"}


def test_what_the_analyser_cannot_do_is_recorded_without_a_pull_request(active_engine, store, clock):
    service, code = fix_service(active_engine), FakeCode()
    code.answer = {"status": "no_recipe", "detail": "no runbook covers vulnerability"}
    ticketed(service, active_engine, store, clock)
    service.request_fix("img-a", TASK)
    worker(store, clock, service, code).run_once("code")
    [fix] = service.fix_requests()["fix_requests"]
    assert (fix["status"], fix["pr_id"], fix["detail"]) == ("no_recipe", None, "no runbook covers vulnerability")
    assert service.request_fix("img-a", TASK)["requests"][0]["status"] == "requested"  # nothing is open, so a person may ask again


def test_an_open_pull_request_is_followed_to_its_end(active_engine, store, clock):
    service, code = fix_service(active_engine), FakeCode()
    ticketed(service, active_engine, store, clock)
    service.request_fix("img-a", TASK)
    worker(store, clock, service, code).run_once("code")
    assert service.reconcile_fixes(code) == {"vuln_fixes_updated": 0}
    code.pr_state[42] = "merged"
    assert service.reconcile_fixes(code) == {"vuln_fixes_updated": 1}
    assert service.fix_requests()["fix_requests"][0]["status"] == "merged"
    assert any(r["payload"].get("outcome") == "merged" and r["payload"]["kind"] == "code_change_state" for r in actions(store, "ado_comment"))


# --------------------------------------------------------------------- limits


def two_images(service, engine, store, clock):
    return ticketed(service, engine, store, clock, images=(("reg/app:1", "api"), ("reg/app:2", "web")))


def test_the_daily_budget_stops_more_requests(active_engine, store, clock):
    service = fix_service(active_engine, remediation={"max_prs_per_day": 1, "max_open_prs": 5})
    two_images(service, active_engine, store, clock)
    result = service.request_fix("reg/app", TASK)
    assert [r["status"] for r in result["requests"]] == ["requested", "over_budget"]
    assert service.fixes_budget()["remaining"] == 0
    clock.advance(25 * 3600)
    assert service.request_fix("reg/app", TASK, image="reg/app:2")["requests"][0]["status"] == "requested"


def test_the_open_limit_counts_what_is_still_being_made_or_waits_for_review(active_engine, store, clock):
    service = fix_service(active_engine, remediation={"max_prs_per_day": 9, "max_open_prs": 1})
    two_images(service, active_engine, store, clock)
    assert [r["status"] for r in service.request_fix("reg/app", TASK)["requests"]] == ["requested", "capacity"]
    refused = service.request_fix("reg/app", TASK, image="reg/app:2")["requests"][0]
    assert refused["status"] == "capacity" and "1 fix pull requests are already open or being made (app:1 (being made))" in refused["detail"] and "merge or abandon" in refused["detail"]


def test_an_abandoned_pull_request_cools_down_before_it_is_asked_again(active_engine, store, clock):
    service, code = fix_service(active_engine), FakeCode()
    ticketed(service, active_engine, store, clock)
    service.request_fix("img-a", TASK)
    worker(store, clock, service, code).run_once("code")
    code.pr_state[42] = "abandoned"
    service.reconcile_fixes(code)
    assert service.request_fix("img-a", TASK)["requests"][0]["status"] == "cooldown"
    clock.advance(8 * 86400)
    assert service.request_fix("img-a", TASK)["requests"][0]["status"] == "requested"


def test_a_fix_is_only_asked_where_remediation_may_touch(active_engine, store, clock):
    service = fix_service(active_engine, remediation={"namespaces": ["orders"]})
    ticketed(service, active_engine, store, clock)
    assert service.request_fix("img-a", TASK)["requests"][0]["status"] == "out_of_scope" and not actions(store, "vuln_fix")


# ------------------------------------------------------------------------ API


@pytest.fixture
def api(active_engine):
    settings = dataclasses.replace(SETTINGS, mode="active", vulnerability=config(remediation={"enabled": True}))
    client = TestClient(create_app(active_engine, InlineBus(active_engine), settings))
    return client, active_engine


def test_the_api_takes_a_fix_request_and_lists_it_with_the_pull_requests(api, store, clock):
    client, engine = api
    assert client.post("/v1/vulnerabilities/fix-requests", json={"app": "img-z", "task": TASK}).status_code == 404
    assert client.post("/v1/vulnerabilities/fix-requests", json={"app": "img-a"}).status_code == 422
    client.post("/v1/vulnerabilities/images", json=report("img-a", [finding("CVE-2026-0001")]))
    client.post("/v1/vulnerabilities/sweep", json={"complete": True, "running": ["sha256:img-a"]})
    assert client.post("/v1/vulnerabilities/fix-requests", json={"app": "img-a", "task": TASK}).status_code == 409  # no ticket yet
    timers(engine, clock)
    set_ado(store, next(i.id for i in store.list_incidents()), "1001")
    asked = client.post("/v1/vulnerabilities/fix-requests", json={"app": "img-a", "task": TASK, "requested_by": "anna@example.com"})
    assert asked.status_code == 200 and asked.json()["requests"][0]["status"] == "requested"
    service = client.app.state.vulns
    OutboxWorker(store, ado=FakeAdo(), code=FakeCode(), clock=clock, settings=WorkerSettings(), vulnerability=service).run_once("code")
    listed = client.get("/v1/vulnerabilities/fix-requests", params={"app": "img-a", "task": TASK}).json()
    assert listed["count"] == 1 and listed["fix_requests"][0]["pr_id"] == 42 and listed["budget"]["max_prs_per_day"] == 3
    assert client.get("/v1/vulnerabilities/fix-requests", params={"app": "somewhere"}).json()["count"] == 0
    detail = client.get("/v1/vulnerabilities/CVE-2026-0001").json()
    assert detail["fixes"][0]["status"] == "pr_open"
    [row] = [r for r in client.get("/v1/code-changes").json() if r["source"] == "vulnerability"]
    assert (row["type"], row["status"], row["pr_id"], row["repository"], row["summary"]) == ("fix", "pr_open", 42, "app", "pkg:openssl in img-a")


# ------------------------------------------------------------------------ MCP


def call(mcp, name, **arguments):
    result = asyncio.run(mcp.call_tool(name, arguments))
    content = result[0] if isinstance(result, tuple) else result
    return json.loads(content[0].text)


# -------------------------------------------------- provenance and the revision loop


def go_ticket(active_engine, store, clock, service):
    service.ingest_image(
        report(
            "img-a",
            [
                finding("CVE-2026-1001", package="stdlib", fixed="1.26.3", ecosystem="golang", package_class="library"),
                finding("CVE-2026-1002", package="golang.org/x/net", fixed="0.55.0", ecosystem="golang", package_class="library"),
                finding("CVE-2026-1003", package="certifi", fixed="2026.10.18", ecosystem="pypi", package_class="library"),
            ],
        )
    )
    running(service, "img-a")
    timers(active_engine, clock)
    set_ado(store, next(i.id for i in store.list_incidents()), "1001")


def test_the_ecosystem_of_a_finding_is_kept_only_when_it_is_a_package_url_type(active_engine, store):
    service = fix_service(active_engine)
    service.ingest_image(report("img-a", [finding("CVE-2026-1", ecosystem="GOLANG"), finding("CVE-2026-2", ecosystem="x" * 30), finding("CVE-2026-3", ecosystem="a b"), finding("CVE-2026-4")]))
    assert {r["cve_id"]: r["ecosystem"] for r in store.vuln_rows(CLUSTER)} == {"CVE-2026-1": "golang", "CVE-2026-2": "", "CVE-2026-3": "", "CVE-2026-4": ""}


def test_a_go_runtime_in_an_own_image_is_a_bundled_program_and_the_task_says_so(active_engine, store, clock):
    service = fix_service(active_engine)
    go_ticket(active_engine, store, clock, service)
    tasks = {t["key"]: t for t in service.app_detail("img-a")["tasks"]}
    assert tasks["pkg:stdlib"]["ecosystem"] == "golang" and "Go program bundled in the image" in tasks["pkg:stdlib"]["provenance"]
    assert tasks["pkg:stdlib"]["title"] == "Upgrade the Go runtime (stdlib) bundled in img-a to 1.26.3"
    assert tasks["pkg:golang.org/x/net"]["title"] == "Upgrade Go module golang.org/x/net bundled in img-a to 0.55.0"
    assert (tasks["pkg:certifi"]["ecosystem"], tasks["pkg:certifi"]["provenance"], tasks["pkg:certifi"]["title"]) == ("pypi", "", "Upgrade certifi to 2026.10.18")
    assert set(tasks) == {"pkg:stdlib", "pkg:golang.org/x/net", "pkg:certifi"}  # the task keys stay: no ticket task is closed and reopened under another name


def test_the_request_for_a_bundled_go_program_does_not_send_the_analyser_looking_for_a_package(active_engine, store, clock):
    service = fix_service(active_engine)
    go_ticket(active_engine, store, clock, service)
    assert service.request_fix("img-a", "pkg:stdlib")["status"] == "requested" and service.request_fix("img-a", "pkg:certifi")["status"] == "requested"
    stdlib, certifi = (r["payload"] for r in sorted(actions(store, "vuln_fix"), key=lambda r: r["payload"]["task_key"], reverse=True))
    assert (stdlib["task_key"], certifi["task_key"]) == ("pkg:stdlib", "pkg:certifi")
    assert stdlib["ecosystem"] == "golang" and "Go program bundled in the image" in stdlib["provenance"] and certifi["provenance"] == ""
    advice = stdlib["change"]["findings"]["recommendations"][0]
    assert advice.startswith("stdlib 1.26.3 or newer must come from a new release of the program") and "Dockerfile step that adds the program" in advice and len(advice) <= 400
    assert certifi["change"]["findings"]["recommendations"][0].startswith("Upgrade certifi to 2026.10.18 in the sources that build image")


class SequencedCode(FakeCode):
    """The analyser answers each request with the next of its answers."""

    def __init__(self, *answers):
        super().__init__()
        self.answers = list(answers)

    def request_change(self, payload):
        self.requests.append(payload)
        return dict(self.answers.pop(0))


REVISE = {"status": "revise", "recipe": "vulnerability-product-fix", "detail": "src/code-analyser/Dockerfile:4 ARG TERRAFORM_VERSION=1.9.2 downloads the terraform binary; there is no Go builder"}
REVISED = "Raise ARG TERRAFORM_VERSION in src/code-analyser/Dockerfile from 1.9.2 to 1.16.7 (built with Go 1.26.10); clears the 7 Go CVEs."


def test_a_proposal_the_analyser_contradicts_is_made_again_once_from_its_evidence(active_engine, store, clock):
    service, code, strands = proposing(active_engine, store, clock), SequencedCode(REVISE, PR), FakeStrands()
    service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update")
    runner = flow(store, clock, service, code, strands)
    runner.run_once("ai")
    runner.run_once("code")  # the analyser read the repository and does not agree
    assert len(code.requests) == 1 and fix_of(service)["status"] == "proposing" and fix_of(service)["round"] == 2 and fix_of(service)["evidence"] == REVISE["detail"]
    [again] = [r["payload"] for r in actions(store, "vuln_propose") if r["payload"].get("round") == 2]
    assert again["evidence"] == REVISE["detail"] and again["first_proposal"] == PROPOSAL and "proposal" not in again
    assert service.fixes_budget()["open"] == 1  # the slot is held while the agent proposes again
    strands.answer = {"status": "proposed", "proposal": REVISED}
    runner.run_once("ai")
    assert strands.asked[1]["evidence"] == REVISE["detail"] and strands.asked[1]["round"] == 2 and strands.asked[1]["first_proposal"] == PROPOSAL
    assert (fix_of(service)["status"], fix_of(service)["proposal"]) == ("requested", REVISED)
    runner.run_once("code")
    assert code.requests[1]["findings"]["recommendations"][0] == f"Revised fix (CVE Remediation Agent): {REVISED}"
    fix = fix_of(service)
    assert (fix["status"], fix["pr_id"], fix["round"], fix["evidence"]) == ("pr_open", 42, 2, REVISE["detail"])
    [comment] = [r["payload"] for r in actions(store, "ado_comment") if r["payload"].get("kind") == "code_change"]
    assert (comment["proposal"], comment["first_proposal"], comment["evidence"]) == (REVISED, PROPOSAL, REVISE["detail"])
    html = render_code_change(comment)
    assert PROPOSAL in html and REVISE["detail"] in html and f"Revised by the CVE Remediation Agent: {REVISED}" in html


def test_an_analyser_that_still_disagrees_after_the_second_proposal_ends_the_request(active_engine, store, clock):
    service, code, strands = proposing(active_engine, store, clock), SequencedCode(REVISE, {**REVISE, "detail": "still not a Go builder"}), FakeStrands()
    service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update")
    runner = flow(store, clock, service, code, strands)
    for group in ("ai", "code", "ai", "code"):
        assert runner.run_once(group) == 1
    fix = fix_of(service)
    assert fix["status"] == "no_change" and "does not agree with the proposal and found: still not a Go builder" in fix["detail"]
    assert len(code.requests) == 2 and len(strands.asked) == 2 and runner.run_once("ai") == 0 and runner.run_once("code") == 0  # one revision, never a third go
    assert service.fixes_budget()["open"] == 0 and service.request_fix("quay.io/kiwigrid/k8s-sidecar", "image:update")["requests"][0]["status"] == "requested"


def test_without_the_agent_a_contradiction_is_a_plain_no_change(active_engine, store, clock):
    service, code = fix_service(active_engine), SequencedCode(REVISE)
    ticketed(service, active_engine, store, clock)
    service.request_fix("img-a", TASK)
    assert worker(store, clock, service, code).run_once("code") == 1
    assert fix_of(service)["status"] == "no_change" and "terraform binary" in fix_of(service)["detail"] and not actions(store, "vuln_propose")


def test_a_revised_proposal_reads_as_a_correction_on_the_ticket():
    html = render_code_change({"status": "pr_open", "pr_id": 7, "pr_url": "https://dev.azure.com/o/p/_git/app/pullrequest/7", "branch": "b", "plan": {}, "proposal": REVISED})
    assert "Proposed by the CVE Remediation Agent" in html and "First proposal" not in html


def test_the_client_asks_the_analyser_for_tool_releases_by_name_and_pinned_release():
    seen = []

    def opener(request, timeout):
        seen.append(request.full_url)
        return io.BytesIO(b'{"status": "ok"}')

    client = CodeAnalyserClient("http://analyser:8080/", opener=opener)
    client.latest_tool_release("terraform", "1.9.2")
    client.latest_tool_release("terraform")
    assert seen == ["http://analyser:8080/v1/latest-tool-release?name=terraform&current=1.9.2", "http://analyser:8080/v1/latest-tool-release?name=terraform"]


def test_the_agent_can_ask_which_release_of_a_downloaded_tool_is_built_with_the_fixed_go(active_engine):
    service, seen = fix_service(active_engine), []

    def lookup(name, current):
        seen.append((name, current))
        if name == "down":
            raise DeliveryError("code analyser /v1/latest-tool-release returned 502", status=502, retriable=True)
        return {"status": "newer", "tool": "terraform", "current": current, "newest": "1.16.7", "releases": [{"version": "1.16.7", "go": "1.26.10"}]}

    mcp = build_mcp(lambda: service, None, lookup)
    assert call(mcp, "latest_tool_release", tool_name=" terraform ", current=" 1.9.2 ")["releases"][0]["go"] == "1.26.10" and seen == [("terraform", "1.9.2")]
    assert call(mcp, "latest_tool_release", tool_name=" ")["status"] == "invalid"
    down = call(mcp, "latest_tool_release", tool_name="down")
    assert down["status"] == "unavailable" and "502" in down["detail"]
    assert call(build_mcp(lambda: service), "latest_tool_release", tool_name="terraform")["status"] == "unavailable"


def test_the_agent_can_only_read_the_register(active_engine, store, clock):
    service = fix_service(active_engine)
    ticketed(service, active_engine, store, clock)
    mcp = build_mcp(lambda: service)
    names = sorted(t.name for t in asyncio.run(mcp.list_tools()))
    assert names == ["get_application", "get_vulnerability", "latest_image_release", "latest_tool_release", "list_applications", "list_fix_requests", "list_vulnerabilities", "vulnerability_summary"]
    assert call(mcp, "vulnerability_summary")["cves_by_severity"] == {"critical": 1}
    listed = call(mcp, "list_vulnerabilities", severity="critical", fixable=True)
    assert listed["total"] == 1 and listed["vulnerabilities"][0]["images"] == [{"ref": "img-a", "class": "own"}]
    assert listed["vulnerabilities"][0]["ticket"]["ado_id"] == "1001" and listed["vulnerabilities"][0]["applications"][0]["label"] == "img-a"
    assert call(mcp, "get_vulnerability", cve_id="CVE-2026-0001")["images"][0]["workloads"] == ["payments/api"]
    assert call(mcp, "get_vulnerability", cve_id="CVE-2026-9999")["status"] == "not_found"
    assert call(mcp, "get_vulnerability", cve_id="no good")["status"] == "invalid"
    apps = call(mcp, "list_applications", severity="critical")
    assert apps["total"] == 1 and apps["applications"][0]["ticket"]["ado_id"] == "1001" and apps["applications"][0]["tasks"][0]["key"] == TASK
    assert "cves" not in apps["applications"][0] and call(mcp, "get_application", key="img-a")["cves"][0]["cve_id"] == "CVE-2026-0001"
    assert call(mcp, "get_application", key="nothing")["status"] == "not_found"
    assert call(mcp, "list_fix_requests")["count"] == 0


def test_the_agent_can_ask_what_the_newest_release_of_an_image_is(active_engine):
    service, seen = fix_service(active_engine), []

    def lookup(image):
        seen.append(image)
        if image.startswith("down."):
            raise DeliveryError("code analyser /v1/latest-image returned 502", status=502, retriable=True)
        return {"status": "newer", "image": "grafana/mcp-grafana", "current": "1.3.0", "target": "2.3.0", "bump": "major"}

    mcp = build_mcp(lambda: service, lookup)
    assert call(mcp, "latest_image_release", image="  grafana/mcp-grafana:1.3.0 ")["target"] == "2.3.0" and seen == ["grafana/mcp-grafana:1.3.0"]
    assert call(mcp, "latest_image_release", image=" ")["status"] == "invalid"
    down = call(mcp, "latest_image_release", image="down.example.io/a/b:1.0.0")
    assert down["status"] == "unavailable" and "502" in down["detail"]
    assert call(build_mcp(lambda: service), "latest_image_release", image="a/b:1")["status"] == "unavailable"
