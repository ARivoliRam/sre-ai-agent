import pytest
import yaml
from fastapi.testclient import TestClient
from test_api import SETTINGS
from test_engine import actions, emit, only_incident, quiet, tick
from test_outbox import FakeAdo, FakeStrands

from app import create_app
from conftest import ROOT
from engine.ado import DeliveryError, render_comment
from engine.bus import InlineBus
from engine.core import Engine
from engine.outbox import CodeAnalyserClient, OutboxWorker, WorkerSettings, reconcile_code_changes
from engine.policy import Policy


class FakeCode:
    def __init__(self):
        self.calls = []
        self.result = {
            "status": "pr_open",
            "recipe": "oom-memory-increase",
            "branch": "sre-agent/x-abcd1234",
            "pr_id": 12,
            "pr_url": "https://dev.azure.com/o/p/_git/r/pullrequest/12",
            "plan": {"root_cause": "limit too low", "summary": "values, memory, 320Mi -> 512Mi"},
        }
        self.failures = []
        self.pr_status = "pr_open"

    def request_change(self, payload):
        self.calls.append(payload)
        if self.failures:
            raise self.failures.pop(0)
        return dict(self.result)

    def pull_request(self, pr_id, repository=None):
        self.polled = getattr(self, "polled", []) + [(pr_id, repository)]
        return {"id": pr_id, "status": self.pr_status}


def policy_with(**code_change):
    raw = yaml.safe_load((ROOT / "policy" / "default.yaml").read_text())
    raw["code_change"] = {"enabled": True, "failure_families": ["oom"], "min_confidence": "medium", **code_change}
    return Policy(raw, "test")


@pytest.fixture
def code():
    return FakeCode()


@pytest.fixture
def code_policy():
    return policy_with()


@pytest.fixture
def code_engine(store, code_policy, clock):
    return Engine(store, code_policy, mode="active", clock=clock)


@pytest.fixture
def ado():
    return FakeAdo()


@pytest.fixture
def strands():
    return FakeStrands({"root_causes": ["memory limit too low"], "recommendations": ["raise the limit"], "confidence": "high"})


@pytest.fixture
def worker(store, clock, ado, strands, code, code_policy):
    return OutboxWorker(store, ado=ado, strands=strands, code=code, policy=code_policy, clock=clock, settings=WorkerSettings(max_attempts=3))


def settle(worker, clock, rounds=4):
    for _ in range(rounds):
        for group in ("ai", "ado", "code"):
            worker.run_once(group)
        clock.advance(1)


def ticketed_with_findings(engine, store, clock, worker):
    tick(engine, clock, 660)
    settle(worker, clock)
    return only_incident(store)


def test_nothing_is_requested_while_the_policy_is_off(store, clock, ado, strands, code):
    off = policy_with(enabled=False)
    engine = Engine(store, off, mode="active", clock=clock)
    tick(engine, clock, 660)
    settle(OutboxWorker(store, ado=ado, strands=strands, code=code, policy=off, clock=clock), clock)
    assert actions(store, "code_change") == [] and code.calls == []


def test_nothing_is_requested_without_an_analyser_to_ask(store, clock, ado, strands, code_policy):
    engine = Engine(store, code_policy, mode="active", clock=clock)
    tick(engine, clock, 660)
    settle(OutboxWorker(store, ado=ado, strands=strands, code=None, policy=code_policy, clock=clock), clock)
    assert actions(store, "code_change") == []


def test_the_shipped_policy_asks_and_an_older_policy_document_does_not(policy):
    assert policy.resolve("payments", "x").code_change.enabled
    raw = yaml.safe_load((ROOT / "policy" / "default.yaml").read_text())
    del raw["code_change"]
    assert not Policy(raw, "old").resolve("payments", "x").code_change.enabled


def test_a_fix_is_requested_once_the_analysis_and_the_ticket_exist(code_engine, store, clock, worker, code, ado):
    inc = ticketed_with_findings(code_engine, store, clock, worker)
    [request] = code.calls
    assert request["incident_id"] == inc.id and request["ado_id"] == inc.ado_id and request["failure_family"] == "oom"
    assert request["namespace"] == "payments" and request["findings"]["root_causes"] == ["memory limit too low"]
    assert request["evidence_hash"] == inc.findings["evidence_hash"]
    assert inc.code_change["status"] == "pr_open" and inc.code_change["pr_id"] == 12
    comment = " ".join(ado.items[inc.ado_id]["comments"])
    assert "Fix proposed as a pull request" in comment and 'href="https://dev.azure.com/o/p/_git/r/pullrequest/12"' in comment
    assert "A person must review and merge it" in comment


@pytest.mark.parametrize("first", ["ai", "ado"])
def test_it_does_not_matter_whether_the_ticket_or_the_findings_arrive_first(code_engine, store, clock, worker, code, first):
    tick(code_engine, clock, 660)
    second = "ado" if first == "ai" else "ai"
    worker.run_once(first)
    assert actions(store, "code_change") == []  # one of the two ingredients is still missing
    worker.run_once(second)
    worker.run_once("code")
    assert len(code.calls) == 1 and len(actions(store, "code_change")) == 1


def test_only_one_request_is_made_per_incident(code_engine, store, clock, worker, code):
    ticketed_with_findings(code_engine, store, clock, worker)
    tick(code_engine, clock, 600)
    settle(worker, clock)
    assert len(code.calls) == 1 and len(actions(store, "code_change")) == 1


@pytest.mark.parametrize(
    "confidence,family,expected",
    [("low", "oom", 0), ("medium", "oom", 1), ("high", "oom", 1), (None, "oom", 0), ("high", "crashloop", 0)],
)
def test_the_policy_gate_checks_confidence_and_failure_family(store, clock, ado, code, code_policy, confidence, family, expected):
    findings = {"root_causes": ["x"]}
    if confidence:
        findings["confidence"] = confidence
    engine = Engine(store, code_policy, mode="active", clock=clock)
    worker = OutboxWorker(store, ado=ado, strands=FakeStrands(findings), code=code, policy=code_policy, clock=clock)
    tick(engine, clock, 660, failure_family=family)
    settle(worker, clock)
    assert len(code.calls) == expected


def test_findings_marked_partial_never_ask_for_a_fix_even_when_the_policy_would_allow_a_low_confidence(store, clock, ado, code):
    open_policy = policy_with(min_confidence="low")
    engine = Engine(store, open_policy, mode="active", clock=clock)
    partial = {"root_causes": ["x"], "confidence": "low", "investigation_status": "partial", "budget_exhausted": True}
    worker = OutboxWorker(store, ado=ado, strands=FakeStrands(partial), code=code, policy=open_policy, clock=clock)
    tick(engine, clock, 660)
    settle(worker, clock)
    assert code.calls == [] and actions(store, "code_change") == []


def test_findings_marked_complete_still_ask(store, clock, ado, code, code_policy):
    engine = Engine(store, code_policy, mode="active", clock=clock)
    complete = {"root_causes": ["x"], "confidence": "high", "investigation_status": "complete"}
    worker = OutboxWorker(store, ado=ado, strands=FakeStrands(complete), code=code, policy=code_policy, clock=clock)
    tick(engine, clock, 660)
    settle(worker, clock)
    assert len(code.calls) == 1


def test_a_wildcard_policy_asks_about_every_failure_family_and_leaves_the_choice_to_the_runbooks(store, clock, ado, code):
    wide = policy_with(failure_families=["*"])
    engine = Engine(store, wide, mode="active", clock=clock)
    worker = OutboxWorker(store, ado=ado, strands=FakeStrands({"root_causes": ["x"], "confidence": "high"}), code=code, policy=wide, clock=clock)
    tick(engine, clock, 660, failure_family="image_or_config")
    settle(worker, clock)
    assert len(code.calls) == 1 and code.calls[0]["failure_family"] == "image_or_config"
    assert not wide.resolve("payments", "x").code_change.allows("crashloop", "low")  # confidence still gates it


def test_the_shipped_policy_asks_about_every_family(policy):
    assert policy.resolve("payments", "x").code_change.allows("crashloop", "high")


def test_a_busy_analyser_is_retried_later(code_engine, store, clock, worker, code):
    code.failures = [DeliveryError("429", status=429)]
    tick(code_engine, clock, 660)
    for _ in range(2):
        worker.run_once("ai")
        worker.run_once("ado")
    worker.run_once("code")
    assert [r["state"] for r in actions(store, "code_change")] == ["failed"] and only_incident(store).code_change == {}
    clock.advance(31)
    worker.run_once("code")
    assert only_incident(store).code_change["status"] == "pr_open"


def test_an_answer_without_a_pull_request_is_recorded_without_noise_on_the_ticket(code_engine, store, clock, worker, code, ado):
    code.result = {"status": "no_change", "recipe": "oom-memory-increase", "detail": "could not find the setting"}
    inc = ticketed_with_findings(code_engine, store, clock, worker)
    assert inc.code_change["status"] == "no_change" and inc.code_change["detail"] == "could not find the setting"
    assert not any("pull request" in c.lower() for c in ado.items[inc.ado_id]["comments"])


def test_a_dry_run_puts_the_diff_on_the_ticket(code_engine, store, clock, worker, code, ado):
    code.result = {"status": "dry_run", "diff": "+        memory: 512Mi", "plan": {"root_cause": "r", "summary": "s"}}
    inc = ticketed_with_findings(code_engine, store, clock, worker)
    comment = " ".join(ado.items[inc.ado_id]["comments"])
    assert "did not push it" in comment and "+        memory: 512Mi" in comment


def test_the_runbook_and_why_it_was_chosen_are_recorded_and_shown_on_the_ticket(code_engine, store, clock, worker, code, ado):
    code.result = {**code.result, "runbook_version": 3, "selection": "the evidence points at the limit", "considered": ["a", "b"]}
    inc = ticketed_with_findings(code_engine, store, clock, worker)
    assert inc.code_change["recipe"] == "oom-memory-increase" and inc.code_change["runbook_version"] == 3
    assert inc.code_change["selection"] == "the evidence points at the limit" and "considered" not in inc.code_change
    comment = " ".join(ado.items[inc.ado_id]["comments"])
    assert "Runbook: oom-memory-increase v3." in comment and "Chosen because: the evidence points at the limit" in comment


def test_the_repository_a_fix_is_routed_to_is_recorded_shown_and_followed(code_engine, store, clock, worker, code, ado, code_policy):
    code.result = {**code.result, "repository": "demo-service", "route": "demo-routes"}
    inc = ticketed_with_findings(code_engine, store, clock, worker)
    assert inc.code_change["repository"] == "demo-service" and inc.code_change["route"] == "demo-routes"
    assert "Repository: demo-service (route demo-routes)" in " ".join(ado.items[inc.ado_id]["comments"])
    code.pr_status = "merged"
    reconcile_code_changes(store, code, policy=code_policy, clock=clock)
    assert code.polled == [(12, "demo-service")]


@pytest.mark.parametrize("status", ["repo_unresolved", "repo_ambiguous"])
def test_a_workload_without_one_owning_repository_is_explained_on_the_ticket(code_engine, store, clock, worker, code, ado, status):
    code.result = {"status": status, "recipe": "", "detail": "no app of the repository map covers payments/x (oom); nothing was changed."}
    inc = ticketed_with_findings(code_engine, store, clock, worker)
    assert inc.code_change["status"] == status
    comment = " ".join(ado.items[inc.ado_id]["comments"])
    assert "No pull request was opened" in comment and "no app of the repository map covers payments/x" in comment


def test_comments_escape_what_the_model_wrote():
    html = render_comment("code_change", {"status": "dry_run", "diff": "<script>x</script>", "plan": {"summary": "<b>s</b>"}})
    assert "<script>" not in html and "&lt;script&gt;" in html
    unsafe = render_comment("code_change", {"status": "pr_open", "pr_id": 1, "pr_url": "javascript:alert(1)", "plan": {}})
    assert "href" not in unsafe


# ------------------------------------------------------------------ a person asks for the fix


@pytest.fixture
def closed_policy():
    return policy_with(failure_families=["nothing-matches"])


@pytest.fixture
def closed_worker(store, clock, ado, strands, code, closed_policy):
    return OutboxWorker(store, ado=ado, strands=strands, code=code, policy=closed_policy, clock=clock, settings=WorkerSettings(max_attempts=3))


def test_a_person_can_ask_for_a_fix_the_policy_would_not_have_asked_for(store, clock, closed_policy, closed_worker, code):
    engine = Engine(store, closed_policy, mode="active", clock=clock)
    inc = ticketed_with_findings(engine, store, clock, closed_worker)
    assert code.calls == [] and inc.code_change == {}

    assert engine.request_code_change(inc.id, requested_by="ra@example.com", instruction="raise the limit to 500m")["status"] == "requested"
    settle(closed_worker, clock)
    [request] = code.calls
    assert request["requested_by"] == "ra@example.com" and request["ado_id"] == inc.ado_id
    assert request["findings"]["recommendations"][:2] == ["Requested by ra@example.com: raise the limit to 500m", "raise the limit"]
    assert only_incident(store).code_change["status"] == "pr_open"
    assert "code_change_requested_manually" in [e["kind"] for e in store.incident_events(inc.id)]
    assert only_incident(store).findings["recommendations"] == ["raise the limit"]  # the stored analysis is untouched


def test_a_second_request_returns_the_open_pull_request_instead_of_asking_again(code_engine, store, clock, worker, code):
    inc = ticketed_with_findings(code_engine, store, clock, worker)
    assert len(code.calls) == 1
    again = code_engine.request_code_change(inc.id)
    assert again == {"status": "exists", "incident_id": inc.id, "pr_id": 12, "pr_url": "https://dev.azure.com/o/p/_git/r/pullrequest/12"}
    settle(worker, clock)
    assert len(code.calls) == 1


def test_a_request_after_a_no_change_answer_asks_again(code_engine, store, clock, worker, code):
    code.result = {"status": "no_recipe", "detail": "no runbook matches"}
    inc = ticketed_with_findings(code_engine, store, clock, worker)
    assert only_incident(store).code_change["status"] == "no_recipe"
    clock.advance(120)
    assert code_engine.request_code_change(inc.id, instruction="x")["status"] == "requested"
    settle(worker, clock)
    assert len(code.calls) == 2


def test_nothing_is_requested_before_the_analysis_or_for_an_unknown_incident(code_engine, store, clock):
    tick(code_engine, clock, 660)
    inc = only_incident(store)
    result = code_engine.request_code_change(inc.id)
    assert result["status"] == "no_findings" and "has not finished" in result["detail"]
    assert actions(store, "code_change") == []
    assert code_engine.request_code_change("INC-20200101-deadbeef") is None


def test_the_api_asks_for_the_fix_and_explains_why_it_cannot(code_engine, store, clock, worker, code):
    from dataclasses import replace

    inc = ticketed_with_findings(code_engine, store, clock, worker)
    path = f"/v1/incidents/{inc.id}/code-change"
    unconfigured = TestClient(create_app(code_engine, InlineBus(code_engine), SETTINGS))
    assert unconfigured.post(path, json={}).status_code == 409
    client = TestClient(create_app(code_engine, InlineBus(code_engine), replace(SETTINGS, code_analyser_url="http://code-analyser:8080")))
    assert client.post("/v1/incidents/INC-20200101-deadbeef/code-change", json={}).status_code == 404
    assert client.post(path, json={"requested_by": "ra@example.com"}).json()["status"] == "exists"


# ------------------------------------------------------------------ following the pull request


def test_a_merged_pull_request_is_noticed_and_verified_once_the_incident_recovers(code_engine, store, clock, worker, code, ado, code_policy):
    inc = ticketed_with_findings(code_engine, store, clock, worker)
    assert reconcile_code_changes(store, code, policy=code_policy, clock=clock)["code_changes_updated"] == 0

    code.pr_status = "merged"
    assert reconcile_code_changes(store, code, policy=code_policy, clock=clock)["code_changes_updated"] == 1
    assert only_incident(store).code_change["status"] == "merged"
    assert reconcile_code_changes(store, code, policy=code_policy, clock=clock)["code_changes_updated"] == 0

    clock.advance(60)
    emit(code_engine, clock, kind="healthy")
    quiet(code_engine, clock, 1900)
    assert only_incident(store).state == "RESOLVED"
    reconcile_code_changes(store, code, policy=code_policy, clock=clock)
    final = only_incident(store)
    assert final.code_change["status"] == "verified"
    kinds = [e["kind"] for e in store.incident_events(inc.id)]
    assert "code_change_merged" in kinds and "fix_verified" in kinds
    settle(worker, clock)
    comments = " ".join(ado.items[inc.ado_id]["comments"])
    assert "was merged. The incident is expected to recover" in comments and "recovered afterwards" in comments
    assert reconcile_code_changes(store, code, policy=code_policy, clock=clock)["code_changes_followed"] == 0


def test_a_merged_fix_that_does_not_help_is_reported_once(code_engine, store, clock, worker, code, ado, code_policy):
    inc = ticketed_with_findings(code_engine, store, clock, worker)
    code.pr_status = "merged"
    reconcile_code_changes(store, code, policy=code_policy, clock=clock)
    tick(code_engine, clock, 3660)  # past verify_after_seconds
    reconcile_code_changes(store, code, policy=code_policy, clock=clock)
    reconcile_code_changes(store, code, policy=code_policy, clock=clock)
    kinds = [e["kind"] for e in store.incident_events(inc.id)]
    assert kinds.count("fix_not_effective") == 1 and only_incident(store).code_change["status"] == "merged"
    settle(worker, clock)
    assert any("still observed" in c for c in ado.items[inc.ado_id]["comments"])


def test_an_abandoned_pull_request_ends_the_tracking(code_engine, store, clock, worker, code, ado, code_policy):
    inc = ticketed_with_findings(code_engine, store, clock, worker)
    code.pr_status = "abandoned"
    reconcile_code_changes(store, code, policy=code_policy, clock=clock)
    assert only_incident(store).code_change["status"] == "abandoned"
    assert reconcile_code_changes(store, code, policy=code_policy, clock=clock)["code_changes_followed"] == 0
    settle(worker, clock)
    assert any("was abandoned" in c for c in ado.items[inc.ado_id]["comments"])


def test_an_unreachable_analyser_does_not_stop_the_reconciler(code_engine, store, clock, worker, code, code_policy):
    ticketed_with_findings(code_engine, store, clock, worker)

    def broken(pr_id, repository=None):
        raise DeliveryError("analyser down")

    code.pull_request = broken
    assert reconcile_code_changes(store, code, policy=code_policy, clock=clock) == {"code_changes_followed": 1, "code_changes_updated": 0}


# ------------------------------------------------------------------ policy and client


@pytest.mark.parametrize(
    "bad",
    [{"enabled": "yes"}, {"failure_families": "oom"}, {"min_confidence": "certain"}, {"verify_after_seconds": -1}],
)
def test_a_malformed_code_change_policy_fails_at_load(bad):
    with pytest.raises(ValueError, match="code_change"):
        policy_with(**bad)


def test_the_policy_can_be_overridden_per_workload():
    raw = yaml.safe_load((ROOT / "policy" / "default.yaml").read_text())
    raw["code_change"] = {"enabled": True}
    raw["overrides"] = [{"match": {"namespace": "kube-system"}, "code_change": {"enabled": False}}]
    policy = Policy(raw, "t")
    assert policy.resolve("payments", "x").code_change.enabled and not policy.resolve("kube-system", "x").code_change.enabled


class Response:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, *a):
        return self.body


def test_the_client_classifies_failures():
    import io
    import json
    import urllib.error

    def opener_for(code):
        def opener(request, timeout):
            raise urllib.error.HTTPError(request.full_url, code, "x", {}, io.BytesIO(b"{}"))

        return opener

    for status, retriable in ((429, True), (502, True), (422, False)):
        client = CodeAnalyserClient("http://analyser", opener=opener_for(status))
        with pytest.raises(DeliveryError) as caught:
            client.request_change({"incident_id": "i"})
        assert caught.value.retriable is retriable

    seen = []
    client = CodeAnalyserClient("http://analyser/", opener=lambda r, timeout: seen.append((r.method, r.full_url)) or Response(json.dumps({"status": "merged"}).encode()))
    assert client.pull_request(5) == {"status": "merged"} and seen == [("GET", "http://analyser/v1/pull-requests/5")]
    client.pull_request(6, "md service")
    assert seen[-1] == ("GET", "http://analyser/v1/pull-requests/6?repository=md%20service")


# ------------------------------------------------------------------ the list the Ask AI page shows


def test_the_pull_requests_are_listed_with_what_became_of_them(code_engine, store, clock, worker, code, code_policy):
    inc = ticketed_with_findings(code_engine, store, clock, worker)
    client = TestClient(create_app(code_engine, InlineBus(code_engine), SETTINGS))
    [row] = client.get("/v1/code-changes").json()
    assert (row["incident_id"], row["pr_id"], row["status"], row["recipe"]) == (inc.id, 12, "pr_open", "oom-memory-increase")
    assert row["namespace"] == "payments" and row["pr_url"].endswith("/pullrequest/12") and row["merged_at"] is None and row["requested_at"]
    code.pr_status = "merged"
    reconcile_code_changes(store, code, policy=code_policy, clock=clock)
    [row] = client.get("/v1/code-changes").json()
    assert row["status"] == "merged" and row["merged_at"]


def test_an_incident_without_a_pull_request_is_not_listed(code_engine, store, clock, worker, code):
    code.result = {"status": "no_change", "recipe": "oom-memory-increase", "detail": "could not find the setting"}
    ticketed_with_findings(code_engine, store, clock, worker)
    assert TestClient(create_app(code_engine, InlineBus(code_engine), SETTINGS)).get("/v1/code-changes").json() == []


# ------------------------------------------------------------------ Renovate's pull requests in the same list


class FakeRenovate:
    def __init__(self, rows=None, error=None):
        self.rows, self.error, self.asked = rows or [], error, []

    def renovate_pull_requests(self, top):
        self.asked.append(top)
        if self.error:
            raise self.error
        return self.rows


def renovate_pr(pr_id, title, created, status="pr_open"):
    return {"id": pr_id, "title": title, "kind": "renovate", "update_type": "minor", "status": status, "branch": f"renovate/x{pr_id}", "created": created, "url": f"https://dev.azure.com/o/p/_git/r/pullrequest/{pr_id}", "repository": "r"}


def test_renovate_pull_requests_are_listed_with_the_incident_ones_newest_first(code_engine, store, clock, worker):
    inc = ticketed_with_findings(code_engine, store, clock, worker)
    app = create_app(code_engine, InlineBus(code_engine), SETTINGS)
    app.state.code_reader = FakeRenovate([renovate_pr(21, "Update dependency boto3", "2999-01-01T00:00:00.1234567Z"), renovate_pr(20, "Update dependency fastapi", "2000-01-01T00:00:00Z", "merged")])
    rows = TestClient(app).get("/v1/code-changes").json()
    assert [(r["source"], r["pr_id"]) for r in rows] == [("renovate", 21), ("incident", 12), ("renovate", 20)]
    assert rows[1]["incident_id"] == inc.id
    assert (rows[0]["summary"], rows[0]["status"], rows[0]["recipe"], rows[0]["repository"], rows[0]["pr_url"].endswith("/pullrequest/21")) == ("Update dependency boto3", "pr_open", "minor", "r", True)
    assert rows[2]["status"] == "merged" and rows[2]["incident_id"] == ""
    assert [r["pr_id"] for r in TestClient(app).get("/v1/code-changes", params={"limit": 1}).json()] == [21]


def test_the_list_survives_an_analyser_that_is_down_and_does_not_ask_on_every_poll(code_engine, store, clock, worker):
    inc = ticketed_with_findings(code_engine, store, clock, worker)
    app = create_app(code_engine, InlineBus(code_engine), SETTINGS)
    app.state.code_reader = down = FakeRenovate(error=DeliveryError("code analyser /v1/renovate failed: URLError"))
    client = TestClient(app)
    for _ in range(3):
        assert [r["incident_id"] for r in client.get("/v1/code-changes").json()] == [inc.id]
    assert down.asked == [20]
    app.state.code_reader = FakeRenovate([renovate_pr(21, "Update dependency boto3", "2999-01-01T00:00:00Z")])
    assert [r["source"] for r in client.get("/v1/code-changes").json()] == ["incident"]  # still inside the 30 s window


def test_without_an_analyser_only_incident_pull_requests_are_listed(code_engine, store, clock, worker):
    ticketed_with_findings(code_engine, store, clock, worker)
    rows = TestClient(create_app(code_engine, InlineBus(code_engine), SETTINGS)).get("/v1/code-changes").json()
    assert [r["source"] for r in rows] == ["incident"]


def test_the_client_collects_renovate_pull_requests_of_every_repository():
    import io
    import json
    import urllib.error

    seen = []

    def opener(request, timeout):
        seen.append(request.full_url)
        if request.full_url.endswith("/v1/renovate"):
            return Response(json.dumps({"repositories": ["a", "broken", "b"]}).encode())
        if "repository=broken" in request.full_url:
            raise urllib.error.HTTPError(request.full_url, 502, "x", {}, io.BytesIO(b"{}"))
        name = "a" if "repository=a" in request.full_url else "b"
        return Response(json.dumps({"pull_requests": [{"id": 1, "title": name}]}).encode())

    rows = CodeAnalyserClient("http://analyser", opener=opener).renovate_pull_requests(7)
    assert rows == [{"id": 1, "title": "a", "repository": "a", "app": "a"}, {"id": 1, "title": "b", "repository": "b", "app": "b"}]  # no app named: the repository stands in
    assert "status=all" in seen[1] and "kind=renovate" in seen[1] and "top=7" in seen[1]


def test_the_client_reads_the_statistics_of_a_pull_request():
    import json

    seen = []
    client = CodeAnalyserClient("http://analyser/", opener=lambda r, timeout: seen.append((r.method, r.full_url)) or Response(json.dumps({"comments": 2}).encode()))
    assert client.pull_request_stats(7, "md service") == {"comments": 2}
    assert seen == [("GET", "http://analyser/v1/pull-requests/7/stats?repository=md%20service")]


# ------------------------------------------------------------------ the Pull requests page: application, type and statistics


class FakeStatsReader(FakeRenovate):
    def __init__(self, rows=None, stats=None, error=None):
        super().__init__(rows)
        self.stats, self.stats_error, self.stats_asked = stats or {}, error, []

    def pull_request_stats(self, pr_id, repository):
        self.stats_asked.append((pr_id, repository))
        if self.stats_error:
            raise self.stats_error
        return self.stats[pr_id]


def by_source(rows):
    return {r["source"]: r for r in rows}


def test_rows_name_their_application_type_and_last_update(code_engine, store, clock, worker, code):
    code.result = {**code.result, "repository": "demo-service", "route": "routes/payments-api"}
    ticketed_with_findings(code_engine, store, clock, worker)
    app = create_app(code_engine, InlineBus(code_engine), SETTINGS)
    merged = {**renovate_pr(21, "Update dependency boto3", "2026-11-05T08:00:00Z", "merged"), "app": "eks-infra", "closed": "2026-11-06T09:00:00Z"}
    app.state.code_reader = FakeRenovate([merged])
    rows = by_source(TestClient(app).get("/v1/code-changes").json())
    assert (rows["incident"]["app"], rows["incident"]["type"]) == ("payments-api", "fix")
    assert rows["incident"]["updated_at"] == rows["incident"]["requested_at"]  # nothing has happened to it since it opened
    assert (rows["renovate"]["app"], rows["renovate"]["type"], rows["renovate"]["updated_at"]) == ("eks-infra", "dependency", "2026-11-06T09:00:00Z")


def test_the_last_update_of_an_incident_pull_request_is_its_latest_event(code_engine, store, clock, worker, code, code_policy):
    ticketed_with_findings(code_engine, store, clock, worker)
    code.pr_status = "merged"
    clock.advance(120)
    reconcile_code_changes(store, code, policy=code_policy, clock=clock)
    [row] = TestClient(create_app(code_engine, InlineBus(code_engine), SETTINGS)).get("/v1/code-changes").json()
    assert row["merged_at"] and row["updated_at"] == row["merged_at"] != row["requested_at"]


def test_line_changes_and_comments_are_filled_in_and_remembered(code_engine, store, clock, worker):
    ticketed_with_findings(code_engine, store, clock, worker)  # this one has no repository of its own to ask about
    app = create_app(code_engine, InlineBus(code_engine), SETTINGS)
    stats = {"id": 21, "comments": 3, "changes": {"files": 3, "added": 12, "removed": 4}}
    app.state.code_reader = reader = FakeStatsReader([renovate_pr(21, "Update dependency boto3", "2999-01-01T00:00:00Z")], {21: stats})
    client = TestClient(app)
    rows = by_source(client.get("/v1/code-changes").json())
    assert rows["renovate"]["changes"] == stats["changes"] and rows["renovate"]["comments"] == 3
    assert rows["incident"]["changes"] is None and rows["incident"]["comments"] is None
    client.get("/v1/code-changes")
    assert reader.stats_asked == [(21, "r")]  # the second poll reads what is remembered


def test_a_pull_request_whose_statistics_fail_is_still_listed_and_not_asked_again_at_once(code_engine, store, clock, worker):
    app = create_app(code_engine, InlineBus(code_engine), SETTINGS)
    app.state.code_reader = reader = FakeStatsReader([renovate_pr(21, "Update dependency boto3", "2999-01-01T00:00:00Z")], error=DeliveryError("analyser down"))
    client = TestClient(app)
    for _ in range(3):
        [row] = client.get("/v1/code-changes").json()
        assert row["pr_id"] == 21 and row["changes"] is None and row["comments"] is None
    assert len(reader.stats_asked) == 1


def test_statistics_lookups_per_call_are_bounded_and_the_rest_follows_on_the_next_call():
    from engine.pr_stats import PullRequestStats

    asked = []
    stats = PullRequestStats(lambda pr_id, repository: asked.append(pr_id) or {"comments": pr_id, "changes": None}, budget=2, clock=lambda: 0.0)
    rows = [{"repository": "r", "pr_id": i, "status": "pr_open"} for i in (1, 2, 3)]
    stats.fill(rows)
    assert sorted(asked) == [1, 2] and "comments" not in rows[2]
    stats.fill(rows)
    assert sorted(asked) == [1, 2, 3] and rows[2]["comments"] == 3


def test_statistics_are_refreshed_sooner_for_open_pull_requests_and_kept_when_a_refresh_fails():
    from engine.pr_stats import PullRequestStats

    now, asked, fail = [0.0], [], [False]

    def fetch(pr_id, repository):
        asked.append(pr_id)
        if fail[0]:
            raise RuntimeError("down")
        return {"comments": len(asked), "changes": {"files": 1, "added": 1, "removed": 0}}

    stats = PullRequestStats(fetch, clock=lambda: now[0])
    open_row, merged_row = {"repository": "r", "pr_id": 1, "status": "pr_open"}, {"repository": "r", "pr_id": 2, "status": "merged"}
    stats.fill([open_row, merged_row])
    now[0] = 61.0
    stats.fill([open_row, merged_row])
    assert sorted(asked) == [1, 1, 2]  # the open one again after a minute, the merged one not
    now[0], fail[0] = 130.0, True
    before = open_row["comments"]
    stats.fill([open_row, merged_row])
    assert open_row["comments"] == before and sorted(asked) == [1, 1, 1, 2]  # the failed refresh left the last numbers on the row
    now[0] = 135.0
    stats.fill([open_row, merged_row])
    assert sorted(asked) == [1, 1, 1, 2]  # and is not repeated at once


def test_open_pull_requests_are_followed_in_their_own_loop():
    import threading

    from engine.runtime import Runtime

    done, calls = threading.Event(), []

    def follow():
        calls.append(1)
        if len(calls) == 3:
            done.set()
        return {"code_changes_followed": 1, "code_changes_updated": 0}

    runtime = Runtime(None, None, batch=1, retention_days=1, wait_seconds=0, code_reconcile=follow, code_reconcile_interval=0.01)
    thread = threading.Thread(target=runtime._code_reconcile_loop, daemon=True)
    thread.start()
    assert done.wait(5)
    runtime._stop.set()
    thread.join(5)
    assert len(calls) >= 3


def test_the_polling_interval_of_code_changes_comes_from_the_environment(monkeypatch):
    from engine.config import Settings

    monkeypatch.delenv("CODE_CHANGE_POLL_SECONDS", raising=False)
    assert Settings.from_env().code_change_poll_seconds == 20
    monkeypatch.setenv("CODE_CHANGE_POLL_SECONDS", "45")
    assert Settings.from_env().code_change_poll_seconds == 45
