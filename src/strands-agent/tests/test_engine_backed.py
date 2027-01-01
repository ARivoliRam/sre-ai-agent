import io
import threading
import urllib.error
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from test_app_integration import FINDINGS, load_app


@pytest.fixture
def app_engine(world, monkeypatch, tmp_path):
    yield from load_app(monkeypatch, tmp_path, multi_agent=True)


def test_open_issues_are_the_engines_confirmed_incidents_in_the_shape_the_ui_reads(app_engine):
    engine = app_engine.fake_engine
    engine.add(
        ado_id="777", ado_url="https://dev.azure.com/o/p/_workitems/edit/777", observation_count=12,
        findings={"root_causes": ["limit below working set"], "recommendations": ["kubectl set resources deploy/api -n oom-test --limits=memory=256Mi"]},
    )
    engine.add(state="OBSERVED")  # an unconfirmed blip stays out of the lists
    engine.add(state="RESOLVED", resolved_at="2026-10-22T09:40:00+00:00")
    with TestClient(app_engine.app) as client:
        body = client.get("/issues/open").json()
    assert body["count"] == 1
    issue = body["issues"][0]
    assert issue["incident_key"] == issue["incident_id"] == "INC-20261022-00000001"
    assert (issue["namespace"], issue["workload"], issue["severity"], issue["occurrence_count"]) == ("oom-test", "api", "critical", 12)
    assert (issue["ticket_number"], issue["ticket_id"]) == ("777", "engine:777")
    assert issue["root_causes"] == ["limit below working set"] and issue["recommended_fixes"][0].startswith("kubectl set resources")
    assert "Tracked by the incident engine: ACTIVE (SEV2)" in issue["review_note"]


def test_closed_issues_cover_live_resolutions_and_imported_history_newest_first(app_engine):
    engine = app_engine.fake_engine
    engine.add(state="RESOLVED", resolved_at="2026-10-22T09:40:00+00:00", last_seen="2026-10-22T09:00:00+00:00")
    engine.add(state="CLOSED", resolved_at="2026-10-22T10:10:00+00:00", last_seen="2026-10-22T09:00:00+00:00")
    engine.add(
        id="LEG-abc123def4567890", state="CLOSED", resolved_at="2026-08-01T12:30:00+00:00", last_seen="2026-08-01T12:00:00+00:00",
        findings={"legacy": {"resolution_reason": "Issue fixed by itself", "action_taken": "resolve"}},
    )
    engine.add(state="ACTIVE")
    with TestClient(app_engine.app) as client:
        body = client.get("/issues/closed").json()
    assert body["count"] == 3 and body["total"] == 3
    assert [i["resolved_at"][:10] for i in body["issues"]] == ["2026-10-22", "2026-10-22", "2026-08-01"]
    assert body["issues"][0]["incident_key"] == "INC-20261022-00000002"
    assert body["issues"][2]["resolution_reason"] == "Issue fixed by itself"
    assert "stability window" in body["issues"][0]["resolution_reason"]


def test_the_closed_total_counts_every_closed_incident_not_just_the_page(app_engine):
    engine = app_engine.fake_engine
    for _ in range(5):
        engine.add(state="CLOSED", resolved_at="2026-10-22T10:10:00+00:00")
    engine.add(state="ACTIVE")
    with TestClient(app_engine.app) as client:
        body = client.get("/issues/closed", params={"limit": 2}).json()
    assert (body["count"], body["total"]) == (2, 5)


def test_the_code_analysers_pull_requests_come_from_the_engine_newest_first(app_engine):
    row = {"incident_id": "INC-20261022-00000001", "summary": "OOMKilled in oom-test/api", "namespace": "oom-test", "workload": "api",
           "state": "ACTIVE", "status": "pr_open", "pr_id": 12, "pr_url": "https://dev.azure.com/o/p/_git/r/pullrequest/12", "recipe": "oom-memory-increase"}
    app_engine.fake_engine.pull_requests = [row, {**row, "pr_id": 11, "status": "merged"}]
    with TestClient(app_engine.app) as client:
        body = client.get("/code-changes").json()
        assert [r["pr_id"] for r in body["pull_requests"]] == [12, 11] and body["count"] == 2
        assert client.get("/code-changes", params={"limit": 1}).json()["count"] == 1


def test_an_unreachable_engine_is_a_bad_gateway_not_an_empty_list(app_engine):
    app_engine.fake_engine.down = True
    with TestClient(app_engine.app) as client:
        assert client.get("/issues/open").status_code == 502
        assert client.get("/issues/closed").status_code == 502
        assert client.get("/code-changes").status_code == 502


def test_create_pbi_asks_the_engine_to_open_the_ticket(app_engine, monkeypatch):
    key = app_engine.fake_engine.add()["id"]
    sent = []
    monkeypatch.setattr(app_engine, "_engine_call", lambda method, path, body=None, timeout=5.0: sent.append((method, path, body)) or {"status": "requested"})
    with TestClient(app_engine.app) as client:
        response = client.post(f"/issues/{key}/create-pbi")
        assert response.status_code == 200 and response.json()["status"] == "requested"
        assert sent == [("POST", "/v1/tickets/request", {"incident_id": key})]

        monkeypatch.setattr(app_engine, "_engine_call", lambda *a, **k: {"status": "exists"})
        assert client.post(f"/issues/{key}/create-pbi").status_code == 409

        def missing(*a, **k):
            raise urllib.error.HTTPError("http://engine", 404, "nf", {}, io.BytesIO(b"{}"))

        monkeypatch.setattr(app_engine, "_engine_call", missing)
        assert client.post(f"/issues/{key}/create-pbi").status_code == 404


def test_investigate_returns_findings_for_the_engine_to_store(app_engine, world):
    world.scripts = {"Incident Manager": [FINDINGS]}
    request = {"incident_id": "INC-1", "cluster": "eks-test", "namespace": "oom-test", "workload": "api", "severity": "critical",
               "failure_family": "oom", "summary": "OOMKilled", "affected_pods": ["api-x"]}
    with TestClient(app_engine.app) as client:
        response = client.post("/investigate", json=request)
        assert response.status_code == 200
        findings = response.json()
        assert findings["root_causes"] == ["memory limit below working set"] and findings["confidence"] == "high"
        assert findings["recommendations"][0].startswith("kubectl set resources")
        assert findings["investigation_status"] == "complete" and findings["budget_exhausted"] is False
        row = client.get("/governance/query-log").json()[0]
        assert row["endpoint"] == "analyze" and row["status"] == "success"


def test_investigate_marks_findings_partial_and_low_confidence_when_a_source_failed(app_engine, world):
    world.unavailable = {"prometheus"}
    world.scripts = {"Incident Manager": [[("ask_prometheus_agent", {"task": "memory"})], FINDINGS]}
    with TestClient(app_engine.app) as client:
        findings = client.post("/investigate", json={"incident_id": "INC-5", "namespace": "oom-test", "workload": "api", "summary": "OOMKilled"}).json()
    assert findings["investigation_status"] == "partial" and findings["confidence"] == "low"
    assert findings["sources"]["prometheus"]["status"] == "unavailable"
    assert findings["gaps"][0].startswith("Missing evidence - prometheus")


def test_investigate_rejects_unparseable_output_so_the_engine_retries(app_engine, world):
    world.scripts = {"Incident Manager": ["not json at all"]}
    with TestClient(app_engine.app) as client:
        response = client.post("/investigate", json={"incident_id": "INC-2", "namespace": "n", "workload": "w", "summary": "s"})
        assert response.status_code >= 500


_INVESTIGATE = {"incident_id": "INC-3", "cluster": "eks-test", "namespace": "oom-test", "workload": "api", "severity": "critical",
                "failure_family": "oom", "summary": "OOMKilled", "evidence_hash": "e1"}


def _good_analysis(world):
    world.scripts = {"Incident Manager": [FINDINGS]}


def test_a_repeated_investigate_for_the_same_evidence_is_not_run_again(app_engine, world):
    _good_analysis(world)
    with TestClient(app_engine.app) as client:
        first = client.post("/investigate", json=_INVESTIGATE)
        again = client.post("/investigate", json=_INVESTIGATE)
        assert first.status_code == again.status_code == 200 and again.json() == first.json()
        assert [r["endpoint"] for r in client.get("/governance/query-log").json()].count("analyze") == 1


def test_a_failed_investigation_frees_the_slot_for_the_retry(app_engine, world):
    world.scripts = {"Incident Manager": ["not json at all"]}
    with TestClient(app_engine.app) as client:
        assert client.post("/investigate", json=_INVESTIGATE).status_code >= 500
        _good_analysis(world)
        assert client.post("/investigate", json=_INVESTIGATE).status_code == 200


def test_a_concurrent_request_for_the_same_evidence_joins_the_running_analysis(app_engine):
    started, release, calls = threading.Event(), threading.Event(), []

    def run():
        calls.append(1)
        started.set()
        release.wait(5)
        return {"root_causes": ["x"]}

    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(app_engine._share_investigation, ("INC-4", "h"), run)
        assert started.wait(5)
        second = pool.submit(app_engine._share_investigation, ("INC-4", "h"), run)
        release.set()
        assert first.result(5) == second.result(5) == {"root_causes": ["x"]}
    assert len(calls) == 1


def test_the_legacy_review_and_analyze_endpoints_are_gone(app_engine):
    with TestClient(app_engine.app) as client:
        assert client.post("/issues/review", json={}).status_code in (404, 405)
        assert client.post("/analyze", json={}).status_code in (404, 405)


def _enable_auto_remediation(app, monkeypatch):
    monkeypatch.setattr(app, "AUTO_REMEDIATE_ENABLED", True)
    monkeypatch.setattr(app, "SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:1:topic")
    sent = []
    monkeypatch.setattr(app, "_send_notification_email", lambda subject, body: sent.append((subject, body)))
    return sent


def test_auto_proposal_covers_known_issue_types_once_per_incident(app_engine, world, monkeypatch):
    sent = _enable_auto_remediation(app_engine, monkeypatch)
    oom = app_engine.fake_engine.add()["id"]
    app_engine.fake_engine.add(summary="Pod oom-test/slow is failing reasons=['ImagePullBackOff']")  # not a known type
    app_engine.fake_engine.add(namespace="payments")  # no write RBAC there
    world.scripts = {"Kubernetes Agent": ["Raise the limit.\n```bash\nkubectl set resources deployment/api -n oom-test --limits=memory=256Mi\n```"]}
    assert app_engine._auto_remediation_configured() is True
    assert app_engine._auto_propose_once() == 1
    assert app_engine._auto_propose_once() == 0
    assert len(sent) == 1 and "known issue type" in sent[0][1] and f"/api/issues/{oom}/approve?token=" in sent[0][1]
    assert app_engine.store.remediation_get(oom)["remediation_status"] == "pending_approval"


def test_a_failed_automatic_proposal_is_retried_on_the_next_pass(app_engine, world, monkeypatch):
    sent = _enable_auto_remediation(app_engine, monkeypatch)
    key = app_engine.fake_engine.add()["id"]
    monkeypatch.setattr(app_engine, "_propose_remediation_action", lambda row: (_ for _ in ()).throw(RuntimeError("model down")))
    assert app_engine._auto_propose_once() == 0 and app_engine.store.remediation_get(key) is None
    monkeypatch.setattr(app_engine, "_propose_remediation_action", lambda row: "kubectl rollout restart deploy/api -n oom-test")
    assert app_engine._auto_propose_once() == 1 and len(sent) == 1


def test_chat_context_uses_the_engines_issue_lists_and_incident_ids(app_engine):
    app_engine.fake_engine.add(ado_id="777")
    block = app_engine._issues_context_block("which open issues are there?")
    assert "OPEN issues (unresolved) (1)" in block and "ticket=777" in block and "INC-20261022-00000001" in block
    assert "CLOSED" not in block
    assert app_engine._INCIDENT_ID_RE.search("what happened in INC-20261022-0000000A?").group(0) == "INC-20261022-0000000A"
    assert app_engine._INCIDENT_ID_RE.search("explain LEG-abc123def4567890 please").group(0) == "LEG-abc123def4567890"
    app_engine.fake_engine.down = True
    assert "unreachable" in app_engine._issues_context_block("list closed issues")
