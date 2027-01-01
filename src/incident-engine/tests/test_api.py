import pytest
from conftest import ROOT, T0, FakeClock
from fastapi.testclient import TestClient

from app import create_app
from engine.bus import InlineBus, SqsBus
from engine.config import Settings
from engine.core import Engine
from engine.events import Event
from engine.policy import Policy
from engine.sources import K8sEngineIncident, alertmanager_events, k8sengine_event
from engine.store import MemoryStore

SETTINGS = Settings(
    mode="shadow", cluster="eks-demo", environment="staging", policy_path="", migrations_path="", db_conninfo="",
    pool_max=1, queue_url="", aws_region="us-east-1", sqs_wait_seconds=0, eval_batch=10, signal_retention_days=14,
)


@pytest.fixture
def api():
    clock = FakeClock()
    engine = Engine(MemoryStore(), Policy.load(str(ROOT / "policy" / "default.yaml")), mode="shadow", clock=clock)
    client = TestClient(create_app(engine, InlineBus(engine), SETTINGS))
    return client, engine, clock


K8SENGINE = {
    "incident_id": "k8s-payments-api-1",
    "incident_key": "abc123",
    "cluster": "eks-demo",
    "namespace": "payments",
    "workload": "payments-api",
    "severity": "critical",
    "summary": "Pod payments/payments-api-6d4f8b7c9d-abcde is failing (Running) reasons=['CrashLoopBackOff', 'OOMKilled']",
    "signals": {
        "name": "payments-api-6d4f8b7c9d-abcde",
        "node": "ip-10-0-0-1",
        "phase": "Running",
        "reasons": ["CrashLoopBackOff", "OOMKilled"],
        "restart_count": 7,
        "events": [],
        "observed_at": "2026-10-21T09:00:00+00:00",
    },
    "logs": ["x"],
}


def alert(status="firing", fingerprint="fp1", **labels):
    base = {"alertname": "PodOOMKilled", "namespace": "payments", "pod": "payments-api-6d4f8b7c9d-zzzzz", "severity": "critical"}
    base.update(labels)
    return {"status": status, "labels": base, "annotations": {"summary": "OOM"}, "startsAt": "2026-10-21T08:55:00Z", "fingerprint": fingerprint}


def test_k8sengine_payload_maps_to_the_oom_family_with_a_stable_source_key():
    incident = K8sEngineIncident(**K8SENGINE)
    event = k8sengine_event(incident, cluster="eks-demo", environment="staging", now=T0)
    assert (event.failure_family, event.source_key, event.legacy_key, event.pod) == ("oom", "abc123", "abc123", "payments-api-6d4f8b7c9d-abcde")


def test_k8sengine_and_alertmanager_describe_one_problem_with_one_fingerprint():
    k8sengine = k8sengine_event(K8sEngineIncident(**K8SENGINE), cluster="eks-demo", environment="staging", now=T0)
    [am] = alertmanager_events({"alerts": [alert()]}, cluster="eks-demo", environment="staging", now=T0)
    assert k8sengine.fingerprint() == am.fingerprint()
    assert am.source_key == "fp1" and am.workload == "payments-api"


def test_alertmanager_resolved_is_a_healthy_event_and_node_alerts_use_the_node_as_workload():
    events = alertmanager_events(
        {"alerts": [alert("resolved"), alert(alertname="NodeNotReady", namespace="", pod="", node="ip-1", fingerprint="fp2")]},
        cluster="c", environment="e", now=T0,
    )
    assert events[0].kind == "healthy"
    assert (events[1].workload, events[1].failure_family) == ("node/ip-1", "alert:nodenotready")


def test_post_k8sengine_creates_an_incident_visible_through_the_api(api):
    client, _, _ = api
    response = client.post("/v1/k8sengine", json=K8SENGINE)
    assert response.status_code == 200 and response.json()["state"] == "OBSERVED"
    listed = client.get("/v1/incidents").json()
    assert len(listed) == 1 and listed[0]["failure_family"] == "oom" and listed[0]["sev"] == "SEV2"
    detail = client.get(f"/v1/incidents/{listed[0]['id']}").json()
    assert detail["events"][0]["kind"] == "opened"
    assert client.post("/v1/k8sengine", json=K8SENGINE).json()["duplicate"] is True


def test_alertmanager_webhook_fires_and_resolves(api):
    client, _, clock = api
    assert client.post("/v1/alertmanager", json={"alerts": [alert()]}).json() == {"accepted": 1}
    clock.advance(120)
    client.post("/v1/alertmanager", json={"alerts": [alert("resolved")]})
    [incident] = client.get("/v1/incidents").json()
    assert incident["state"] == "TRANSIENT_RESOLVED"


def test_k8sengine_active_list_recovers_missing_issues(api):
    client, _, clock = api
    client.post("/v1/k8sengine", json=K8SENGINE)
    clock.advance(300)
    out = client.post("/v1/k8sengine/active", json={"cluster": "eks-demo", "reviewed_at": clock().isoformat(), "active_issues": []})
    assert out.json() == {"refreshed": 0, "recovered": 1}


def test_report_and_outbox_endpoints(api):
    client, engine, clock = api
    for _ in range(25):
        clock.advance(30)
        client.post("/v1/alertmanager", json={"alerts": [alert()]})
        engine.evaluate_due()
    report = client.get("/v1/report").json()
    assert report["mode"] == "shadow"
    assert report["outbox_by_action_state"]["ado_create:shadow"] == 1
    assert client.get("/v1/outbox", params={"state": "shadow"}).json()[0]["action"] in {"investigate", "ado_create"}


def test_unknown_incident_is_404(api):
    assert api[0].get("/v1/incidents/nope").status_code == 404


def test_readyz_reports_ready(api):
    assert api[0].get("/readyz").json()["status"] == "ready"


class FakeSqs:
    def __init__(self):
        self.sent, self.deleted, self.inbox = [], [], []

    def send_message(self, QueueUrl, MessageBody):
        self.sent.append(MessageBody)
        self.inbox.append({"MessageId": str(len(self.inbox)), "Body": MessageBody, "ReceiptHandle": f"r{len(self.inbox)}"})

    def receive_message(self, **_):
        batch, self.inbox = self.inbox, []
        return {"Messages": batch}

    def delete_message(self, QueueUrl, ReceiptHandle):
        self.deleted.append(ReceiptHandle)


def test_sqs_bus_deletes_only_what_was_processed():
    client = FakeSqs()
    bus = SqsBus("q", client)
    good = Event(source="k8sengine", source_id="1", cluster="c", failure_family="oom")
    bus.publish(good)
    client.inbox.append({"MessageId": "bad", "Body": "{not json", "ReceiptHandle": "rbad"})
    seen = []

    def handler(event):
        if event.source_id == "boom":
            raise RuntimeError("downstream down")
        seen.append(event.source_id)

    bus.publish(Event(source="k8sengine", source_id="boom", cluster="c", failure_family="oom"))
    assert bus.poll_once(handler, wait_seconds=0) == 1
    assert seen == ["1"]
    assert client.deleted == ["r0"]  # invalid and failing messages stay on the queue for redelivery and the DLQ


def test_timer_evaluation_after_api_traffic_creates_shadow_decisions(api):
    client, engine, clock = api
    client.post("/v1/k8sengine", json=K8SENGINE)
    clock.advance(30)
    client.post("/v1/k8sengine", json={**K8SENGINE, "incident_id": "k8s-payments-api-2"})
    clock.advance(200)
    engine.evaluate_due()
    assert {r["action"] for r in client.get("/v1/outbox").json()} == {"investigate", "ado_create"}


def test_ticket_endpoints_adopt_request_and_lookup(api):
    client, engine, clock = api
    client.post("/v1/k8sengine", json=K8SENGINE)
    assert client.post("/v1/tickets/request", json={"legacy_key": "unknown"}).status_code == 404
    adopted = client.post("/v1/admin/adopt", json={"tickets": [{"legacy_key": "abc123", "ado_id": "4242", "ado_url": "https://ado/4242"}]})
    assert adopted.json() == {"adopted": 1, "already_ticketed": 0, "unmatched": []}
    assert client.get("/v1/tickets", params={"legacy_keys": ["abc123", "zzz"]}).json()["abc123"]["ado_id"] == "4242"
    assert client.post("/v1/tickets/request", json={"legacy_key": "abc123"}).json()["status"] == "exists"


def test_aws_region_default_and_override(monkeypatch):
    monkeypatch.delenv("AWS_REGION", raising=False)
    assert Settings.from_env().aws_region == "us-east-1"
    monkeypatch.setenv("AWS_REGION", "us-west-2")
    assert Settings.from_env().aws_region == "us-west-2"
