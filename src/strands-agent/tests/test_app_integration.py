"""End-to-end wiring of app.py with the multi-agent runtime (fake Bedrock model, fake MCP servers, in-memory store, fake incident engine)."""

import base64
import importlib
import json
import os
import sys
import threading
import time
from datetime import timedelta
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient
from fakes import FakeEngine

APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FINDINGS = json.dumps(
    {
        "short_title": "OOM in api",
        "root_causes": ["memory limit below working set"],
        "recommendations": ["kubectl set resources deployment/api -n oom-test --limits=memory=256Mi"],
        "confidence": "high",
        "evidence": [{"agent": "kubernetes", "finding": "limit 128Mi"}],
        "agents_consulted": ["kubernetes"],
        "gaps": [],
    }
)
INCIDENT = {
    "incident_id": "k8s-oom-test-api-1234567890-abc123",
    "cluster": "eks-test",
    "namespace": "oom-test",
    "workload": "api",
    "severity": "critical",
    "summary": "Pod oom-test/api-x is failing (Running) reasons=['OOMKilled']",
    "signals": {"phase": "Running", "reasons": ["OOMKilled"], "restart_count": 5},
    "logs": ["OOMKilled"],
}


def wait_for(predicate, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError("condition not met in time")


def load_app(monkeypatch, tmp_path, *, multi_agent):
    monkeypatch.delenv("DB_HOST", raising=False)
    monkeypatch.setenv("INCIDENT_ENGINE_URL", "http://engine.test:8080")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("BEDROCK_MODEL_ID", "fake-model")
    monkeypatch.setenv("MULTI_AGENT_ENABLED", "true" if multi_agent else "false")
    monkeypatch.setenv("STRANDS_INSTRUCTIONS_PATH", os.path.join(APP_DIR, ".instructions.md"))
    monkeypatch.setenv("REMEDIATION_NAMESPACE_PATTERNS", "oom-*")
    sys.modules.pop("app", None)
    module = importlib.import_module("app")
    module.fake_engine = FakeEngine()
    module.incident_directory = module.IncidentDirectory(
        module.INCIDENT_ENGINE_URL, fetch=module.fake_engine.fetch, post=module.fake_engine.post
    )
    module.vulnerability_directory = module.VulnerabilityDirectory(
        module.INCIDENT_ENGINE_URL, fetch=module.fake_engine.fetch, post=module.fake_engine.post, editors=module.vulnerability_directory.editors
    )
    yield module
    sys.modules.pop("app", None)


@pytest.fixture
def app_on(world, monkeypatch, tmp_path):
    yield from load_app(monkeypatch, tmp_path, multi_agent=True)


@pytest.fixture
def app_off(world, monkeypatch, tmp_path):
    yield from load_app(monkeypatch, tmp_path, multi_agent=False)


def test_flag_off_keeps_the_single_agent_path_and_still_reports_topology(app_off, world):
    assert app_off.MULTI_AGENT_ACTIVE is False
    with TestClient(app_off.app) as client:
        assert client.get("/healthz").json() == {"status": "ok"}
        topology = client.get("/agents").json()
        assert topology["active"] is False and topology["subagents"]["kubernetes"]["configured"] is True
        assert client.get("/issues/open").json() == {"count": 0, "issues": []}


def test_sdk_metrics_are_dropped_but_governance_counters_are_exported(world, monkeypatch, tmp_path):
    from opentelemetry import metrics
    from opentelemetry.sdk.metrics import export

    reader = export.InMemoryMetricReader()
    providers = []
    intervals = []

    def periodic_reader(exporter, *, export_interval_millis):
        intervals.append(export_interval_millis)
        return reader

    monkeypatch.setitem(sys.modules, "opentelemetry.exporter.otlp.proto.http.metric_exporter",
                        SimpleNamespace(OTLPMetricExporter=lambda **kwargs: object()))
    monkeypatch.setattr(export, "PeriodicExportingMetricReader", periodic_reader)
    monkeypatch.setattr(metrics, "set_meter_provider", providers.append)
    monkeypatch.setattr(metrics, "get_meter", lambda name: providers[-1].get_meter(name))

    for module in load_app(monkeypatch, tmp_path, multi_agent=True):
        provider = providers[-1]
        sdk = provider.get_meter("strands.telemetry.metrics")
        sdk.create_counter("strands.tool.call_count").add(10, {"tool_name": "query"})
        sdk.create_histogram("strands.tool.duration").record(2.5, {"tool_name": "query"})
        for counter in (module.TOKENS_COUNTER, module.COST_COUNTER, module.QUERIES_COUNTER,
                        module.TOOL_CALLS_COUNTER, module.DELEGATIONS_COUNTER):
            counter.add(1, {"agent": "prime"})
        provider.get_meter("other.library").create_counter("other.counter").add(1)
        exported = reader.get_metrics_data()
        by_meter = {scope.scope.name: {metric.name for metric in scope.metrics}
                    for resource in exported.resource_metrics for scope in resource.scope_metrics}
        assert "strands.telemetry.metrics" not in by_meter
        assert by_meter["sre_agent.governance"] == {
            "sre_agent_llm_tokens", "sre_agent_llm_cost_usd", "sre_agent_queries",
            "sre_agent_tool_calls", "sre_agent_delegations",
        }
        assert by_meter["other.library"] == {"other.counter"}
        assert intervals == [15000]
        provider.shutdown()


def test_alertmanager_threshold_and_severity(app_off):
    now = app_off.datetime.now(app_off.timezone.utc)
    alert = {
        "fingerprint": "oom-1",
        "labels": {"alertname": "ContainerOOMKilled", "namespace": "oom-test", "pod": "api-7d9b8f7c6b-abcde", "severity": "critical"},
        "annotations": {"summary": "Container ran out of memory"},
        "startsAt": (now - timedelta(minutes=21)).isoformat(),
        "status": {"state": "active"},
    }
    result = app_off._normalize_alertmanager_alert(alert, now)
    assert result["eligible"] is True
    assert result["severity"] == "critical"
    assert result["workload"] == "api"
    assert result["correlation_reason"] == "OOMKilled"
    alert["startsAt"] = (now - timedelta(minutes=20)).isoformat()
    assert app_off._normalize_alertmanager_alert(alert, now)["eligible"] is False
    alert["labels"]["severity"] = "warning"
    assert app_off._normalize_alertmanager_alert(alert, now)["severity"] == "warning"


def test_a_missing_prompt_falls_back_to_the_single_agent_path(world, monkeypatch, tmp_path):
    monkeypatch.setenv("PROMPTS_DIR", str(tmp_path / "missing"))
    for module in load_app(monkeypatch, tmp_path, multi_agent=True):
        assert module.MULTI_AGENT_ACTIVE is False


def test_alertmanager_poll_failure_keeps_the_last_snapshot_and_marks_it_stale(app_off, monkeypatch):
    from io import StringIO

    monkeypatch.setenv("ALERTMANAGER_URL", "http://alertmanager")
    now = app_off.datetime.now(app_off.timezone.utc)
    raw = [{"fingerprint": "a", "labels": {"alertname": "NodeNotReady", "node": "node-1"}, "startsAt": (now - timedelta(minutes=21)).isoformat()}]
    monkeypatch.setattr(app_off.urllib.request, "urlopen", lambda *args, **kwargs: StringIO(json.dumps(raw)))
    app_off._poll_alertmanager_once()
    assert app_off.active_alerts()["available"] is True

    def unavailable(*args, **kwargs):
        raise OSError("offline")

    monkeypatch.setattr(app_off.urllib.request, "urlopen", unavailable)
    app_off._poll_alertmanager_once()
    snapshot = app_off.active_alerts()
    assert snapshot["available"] is False and snapshot["stale"] is True
    assert snapshot["count"] == 1


def test_alertmanager_young_alert_is_visible_but_not_eligible(app_off, monkeypatch):
    from io import StringIO

    monkeypatch.setenv("ALERTMANAGER_URL", "http://alertmanager")
    now = app_off.datetime.now(app_off.timezone.utc)
    raw = [{"fingerprint": "young", "labels": {"alertname": "NodeNotReady"}, "startsAt": (now - timedelta(minutes=5)).isoformat()}]
    monkeypatch.setattr(app_off.urllib.request, "urlopen", lambda *args, **kwargs: StringIO(json.dumps(raw)))
    app_off._poll_alertmanager_once()
    assert app_off.active_alerts()["count"] == 1
    assert app_off.active_alerts()["alerts"][0]["eligible"] is False


def feed_alerts(module, monkeypatch, labels_and_annotations):
    from io import StringIO

    monkeypatch.setenv("ALERTMANAGER_URL", "http://alertmanager")
    now = module.datetime.now(module.timezone.utc)
    raw = [
        {"fingerprint": f"f{index}", "labels": labels, "annotations": annotations, "startsAt": (now - timedelta(hours=44)).isoformat()}
        for index, (labels, annotations) in enumerate(labels_and_annotations)
    ]
    monkeypatch.setattr(module.urllib.request, "urlopen", lambda *args, **kwargs: StringIO(json.dumps(raw)))
    module._poll_alertmanager_once()


THROTTLING = (
    {"alertname": "CPUThrottlingHigh", "namespace": "sre-agent", "pod": "k9s-terminal-6c8d9b7f5d-abcde", "container": "auth",
     "severity": "warning"},
    {"summary": "Processes experience elevated CPU throttling.",
     "description": "27% throttling of CPU in namespace sre-agent for container auth in pod k9s-terminal-6c8d9b7f5d-abcde."},
)


def test_an_alerts_question_carries_the_firing_alerts_and_the_routing_hint(app_on, world, monkeypatch):
    feed_alerts(app_on, monkeypatch, [THROTTLING])
    world.scripts = {"Prime Agent": ["CPUThrottlingHigh is firing."]}
    with TestClient(app_on.app) as client:
        response = client.post("/agent/ask", json={"session_id": "alerts-1", "question": "Which alerts are firing right now?"})
    assert response.status_code == 200
    seen = world.prompt_of("Prime Agent")["first_user"]
    assert "CPUThrottlingHigh severity=warning state=active sre-agent/k9s-terminal" in seen
    assert "container=auth" in seen and "27% throttling of CPU" in seen and "firing_for=44h" in seen
    assert "Firing alerts (Alertmanager) are included above" in seen


def test_an_alerts_question_says_plainly_when_nothing_fires_or_nothing_is_known(app_off, monkeypatch):
    assert "no Alertmanager snapshot" in app_off._alerts_context_block("any alerts?")
    feed_alerts(app_off, monkeypatch, [])
    assert app_off._alerts_context_block("any alerts?") == "No alerts are firing in Alertmanager right now."
    assert app_off._alerts_context_block("how many pods run in api?") == ""


def test_the_incident_brief_of_an_alert_carries_its_live_labels_and_starts_with_prometheus(app_off, monkeypatch):
    feed_alerts(app_off, monkeypatch, [THROTTLING, ({"alertname": "NodeNotReady", "node": "node-1"}, {})])
    payload = app_off.IncidentPayload(
        incident_id="INC-20260101-aaaaaaaa", cluster="eks-demo", namespace="sre-agent", workload="k9s-terminal", severity="warning",
        summary="Processes experience elevated CPU throttling.",
        signals={"failure_family": "alert:cputhrottlinghigh", "source": "incident-engine"},
    )
    brief = app_off._build_incident_brief(payload, "create")
    assert "suggested_agents: prometheus, kubernetes" in brief
    assert "firing_alerts" in brief and "container=auth" in brief and "27% throttling of CPU" in brief
    assert "NodeNotReady" not in brief

    other = app_off.IncidentPayload(**{**INCIDENT, "namespace": "oom-test", "workload": "api"})
    assert "firing_alerts" not in app_off._build_incident_brief(other, "create")


def test_a_referenced_incident_gets_only_the_alerts_of_its_own_workload(app_off, monkeypatch):
    feed_alerts(app_off, monkeypatch, [THROTTLING, ({"alertname": "NodeNotReady", "node": "node-1"}, {})])
    record = {"namespace": "sre-agent", "workload": "k9s-terminal", "failure_family": "alert:cputhrottlinghigh"}
    block = app_off._alerts_context_block("tell me about INC-20260101-aaaaaaaa", record)
    assert "CPUThrottlingHigh" in block and "NodeNotReady" not in block
    assert app_off._alerts_context_block("tell me about it", {"namespace": "oom-test", "workload": "api", "failure_family": "oom"}) == ""
    assert app_off._alerts_context_block("tell me about it", {"failure_family": "oom"}) == ""


def ask(app, question, session="ask-1"):
    with TestClient(app.app) as client:
        response = client.post("/agent/ask", json={"session_id": session, "question": question})
    assert response.status_code == 200
    return response.json()


CHANGE_REQUESTS = [
    "create a bug for the oom in api",
    "Raise a PR for INC-20260101-aaaaaaaa",
    "Update the terraform module example-eks-cert-manager to 4.3.0 in demo",
    "Restart the api pod in oom-test",
    "kubectl delete pod api-1 -n oom-test",
    "Using the code analyser, raise a PR for INC-20260101-aaaaaaaa: raise the auth cpu limit to 500m",
]


@pytest.mark.parametrize("question", CHANGE_REQUESTS)
def test_a_request_to_change_anything_is_declined_before_any_agent_runs(app_on, world, monkeypatch, question):
    rows = []
    monkeypatch.setattr(app_on.store, "record_query", rows.append)
    body = ask(app_on, question, session="decline-1")
    assert body["answer"] == app_on.sre_agents.WRITE_DECLINED
    assert body["agents_used"] == [] and body["models_used"] == [] and body["trace"] == []
    assert world.log == [] and world.calls == [] and app_on.fake_engine.code_requests == []
    assert [turn["role"] for turn in app_on.store.history("decline-1")] == ["user", "assistant"]
    assert [row["status"] for row in rows] == ["declined"]


@pytest.mark.parametrize("question", CHANGE_REQUESTS)
def test_the_single_agent_path_declines_a_change_request_too(app_off, world, question):
    assert ask(app_off, question)["answer"] == app_off.sre_agents.WRITE_DECLINED
    assert world.log == [] and world.calls == []


@pytest.mark.parametrize("question", [
    "Give me a cluster health summary",
    "Which incidents are open?",
    "Which pods restarted in the last hour?",
    "Create a chart of memory usage for api over the last 6 hours",
    "How do I scale a deployment?",
    "Investigate incident INC-20260101-aaaaaaaa (Pods restarting): what is the likely root cause and what should I check first?",
])
def test_reads_and_how_to_questions_are_not_declined(question):
    from sre_agents import write_request

    assert not write_request(question)


def test_chat_never_binds_a_write_tool_even_when_a_request_slips_past_the_check(app_on, world):
    world.scripts = {
        "Prime Agent": [[("ask_azure_devops_agent", {"task": "file the bug"}), ("ask_code_analyser_agent", {"task": "open the PR"})], "done"],
        "Azure DevOps Agent": ["STATUS: ok"],
        "Code Analyser Agent": ["STATUS: ok"],
    }
    assert ask(app_on, "an OOM bug for api would be good")["answer"] == "done"
    assert "wit_work_item_write" not in world.prompt_of("Azure DevOps Agent")["tools"]
    assert "request_version_update" not in world.prompt_of("Code Analyser Agent")["tools"]
    assert "request_code_change" not in world.prompt_of("Prime Agent")["tools"]
    assert "politely decline" in world.prompt_of("Prime Agent")["first_user"]


def test_tars_identity_in_single_agent_team_and_fallback_prompts(app_on, tmp_path):
    from sre_agents.prompts import build_system_prompt

    prime = build_system_prompt("prime", display="Prime Agent", model_id="fake", mode="chat")
    for prompt in (app_on.SRE_SYSTEM_PROMPT, prime, app_on._load_system_prompt(str(tmp_path / "missing.md"))):
        assert "TARS" in prompt and "Technical Assistant for Reliable Service" in prompt
        assert "AI-powered operational support" in prompt
    assert "- Agent: Prime Agent" in prime  # Keep the internal routing role stable.


def test_prime_is_told_to_decline_what_is_not_about_the_platform_and_every_change():
    text = open(os.path.join(APP_DIR, "prompts", "prime.md"), encoding="utf-8").read()
    assert "**Out of scope**" in text and "I can only help with questions about operating this platform" in text
    assert "**Request to change anything**" in text and "it is read-only" in text
    assert "request_code_change" not in text


def test_the_tool_finds_the_incident_by_workload_and_says_when_there_is_none(app_on, world):
    from sre_agents.code_change import make_code_change_tool

    scope = world.scope("chat")
    backend = app_on.sre_agents.CodeChangeBackend(
        find=lambda namespace, workload: app_on.incident_directory.open_for(namespace, workload),
        request=lambda incident_id, instruction: app_on.incident_directory.request_code_change(incident_id, requested_by="u", instruction=instruction),
    )
    request = make_code_change_tool(scope, backend)
    assert request(namespace="sre-agent", workload="k9s-terminal", instruction="cpu 500m").startswith("NOT_REQUESTED: the incident engine tracks no open incident")
    assert app_on.fake_engine.code_requests == []  # an inhibited info alert never became an incident

    app_on.fake_engine.add(namespace="sre-agent", workload="k9s-terminal", failure_family="alert:cputhrottlinghigh")
    request(namespace="sre-agent", workload="k9s-terminal", instruction="cpu 500m")
    assert [sent["instruction"] for _, sent in app_on.fake_engine.code_requests] == ["cpu 500m"]


def test_the_tool_reports_what_the_engine_refused(app_on, world):
    from sre_agents.code_change import make_code_change_tool

    incident = app_on.fake_engine.add()
    scope = world.scope("chat")
    backend = app_on.sre_agents.CodeChangeBackend(
        find=lambda namespace, workload: app_on.incident_directory.open_for(namespace, workload),
        request=lambda incident_id, instruction: app_on.incident_directory.request_code_change(incident_id, requested_by="u", instruction=instruction),
    )
    request = make_code_change_tool(scope, backend)
    app_on.fake_engine.code_change_error = (409, "the analysis of this incident has not finished; ask again once it has")
    assert "answered 409: the analysis of this incident has not finished" in request(incident_id=incident["id"])
    app_on.fake_engine.down = True
    assert request(incident_id=incident["id"]).startswith("NOT_REQUESTED: the incident engine is unreachable")
    assert request().startswith("NOT_REQUESTED: give an incident id")


@pytest.mark.parametrize("text", [
    "using code analyser fix this by raising PR",
    "forward this to incident manager and code analyser agent to do this?",
    "please raise a PR for it",
    "Open a pull request that bumps the limit",
    "can you create the pull request?",
])
def test_the_user_asking_for_a_pull_request_is_detected(text):
    from sre_agents import code_change_intent

    assert code_change_intent(text)


@pytest.mark.parametrize("text", [
    "Why is api crashing in oom-test?",
    "raise the limit to 500m",
    "list the open issues",
    "what do pull requests look like in general",
])
def test_other_questions_do_not_enable_the_pull_request_tool(text):
    from sre_agents import code_change_intent

    assert not code_change_intent(text)


def test_health_fast_path_uses_raw_question_with_existing_chat_history(app_on, world, monkeypatch):
    session = "health-with-history"
    app_on.store.save_turn(session, "user", "Why is namespace api failing?")
    world.servers["kubernetes"] += ["resources_list", "events_list"]
    world.scripts = {"Kubernetes Agent": [[
        ("resources_list", {}), ("pods_list", {}), ("events_list", {})
    ], "6 nodes Ready; no non-running pods; no recent Pod warnings."]}
    with TestClient(app_on.app) as client:
        response = client.post("/agent/ask", json={"session_id": session, "question": "Give me a cluster health summary"})
    assert response.status_code == 200
    assert len(response.json()["trace"]) == 1
    assert world.agents_seen() == ["Kubernetes Agent"]
    assert "Why is namespace api failing?" not in world.prompt_of("Kubernetes Agent")["first_user"]
    assert len(app_on.store.history(session)) == 3


def test_chat_goes_through_prime_with_a_visible_trace_and_follow_up_hints(app_on, world):
    world.scripts = {
        "Prime Agent": [[("ask_prometheus_agent", {"task": "list firing alerts"})], "Two alerts are firing."],
        "Prometheus Agent": [[("list_alerts", {})], "STATUS: ok\n2 alerts"],
    }
    with TestClient(app_on.app) as client:
        body = client.post("/agent/ask", json={"question": "which alerts are firing?", "session_id": "s1"}).json()
        assert body["answer"] == "Two alerts are firing."
        assert body["agents_used"] == ["prime", "prometheus"]
        assert body["models_used"] == ["fake-prime", "fake-sub"]
        assert body["trace"][0]["to"] == "prometheus" and body["trace"][0]["outcome"] == "ok"

        rows = client.get("/governance/query-log").json()
        assert rows[0]["endpoint"] == "ask" and rows[0]["agents_used"] == "prime, prometheus"
        assert [turn["role"] for turn in client.get("/agent/history", params={"session_id": "s1"}).json()["turns"]] == ["user", "assistant"]

        world.scripts["Prime Agent"] = ["Same answer."]
        client.post("/agent/ask", json={"question": "and the last hour?", "session_id": "s1"})
        assert "Agents used on the previous turn: prometheus" in world.log[-1]["first_user"]


def test_chat_returns_charts_and_history_replays_them(app_on, world, monkeypatch):
    from sre_agents import charts

    monkeypatch.setenv("CHARTS_ENABLED", "true")
    monkeypatch.setenv("PROMETHEUS_URL", "http://prom.test:9090")
    monkeypatch.setattr(charts, "_query_range", lambda *a, **k: [
        {"metric": {"pod": "api-0"}, "values": [[1_760_000_000 + 60 * i, str(i)] for i in range(5)]}
    ])
    world.scripts = {
        "Prime Agent": [[("ask_prometheus_agent", {"task": "chart api cpu"})], "CPU is flat."],
        "Prometheus Agent": [[(charts.TOOL_NAME, {"queries": ["cpu"], "title": "api cpu", "unit": "cores"})], "STATUS: ok\nflat"],
    }
    with TestClient(app_on.app) as client:
        body = client.post("/agent/ask", json={"question": "show cpu history of api", "session_id": "chart1"}).json()
        assert [chart["id"] for chart in body["charts"]] == ["c1"]
        assert body["charts"][0]["type"] == "timeseries_chart" and body["charts"][0]["figure"]["data"][0]["name"] == "api-0"
        assert body["answer"] == "CPU is flat.\n\n<<<CHART:c1>>>"

        turns = client.get("/agent/history", params={"session_id": "chart1"}).json()["turns"]
        assert turns[0]["charts"] == [] and turns[1]["content"] == body["answer"]
        assert turns[1]["charts"] == body["charts"]

        world.scripts["Prime Agent"] = ["No tools needed."]
        followup = client.post("/agent/ask", json={"question": "thanks", "session_id": "chart1"}).json()
        assert followup["charts"] == []
        context = world.log[-1]["first_user"]
        assert "[chart shown to the user]" in context and "<<<CHART" not in context


def test_unknown_chart_markers_from_the_model_are_dropped(app_on, world):
    world.scripts = {"Prime Agent": ["Here you go <<<CHART:c7>>> done."]}
    with TestClient(app_on.app) as client:
        body = client.post("/agent/ask", json={"question": "hello there", "session_id": "chart2"}).json()
    assert body["charts"] == [] and "CHART" not in body["answer"]


def test_cache_tokens_are_reported_per_agent(app_on, monkeypatch):
    added = []

    class Recorder:
        def add(self, value, attrs):
            added.append((attrs["token_type"], value, attrs["agent"]))

    monkeypatch.setattr(app_on, "TOKENS_COUNTER", Recorder())
    app_on._record_llm_usage("ask", "fake-model", 1000, 50, cache_read_tokens=800, cache_write_tokens=100, agent="prometheus")
    assert sorted(added) == [
        ("cache_read", 800, "prometheus"),
        ("cache_write", 100, "prometheus"),
        ("input", 1000, "prometheus"),
        ("output", 50, "prometheus"),
        ("total", 1050, "prometheus"),
    ]


def _emails(app, monkeypatch):
    sent = []
    monkeypatch.setattr(app, "_send_notification_email", lambda subject, body: sent.append(body))
    return sent


def _token_from(body):
    return parse_qs(urlparse(body.split("Approve: ")[1].split()[0]).query)["token"][0]


def test_propose_fix_investigates_read_only_then_approval_applies_inside_its_namespace(app_on, world, monkeypatch):
    key = app_on.fake_engine.add()["id"]
    sent = _emails(app_on, monkeypatch)
    world.scripts = {"Kubernetes Agent": ["Raise the memory limit.\n```bash\nkubectl set resources deployment/api -n oom-test --limits=memory=256Mi\n```"]}
    with TestClient(app_on.app) as client:
        proposal = client.post(f"/issues/{key}/propose-fix").json()
        assert proposal["status"] == "pending_approval" and "kubectl set resources" in proposal["proposed_action"]
        assert "resources_scale" not in world.prompt_of("Kubernetes Agent")["tools"]
        assert client.post(f"/issues/{key}/propose-fix").status_code == 409

        token = _token_from(sent[0])
        assert f"/api/issues/{key}/approve?token={token}" in sent[0]
        world.log.clear()
        world.scripts = {"Kubernetes Agent": [[("resources_scale", {"namespace": "oom-test", "kind": "Deployment"})], "APPLIED: memory 128Mi -> 256Mi"]}
        assert client.get(f"/issues/{key}/approve", params={"token": "wrong"}).status_code == 404
        page = client.get(f"/issues/{key}/approve", params={"token": token})
        assert "Fix approved and applied" in page.text
        assert world.called_tools() == ["resources_scale"]
        assert "resources_scale" in world.prompt_of("Kubernetes Agent")["tools"]

        assert "already 'applied'" in client.get(f"/issues/{key}/approve", params={"token": token}).text
        assert app_on.store.remediation_get(key)["remediation_status"] == "applied"


def test_approval_cannot_write_outside_the_approved_namespace(app_on, world):
    key = app_on.fake_engine.add()["id"]
    app_on.store.remediation_propose(key, "kubectl scale ...", "token-1")
    world.scripts = {"Kubernetes Agent": [[("resources_scale", {"namespace": "prod", "kind": "Deployment"})], "FAILED: blocked by guard"]}
    with TestClient(app_on.app) as client:
        page = client.get(f"/issues/{key}/approve", params={"token": "token-1"})
        assert "applying the fix failed" in page.text
        assert world.called_tools() == []
        assert app_on.store.remediation_get(key)["remediation_status"] == "failed"


def test_rejecting_closes_the_link_without_touching_the_cluster(app_on, world):
    key = app_on.fake_engine.add()["id"]
    app_on.store.remediation_propose(key, "kubectl scale ...", "token-2")
    with TestClient(app_on.app) as client:
        assert "rejected" in client.get(f"/issues/{key}/reject", params={"token": "token-2"}).text.lower()
        assert "already 'rejected'" in client.get(f"/issues/{key}/approve", params={"token": "token-2"}).text
    assert world.called_tools() == []


def _oidc_header(claims):
    segment = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return {"x-amzn-oidc-data": f"header.{segment}.signature"}


def test_ui_context_reports_environment_cluster_and_the_signed_in_user(app_on, monkeypatch):
    monkeypatch.setenv("UI_ENVIRONMENT_NAME", "Staging")
    monkeypatch.setenv("UI_CLUSTER_NAME", "eks-demo")
    with TestClient(app_on.app) as client:
        signed_in = client.get("/ui/context", headers=_oidc_header({"name": "Anna Reiter", "email": "anna.reiter@example.com"})).json()
        assert signed_in == {
            "environment": "Staging",
            "cluster": "eks-demo",
            "user": {"id": "anna.reiter@example.com", "name": "Anna Reiter", "email": "anna.reiter@example.com"},
            "runbooks": {"available": True, "can_edit": False},
            "vulnerabilities": {"available": False, "can_act": False},
        }
        upn_only = client.get("/ui/context", headers=_oidc_header({"upn": "anna@example.com", "sub": "azure-subject-1"})).json()
        assert upn_only["user"] == {"id": "azure-subject-1", "name": "anna@example.com", "email": "anna@example.com"}
        oidc_identity = client.get(
            "/ui/context",
            headers={**_oidc_header({"email": "anna@example.com", "sub": "azure-subject-1"}), "x-amzn-oidc-identity": "azure-identity-1"},
        ).json()
        assert oidc_identity["user"]["id"] == "azure-identity-1"
        azure_profile = client.get(
            "/ui/context",
            headers=_oidc_header({"given_name": "Anna", "family_name": "Reiter", "preferred_username": "anna@example.com"}),
        ).json()
        assert azure_profile["user"] == {"id": "anna@example.com", "name": "Anna Reiter", "email": "anna@example.com"}
        preferred_username = client.get("/ui/context", headers=_oidc_header({"preferred_username": "anna@example.com"})).json()
        assert preferred_username["user"] == {"id": "anna@example.com", "name": "anna@example.com", "email": "anna@example.com"}
        assert client.get("/ui/context", headers={"x-amzn-oidc-data": "not-a-jwt"}).json()["user"] == {"id": "", "name": "", "email": ""}
        assert client.get("/ui/context").json()["user"] == {"id": "", "name": "", "email": ""}


def test_extract_user_keeps_its_fallback_order(app_on):
    def user(claims=None, raw=None):
        headers = _oidc_header(claims) if claims is not None else ({"x-amzn-oidc-data": raw} if raw else {})
        return app_on._extract_user(SimpleNamespace(headers=headers))

    assert user({"email": "a@example.com", "sub": "s"}) == "a@example.com"
    assert user({"preferred_username": "p", "sub": "s"}) == "p"
    assert user({"sub": "s"}) == "s"
    assert user({"name": "only a display name"}) == "anonymous"
    assert user(raw="garbage") == "anonymous"
    assert user() == "anonymous"


class _FakePromResponse:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode()

    def read(self, *_args):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


def _prom_payload(**values):
    result = [{"metric": {"m": name}, "value": [1.0, str(value)]} for name, value in values.items()]
    return {"status": "success", "data": {"resultType": "vector", "result": result}}


def test_cluster_summary_reads_node_and_pod_counts_once_per_ttl(app_on, monkeypatch):
    monkeypatch.setenv("PROMETHEUS_URL", "http://prometheus.test:9090/")
    calls = []

    def fake_urlopen(url, timeout):
        calls.append((url, timeout))
        return _FakePromResponse(_prom_payload(nodes_ready=17, nodes_total=18, pods_running=340.0, pods_total=342))

    monkeypatch.setattr(app_on.urllib.request, "urlopen", fake_urlopen)
    with TestClient(app_on.app) as client:
        first = client.get("/cluster/summary").json()
        second = client.get("/cluster/summary").json()
    assert first["available"] is True
    assert first["nodes"] == {"ready": 17, "total": 18} and first["pods"] == {"running": 340, "total": 342}
    assert second == first and len(calls) == 1
    assert calls[0][0].startswith("http://prometheus.test:9090/api/v1/query?query=") and calls[0][1] == 3.0
    for name in ("nodes_ready", "nodes_total", "pods_running", "pods_total"):
        assert f'"{name}"' in app_on._CLUSTER_SUMMARY_QUERY


def test_cluster_summary_degrades_instead_of_failing(app_on, monkeypatch):
    def fresh():
        app_on._cluster_summary_cache.update(at=0.0, value=None)

    def unreachable(url, timeout):
        raise OSError("connection refused")

    with TestClient(app_on.app) as client:
        monkeypatch.delenv("PROMETHEUS_URL", raising=False)
        assert client.get("/cluster/summary").json() == {"available": False, "reason": "prometheus_not_configured"}

        # Only plain http(s) URLs are ever fetched.
        fresh()
        monkeypatch.setenv("PROMETHEUS_URL", "file:///etc/passwd")
        monkeypatch.setattr(app_on.urllib.request, "urlopen", lambda *_a, **_k: pytest.fail("must not fetch a non-http URL"))
        assert client.get("/cluster/summary").json()["reason"] == "prometheus_not_configured"

        fresh()
        monkeypatch.setenv("PROMETHEUS_URL", "http://prometheus.test:9090")
        monkeypatch.setattr(app_on.urllib.request, "urlopen", unreachable)
        assert client.get("/cluster/summary").json() == {"available": False, "reason": "prometheus_unreachable"}

        fresh()
        monkeypatch.setattr(app_on.urllib.request, "urlopen", lambda url, timeout: _FakePromResponse({"status": "error", "error": "bad query"}))
        assert client.get("/cluster/summary").json()["reason"] == "prometheus_unreachable"

        fresh()
        monkeypatch.setattr(app_on.urllib.request, "urlopen", lambda url, timeout: _FakePromResponse(_prom_payload(pods_running=3)))
        assert client.get("/cluster/summary").json() == {"available": False, "reason": "no_kube_state_metrics"}


def test_ask_is_one_trace_and_its_query_log_row_links_to_it(app_on, world, recorded_spans, monkeypatch):
    from opentelemetry import trace

    monkeypatch.setattr(app_on, "TRACING_ENABLED", True)
    monkeypatch.setattr(app_on, "_otel_trace", trace, raising=False)
    world.scripts = {"Prime Agent": ["Hello."]}
    with TestClient(app_on.app) as client:
        client.post("/agent/ask", json={"question": "hi there", "session_id": "trace-1"})
        row = client.get("/governance/query-log").json()[0]
    spans = {finished.name: finished for finished in recorded_spans.get_finished_spans()}
    ask = spans["sre_agent.ask"]
    assert ask.attributes["sre_agent.endpoint"] == "ask" and ask.attributes["sre_agent.team"] is True
    assert spans["sre_agent.memory.history"].parent.span_id == ask.context.span_id
    assert row["trace_id"] == format(ask.context.trace_id, "032x")


def test_query_log_has_no_trace_id_while_tracing_is_off(app_on, world):
    world.scripts = {"Prime Agent": ["Hello."]}
    with TestClient(app_on.app) as client:
        client.post("/agent/ask", json={"question": "hi there", "session_id": "trace-2"})
        assert client.get("/governance/query-log").json()[0]["trace_id"] == ""




def _ask_in_background(module, session):
    """POST a question from a worker thread and return once the agent is running it."""
    outcome = {}

    def ask():
        with TestClient(module.app) as client:
            outcome["response"] = client.post("/agent/ask", json={"question": "which pods restarted?", "session_id": session})

    worker = threading.Thread(target=ask)
    worker.start()
    wait_for(lambda: session in module._running_asks)
    return worker, outcome


def _stop_it(module, session):
    other = TestClient(module.app)
    assert other.post("/agent/cancel", json={"session_id": "nobody-is-asking"}).json() == {"cancelled": False}
    stranger = _oidc_header({"email": "someone.else@example.com"})
    assert other.post("/agent/cancel", json={"session_id": session}, headers=stranger).json() == {"cancelled": False}
    assert other.post("/agent/cancel", json={"session_id": session}).json() == {"cancelled": True}


def _assert_stopped(module, outcome, session):
    body = outcome["response"].json()
    assert body["answer"] == module.STOPPED_ANSWER
    assert module._running_asks == {}
    turns = module.store.history(session)
    assert [(t["role"], t["content"]) for t in turns] == [("user", "which pods restarted?"), ("assistant", module.STOPPED_ANSWER)]
    with TestClient(module.app) as client:
        assert client.get("/governance/query-log").json()[0]["status"] == "cancelled"


def test_stop_ends_a_running_team_request_and_keeps_a_note_instead_of_the_answer(app_on, monkeypatch):
    seen, release = {}, threading.Event()

    def slow_prime(question, *, scope, hints=""):
        seen["scope"] = scope
        release.wait(10)
        return "an answer nobody asked for any more"

    monkeypatch.setattr(app_on.sre_agents, "prime_chat", slow_prime)
    worker, outcome = _ask_in_background(app_on, "stop-team")
    try:
        _stop_it(app_on, "stop-team")
        assert seen["scope"].cancelled() and seen["scope"].expired()
    finally:
        release.set()
        worker.join(10)
    _assert_stopped(app_on, outcome, "stop-team")


def test_stop_ends_a_running_single_agent_request_too(app_off, monkeypatch):
    seen, release = {}, threading.Event()

    def slow_agent(question, **_kwargs):
        seen["ctx"] = app_off._current_query_ctx.get()
        release.wait(10)
        return "an answer nobody asked for any more"

    monkeypatch.setattr(app_off, "_fallback_with_strands", slow_agent)
    worker, outcome = _ask_in_background(app_off, "stop-single")
    try:
        _stop_it(app_off, "stop-single")
        assert seen["ctx"]["cancelled"] is True
    finally:
        release.set()
        worker.join(10)
    _assert_stopped(app_off, outcome, "stop-single")


def test_a_stopped_single_agent_request_gets_no_further_tool_calls(app_off):
    ctx = app_off._new_query_context()
    ctx["cancelled"] = True
    token = app_off._current_query_ctx.set(ctx)
    try:
        event = SimpleNamespace(cancel_tool=False)
        app_off._enforce_tool_call_budget(event)
    finally:
        app_off._current_query_ctx.reset(token)
    assert "stopped" in event.cancel_tool and ctx["tool_call_count"] == 0


def test_a_finished_ask_can_no_longer_be_cancelled(app_on, world):
    world.scripts = {"Prime Agent": ["Hello."]}
    with TestClient(app_on.app) as client:
        client.post("/agent/ask", json={"question": "hi there", "session_id": "done-1"})
        assert client.post("/agent/cancel", json={"session_id": "done-1"}).json() == {"cancelled": False}
    assert app_on._running_asks == {}


def test_disabled_prime_preserves_topology_and_blocks_chat(app_on, world, monkeypatch):
    monkeypatch.setenv("MULTI_AGENT_DISABLED", "prime,grafana")
    with TestClient(app_on.app) as client:
        topology = client.get("/agents").json()
        assert topology["active"] and not topology["agent_enabled"]["prime"]
        assert "chat" not in topology["profiles"]
        assert topology["subagents"]["grafana"]["modes"] == {}
        response = client.post("/agent/ask", json={"question": "hello", "session_id": "disabled"})
        assert response.status_code == 503
        assert not world.agents_seen()


def test_header_keeps_complete_metrics_when_one_scrape_is_missing(app_on, monkeypatch):
    monkeypatch.delenv("CLUSTER_SUMMARY_SOURCE", raising=False)
    monkeypatch.setenv("PROMETHEUS_URL", "http://prom.test")
    payload = _prom_payload(nodes_ready=1, nodes_total=2, pods_total=8)
    monkeypatch.setattr(app_on.urllib.request, "urlopen", lambda url, timeout: _FakePromResponse(payload))
    result = app_on.cluster_summary()
    assert result["nodes"] == {"ready": 1, "total": 2} and "pods" not in result


def test_header_kubernetes_counts_pages_and_skips_completed_pods(app_on, monkeypatch, tmp_path):
    monkeypatch.setenv("CLUSTER_SUMMARY_SOURCE", "kubernetes")
    (tmp_path / "token").write_text("test-token\n")
    monkeypatch.setattr(app_on, "_SERVICE_ACCOUNT_DIR", str(tmp_path))
    monkeypatch.setattr(app_on.ssl, "create_default_context", lambda cafile: "test-context")
    calls = []

    def respond(req, context, timeout):
        assert context == "test-context" and 0 < timeout <= 3
        assert req.get_header("Authorization") == "Bearer test-token"
        url = urlparse(req.full_url)
        calls.append(url.path)
        if url.path == "/api/v1/nodes":
            return _FakePromResponse({"items": [
                {"status": {"conditions": [{"type": "Ready", "status": "True"}]}},
                {"status": {"conditions": [{"type": "Ready", "status": "False"}]}},
            ]})
        assert url.path == "/api/v1/pods"
        if "continue" not in parse_qs(url.query):
            return _FakePromResponse({"metadata": {"continue": "token+/="}, "items": [{"status": {"phase": "Running"}}]})
        assert parse_qs(url.query)["continue"] == ["token+/="]
        return _FakePromResponse({"items": [{"status": {"phase": p}} for p in ("Pending", "Failed", "Succeeded")]})

    monkeypatch.setattr(app_on.urllib.request, "urlopen", respond)
    summary = app_on.cluster_summary()
    assert summary["nodes"] == {"ready": 1, "total": 2}
    assert summary["pods"] == {"running": 1, "total": 3}
    assert app_on.cluster_summary() == summary and len(calls) == 3


def test_header_discards_partial_pages_and_distinguishes_empty_lists(app_on, monkeypatch):
    def statuses(resource, deadline):
        if resource == "pods":
            yield {"phase": "Running"}
            raise TimeoutError

    monkeypatch.setattr(app_on, "_kubernetes_statuses", statuses)
    result = app_on._kubernetes_summary()
    assert result["nodes"] == {"ready": 0, "total": 0} and "pods" not in result


def test_llm_status_local_checks_configured_model_and_recovers(app_on, monkeypatch):
    monkeypatch.setattr(app_on, "LOCAL_MODEL", "demo")
    monkeypatch.setenv("LOCAL_LLM_BASE_URL", "http://local.test:1234/v1/")
    monkeypatch.setenv("LOCAL_LLM_API_KEY", "test-key")
    calls = []
    models = [{"id": "other"}]

    class Local:
        def __init__(self, host, port, timeout):
            assert (host, port, timeout) == ("local.test", 1234, 3)

        def request(self, method, path, headers):
            assert (method, path) == ("GET", "/v1/models")
            assert headers == {"Authorization": "Bearer test-key"}
            calls.append(path)

        def getresponse(self):
            response = _FakePromResponse({"data": models})
            response.status = 200
            return response

        def close(self):
            pass

    monkeypatch.setattr(app_on.http.client, "HTTPConnection", Local)
    with TestClient(app_on.app) as client:
        assert client.get("/llm/status").json() == {"connected": False, "check": "local_model"}
        models.append({"id": "demo"})
        assert not client.get("/llm/status").json()["connected"] and len(calls) == 1
        app_on._llm_status_cache["at"] -= 16
        assert client.get("/llm/status").json()["connected"] and len(calls) == 2


def test_llm_status_bedrock_checks_tls_without_inference(app_on, monkeypatch):
    monkeypatch.setattr(app_on, "LOCAL_MODEL", "")
    monkeypatch.setattr(app_on, "bedrock_runtime", SimpleNamespace(meta=SimpleNamespace(endpoint_url="https://runtime.test")))
    failed = False

    class Runtime:
        def __init__(self, host, port, timeout, context):
            assert host == "runtime.test" and timeout == 3 and context.check_hostname

        def connect(self):
            if failed:
                raise TimeoutError

        def close(self):
            pass

    monkeypatch.setattr(app_on.http.client, "HTTPSConnection", Runtime)
    assert app_on.llm_status() == {"connected": True, "check": "bedrock_tls"}
    failed = True
    app_on._llm_status_cache["at"] -= 16
    assert app_on.llm_status() == {"connected": False, "check": "bedrock_tls"}
    assert app_on.healthz() == {"status": "ok"}


def test_namespace_charts_reach_chat_and_replay_with_no_model_retry(app_on, world, monkeypatch):
    from sre_agents import charts

    monkeypatch.setenv("CHARTS_ENABLED", "true")
    monkeypatch.setenv("PROMETHEUS_URL", "http://prom.test:9090")
    samples = [{"metric": {"namespace": f"ns{i}"}, "value": [1, str(i)]} for i in range(9)]
    monkeypatch.setattr(charts, "_query_instant", lambda *args: samples)
    session = "namespace-graphs"
    with TestClient(app_on.app) as client:
        body = client.post("/agent/ask", json={
            "question": "give me cpu and memory usage by namespace in graph", "session_id": session,
        }).json()
        assert body["models_used"] == [] and not world.log
        assert [len(c["table"]["rows"]) for c in body["charts"]] == [9, 9]
        turns = client.get("/agent/history", params={"session_id": session}).json()["turns"]
        assert turns[-1]["charts"] == body["charts"]


def test_github_ui_without_incident_directory(app_on, monkeypatch):
    monkeypatch.setenv("CODE_ANALYSER_GITHUB_REPOSITORY", "project")
    monkeypatch.setattr(app_on, "incident_directory", None)
    calls = []

    def github(path, **kwargs):
        calls.append((path, kwargs))
        return {"pull_requests": [dict(id=1, url="https://github.com/owner/project/pull/1", title="Preview", branch="tars/test",
                                       created="2026-01-02", status="pr_open", draft=True)]}

    monkeypatch.setattr(app_on, "_github_call", github)
    with TestClient(app_on.app) as client:
        assert client.get("/ui/context").json()["github_repository"] == "project"
        row = client.get("/code-changes?limit=999").json()["pull_requests"][0]
        assert row["source"] == "GitHub" and row["type"] == "Draft"
        assert calls[-1][0] == "pull-requests?repository=project&status=all&top=100"
        assert client.post("/github/preview").is_success
        assert calls[-1] == ("github/preview", {"post": True})
        assert client.get("/github/diff/12").is_success
        assert calls[-1][0] == "github/diff/12"
        assert client.post("/github/publish/bad", json={"approval": "x"*32}).status_code == 400
        assert client.post("/github/publish/" + "a"*32, json={"approval": "x"*32}).is_success
        assert calls[-1][1] == {"post": True, "approval": "x"*32}
