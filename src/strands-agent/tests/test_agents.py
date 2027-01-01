import json
import threading
import time

import pytest
from strands import tool

from fakes import FakeMcpClient
from sre_agents import (
    GrantError,
    RemediationGrant,
    SourceUnavailable,
    prime_chat,
    prime_incident,
    run_directive,
)
from sre_agents.orchestrators import _restart_request

FINDINGS = json.dumps(
    {
        "short_title": "OOM in api",
        "root_causes": ["memory limit 128Mi below working set 127Mi+spikes"],
        "recommendations": ["kubectl set resources deployment/api -n oom-test --limits=memory=256Mi"],
        "confidence": "high",
        "evidence": [{"agent": "kubernetes", "finding": "limit 128Mi"}],
        "agents_consulted": ["kubernetes", "prometheus"],
        "gaps": [],
    }
)
ALL_SUBAGENT_TOOLS = ["ask_azure_devops_agent", "ask_grafana_agent", "ask_kubernetes_agent", "ask_prometheus_agent"]
CHAT_TOOLS = sorted([*ALL_SUBAGENT_TOOLS, "ask_code_analyser_agent", "ask_cve_remediation_agent"])


@pytest.mark.parametrize("question", [
    "Give me a cluster health summary",
    "Give me a cluster health summary: node readiness, pods that are not running, and recent warning events.",
])
def test_health_summary_skips_prime_model_and_batches_three_reads(world, question):
    world.servers["kubernetes"] += ["resources_list", "events_list"]
    world.scripts = {"Kubernetes Agent": [[
        ("resources_list", {"kind": "Node"}), ("pods_list", {}), ("events_list", {"namespace": "test"})
    ], "6 nodes Ready; no non-running pods; no recent Pod warnings."]}
    scope = world.scope("chat")
    answer = prime_chat(question, scope=scope)
    assert answer.startswith("6 nodes Ready")
    assert world.agents_seen() == ["Kubernetes Agent"]
    assert world.prompt_of("Kubernetes Agent")["tools"] == ["events_list", "pods_list", "resources_list"]
    assert len(scope.trace) == 1
    assert sorted(world.called_tools()) == ["events_list", "pods_list", "resources_list"]
    args_by_name = dict(world.calls)
    assert args_by_name["resources_list"]["kind"] == "Node"
    assert args_by_name["events_list"]["fieldSelector"] == "type=Warning,involvedObject.kind=Pod"
    assert args_by_name["pods_list"]["fieldSelector"] == "status.phase!=Running,status.phase!=Succeeded"


@pytest.mark.parametrize("question", [
    "Give me a cluster health summary and restart failing pods",
    "Give me a cluster health summary for namespace test",
    "Why is cluster health bad?",
])
def test_health_summary_does_not_capture_writes_scoped_requests_or_rca(world, question):
    world.scripts = {"Prime Agent": ["normal routing"]}
    assert prime_chat(question, scope=world.scope("chat")) == "normal routing"


def test_restart_inventory_uses_two_specialists_and_one_read_each(world):
    candidates = json.dumps({"status": "ok", "containers": [
        {"namespace": "sre-agent", "pod": "api", "container": "api", "restart_delta": 1.1}
    ], "gaps": []})
    world.scripts = {
        "Prometheus Agent": [[("query", {"query": "restarts"})], candidates],
        "Kubernetes Agent": [[("pods_list", {}), ("pods_get", {})], "api: OOMKilled"],
    }
    scope = world.scope("chat")
    assert prime_chat("Across the whole cluster, identify all pods that restarted or were OOMKilled in the last hour. For each return: namespace, pod, container, restart count/delta", scope=scope) == "api: OOMKilled"
    assert scope.agents_used == ["prime", "prometheus", "kubernetes"]
    assert len(scope.trace) == 2
    assert world.called_tools() == ["query", "pods_list"]
    assert world.agents_seen() == ["Prometheus Agent", "Kubernetes Agent"]
    assert world.prompt_of("Prometheus Agent")["tools"] == ["query"]
    assert world.prompt_of("Kubernetes Agent")["tools"] == ["pods_list"]
    assert '"restart_delta":1.1' in world.prompt_of("Kubernetes Agent")["first_user"]


@pytest.mark.parametrize("reply", ["invalid", '{"status":"partial","containers":[],"gaps":["missing metric"]}'])
def test_restart_inventory_stops_on_unusable_discovery(world, reply):
    world.scripts = {"Prometheus Agent": [[("query", {})], reply]}
    scope = world.scope("chat")
    answer = prime_chat("List pods with restarts across the entire cluster in the last hour", scope=scope)
    assert "discovery" in answer.lower()
    assert len(scope.trace) == 1
    assert "kubernetes" not in world.clients


@pytest.mark.parametrize("question", [
    "Why did pods restart across the whole cluster in the last hour?",
    "List pods with restarts across the whole cluster in the last hour and get events",
    "Restart all pods across the whole cluster; show restarts in the last hour",
    "List pods with restarts in the last hour",
    "List pods with restarts in namespace api and namespace web in the last hour",
    "List pods with restarts in namespace api across the whole cluster in the last hour",
    "List pods with restarts across the whole cluster in the last 30 days",
    "List pods with restarts across the whole cluster in the last 2 minutes",
    "List pods with restarts across the whole cluster",
    "Which pods in namespace api restarted in the last hour and last 24 hours?",
    "Why is pod api-1 restarting in the last hour in namespace api?",
    "List restarts for pod api-1 in the last hour across the whole cluster",
])
def test_restart_fast_path_does_not_swallow_rca_other_scopes_or_actions(world, question):
    world.scripts = {"Prime Agent": ["normal routing"]}
    assert prime_chat(question, scope=world.scope("chat")) == "normal routing"


@pytest.mark.parametrize("question, namespace, range_, label, why", [
    ("Across the whole cluster, identify all pods that restarted or were OOMKilled in the last hour.", None, "1h", "1 hour", False),
    ("List pods with restarts across all namespaces in the past 24 hours", None, "24h", "24 hours", False),
    ("Which pods in the monitoring namespace restarted most in the last 24 hours, and why?", "monitoring", "24h", "24 hours", True),
    ("Show pods restarted in namespace kube-system in the last 30 minutes", "kube-system", "30m", "30 minutes", False),
    ("Which containers in the sre-agent namespace restarted in the last 2 days? Give me the reason.", "sre-agent", "2d", "2 days", True),
    ("Which pods in the cluster restarted in the last day", None, "1d", "1 day", False),
])
def test_restart_request_parsing(question, namespace, range_, label, why):
    request = _restart_request(question)
    assert request is not None
    assert (request.namespace, request.range, request.label, request.why) == (namespace, range_, label, why)


def test_namespace_scoped_restart_question_with_why_runs_the_cheap_lookup(world):
    world.servers["kubernetes"].append("pods_list_in_namespace")
    candidates = json.dumps({"status": "ok", "containers": [
        {"namespace": "monitoring", "pod": "api", "container": "api", "uid": "u1", "restart_delta": 3.0,
         "reason": "OOMKilled", "exit_code": 137}
    ], "gaps": []})
    world.scripts = {
        "Prometheus Agent": [[("query", {"query": "delta"}), ("query", {"query": "reason"}), ("query", {"query": "exit"})], candidates],
        "Kubernetes Agent": [[("pods_list_in_namespace", {"namespace": "monitoring"})], "api OOMKilled 137"],
    }
    scope = world.scope("chat")
    answer = prime_chat("Which pods in the monitoring namespace restarted most in the last 24 hours, and why?", scope=scope)
    assert answer.startswith("api OOMKilled 137")
    assert "last termination state" in answer
    assert world.agents_seen() == ["Prometheus Agent", "Kubernetes Agent"]
    assert world.called_tools() == ["query", "query", "query", "pods_list_in_namespace"]
    prometheus = world.prompt_of("Prometheus Agent")
    assert prometheus["first_user"].startswith("DIRECTIVE (issued by platform code")
    for text in ('kube_pod_container_status_restarts_total{namespace="monitoring"}[24h]',
                 'kube_pod_container_status_last_terminated_reason{namespace="monitoring"}',
                 'kube_pod_container_status_last_terminated_exitcode{namespace="monitoring"}'):
        assert text in prometheus["first_user"]
    assert "Tool-call budget: at most 3" in prometheus["system_prompt"]
    assert "NOT a failure" in prometheus["first_user"]
    kubernetes = world.prompt_of("Kubernetes Agent")
    assert "pods_list_in_namespace exactly ONCE with namespace 'monitoring'" in kubernetes["first_user"]
    assert "highest first" in kubernetes["first_user"]
    assert '"reason":"OOMKilled"' in kubernetes["first_user"] and '"exit_code":137' in kubernetes["first_user"]


def test_cluster_wide_restart_lookup_without_why_asks_for_one_unscoped_query(world):
    candidates = json.dumps({"status": "ok", "containers": [
        {"namespace": "n", "pod": "p", "container": "c", "restart_delta": 2}
    ], "gaps": []})
    world.scripts = {"Prometheus Agent": [[("query", {})], candidates], "Kubernetes Agent": [[("pods_list", {})], "table"]}
    answer = prime_chat("List pods with restarts across the whole cluster in the last 6 hours", scope=world.scope("chat"))
    assert answer == "table"
    first_user = world.prompt_of("Prometheus Agent")["first_user"]
    assert "exactly ONE instant query" in first_user and "[6h]" in first_user
    assert "namespace=" not in first_user and "last_terminated" not in first_user
    assert "pods_list exactly ONCE across all namespaces" in world.prompt_of("Kubernetes Agent")["first_user"]


def test_restart_lookup_prometheus_budget_is_three_calls(world):
    world.scripts = {"Prometheus Agent": [
        [("query", {})] * 4, '{"status":"none","containers":[],"gaps":[]}'
    ]}
    prime_chat("List pods with restarts across the whole cluster in the last hour", scope=world.scope("chat"))
    assert world.called_tools() == ["query"] * 3


@pytest.mark.parametrize("question, expected", [
    ("Which pods in the monitoring namespace restarted in the last 24 hours, and why?",
     "No container restart increases were observed in namespace monitoring in the last 24 hours."),
    ("List pods with restarts across the whole cluster in the last hour",
     "No container restart increases were observed across the cluster in the last 1 hour."),
])
def test_empty_restart_result_names_scope_and_window_and_stays_short(world, question, expected):
    world.scripts = {"Prometheus Agent": [[("query", {})], '{"status":"none","containers":[],"gaps":["metric lag"]}']}
    scope = world.scope("chat")
    answer = prime_chat(question, scope=scope)
    assert answer.startswith(expected)
    assert "metric lag" in answer
    assert len(scope.trace) == 1
    assert "last termination state" not in answer


def test_restart_candidates_drop_malformed_optional_fields(world):
    world.servers["kubernetes"].append("pods_list_in_namespace")
    candidates = json.dumps({"status": "ok", "containers": [
        {"namespace": "n", "pod": "p", "container": "c", "restart_delta": 2, "reason": 5, "exit_code": "137"},
        {"namespace": "n", "pod": "q", "container": "c", "restart_delta": 1, "reason": "Error", "exit_code": True},
    ], "gaps": []})
    world.scripts = {"Prometheus Agent": [[("query", {})], candidates], "Kubernetes Agent": [[("pods_list_in_namespace", {})], "ok"]}
    prime_chat("Which pods in the n namespace restarted in the last hour, and why?", scope=world.scope("chat"))
    context = world.prompt_of("Kubernetes Agent")["first_user"]
    assert '"reason":5' not in context and '"exit_code":"137"' not in context and '"exit_code":true' not in context
    assert '"reason":"Error"' in context


def test_why_note_says_reasons_are_unavailable_when_no_candidate_has_one(world):
    world.servers["kubernetes"].append("pods_list_in_namespace")
    candidates = json.dumps({"status": "ok", "containers": [
        {"namespace": "n", "pod": "p", "container": "c", "restart_delta": 2, "reason": None, "exit_code": None}
    ], "gaps": []})
    world.scripts = {"Prometheus Agent": [[("query", {})], candidates], "Kubernetes Agent": [[("pods_list_in_namespace", {})], "table"]}
    answer = prime_chat("Which pods in the n namespace restarted in the last hour, and why?", scope=world.scope("chat"))
    assert answer.startswith("table")
    assert "Termination reasons are not available" in answer and "last termination state" not in answer


def test_chat_manager_answer_is_returned_without_a_second_prime_model_call(world):
    world.scripts = {
        "Prime Agent": [[("ask_incident_manager", {"task": "why is api crashing"})], "PRIME REWRITE"],
        "Incident Manager": ["Root cause: memory limit 128Mi."],
    }
    scope = world.scope("chat")
    assert prime_chat("Why is api crashing in oom-test?", scope=scope) == "Root cause: memory limit 128Mi."
    manager = world.prompt_of("Incident Manager")
    assert "- Mode: `chat`" in manager["system_prompt"]
    assert "Delegation budget:" in manager["system_prompt"]
    assert world.agents_seen().count("Prime Agent") == 1


@pytest.mark.parametrize("manager_reply", ["OUT_OF_SCOPE: kubernetes", "ERROR: boom", "UNAVAILABLE: nothing"])
def test_chat_manager_failures_still_go_back_to_prime(world, manager_reply):
    world.scripts = {
        "Prime Agent": [[("ask_incident_manager", {"task": "why"})], "PRIME ANSWER"],
        "Incident Manager": [manager_reply],
    }
    assert prime_chat("Why is api crashing in oom-test?", scope=world.scope("chat")) == "PRIME ANSWER"


def test_chat_pass_through_needs_the_manager_to_be_the_only_tool_of_the_turn(world):
    world.scripts = {
        "Prime Agent": [[("ask_incident_manager", {"task": "why"}), ("ask_prometheus_agent", {"task": "cpu"})], "PRIME ANSWER"],
        "Incident Manager": ["Root cause: X."],
        "Prometheus Agent": ["STATUS: ok"],
    }
    assert prime_chat("Why is api crashing in oom-test?", scope=world.scope("chat")) == "PRIME ANSWER"


def test_incident_intake_goes_straight_to_the_incident_manager_in_findings_mode(world):
    world.scripts = {"Incident Manager": [FINDINGS]}
    scope = world.scope("incident_intake", incident_brief="payload")
    assert json.loads(prime_incident("summary", scope=scope))["short_title"] == "OOM in api"
    assert "- Mode: `rca`" in world.prompt_of("Incident Manager")["system_prompt"]
    assert world.agents_seen() == ["Incident Manager"] and scope.root == "incident_manager"


@pytest.mark.parametrize("oom", [False, True])
def test_empty_restart_inventory_only_enriches_when_ooms_requested(world, oom):
    world.scripts = {
        "Prometheus Agent": [[("query", {})], '{"status":"none","containers":[],"gaps":[]}'],
        "Kubernetes Agent": [[("pods_list", {})], "No recent OOMs in live pod state."],
    }
    scope = world.scope("chat")
    suffix = " or OOMKilled" if oom else ""
    prime_chat("List all pods with restarts" + suffix + " across the whole cluster in the last hour", scope=scope)
    assert len(scope.trace) == (2 if oom else 1)


def test_identical_read_delegations_are_reused_within_a_request(world):
    world.scripts = {
        "Prime Agent": [
            [("ask_prometheus_agent", {"task": "list firing alerts"}),
             ("ask_prometheus_agent", {"task": "list firing alerts"})], "done"],
        "Prometheus Agent": [[("list_alerts", {})], "STATUS: ok\n2 alerts"],
    }
    scope = world.scope("chat")
    prime_chat("list alerts", scope=scope)
    assert len(scope.trace) == 1
    assert world.called_tools() == ["list_alerts"]


def test_different_read_context_is_not_reused(world):
    world.scripts = {
        "Prime Agent": [[
            ("ask_prometheus_agent", {"task": "cpu", "context": "pod a"}),
            ("ask_prometheus_agent", {"task": "cpu", "context": "pod b"}),
        ], "done"],
        "Prometheus Agent": ["STATUS: ok"],
    }
    scope = world.scope("chat")
    prime_chat("cpu", scope=scope)
    assert len(scope.trace) == 2


def test_write_delegations_are_never_reused(world):
    world.scripts = {
        "Prime Agent": [[
            ("ask_azure_devops_agent", {"task": "create the bug"}),
            ("ask_azure_devops_agent", {"task": "create the bug"}),
        ], "done"],
        "Azure DevOps Agent": ["STATUS: ok"],
    }
    scope = world.scope("chat", write_intent=True)
    prime_chat("create two bugs", scope=scope)
    assert len(scope.trace) == 2


def test_restart_inventory_rejects_a_reply_without_a_successful_tool_call(world):
    world.scripts = {"Prometheus Agent": ['{"status":"none","containers":[],"gaps":[]}']}
    scope = world.scope("chat")
    answer = prime_chat("List pods with restarts across the whole cluster in the last hour", scope=scope)
    assert "unavailable" in answer
    assert world.called_tools() == []
    assert len(scope.trace) == 1


@pytest.mark.parametrize("delta", [-1, 0, True, "1", float("nan"), float("inf")])
def test_restart_inventory_rejects_invalid_candidate_deltas(world, delta):
    world.scripts = {"Prometheus Agent": [[("query", {})], json.dumps({
        "status": "ok", "containers": [
            {"namespace": "n", "pod": "p", "container": "c", "restart_delta": delta}
        ], "gaps": [],
    })]}
    scope = world.scope("chat")
    assert "invalid" in prime_chat("List pods with restarts across the whole cluster in the last hour", scope=scope)
    assert len(scope.trace) == 1


def test_restart_inventory_preserves_candidates_when_enrichment_fails(world):
    candidates = json.dumps({"status": "ok", "containers": [
        {"namespace": "n", "pod": "p", "container": "c", "restart_delta": 2}
    ], "gaps": []})
    world.scripts = {"Prometheus Agent": [[("query", {})], candidates]}
    world.unavailable = {"kubernetes"}
    scope = world.scope("chat")
    answer = prime_chat("List pods with restarts across the whole cluster in the last hour", scope=scope)
    assert "enrichment was unavailable" in answer
    assert candidates in answer
    assert [entry["outcome"] for entry in scope.trace] == ["ok", "unavailable"]


def test_chat_prime_sees_the_manager_and_all_six_specialists(world):
    world.scripts = {"Prime Agent": ["hello"]}
    prime_chat("hi", scope=world.scope("chat"))
    assert world.prompt_of("Prime Agent")["tools"] == sorted(["ask_incident_manager", *CHAT_TOOLS])


def test_incident_intake_manager_reaches_the_four_read_specialists(world):
    world.scripts = {"Incident Manager": [FINDINGS]}
    prime_incident("summary", scope=world.scope("incident_intake", incident_brief="payload"))
    assert world.prompt_of("Incident Manager")["tools"] == ALL_SUBAGENT_TOOLS


def test_unconfigured_specialists_are_not_offered(world, monkeypatch):
    monkeypatch.delenv("GRAFANA_MCP_URL")
    monkeypatch.delenv("AZURE_DEVOPS_MCP_URL")
    monkeypatch.delenv("CODE_ANALYSER_MCP_URL")
    monkeypatch.delenv("VULNERABILITY_MCP_URL")
    world.scripts = {"Prime Agent": ["hello"]}
    prime_chat("hi", scope=world.scope("chat"))
    assert world.prompt_of("Prime Agent")["tools"] == ["ask_incident_manager", "ask_kubernetes_agent", "ask_prometheus_agent"]


def test_prompts_list_only_the_tools_the_parent_really_has(world):
    world.scripts = {"Prime Agent": ["hello"]}
    prime_chat("hi", scope=world.scope("chat"))
    prompt = world.prompt_of("Prime Agent")["system_prompt"]
    assert "{{" not in prompt
    for tool_name in ["ask_incident_manager", *CHAT_TOOLS]:
        assert f"`{tool_name}`" in prompt
    assert "Team models: Prime `fake-prime`, Incident Manager `fake-im`, specialist agents `fake-sub`" in prompt


def test_plain_lookup_goes_straight_to_one_specialist_and_opens_only_its_server(world):
    world.scripts = {
        "Prime Agent": [[("ask_prometheus_agent", {"task": "list firing alerts"})], "Two alerts are firing."],
        "Prometheus Agent": [[("list_alerts", {})], "STATUS: ok\n2 alerts firing"],
    }
    scope = world.scope("chat")
    assert prime_chat("which alerts are firing?", scope=scope) == "Two alerts are firing."
    assert scope.agents_used == ["prime", "prometheus"]
    assert world.called_tools() == ["list_alerts"]
    assert set(world.clients) == {"prometheus"}
    assert world.prompt_of("Prometheus Agent")["tools"] == ["list_alerts", "query", "range_query"]
    assert scope.ctx["tools_used"] == {"prometheus"}


def test_incident_flows_manager_to_specialists_and_the_manager_sees_the_verbatim_payload(world):
    payload = "INCIDENT PAYLOAD ns=oom-test workload=api reasons=['OOMKilled'] logs=[line1, line2]"
    world.scripts = {
        "Incident Manager": [
            [("ask_kubernetes_agent", {"task": "limits of api"}), ("ask_prometheus_agent", {"task": "memory vs limit"})],
            FINDINGS,
        ],
        "Kubernetes Agent": [[("pods_get", {})], "STATUS: ok\nlimit 128Mi"],
        "Prometheus Agent": [[("query", {"query": "up"})], "STATUS: ok\nworking set 127Mi"],
    }
    scope = world.scope("incident_intake", incident_brief=payload)
    text = prime_incident("New incident oom-test/api", scope=scope)

    assert json.loads(text)["short_title"] == "OOM in api"
    assert scope.agents_used[0] == "incident_manager"
    assert set(scope.agents_used[1:]) == {"kubernetes", "prometheus"}
    assert payload in world.prompt_of("Incident Manager")["first_user"]
    assert {entry["agent"] for entry in world.telemetry.results} == {"incident_manager", "kubernetes", "prometheus"}
    per_agent = {entry["agent"]: entry["usage"]["inputTokens"] for entry in world.telemetry.results}
    assert per_agent == {"incident_manager": 200, "kubernetes": 200, "prometheus": 200}


def test_unreachable_specialist_returns_unavailable_and_the_parent_carries_on(world):
    world.unavailable = {"grafana"}
    world.scripts = {"Prime Agent": [[("ask_grafana_agent", {"task": "find dashboards"})], "Grafana is unreachable."]}
    scope = world.scope("chat")
    assert prime_chat("list dashboards", scope=scope) == "Grafana is unreachable."
    assert [entry["outcome"] for entry in scope.trace] == ["unavailable"]


def test_out_of_scope_replies_are_recorded_for_rerouting(world):
    world.scripts = {
        "Prime Agent": [[("ask_grafana_agent", {"task": "cpu of api"})], "routed elsewhere"],
        "Grafana Agent": ["OUT_OF_SCOPE: prometheus"],
    }
    scope = world.scope("chat")
    prime_chat("cpu of api", scope=scope)
    assert scope.trace[0]["outcome"] == "out_of_scope"


@pytest.mark.parametrize("intent", [False, True])
def test_ticket_write_tools_are_bound_only_when_the_user_explicitly_asked(world, intent):
    world.scripts = {
        "Prime Agent": [[("ask_azure_devops_agent", {"task": "create the bug"})], "done"],
        "Azure DevOps Agent": ["STATUS: ok"],
    }
    prime_chat("create a bug", scope=world.scope("chat", write_intent=intent))
    tools = world.prompt_of("Azure DevOps Agent")["tools"]
    assert ("wit_work_item_write" in tools) is intent
    assert ("writes enabled for this request" in world.prompt_of("Prime Agent")["system_prompt"]) is intent


def test_incident_manager_only_ever_gets_read_only_ticket_access(world):
    world.scripts = {
        "Incident Manager": [[("ask_azure_devops_agent", {"task": "related tickets"})], FINDINGS],
        "Azure DevOps Agent": ["STATUS: none"],
    }
    prime_incident("s", scope=world.scope("incident_intake", write_intent=True, incident_brief="p"))
    assert "wit_work_item_write" not in world.prompt_of("Azure DevOps Agent")["tools"]


def test_delegation_cap_blocks_calls_beyond_the_limit(world, monkeypatch):
    monkeypatch.setenv("PRIME_MAX_DELEGATIONS", "1")
    world.scripts = {
        "Prime Agent": [[("ask_prometheus_agent", {"task": "a"}), ("ask_grafana_agent", {"task": "b"})], "done"],
        "Prometheus Agent": ["STATUS: ok"],
        "Grafana Agent": ["STATUS: ok"],
    }
    scope = world.scope("chat")
    prime_chat("two things", scope=scope)
    assert len(scope.trace) == 1


def test_the_wrap_up_window_blocks_delegation_but_still_lets_prime_answer(world):
    world.scripts = {"Prime Agent": [[("ask_prometheus_agent", {"task": "a"})], "out of time"]}
    scope = world.scope("chat")
    scope.soft_deadline_at = time.monotonic() - 1
    assert prime_chat("q", scope=scope) == "out of time"
    assert scope.trace == [] and "prometheus" not in world.clients
    assert scope.phase() == "wrapping_up"


def test_a_stopped_request_starts_no_further_delegation(world):
    world.scripts = {"Prime Agent": [[("ask_prometheus_agent", {"task": "a"})], "wrapped up"]}
    scope = world.scope("chat")
    scope.cancel()
    assert prime_chat("q", scope=scope) == "wrapped up"
    assert scope.trace == [] and "prometheus" not in world.clients


def test_specialist_cannot_call_a_tool_that_belongs_to_another_server(world):
    world.scripts = {
        "Prime Agent": [[("ask_prometheus_agent", {"task": "dashboards please"})], "done"],
        "Prometheus Agent": [[("search_dashboards", {})], "STATUS: none"],
    }
    scope = world.scope("chat")
    prime_chat("q", scope=scope)
    assert world.called_tools() == []
    assert "grafana" not in world.clients


def test_specialist_tool_call_cap(world, monkeypatch):
    monkeypatch.setenv("SUBAGENT_MAX_TOOL_CALLS", "1")
    world.scripts = {
        "Prime Agent": [[("ask_prometheus_agent", {"task": "a"})], "done"],
        "Prometheus Agent": [[("query", {"query": "a"}), ("query", {"query": "b"})], "partial"],
    }
    prime_chat("q", scope=world.scope("chat"))
    assert world.called_tools() == ["query"]


def test_request_wide_tool_cap_is_shared_across_specialists(world, monkeypatch):
    monkeypatch.setenv("REQUEST_MAX_TOOL_CALLS", "2")
    world.scripts = {
        "Prime Agent": [[("ask_prometheus_agent", {"task": "a"}), ("ask_grafana_agent", {"task": "b"})], "done"],
        "Prometheus Agent": [[("query", {"query": "a"}), ("query", {"query": "b"})], "partial"],
        "Grafana Agent": [[("search_dashboards", {"query": "a"}), ("search_dashboards", {"query": "b"})], "partial"],
    }
    scope = world.scope("chat")
    prime_chat("two things", scope=scope)
    assert len(world.calls) == 2
    assert scope.tool_calls == 4


def test_parallel_delegations_run_concurrently(world):
    barrier = threading.Barrier(2, timeout=5)

    def factory(source):
        def meet(query: str = "") -> str:
            """meet fake tool.

            Args:
                query: q
            """
            barrier.wait()  # only returns once the other specialist is inside its tool too
            return source

        meet.__name__ = {"prometheus": "query", "grafana": "search_dashboards"}[source]
        return FakeMcpClient([tool(meet)])

    world.factory = factory
    world.scripts = {
        "Prime Agent": [[("ask_prometheus_agent", {"task": "a"}), ("ask_grafana_agent", {"task": "b"})], "done"],
        "Prometheus Agent": [[("query", {"query": "a"})], "STATUS: ok"],
        "Grafana Agent": [[("search_dashboards", {})], "STATUS: ok"],
    }
    scope = world.scope("chat")
    assert prime_chat("two things", scope=scope) == "done"
    assert not barrier.broken
    first, second = scope.trace
    assert [first["outcome"], second["outcome"]] == ["ok", "ok"]
    assert second["started_ms"] < first["started_ms"] + first["duration_ms"]


def test_kubernetes_secrets_cannot_be_read(world):
    world.scripts = {
        "Prime Agent": [[("ask_kubernetes_agent", {"task": "show the db secret"})], "denied"],
        "Kubernetes Agent": [[("resources_get", {"kind": "Secret", "namespace": "x"})], "STATUS: none"],
    }
    prime_chat("show the db secret", scope=world.scope("chat"))
    assert world.called_tools() == []


def test_kubernetes_unscoped_events_list_is_rejected_but_a_scoped_call_passes(world):
    world.servers["kubernetes"] += ["events_list"]
    world.scripts = {
        "Prime Agent": [[("ask_kubernetes_agent", {"task": "recent events"})], "done"],
        "Kubernetes Agent": [[("events_list", {}), ("events_list", {"namespace": "x"})], "STATUS: ok"],
    }
    prime_chat("q", scope=world.scope("chat"))
    assert world.called_tools() == ["events_list"]
    assert world.calls[0][1]["namespace"] == "x"


def test_grafana_alerting_write_operations_are_blocked_but_reads_pass(world):
    world.scripts = {
        "Prime Agent": [[("ask_grafana_agent", {"task": "alert routing"})], "done"],
        "Grafana Agent": [
            [("alerting_manage_rules", {"operation": "delete"}), ("alerting_manage_rules", {"operation": "list"})],
            "STATUS: ok",
        ],
    }
    prime_chat("q", scope=world.scope("chat"))
    assert world.called_tools() == ["alerting_manage_rules"]
    assert world.calls[0][1]["operation"] == "list"


def test_grafana_never_gets_prometheus_proxy_tools_while_prometheus_is_configured(world):
    world.servers["grafana"] += ["list_prometheus_label_names"]
    world.scripts = {"Prime Agent": [[("ask_grafana_agent", {"task": "x"})], "done"], "Grafana Agent": ["STATUS: ok"]}
    prime_chat("q", scope=world.scope("chat"))
    assert world.prompt_of("Grafana Agent")["tools"] == ["alerting_manage_rules", "get_dashboard_by_uid", "search_dashboards"]


def test_investigate_directive_never_binds_write_tools(world):
    world.scripts = {"Kubernetes Agent": ["rationale\n```bash\nkubectl ...\n```"]}
    out = run_directive("kubernetes", "propose a fix", endpoint="propose-fix", mode="investigate")
    assert out.startswith("rationale")
    assert world.prompt_of("Kubernetes Agent")["tools"] == ["pods_get", "pods_list", "resources_get"]


def test_remediate_needs_a_grant_is_single_use_and_pinned_to_its_namespace(world):
    world.scripts = {"Kubernetes Agent": [[("resources_scale", {"namespace": "prod", "kind": "Deployment"})], "FAILED: blocked"]}
    with pytest.raises(GrantError):
        run_directive("kubernetes", "scale it", endpoint="apply-remediation", mode="remediate")

    grant = RemediationGrant.issue(incident_key="k", namespace="oom-test")
    assert run_directive("kubernetes", "scale it", endpoint="apply-remediation", mode="remediate", grant=grant) == "FAILED: blocked"
    assert "resources_scale" in world.prompt_of("Kubernetes Agent")["tools"]
    assert world.called_tools() == []
    with pytest.raises(GrantError):
        run_directive("kubernetes", "scale it", endpoint="apply-remediation", mode="remediate", grant=grant)


def test_remediate_executes_inside_the_approved_namespace(world):
    world.scripts = {"Kubernetes Agent": [[("resources_scale", {"namespace": "oom-test", "kind": "Deployment"})], "APPLIED: scaled"]}
    grant = RemediationGrant.issue(incident_key="k", namespace="oom-test")
    assert run_directive("kubernetes", "scale it", endpoint="apply-remediation", mode="remediate", grant=grant) == "APPLIED: scaled"
    assert world.called_tools() == ["resources_scale"]


def test_code_driven_ticket_writes_and_unavailable_servers(world, monkeypatch):
    world.scripts = {"Azure DevOps Agent": ['{"work_item_id": 1, "url": "https://x"}']}
    out = run_directive("azure_devops", "create a Bug", endpoint="create-pbi", mode="write")
    assert json.loads(out)["work_item_id"] == 1
    assert "wit_work_item_write" in world.prompt_of("Azure DevOps Agent")["tools"]

    monkeypatch.delenv("AZURE_DEVOPS_MCP_URL")
    with pytest.raises(SourceUnavailable):
        run_directive("azure_devops", "create a Bug", endpoint="create-pbi", mode="write")
    with pytest.raises(ValueError):
        run_directive("prometheus", "x", endpoint="t", mode="write")
    with pytest.raises(ValueError):
        run_directive("nope", "x", endpoint="t", mode="read")


def test_token_usage_is_attributed_per_agent_not_lost_in_the_parent(world):
    world.scripts = {
        "Prime Agent": [[("ask_prometheus_agent", {"task": "a"})], "done"],
        "Prometheus Agent": [[("query", {"query": "up"})], "STATUS: ok"],
    }
    prime_chat("q", scope=world.scope("chat"))
    assert sorted((entry["agent"], entry["usage"]["inputTokens"]) for entry in world.telemetry.results) == [
        ("prime", 200),
        ("prometheus", 200),
    ]
    assert ("prometheus", "query") in world.telemetry.tool_calls
    assert ("prime", "ask_prometheus_agent") in world.telemetry.tool_calls
    assert world.telemetry.delegations == [{"caller": "prime", "callee": "prometheus", "mode": "read", "outcome": "ok"}]


@pytest.mark.parametrize("name", ["prime", "incident_manager", "kubernetes", "prometheus", "grafana", "azure_devops", "code_analyser", "cve_remediation"])
def test_disabled_agent(monkeypatch, world, name):
    from sre_agents import describe_topology, prime_incident, run_directive
    from sre_agents.registry import SUBAGENTS, available_edges

    monkeypatch.setenv("MULTI_AGENT_DISABLED", name)
    assert not describe_topology(connect=False)["agent_enabled"][name]
    for profile in ("chat", "rca"):
        assert name not in [spec.name for spec, _ in available_edges(profile, True, True)]
    with pytest.raises(RuntimeError, match="disabled"):
        if name == "prime":
            prime_chat("Give me a cluster health summary", scope=world.scope("chat"))
        elif name == "incident_manager":
            prime_incident("test", scope=world.scope("rca"))
        else:
            run_directive(name, "test", endpoint="test", mode=next(iter(SUBAGENTS[name].modes)))
    assert not world.agents_seen()


def test_no_disabled_shortcut_or_delegation(monkeypatch, world):
    monkeypatch.setenv("MULTI_AGENT_DISABLED", "incident_manager,kubernetes,prometheus")
    world.scripts = {"Prime Agent": ["Unavailable"]}
    prime_chat("Give me a cluster health summary", scope=world.scope("chat"))
    assert world.agents_seen() == ["Prime Agent"]
    tools = world.prompt_of("Prime Agent")["tools"]
    assert "ask_grafana_agent" in tools
    assert not {"ask_incident_manager", "ask_kubernetes_agent", "ask_prometheus_agent"}.intersection(tools)
