"""The shared time budget: a hung model call, a slow branch and the final-answer reserve, with a delayed fake provider."""

import json
import time

import pytest

from fakes import Stalled
from sre_agents import RequestScope, apply_to_findings, prime_chat, prime_incident, summarize_completeness
from sre_agents.completeness import degraded_findings
from sre_agents.hooks import BUDGET_EXHAUSTED
from sre_agents.subagent import run_subagent

FINDINGS = json.dumps({
    "short_title": "OOM in api", "root_causes": ["limit below working set"], "recommendations": ["raise the limit"],
    "confidence": "high", "evidence": [], "agents_consulted": ["kubernetes", "prometheus"], "gaps": [],
})


@pytest.fixture
def short_budget(monkeypatch):
    monkeypatch.setenv("FINAL_ANSWER_RESERVE_SECONDS", "0.8")
    monkeypatch.setenv("SPECIALIST_MAX_SECONDS", "0.6")


def test_the_reserve_is_a_quarter_of_a_short_deadline_at_most(monkeypatch):
    monkeypatch.setenv("FINAL_ANSWER_RESERVE_SECONDS", "30")
    assert RequestScope(endpoint="t", profile="chat", deadline_seconds=240).reserve_seconds == 30
    short = RequestScope(endpoint="t", profile="chat", deadline_seconds=8)
    assert short.reserve_seconds == 2 and short.soft_deadline_at == pytest.approx(short.deadline_at - 2)


def test_the_phase_only_moves_forward():
    scope = RequestScope(endpoint="t", profile="chat", deadline_seconds=4)
    assert scope.phase() == "investigating" and not scope.wrapping_up()
    scope.soft_deadline_at = time.monotonic() - 1
    assert scope.phase() == "wrapping_up" and scope.wrapping_up() and not scope.out_of_time()
    scope.deadline_at = time.monotonic() - 1
    assert scope.phase() == "budget_exhausted"
    scope.soft_deadline_at = time.monotonic() + 60
    assert scope.phase() == "budget_exhausted"


def test_a_branch_stops_at_the_soft_deadline_or_its_own_limit_whichever_is_first():
    scope = RequestScope(endpoint="t", profile="chat", deadline_seconds=60)
    with scope.branch(max_seconds=0.05) as quick:
        time.sleep(0.12)
        assert quick.fired
    with scope.branch(max_seconds=30) as roomy:
        assert not roomy.fired
    scope.soft_deadline_at = time.monotonic() + 0.05
    with scope.branch(max_seconds=30) as soft:
        time.sleep(0.12)
        assert soft.fired
    with scope.branch(hard=True, max_seconds=30) as hard:
        time.sleep(0.12)
        assert not hard.fired


def test_a_stalled_branch_does_not_hold_the_fast_one_and_the_findings_name_the_gap(world, short_budget):
    world.scripts = {
        "Incident Manager": [
            [("ask_kubernetes_agent", {"task": "limits"}), ("ask_prometheus_agent", {"task": "memory"})],
            FINDINGS,
        ],
        "Kubernetes Agent": [[("pods_get", {})], "STATUS: ok\nlimit 128Mi"],
        "Prometheus Agent": [Stalled(30)],
    }
    scope = world.scope("incident_intake", deadline_seconds=4, incident_brief="payload")
    started = time.monotonic()
    text = prime_incident("summary", scope=scope)
    assert time.monotonic() - started < 3
    assert json.loads(text)["short_title"] == "OOM in api"
    assert {entry["to"]: entry["outcome"] for entry in scope.trace} == {"kubernetes": "ok", "prometheus": "deadline"}

    completeness = summarize_completeness(scope)
    assert completeness["investigation_status"] == "partial" and completeness["budget_exhausted"]
    assert completeness["sources"]["kubernetes"]["status"] == "ok"
    assert completeness["sources"]["prometheus"] == {"status": "budget_exhausted", "successful_calls": 0, "failed_calls": 0, "rejected_calls": 0}
    findings = apply_to_findings(json.loads(text), completeness)
    assert findings["confidence"] == "low"
    assert any(gap.startswith("Missing evidence - prometheus") for gap in findings["gaps"])


def test_a_specialist_stopped_by_the_budget_hands_back_what_it_had_collected(world, short_budget):
    world.scripts = {"Prometheus Agent": [[("query", {"query": "up"})], Stalled(30)]}
    scope = world.scope("chat", deadline_seconds=4)
    reply = run_subagent("prometheus", "memory of api", scope=scope, mode="read", caller="incident_manager")
    assert reply.startswith(BUDGET_EXHAUSTED)
    assert "prometheus:query" in reply and "not reviewed" in reply


def test_a_specialist_that_never_gets_an_answer_says_it_returned_nothing(world, short_budget):
    world.scripts = {"Prometheus Agent": [Stalled(30)]}
    scope = world.scope("chat", deadline_seconds=4)
    reply = run_subagent("prometheus", "memory of api", scope=scope, mode="read", caller="incident_manager")
    assert reply.startswith(BUDGET_EXHAUSTED) and reply.endswith("It returned no tool result.")


def test_no_specialist_model_call_starts_once_the_reserve_began(world):
    world.scripts = {"Prometheus Agent": ["would answer"]}
    scope = world.scope("chat")
    scope.soft_deadline_at = time.monotonic() - 1
    reply = run_subagent("prometheus", "memory of api", scope=scope, mode="read", caller="incident_manager")
    assert reply.startswith(BUDGET_EXHAUSTED)
    assert scope.phase() == "wrapping_up"


def test_nothing_is_delegated_after_the_reserve_began_and_the_investigation_says_so(world):
    world.scripts = {"Incident Manager": [[("ask_prometheus_agent", {"task": "memory"})], FINDINGS]}
    scope = world.scope("incident_intake", incident_brief="payload")
    scope.soft_deadline_at = time.monotonic() - 1
    assert json.loads(prime_incident("summary", scope=scope))["short_title"] == "OOM in api"
    assert scope.trace == [] and "prometheus" not in world.clients
    completeness = summarize_completeness(scope)
    assert completeness["budget_exhausted"] and completeness["investigation_status"] == "partial"


def test_a_manager_that_runs_out_of_time_still_reports_what_the_specialists_found(world, short_budget):
    world.scripts = {
        "Incident Manager": [[("ask_kubernetes_agent", {"task": "limits"})], Stalled(30)],
        "Kubernetes Agent": [[("pods_get", {})], "STATUS: ok\nlimit 128Mi"],
    }
    scope = world.scope("incident_intake", deadline_seconds=2, incident_brief="payload")
    started = time.monotonic()
    text = prime_incident("summary", scope=scope)
    assert time.monotonic() - started < 3.5
    findings = json.loads(text)
    assert findings["confidence"] == "low" and findings["agents_consulted"] == ["kubernetes"]
    assert "limit 128Mi" in findings["evidence"][0]["finding"]
    assert summarize_completeness(scope)["investigation_status"] == "partial"


def test_a_manager_that_runs_out_of_time_with_no_evidence_fails_so_the_engine_retries(world, short_budget):
    world.scripts = {"Incident Manager": [Stalled(30)]}
    scope = world.scope("incident_intake", deadline_seconds=1, incident_brief="payload")
    with pytest.raises(TimeoutError, match="no evidence"):
        prime_incident("summary", scope=scope)


def test_a_chat_that_runs_out_of_time_answers_with_the_evidence_it_has(world, short_budget):
    world.scripts = {
        "Prime Agent": [[("ask_kubernetes_agent", {"task": "limits"})], Stalled(30)],
        "Kubernetes Agent": [[("pods_get", {})], "STATUS: ok\nlimit 128Mi"],
    }
    answer = prime_chat("why is api failing?", scope=world.scope("chat", deadline_seconds=2))
    assert answer.startswith("I ran out of time") and "limit 128Mi" in answer


def test_complete_findings_keep_their_confidence_and_say_so(world):
    world.scripts = {"Incident Manager": [[("ask_kubernetes_agent", {"task": "limits"})], FINDINGS], "Kubernetes Agent": [[("pods_get", {})], "limit 128Mi"]}
    scope = world.scope("incident_intake", incident_brief="payload")
    prime_incident("summary", scope=scope)
    completeness = summarize_completeness(scope)
    assert completeness["investigation_status"] == "complete" and not completeness["missing_evidence"]
    findings = apply_to_findings(json.loads(FINDINGS), completeness)
    assert findings["confidence"] == "high" and findings["sources"]["kubernetes"]["successful_calls"] == 1


def test_a_failed_specialist_makes_the_investigation_partial_without_a_budget_flag(world):
    world.unavailable = {"prometheus"}
    world.scripts = {"Incident Manager": [[("ask_prometheus_agent", {"task": "memory"})], FINDINGS]}
    scope = world.scope("incident_intake", incident_brief="payload")
    prime_incident("summary", scope=scope)
    completeness = summarize_completeness(scope)
    assert completeness["investigation_status"] == "partial" and not completeness["budget_exhausted"]
    assert completeness["sources"]["prometheus"]["status"] == "unavailable"


def test_degraded_findings_need_at_least_one_completed_tool_call(world):
    scope = world.scope("incident_intake")
    scope.replies["kubernetes"] = "I guess it is memory"
    assert degraded_findings(scope, reason="time") is None
    scope.note_tool("kubernetes", "ok")
    assert json.loads(degraded_findings(scope, reason="time"))["evidence"][0]["agent"] == "kubernetes"


def test_a_specialist_stuck_in_a_read_the_sdk_cannot_interrupt_is_given_up_on(world, short_budget):
    world.scripts = {"Prometheus Agent": [[("query", {"query": "up"})], Stalled(6, blocked=True)]}
    scope = world.scope("chat", deadline_seconds=4)
    started = time.monotonic()
    reply = run_subagent("prometheus", "memory of api", scope=scope, mode="read", caller="incident_manager")
    assert time.monotonic() - started < 3  # the limit (0.6s) plus the grace, not the 6s the read would have taken
    assert reply.startswith(BUDGET_EXHAUSTED) and "prometheus:query" in reply


def test_a_manager_stuck_in_a_read_still_reports_what_the_specialists_found(world, short_budget):
    world.scripts = {
        "Incident Manager": [[("ask_kubernetes_agent", {"task": "limits"})], Stalled(8, blocked=True)],
        "Kubernetes Agent": [[("pods_get", {})], "STATUS: ok\nlimit 128Mi"],
    }
    scope = world.scope("incident_intake", deadline_seconds=2, incident_brief="payload")
    started = time.monotonic()
    findings = json.loads(prime_incident("summary", scope=scope))
    assert time.monotonic() - started < 4.5 and findings["confidence"] == "low"


def test_a_directive_that_cannot_finish_in_time_raises(world, short_budget):
    world.scripts = {"Prometheus Agent": [Stalled(6, blocked=True)]}
    scope = world.scope("directive", deadline_seconds=0.6)
    with pytest.raises(TimeoutError, match="time budget"):
        run_subagent("prometheus", "list alerts", scope=scope, mode="read", caller="code")


def test_a_branch_hands_back_the_value_or_the_error_of_a_run_that_finished_in_time():
    scope = RequestScope(endpoint="t", profile="chat", deadline_seconds=60)
    with scope.branch(max_seconds=5) as branch:
        assert branch.run(lambda: 7) == 7
    with scope.branch(max_seconds=5) as branch, pytest.raises(ValueError, match="boom"):
        branch.run(lambda: (_ for _ in ()).throw(ValueError("boom")))


def test_a_failed_call_beside_successful_ones_does_not_make_a_source_partial(world):
    world.scripts = {"Incident Manager": [[("ask_kubernetes_agent", {"task": "limits"})], FINDINGS], "Kubernetes Agent": [[("pods_get", {})], "limit 128Mi"]}
    scope = world.scope("incident_intake", incident_brief="payload")
    prime_incident("summary", scope=scope)
    scope.note_tool("kubernetes", "error")  # for example a pod that is already gone
    completeness = summarize_completeness(scope)
    assert completeness["investigation_status"] == "complete"
    assert completeness["sources"]["kubernetes"] == {"status": "ok", "successful_calls": 1, "failed_calls": 1, "rejected_calls": 0}


def test_a_source_whose_calls_were_cut_short_by_the_budget_is_partial(world):
    world.scripts = {"Incident Manager": [[("ask_kubernetes_agent", {"task": "limits"})], FINDINGS], "Kubernetes Agent": [[("pods_get", {})], "limit 128Mi"]}
    scope = world.scope("incident_intake", incident_brief="payload")
    prime_incident("summary", scope=scope)
    scope.note_tool("kubernetes", "rejected_budget")
    completeness = summarize_completeness(scope)
    assert completeness["sources"]["kubernetes"]["status"] == "partial" and completeness["investigation_status"] == "partial"
