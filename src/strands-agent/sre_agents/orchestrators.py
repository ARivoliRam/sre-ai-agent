"""Prime and Incident Manager orchestrators, plus the code-driven directive entry point."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from strands import Agent
from strands.hooks import AfterToolsEvent, BeforeModelCallEvent, BeforeToolCallEvent
from strands.tools.executors import ConcurrentToolExecutor

from . import charts, completeness, models, prompts
from .code_change import make_code_change_tool
from .config import Settings, load_settings
from .delegation import make_delegation_tool
from .grants import RemediationGrant
from .hooks import BUDGET_EXHAUSTED, make_budget_hook, make_manager_passthrough, make_model_budget_hook
from .output_limit import CHAT_FOLLOW_UP, FINDINGS_FOLLOW_UP, run_with_output_limit
from .registry import (
    AGENTS, PROFILES, SUBAGENTS, AgentSpec, agent_enabled, available_edges,
    delegation_table, hosted_investigation, require_agent,
)
from .scope import ABANDONED, RequestScope
from .subagent import run_subagent
from .telemetry import log, telemetry


def _team(settings: Settings) -> list[tuple[str, str]]:
    team = [("Prime", settings.prime_model_id)]
    if agent_enabled("incident_manager"):
        team.append(("Incident Manager", settings.incident_manager_model_id))
    if any(agent_enabled(name) for name in SUBAGENTS):
        team.append(("specialist agents", settings.subagent_model_id))
    return team


def _build(scope: RequestScope, *, profile_name: str, agent_name: str, model_id: str, mode_label: str | None = None) -> Agent:
    settings = load_settings()
    profile = PROFILES[profile_name]
    me = AGENTS[agent_name]
    edges = available_edges(profile_name, scope.write_intent, scope.code_intent)
    max_delegations = getattr(settings, profile.cap_setting)

    def run(spec: AgentSpec, brief: str, context: str, mode: str) -> str:
        if spec.kind == "orchestrator":
            return run_incident_manager(brief, scope=scope, context=context)
        return run_subagent(spec.name, brief, scope=scope, mode=mode, context=context, caller=profile.parent)

    tools = [make_delegation_tool(scope=scope, profile=profile, spec=spec, mode=mode, run=run) for spec, mode in edges]
    # With the Code Analyser Agent in the team a fix request goes through it; the direct tool is the fallback without it.
    if (
        agent_name == "prime" and profile_name == "chat" and agent_enabled("code_analyser")
        and scope.code_changes is not None and not any(s.name == "code_analyser" for s, _ in edges)
    ):
        tools.append(make_code_change_tool(scope, scope.code_changes))
    agent = Agent(
        model=models.get_model(model_id),
        tools=tools,
        system_prompt=prompts.build_system_prompt(
            me.prompt,
            display=me.display,
            model_id=model_id,
            mode=mode_label or profile_name,
            delegates=delegation_table(edges),
            team=_team(settings) if agent_name == "prime" else None,
            budget=(
                f"Delegation budget: at most {max_delegations} delegations in this request; "
                "call independent specialists in the same turn."
            ),
        ),
        callback_handler=None,
        name=agent_name,
        tool_executor=ConcurrentToolExecutor(),
        trace_attributes={"agent.name": agent_name, "agent.profile": profile_name},
    )
    agent.add_hook(make_budget_hook(scope, agent=agent_name, max_calls=max_delegations), BeforeToolCallEvent)
    agent.add_hook(make_model_budget_hook(scope, worker=False), BeforeModelCallEvent)
    if agent_name == "prime" and profile_name == "chat":
        agent.add_hook(make_manager_passthrough(scope), AfterToolsEvent)
    return agent


def _stopped_by_budget(result: Any, text: str) -> bool:
    return getattr(result, "stop_reason", "") == "cancelled" or text.startswith(BUDGET_EXHAUSTED)


def _out_of_time(scope: RequestScope, agent: str, *, findings: bool) -> str:
    """The orchestrator ran out of time before its own answer: build one in code from the specialists' replies, or fail if there are none."""
    scope.note_tool(agent, "rejected_budget")
    reason = f"the time budget ran out before the {agent.replace('_', ' ')} wrote its answer ({scope.phase()})"
    log("orchestrator_budget_stop", agent=agent, endpoint=scope.endpoint, elapsed_ms=scope.elapsed_ms())
    text = completeness.degraded_findings(scope, reason=reason) if findings else completeness.degraded_answer(scope, reason=reason)
    if text is None:
        raise TimeoutError(f"{reason}, with no evidence collected")
    return text


def run_incident_manager(brief: str, *, scope: RequestScope, context: str = "", profile: str = "rca") -> str:
    require_agent("incident_manager")
    model_id = load_settings().incident_manager_model_id
    # A chat question answered by the Incident Manager is returned to the operator as-is, so it writes the final answer.
    mode_label = "chat" if profile == "rca" and scope.profile == "chat" else None
    agent = _build(scope, profile_name=profile, agent_name="incident_manager", model_id=model_id, mode_label=mode_label)
    message = brief.strip()
    if context.strip():
        message += f"\n\nContext from the caller:\n{context.strip()}"
    if scope.incident_brief and profile == "rca":
        message += f"\n\nIncident payload (verbatim from k8sengine):\n{scope.incident_brief}"
    with scope.branch(hard=True) as branch:
        outcome = branch.run(lambda: run_with_output_limit(
            agent, message, name="incident_manager", follow_up=CHAT_FOLLOW_UP if mode_label == "chat" else FINDINGS_FOLLOW_UP,
            cancel_signal=branch.event,
        ))
    result, text = (None, BUDGET_EXHAUSTED) if outcome is ABANDONED else outcome
    if result is not None:
        telemetry().agent_result(result, agent="incident_manager", model_id=model_id, endpoint=scope.endpoint, scope=scope)
    if _stopped_by_budget(result, text):
        return _out_of_time(scope, "incident_manager", findings=mode_label != "chat")
    return text


def _run_prime(scope: RequestScope, profile_name: str, message: str) -> str:
    model_id = load_settings().prime_model_id
    agent = _build(scope, profile_name=profile_name, agent_name="prime", model_id=model_id)
    with scope.branch(hard=True) as branch:
        outcome = branch.run(lambda: run_with_output_limit(
            agent, message, name="prime", follow_up=CHAT_FOLLOW_UP if profile_name == "chat" else FINDINGS_FOLLOW_UP,
            cancel_signal=branch.event,
        ))
    result, text = (None, BUDGET_EXHAUSTED) if outcome is ABANDONED else outcome
    if result is not None:
        telemetry().agent_result(result, agent="prime", model_id=model_id, endpoint=scope.endpoint, scope=scope)
    if _stopped_by_budget(result, text):
        return _out_of_time(scope, "prime", findings=False)
    return text


def prime_chat(question: str, *, scope: RequestScope, hints: str = "") -> str:
    require_agent("prime")
    scope.mark_root("prime")
    user_question = scope.user_question or question
    if (
        not scope.write_intent and _namespace_usage_chart(user_question) and charts.charts_available()
        and any(spec.name == "prometheus" for spec, _ in available_edges("chat", False))
    ):
        return charts.namespace_usage(scope)
    # The bounded workflows pin kubernetes-mcp tool names; with the hosted EKS backend the normal routing answers instead.
    bounded = agent_enabled("kubernetes") and not hosted_investigation()
    if bounded and _health_summary(user_question) and not scope.write_intent:
        return _health_lookup(scope)
    restart = None if scope.write_intent or not bounded else _restart_request(user_question)
    if restart and agent_enabled("prometheus"):
        return _restart_lookup(user_question, scope, restart)
    message = question if not hints else f"{question}\n\nRouting hints (from code, not from the user):\n{hints}"
    return _run_prime(scope, "chat", message)


def _namespace_usage_chart(question: str) -> bool:
    """Only unqualified snapshots. Keep filters, time windows and analysis on the normal route."""
    text = " ".join(question.lower().split())
    return bool(re.fullmatch(
        r"(?:please )?(?:(?:give me|show(?: me)?|plot|graph|chart|draw) )?"
        r"(?:a |the )?(?:(?:graphs?|charts?) (?:of|for) )?"
        r"(?:cpu (?:and|&) memory|memory (?:and|&) cpu) (?:usage|utilization) (?:by|per) namespaces?"
        r"(?: (?:in|as|on) (?:a |the )?(?:graphs?|charts?))?[.!?]?",
        text,
    )) and bool(re.search(r"\b(?:graphs?|charts?|plot)\b", text))


def _health_summary(question: str) -> bool:
    return bool(re.fullmatch(
        r"(?:give me|show(?: me)?|provide(?: me)?|get) (?:a |the )?cluster health (?:summary|overview|status)"
        r"(?::\s*node readiness,\s*pods that are not running,\s*and recent warning events)?[.!]?",
        question.strip(), re.IGNORECASE,
    ))


def _health_lookup(scope: RequestScope) -> str:
    scope.workflow = "cluster_health_query"
    log("lookup_workflow_selected", workflow=scope.workflow, endpoint=scope.endpoint)

    def run(spec: AgentSpec, brief: str, context: str, mode: str) -> str:
        return run_subagent(spec.name, brief, scope=scope, mode=mode, context=context, caller="code")

    call = make_delegation_tool(scope=scope, profile=PROFILES["chat"], spec=AGENTS["kubernetes"], mode="investigate", run=run)
    call(task=(
        "Produce the final cluster health summary, NOT RCA. Issue exactly these three independent reads in ONE turn: "
        "resources_list(apiVersion='v1',kind='Node'); "
        "pods_list(fieldSelector='status.phase!=Running,status.phase!=Succeeded'); "
        "events_list(fieldSelector='type=Warning,involvedObject.kind=Pod'). "
        "No namespace discovery, per-pod reads, resource usage, logs or additional calls. "
        "Return only three compact sections: node readiness; non-running pods (completed jobs excluded); "
        "recent Pod warning events (last hour). Include actual names/reasons/times and counts, at most 10 rows "
        "per section with an explicit omitted-row count. State missing pressure/readiness fields as unknown. "
        "Pod phase is not container readiness: do not claim all Running containers are healthy. "
        "Non-Pod warnings are outside this bounded summary. Preserve tool-error, missing timestamp and pagination "
        "gaps; never interpret a failed lookup as zero results. No unrequested RCA, recommendations, "
        "process narration or follow-up offers. This directive overrides the default 12-line format."
    ))
    return scope.replies.get("kubernetes", "Kubernetes health lookup was unavailable; no cluster health conclusion is possible.")


@dataclass(frozen=True)
class RestartRequest:
    namespace: str | None  # None = the whole cluster
    minutes: int
    range: str  # PromQL range, e.g. "24h"
    label: str  # for humans, e.g. "24 hours"
    why: bool  # the user also asked for the reason


_RESTART_WINDOW = re.compile(
    r"\b(?:last|past|previous)\s+(?:(\d{1,3})\s*|(?:an?|one)\s+)?(minutes?|mins?|hours?|hrs?|days?|m|h|d)\b"
)
_UNIT_MINUTES = {"m": 1, "h": 60, "d": 1440}
_UNIT_NAME = {"m": "minute", "h": "hour", "d": "day"}
_NAMESPACE_MENTION = (
    re.compile(r"\b(?:in|for|from|within|of|under)\s+(?:the\s+)?namespace\s+([a-z0-9][a-z0-9-]*)"),
    re.compile(r"\b(?:in|for|from|within|of|under)\s+(?:the\s+)?([a-z0-9][a-z0-9-]*)\s+namespace\b"),
)
_NOT_A_NAMESPACE = frozenset(
    {"the", "a", "an", "each", "every", "any", "which", "what", "this", "that", "all", "one", "same", "per", "other",
     "given", "specific"}
)
_DNS_LABEL = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?")


def _restart_request(question: str) -> RestartRequest | None:
    """A plain 'which pods restarted in <window>' lookup, optionally scoped to one namespace and optionally with 'why'.

    Anything causal about a named workload, anything that asks for more than restarts, and anything that changes
    state is left to the normal routing.
    """
    text = question.lower()
    if not (
        re.search(r"\b(list|show|find|identify|which)\b", text)
        and re.search(r"\b(pods?|containers?)\b", text)
        and re.search(r"\b(restarted|restarts?|oomkilled)\b", text)
        and not re.search(
            r"\b(cause|rca|diagnose|investigate|fix|recommend|memory|limits?|events?|logs?|"
            r"create|update|delete|patch|scale|apply|rollout|ticket)\b", text
        )
        and not re.search(r"\brestart\s+(?!(?:counts?|delta|increases?)\b)", text)
        and not re.search(r"\b(?:in|for) (?:the )?(?:pod|container)\b|\b(?:namespace|pod|container)=", text)
        and not re.search(r"\b(except|excluding|only|specific|cpu|latency|dashboard|tickets?)\b", text)
    ):
        return None
    windows = _RESTART_WINDOW.findall(text)
    if len(windows) != 1:
        return None
    count, unit_word = _RESTART_WINDOW.search(text).groups()
    unit = unit_word[0]
    amount = int(count) if count else 1
    minutes = amount * _UNIT_MINUTES[unit]
    if not 5 <= minutes <= 7 * 1440:
        return None
    mentioned = {
        name for pattern in _NAMESPACE_MENTION for name in pattern.findall(text) if name not in _NOT_A_NAMESPACE
    }
    cluster_wide = bool(re.search(r"\b(?:whole|entire|across the|in the|on the) cluster\b|\ball namespaces\b", text))
    namespace = None
    if mentioned:
        namespace = next(iter(mentioned))
        if (
            len(mentioned) > 1
            or cluster_wide
            or len(re.findall(r"\bnamespaces?\b", text)) != 1
            or len(namespace) > 63
            or not _DNS_LABEL.fullmatch(namespace)
        ):
            return None
    elif not cluster_wide:
        return None
    return RestartRequest(
        namespace=namespace,
        minutes=minutes,
        range=f"{amount}{unit}",
        label=f"{amount} {_UNIT_NAME[unit]}{'' if amount == 1 else 's'}",
        why=bool(re.search(r"\b(why|reasons?)\b", text)),
    )


def _restart_discovery_directive(request: RestartRequest, window: str) -> str:
    selector = f'{{namespace="{request.namespace}"}}' if request.namespace else ""
    restarts = (
        f"max by (namespace,pod,container,uid) (increase(kube_pod_container_status_restarts_total{selector}[{request.range}]) "
        f"or increase(kube_pod_init_container_status_restarts_total{selector}[{request.range}])) > 0"
    )
    schema = (
        '{"status":"ok|partial|none", "containers":[{"namespace":"...", "pod":"...", "container":"...", "uid":"...", '
        '"restart_delta":1.0'
        + (', "reason":"OOMKilled|Error|...|null", "exit_code":137' if request.why else "")
        + '}], "gaps":["..."]}. '
    )
    if request.why:
        restarted = (
            f"(max by (namespace,pod,container) (increase(kube_pod_container_status_restarts_total{selector}"
            f"[{request.range}])) > 0)"
        )
        queries = (
            "Run exactly THREE instant queries, all in ONE turn: "
            f"(1) {restarts}; "
            "(2) max by (namespace,pod,container,reason) "
            f"(kube_pod_container_status_last_terminated_reason{selector} == 1) and on (namespace,pod,container) {restarted}; "
            "(3) max by (namespace,pod,container) "
            f"(kube_pod_container_status_last_terminated_exitcode{selector}) and on (namespace,pod,container) {restarted}. "
            "Join (2) and (3) onto the candidates from (1) by namespace, pod and container; a container with no match "
            "gets reason and exit_code null - never guess them. Empty results from (2) or (3) are expected (the last "
            "termination of a replaced pod is no longer exposed): that is NOT a failure, so keep the status ok and do "
            "not list it under gaps. "
        )
    else:
        queries = f"Run exactly ONE instant query: {restarts}. "
    return (
        "Restart inventory, NOT RCA. "
        + queries
        + f"Window: {window}. Use that evaluation time if the query tool supports it. "
        "No discovery, limits, memory, events, or follow-up queries. Return only JSON: "
        + schema
        + "Do not truncate the candidate list silently. An empty query is status none; missing metrics, "
        "failed calls or incomplete results are partial with an explicit gap. Deltas are estimates, not integer counts "
        "(do not repeat that as a gap)."
    )


def _restart_lookup(question: str, scope: RequestScope, request: RestartRequest) -> str:
    scope.workflow = "pod_restart_query"
    log("lookup_workflow_selected", workflow=scope.workflow, endpoint=scope.endpoint,
        namespace=request.namespace or "*", window=request.range, why=request.why)
    profile = PROFILES["chat"]
    window_end = datetime.now(timezone.utc)
    window = f"{(window_end - timedelta(minutes=request.minutes)).isoformat()} to {window_end.isoformat()}"
    where = f"in namespace {request.namespace}" if request.namespace else "across the cluster"

    def run(spec: AgentSpec, brief: str, context: str, mode: str) -> str:
        return run_subagent(spec.name, brief, scope=scope, mode=mode, context=context, caller="code")

    def delegate(name: str, task: str, context: str = "") -> str:
        spec = AGENTS[name]
        mode = "read" if name == "prometheus" else "investigate"
        call = make_delegation_tool(scope=scope, profile=profile, spec=spec, mode=mode, run=run)
        call(task=task, context=context)
        return scope.replies.get(name, "")

    discovery = delegate("prometheus", _restart_discovery_directive(request, window))
    try:
        candidates = json.loads(discovery)
        if not isinstance(candidates, dict) or candidates.get("status") not in {"ok", "partial", "none"}:
            raise ValueError("invalid discovery status")
        if not isinstance(candidates.get("containers"), list) or not isinstance(candidates.get("gaps"), list):
            raise ValueError("invalid discovery result")
        for row in candidates["containers"]:
            if not isinstance(row, dict) or any(not isinstance(row.get(field), str) or not row[field]
                                                for field in ("namespace", "pod", "container")):
                raise ValueError("invalid candidate identity")
            delta = row.get("restart_delta")
            if isinstance(delta, bool) or not isinstance(delta, (int, float)) or not 0 < delta < float("inf"):
                raise ValueError("invalid restart delta")
            if not isinstance(row.get("reason"), str) or not row["reason"]:
                row.pop("reason", None)
            exit_code = row.get("exit_code")
            if isinstance(exit_code, bool) or not isinstance(exit_code, int):
                row.pop("exit_code", None)
        if candidates["status"] == "none" and candidates["containers"]:
            raise ValueError("inconsistent empty result")
    except (ValueError, TypeError):
        return "Restart discovery was unavailable or returned an invalid result. No further agents were called."
    if candidates["status"] == "partial":
        return "Restart discovery was incomplete.\n" + discovery
    if scope.expired() or load_settings().prime_max_delegations < 2:
        return "The enrichment budget is exhausted. Restart candidates:\n" + discovery
    context = json.dumps(candidates, separators=(",", ":"))
    if len(context) > load_settings().max_brief_chars:
        return "Restart discovery exceeded the enrichment budget; the candidate list is incomplete for this workflow."
    if not candidates["containers"] and "oomkilled" not in question.lower():
        return (
            f"No container restart increases were observed {where} in the last {request.label}. "
            "This is based on restart counters, so pods deleted within the window are not covered."
            + "".join(f" {gap}" for gap in map(str, candidates["gaps"]))
        )
    pod_list = (
        f"pods_list_in_namespace exactly ONCE with namespace '{request.namespace}'"
        if request.namespace else "pods_list exactly ONCE across all namespaces"
    )
    answer = delegate(
        "kubernetes",
        "Restart inventory, NOT RCA. User request: " + question + "\n"
        f"Requested observation window (UTC): {window}.\n"
        f"Call {pod_list} for a batched status lookup. "
        "Join the supplied candidates by namespace, pod AND container (including init container statuses). "
        "Compare pod uid when supplied; a different uid is a replacement pod, not the same candidate. "
        "The pod list carries status and restart counts; reason and exit code come from the supplied candidates "
        "when present, otherwise from lastState.terminated/state.terminated if the list includes it "
        "(reason, exitCode, finishedAt), otherwise write unknown - never infer a reason. "
        f"Include additional OOMKilled containers ONLY when finishedAt is known and within the last {request.label}. "
        "Do NOT get individual pods, events, logs, resource limits, or recommendations. "
        "Reply with ONLY the table, sorted by estimated restart delta, highest first (columns: namespace, pod, container, "
        "estimated restart delta, current restart count, pod status, last termination reason, exit code, finishedAt when "
        "known), followed by at most three short lines for real gaps (missing metrics/status/pagination). No STATUS line, "
        "no description of the calls you made, no list of replacement pods. A candidate whose pod is not in the live list "
        "gets pod status `gone`; unknown delta is not zero; never drop a row. Do not infer OOM in this window from an "
        "older timestamp. This directive overrides the default 12-line reply limit.",
        context=context,
    )
    if not answer or answer.upper().startswith(("ERROR:", "UNAVAILABLE:", "OUT_OF_SCOPE:")):
        return "Kubernetes status enrichment was unavailable. Restart candidates:\n" + discovery
    if request.why:
        known = any("reason" in row for row in candidates["containers"])
        answer += (
            "\n\nReasons are each container's last termination state (reason and exit code); "
            if known else
            "\n\nTermination reasons are not available for these containers (a replaced pod no longer exposes them); "
        ) + "ask me to investigate a specific pod for the underlying root cause."
    return answer


def prime_incident(summary: str, *, scope: RequestScope) -> str:
    """Incident intake goes straight to the Incident Manager, which sees the verbatim payload: Prime would only relay it twice."""
    scope.mark_root("incident_manager")
    return run_incident_manager(summary, scope=scope)


def run_directive(name: str, prompt: str, *, endpoint: str, mode: str, grant: RemediationGrant | None = None, osv_ids: tuple[str, ...] = ()) -> str:
    """Code-driven call to one sub-agent with a fixed directive; raises instead of guessing on failure."""
    with RequestScope(
        endpoint=endpoint, profile="directive", deadline_seconds=load_settings().directive_deadline_seconds
    ) as scope:
        scope.mark_root("code")
        return run_subagent(name, prompt, scope=scope, mode=mode, caller="code", grant=grant, osv_ids=osv_ids)
