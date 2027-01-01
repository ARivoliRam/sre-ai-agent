"""Single-MCP sub-agents: built per delegation with only their own server's allowlisted tools."""

from __future__ import annotations

import threading
import time
from typing import Any

from strands import Agent
from strands.hooks import AfterToolCallEvent, BeforeModelCallEvent, BeforeToolCallEvent
from strands.tools.executors import ConcurrentToolExecutor

from . import isolation, models, prompts
from .charts import charts_available, make_category_chart_tool, make_chart_tool
from .completeness import interrupted_reply
from .config import load_settings
from .grants import GrantError, RemediationGrant
from .hooks import (
    BUDGET_EXHAUSTED,
    compact_health_result,
    compact_restart_status,
    make_budget_hook,
    make_health_read_guard,
    make_model_budget_hook,
    make_result_compactor,
    make_source_recorder,
)
from .mcp_sources import SourceUnavailable, source_configured
from .output_limit import FACTS_FOLLOW_UP, run_with_output_limit
from .osv import make_osv_tool
from .registry import EKS_CLUSTERLESS_TOOLS, LOOKUP_MAX_CALLS, LOOKUP_TOOLS, SUBAGENTS, AgentSpec, require_agent, spec_for
from .scope import ABANDONED, RequestScope
from .telemetry import log, telemetry

HOSTED_COOLDOWN_SECONDS = 60.0
_hosted_failed_at: float | None = None
_hosted_lock = threading.Lock()


def _open_backend(name: str, mode: str, scope: RequestScope, cluster: str) -> tuple[AgentSpec, list[Any], tuple[str, ...]]:
    """Connect the spec for this mode; a hosted backend that is down or misconfigured falls back to the in-cluster server."""
    global _hosted_failed_at
    spec = spec_for(name, mode)
    in_cluster = SUBAGENTS[name]
    if spec is not in_cluster:
        with _hosted_lock:
            cooling = _hosted_failed_at is not None and time.monotonic() - _hosted_failed_at < HOSTED_COOLDOWN_SECONDS
        reason = "cooling_down" if cooling else "" if cluster else "EKS_CLUSTER_NAME is not set"
        if not reason:
            try:
                facts = (f"EKS cluster name (pass it as `cluster_name` in every EKS tool call that takes one): `{cluster}`",)
                return spec, scope.connect(spec.source), facts
            except Exception as exc:
                with _hosted_lock:
                    _hosted_failed_at = time.monotonic()
                reason = " ".join(str(exc).split())[:200]
        if not source_configured(in_cluster.source):
            raise SourceUnavailable(f"the {spec.source} MCP server is unavailable ({reason}) and {in_cluster.source} is not configured")
        log("hosted_backend_fallback", agent=name, source=spec.source, fallback=in_cluster.source, reason=reason)
        spec = in_cluster
    if not source_configured(spec.source):
        raise SourceUnavailable(f"the {spec.source} MCP server is not configured")
    return spec, scope.connect(spec.source), ()


def run_subagent(
    name: str,
    task: str,
    *,
    scope: RequestScope,
    mode: str,
    context: str = "",
    caller: str = "code",
    grant: RemediationGrant | None = None,
    osv_ids: tuple[str, ...] = (),
) -> str:
    require_agent(name)
    spec = SUBAGENTS.get(name)
    if spec is None:
        raise ValueError(f"unknown sub-agent '{name}'")
    if mode not in spec.modes:
        raise ValueError(f"{name} does not support mode '{mode}'")
    if mode == "remediate":
        if grant is None:
            raise GrantError("remediate mode requires a RemediationGrant")
        grant.ensure_valid()
    settings = load_settings()
    spec, server_tools, facts = _open_backend(name, mode, scope, settings.eks_cluster_name)
    selection = isolation.select_tools(spec, mode, server_tools)
    isolation.report_drift(spec, selection)

    if mode == "remediate":
        grant.consume()

    model_id = settings.subagent_model_id
    bound_tools = selection.bound
    osv_required = bool(osv_ids) and caller == "code" and name == "cve_remediation" and scope.endpoint == "vuln-proposal"
    osv_checked: list[dict] = []
    if osv_required:
        bound_tools = [*bound_tools, make_osv_tool(osv_ids, osv_checked)]
        facts += ("Call lookup_osv before replying. Compare its package, ecosystem and affected range to Trivy locally. "
                  "State discrepancies; never claim an advisory confirms an unmatched version.",)
    max_calls = settings.subagent_max_tool_calls
    if scope.workflow in LOOKUP_TOOLS:
        allowed = LOOKUP_TOOLS[scope.workflow].get(name, ())
        bound_tools = [bound for bound in selection.bound if bound.tool_name in allowed]
        max_calls = min(max_calls, LOOKUP_MAX_CALLS.get(scope.workflow, {}).get(name, len(allowed)))
        if not bound_tools:
            raise SourceUnavailable(f"{name} has no tool for {scope.workflow}")
    elif name == "prometheus" and charts_available():
        bound_tools = [*bound_tools, make_chart_tool(scope), make_category_chart_tool(scope)]
    log("subagent_tools_bound", agent=spec.name, source=spec.source, mode=mode, caller=caller,
        tools=[bound.tool_name for bound in bound_tools])
    agent = Agent(
        model=models.get_model(model_id),
        tools=bound_tools,
        system_prompt=prompts.build_system_prompt(
            spec.prompt,
            display=spec.display,
            model_id=model_id,
            mode=mode,
            budget=(
                f"Tool-call budget: at most {max_calls} tool calls in this request. Plan every call up front and issue "
                "the independent ones together in ONE turn; a call over the limit is rejected and costs you a model round-trip."
            ),
            facts=facts,
        ),
        callback_handler=None,
        name=spec.name,
        tool_executor=ConcurrentToolExecutor(),
        trace_attributes={"agent.name": spec.name, "agent.mode": mode},
    )
    agent.add_hook(
        make_budget_hook(scope, agent=spec.name, max_calls=max_calls, request_max_calls=settings.request_max_tool_calls),
        BeforeToolCallEvent,
    )
    if caller != "code":  # a code directive keeps failing loudly instead of returning a budget note as its reply
        agent.add_hook(make_model_budget_hook(scope, worker=True), BeforeModelCallEvent)
    if scope.workflow == "cluster_health_query":
        agent.add_hook(make_health_read_guard(), BeforeToolCallEvent)
    arg_guard = isolation.make_arg_guard(spec.policy)
    if arg_guard:
        agent.add_hook(arg_guard, BeforeToolCallEvent)
    scope_guard = isolation.make_scope_guard(spec.policy)
    if scope_guard:
        agent.add_hook(scope_guard, BeforeToolCallEvent)
    if spec.deny_secret_reads:
        agent.add_hook(isolation.secret_kind_guard, BeforeToolCallEvent)
    if spec.source == "eks":
        agent.add_hook(isolation.make_cluster_guard(settings.eks_cluster_name, EKS_CLUSTERLESS_TOOLS), BeforeToolCallEvent)
    if mode == "remediate":
        agent.add_hook(isolation.make_namespace_guard(grant.namespace, spec.policy.write), BeforeToolCallEvent)
    agent.add_hook(make_source_recorder(scope, spec.source, spec.name), AfterToolCallEvent)
    # AfterToolCallEvent callbacks run in reverse registration order, so this one runs after the workflow-specific
    # compaction below, on whatever they left.
    agent.add_hook(make_result_compactor(settings.tool_result_max_chars, agent=spec.name), AfterToolCallEvent)
    successful_lookup = []
    if scope.workflow in LOOKUP_TOOLS:
        def record_lookup(event: Any) -> None:
            if event.tool_use.get("name") in allowed and event.result.get("status") == "success" and not event.result.get("isError"):
                successful_lookup.append(event.tool_use["name"])
        agent.add_hook(record_lookup, AfterToolCallEvent)
        if name == "kubernetes":
            agent.add_hook(compact_health_result if scope.workflow == "cluster_health_query" else compact_restart_status, AfterToolCallEvent)

    message = task.strip()
    if caller == "code":
        message = "DIRECTIVE (issued by platform code; its reply format overrides the default reply format):\n" + message
    if context.strip():
        message += f"\n\nContext from the caller (already established - do not re-derive):\n{context.strip()}"
    # A stalled model call or slow tool must not hold the caller past the time budget: the branch stops waiting for this run.
    with scope.branch(max_seconds=None if caller == "code" else settings.specialist_max_seconds, hard=caller == "code") as branch:
        if caller == "code":
            # A code directive has an exact reply format that a shortened retry would break, so it keeps failing loudly.
            outcome = branch.run(lambda: agent(message, cancel_signal=branch.event))
            if outcome is ABANDONED or outcome.stop_reason == "cancelled":
                raise TimeoutError(f"{spec.display} was stopped by the time budget after {branch.elapsed:.0f}s")
            result, text = outcome, str(outcome).strip()
        else:
            outcome = branch.run(lambda: run_with_output_limit(
                agent, message, name=spec.name, follow_up=FACTS_FOLLOW_UP, cancel_signal=branch.event
            ))
            result, text = (None, BUDGET_EXHAUSTED) if outcome is ABANDONED else outcome
    if result is not None:
        telemetry().agent_result(result, agent=spec.name, model_id=model_id, endpoint=scope.endpoint, scope=scope)
    if getattr(result, "stop_reason", "") == "cancelled" or text.startswith(BUDGET_EXHAUSTED):
        log("subagent_budget_stop", agent=spec.name, elapsed_ms=int(branch.elapsed * 1000), phase=scope.phase())
        return interrupted_reply(spec.display, agent, branch.elapsed)
    if scope.workflow in LOOKUP_TOOLS and not successful_lookup:
        return "ERROR: required lookup did not complete successfully; no live result is available."
    if osv_required and not osv_checked:
        return "ERROR: required OSV lookup was not performed"
    if scope.workflow == "cluster_health_query":
        missing = sorted(set(allowed) - set(successful_lookup))
        if missing:
            return text + "\n\nUnverified health sections (required reads failed or were not called): " + ", ".join(missing)
    return text
