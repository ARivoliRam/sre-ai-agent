"""What an investigation actually established, derived in code from tool and delegation outcomes rather than from the model's prose."""

from __future__ import annotations

import json
from typing import Any

from .hooks import BUDGET_EXHAUSTED
from .scope import RequestScope

ORCHESTRATORS = {"prime", "incident_manager", "code"}
_NOT_EVIDENCE = ("ERROR:", "UNAVAILABLE:", "OUT_OF_SCOPE")
_RANK = {"ok": 0, "partial": 1}
_WHY = {
    "budget_exhausted": "stopped by the shared time budget before its queries completed",
    "unavailable": "could not be reached",
    "error": "failed",
    "no_evidence": "returned no tool result",
    "unfinished": "did not finish",
    "partial": "answered after some of its calls were cut short by the time budget",
}


def _status(delegation_outcome: str, calls: dict[str, int]) -> str:
    ok, failed, cut = calls.get("ok", 0), calls.get("error", 0), calls.get("rejected_budget", 0)
    if delegation_outcome in ("deadline", "budget_exhausted"):
        return "budget_exhausted"
    if delegation_outcome in ("unavailable", "error", "out_of_scope"):
        return delegation_outcome
    if delegation_outcome == "running":
        return "unfinished"
    if not ok:
        return "budget_exhausted" if cut else "error" if failed else "no_evidence"
    # A failed call beside successful ones is an answer (a pod that is gone, a log that does not exist), not missing evidence.
    return "partial" if cut else "ok"


def summarize(scope: RequestScope) -> dict[str, Any]:
    """Per-source status plus an overall investigation_status ("complete" or "partial") and the budget flag."""
    with scope.lock:
        trace = [dict(entry) for entry in scope.trace]
        outcomes = {agent: dict(counts) for agent, counts in scope.tool_outcomes.items()}
    sources: dict[str, dict[str, Any]] = {}
    for entry in trace:
        name = entry["to"]
        if name in ORCHESTRATORS:
            continue
        calls = outcomes.get(name, {})
        status = _status(entry["outcome"], calls)
        known = sources.get(name)
        if known is None or _RANK.get(status, 2) < _RANK.get(known["status"], 2):
            sources[name] = {
                "status": status,
                "successful_calls": calls.get("ok", 0),
                "failed_calls": calls.get("error", 0),
                "rejected_calls": calls.get("rejected_budget", 0) + calls.get("rejected_cap", 0),
            }
    missing = [f"{name}: {_WHY[info['status']]}" for name, info in sources.items() if info["status"] in _WHY]
    budget_hit = any(counts.get("rejected_budget") for counts in outcomes.values()) or any(
        info["status"] == "budget_exhausted" for info in sources.values()
    )
    return {
        "investigation_status": "partial" if missing or budget_hit else "complete",
        "budget_exhausted": budget_hit,
        "sources": sources,
        "missing_evidence": missing,
        "elapsed_ms": scope.elapsed_ms(),
    }


def apply_to_findings(findings: dict[str, Any], summary: dict[str, Any]) -> dict[str, Any]:
    """Stamp the code-derived completeness on the findings; an incomplete investigation can claim at most low confidence."""
    findings.update({key: summary[key] for key in ("investigation_status", "budget_exhausted", "sources", "missing_evidence", "elapsed_ms")})
    if summary["investigation_status"] != "complete":
        findings["confidence"] = "low"
        gaps = [str(gap) for gap in findings.get("gaps") or []]
        findings["gaps"] = [*[f"Missing evidence - {item}" for item in summary["missing_evidence"] if item not in gaps], *gaps]
    return findings


def collected_results(agent: Any, *, per_result: int = 600, total: int = 3500) -> str:
    """The successful tool results an interrupted agent already holds, shortened; empty when it holds none."""
    names: dict[str, str] = {}
    lines: list[str] = []
    for message in list(getattr(agent, "messages", None) or []):  # a run that was given up on may still append
        for block in message.get("content", []):
            if "toolUse" in block:
                names[block["toolUse"].get("toolUseId", "")] = block["toolUse"].get("name", "tool")
            elif "toolResult" in block and block["toolResult"].get("status") == "success":
                result = block["toolResult"]
                text = " ".join(part.get("text", "") for part in result.get("content", []) if isinstance(part, dict)).strip()
                if text:
                    lines.append(f"- {names.get(result.get('toolUseId', ''), 'tool')}: {text[:per_result]}")
    return "\n".join(lines)[:total]


def interrupted_reply(display: str, agent: Any, elapsed: float) -> str:
    """The reply of a specialist the time budget stopped: what it had collected, unreviewed, and a plain statement of the gap."""
    results = collected_results(agent)
    head = f"{BUDGET_EXHAUSTED} {display} was stopped after {elapsed:.0f}s by the shared time budget before it could write its answer."
    if not results:
        return f"{head} It returned no tool result."
    return f"{head} Raw results of the calls that completed (not reviewed by the agent):\n{results}"


def _evidence(scope: RequestScope) -> list[dict[str, str]]:
    """What each specialist that completed at least one tool call said, shortened."""
    with scope.lock:
        replies = dict(scope.replies)
        outcomes = {agent: dict(counts) for agent, counts in scope.tool_outcomes.items()}
    evidence = []
    for agent, text in replies.items():
        text = (text or "").strip()
        if agent in ORCHESTRATORS or not outcomes.get(agent, {}).get("ok") or text.upper().startswith(_NOT_EVIDENCE):
            continue
        if text.startswith(BUDGET_EXHAUSTED):
            text = text.split("\n", 1)[-1]
        evidence.append({"agent": agent, "finding": " ".join(text.split())[:300]})
    return evidence


def degraded_findings(scope: RequestScope, *, reason: str) -> str | None:
    """Findings assembled from the specialists' replies when the Incident Manager could not write its own; None without any evidence."""
    evidence = _evidence(scope)
    if not evidence:
        return None
    return json.dumps({
        "short_title": "Analysis incomplete: time budget reached",
        "root_causes": ["The time budget ran out before a root cause was written; the evidence collected so far is listed under evidence."],
        "recommendations": ["Re-run the analysis, or review the listed evidence by hand."],
        "confidence": "low",
        "evidence": evidence,
        "agents_consulted": [item["agent"] for item in evidence],
        "gaps": [reason],
    })


def degraded_answer(scope: RequestScope, *, reason: str) -> str | None:
    """The chat counterpart of degraded_findings: a short plain-text answer, None without any evidence."""
    evidence = _evidence(scope)
    if not evidence:
        return None
    lines = [f"I ran out of time before I could finish ({reason}). What I had collected:"]
    lines.extend(f"- {item['agent']}: {item['finding']}" for item in evidence)
    return "\n".join(lines)
