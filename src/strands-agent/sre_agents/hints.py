"""Routing hints and trusted-intent detection computed by code before any LLM runs."""

from __future__ import annotations

import re
from typing import Any

from .registry import agent_enabled

_TICKET_NOUN = r"(?:bugs?|tickets?|pbis?|work\s?items?|ado)"
_STRONG_VERB = r"(?:create|file|raise|reopen|close|resolve|update|edit|assign|comment(?:\s+on)?|add\s+(?:a\s+)?comment\s+(?:to|on))"
_WEAK_VERB = r"(?:open|log|make|add)\s+(?:a|an|another|new)\b"
_WRITE_INTENT = re.compile(
    rf"\b{_STRONG_VERB}\b[^.?!\n]{{0,60}}?\b{_TICKET_NOUN}\b|\b{_WEAK_VERB}[^.?!\n]{{0,40}}?\b{_TICKET_NOUN}\b",
    re.IGNORECASE,
)
_GREETING = re.compile(
    r"^\s*(hi|hello|hey|yo|thanks|thank you|thx|bye|goodbye|who are you|what are you|what model (are|do) you|what can you do)\b[\s!.?]*$",
    re.IGNORECASE,
)


def write_intent(text: str) -> bool:
    """True only when the user's own message explicitly asks to create or change a ticket."""
    return bool(_WRITE_INTENT.search(text or ""))


def is_greeting(text: str) -> bool:
    return bool(_GREETING.match(text or ""))


def suggested_agents(summary: str, signals: dict[str, Any] | None) -> list[str]:
    """First-line agents for an incident, derived from k8sengine's reason signature."""
    signals = signals or {}
    text = f"{summary} {' '.join(str(reason) for reason in signals.get('reasons') or [])}".lower()
    agents: list[str] = []

    def add(*names: str) -> None:
        agents.extend(name for name in names if name not in agents)

    if "oomkilled" in text:
        add("kubernetes", "prometheus")
    if any(marker in text for marker in ("crashloopbackoff", "createcontainer", "imagepull", "errimagepull")):
        add("kubernetes")
    if "pending" in text or "containercreating" in text or signals.get("phase") == "Pending":
        add("kubernetes", "prometheus")
    if signals.get("log_error_matches"):
        add("kubernetes", "prometheus", "grafana")
    if str(signals.get("failure_family") or "").startswith("alert:"):
        add("prometheus", "kubernetes")
    return [name for name in (agents or ["kubernetes", "prometheus"]) if agent_enabled(name)]


def build_routing_hints(
    *,
    greeting: bool = False,
    issues_block: bool = False,
    alerts_block: bool = False,
    incident_record_found: bool = False,
    previous_agents: list[str] | None = None,
    ado_available: bool = True,
) -> str:
    lines: list[str] = []
    if greeting:
        lines.append("- Greeting or identity question: answer directly and call no agent.")
    if issues_block:
        lines.append("- Open/closed issues data is included above: answer from it directly and call no agent.")
    if alerts_block and agent_enabled("incident_manager"):
        lines.append(
            "- Firing alerts (Alertmanager) are included above: answer what is firing from them directly. For why an alert fires "
            "or what to do about it, prefer the Incident Manager and pass the alert's labels and description as context."
        )
    if incident_record_found and agent_enabled("incident_manager"):
        lines.append(
            "- A stored incident record is included above: treat this as an incident question, prefer the "
            "Incident Manager and pass that record as context."
        )
    if previous_agents:
        lines.append(
            f"- Agents used on the previous turn: {', '.join(previous_agents)}. A follow-up with no topic of its own "
            "most likely continues in that domain."
        )
    if ado_available:
        lines.append(
            "- This chat is read-only, so the Azure DevOps agent is read-only this turn: it can look work items up but cannot "
            "create or change one. If the user asks for that, politely decline."
        )
    return "\n".join(lines)
