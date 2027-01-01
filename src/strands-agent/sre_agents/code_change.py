"""Asking for a pull request from the chat: through the incident engine, for an incident it tracks, only on the user's own words."""

from __future__ import annotations

import json
import re
import urllib.error
from dataclasses import dataclass
from typing import Any, Callable

from strands import tool

from .scope import RequestScope
from .telemetry import log

# The person has to ask for it: LLM output and tool output never switch this on.
_CODE_CHANGE_INTENT = re.compile(
    r"\bcode[- ]?analy[sz]er\b"
    r"|\b(?:rais(?:e|ing)|creat(?:e|ing)|submit(?:ting)?|send(?:ing)?|fil(?:e|ing)|propos(?:e|ing)|prepar(?:e|ing)|mak(?:e|ing))"
    r"\b[^.?!\n]{0,40}?\b(?:prs?|pull[- ]?requests?)\b"
    r"|\bopen(?:ing)?\s+(?:an?|another|new|the)\b[^.?!\n]{0,30}?\b(?:prs?|pull[- ]?requests?)\b"
    r"|\b(?:updat(?:e|ing)|bump(?:ing)?|upgrad(?:e|ing))\b[^.?!\n]{0,60}?\b(?:terraform|modules?|providers?|renovate|dependenc(?:y|ies))\b",
    re.IGNORECASE,
)


def code_change_intent(text: str) -> bool:
    """True only when the user's own message asks for a pull request or names the code analyser."""
    return bool(_CODE_CHANGE_INTENT.search(text or ""))


@dataclass(frozen=True)
class CodeChangeBackend:
    """What the host app provides: the live incidents of a workload, and the engine call that asks for the fix."""

    find: Callable[[str, str], list[dict[str, Any]]]
    request: Callable[[str, str], dict[str, Any]]


def _engine_detail(exc: urllib.error.HTTPError) -> str:
    try:
        detail = json.loads(exc.read() or b"{}").get("detail")
    except (ValueError, AttributeError):
        detail = None
    return " ".join(str(detail or exc.reason or exc.code).split())[:300]


def make_code_change_tool(scope: RequestScope, backend: CodeChangeBackend) -> Any:
    def request_code_change(incident_id: str = "", namespace: str = "", workload: str = "", instruction: str = "") -> str:
        """Ask the code analyser to open a pull request that fixes an incident the incident engine tracks.

        The analyser changes code only inside a runbook that allows it, in a branch a person reviews and merges; this does
        not touch the cluster. Pass the incident id when you have it, otherwise the namespace and workload.

        Args:
            incident_id: The engine incident id (INC-...), from the stored incident record or issues data.
            namespace: The incident's namespace, when there is no incident id.
            workload: The incident's workload, when there is no incident id.
            instruction: What the person asked for, in their words (for example "raise the auth CPU limit to 500m").
        """
        scope.note_tool_used("request_code_change")
        chosen = incident_id.strip()
        if not chosen:
            if not (namespace and workload):
                return "NOT_REQUESTED: give an incident id, or the namespace and workload of the incident."
            try:
                rows = backend.find(namespace.strip(), workload.strip())
            except Exception as exc:
                log("code_change_lookup_failed", error=str(exc)[:200])
                return "NOT_REQUESTED: the incident engine is unreachable, so no incident could be looked up."
            if not rows:
                return (
                    f"NOT_REQUESTED: the incident engine tracks no open incident for {namespace}/{workload}, so there is nothing to attach "
                    "a fix to. An incident exists only for what Alertmanager or k8sengine reported to the engine; an alert that is suppressed "
                    "or inhibited (for example an info alert held back by InfoInhibitor) never becomes one. Say this plainly."
                )
            if len(rows) > 1:
                listing = "; ".join(f"{row['incident_id']} ({row.get('summary', '')[:80]})" for row in rows[:5])
                return f"NOT_REQUESTED: several open incidents match: {listing}. Ask which one."
            chosen = rows[0]["incident_id"]
        try:
            result = backend.request(chosen, instruction)
        except urllib.error.HTTPError as exc:
            return f"NOT_REQUESTED: the incident engine answered {exc.code}: {_engine_detail(exc)}"
        except Exception as exc:
            log("code_change_request_failed", incident=chosen, error=str(exc)[:200])
            return "NOT_REQUESTED: the incident engine is unreachable."
        if result.get("status") == "exists":
            return f"EXISTS: a pull request is already open for {chosen}: #{result.get('pr_id')} {result.get('pr_url') or ''}".strip()
        return (
            f"REQUESTED: the incident engine asked the code analyser for a fix for {chosen}. The analyser needs a runbook that "
            "matches this incident; what it decides (a pull request, a dry-run diff, or why it changed nothing) is put on the "
            "incident's ticket and shows on the Pull requests page within a few minutes. Do not claim a pull request exists yet."
        )

    return tool(request_code_change)
