"""Strands hooks: per-agent call budget, tool-result shrinking, MCP source tracking and chat pass-through."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from typing import Any, Callable

from .compaction import compact_text
from .scope import RequestScope
from .telemetry import log, telemetry

MANAGER_REPLY_TAG = '<subagent_result agent="incident_manager"'

# Starts every reply that stands in for work the shared time budget cut short; the delegation layer keys on it.
BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED:"
BUDGET_TOOL_NOTE = (
    "The request time budget is exhausted. Do not call any more tools - answer now with what you already have."
)
BUDGET_MODEL_NOTE = (
    f"{BUDGET_EXHAUSTED} the shared time budget ran out before this agent could write its answer. "
    "Do not retry it; list what is missing under gaps."
)

HEALTH_READS = {
    "resources_list": {"apiVersion": "v1", "kind": "Node"},
    "pods_list": {"fieldSelector": "status.phase!=Running,status.phase!=Succeeded"},
    "events_list": {"fieldSelector": "type=Warning,involvedObject.kind=Pod"},
}


def make_health_read_guard() -> Callable[[Any], None]:
    seen = set()
    lock = threading.Lock()

    def hook(event: Any) -> None:
        name = event.tool_use.get("name")
        if name not in HEALTH_READS:
            event.cancel_tool = "Only the three planned health reads are allowed."
            return
        with lock:
            if name in seen:
                event.cancel_tool = "This health read was already attempted; report any gap without retrying."
                return
            seen.add(name)
        event.tool_use["input"] = dict(HEALTH_READS[name])

    return hook


def compact_health_result(event: Any) -> None:
    if event.result.get("status") != "success" or event.result.get("isError"):
        return
    name = event.tool_use.get("name")
    if name not in HEALTH_READS:
        return
    payload = event.result.get("structuredContent")
    if not isinstance(payload, dict):
        return
    items = payload.get("items")
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        return
    if name == "resources_list":
        if any(item.get("kind") != "Node" or "Name" not in item or "Status" not in item for item in items):
            return
        items = sorted(items, key=lambda item: item["Status"] == "Ready")
        fields = ("Name", "Status", "Version", "name", "status", "version", "metadata")
    elif name == "pods_list":
        fields = ("Namespace", "Name", "Ready", "Status", "Restarts", "Age", "metadata", "status")
    else:
        return
    rows = [{field: item[field] for field in fields if field in item} for item in items]
    compact = {"observed_at": datetime.now(timezone.utc).isoformat(), "total_rows": len(rows),
               "shown_rows": rows[:10], "omitted_rows": max(0, len(rows) - 10)}
    if "metadata" in payload:
        compact["pagination"] = payload["metadata"]
    if name == "resources_list":
        compact["status_counts"] = {status: sum(str(item.get("Status", "unknown")) == status for item in items)
                                    for status in sorted({str(item.get("Status", "unknown")) for item in items})}
        compact["gaps"] = ["Node pressure conditions are not provided by this node listing."]
    text = json.dumps(compact, separators=(",", ":"))
    event.result["content"] = [{"text": text}]
    event.result.pop("structuredContent", None)


def make_budget_hook(
    scope: RequestScope, *, agent: str, max_calls: int, request_max_calls: int | None = None
) -> Callable[[Any], None]:
    """Cancel tool calls past this agent's cap, the request-wide cap or the request deadline; the model then answers with what it has.

    `request_max_calls` is shared by every agent that passes it (via scope.charge_tool_call); the per-agent count is local.
    """
    lock = threading.Lock()
    count = 0

    def hook(event: Any) -> None:
        nonlocal count
        with lock:
            count += 1
            calls = count
        if calls > max_calls:
            scope.note_tool(agent, "rejected_cap")
            event.cancel_tool = (
                f"Call limit ({max_calls}) reached for {agent} in this request. Do not call any more tools - answer now "
                "with what you already have and say plainly what could not be determined."
            )
        elif scope.wrapping_up():
            scope.phase()
            scope.note_tool(agent, "rejected_budget")
            event.cancel_tool = BUDGET_TOOL_NOTE
        elif request_max_calls is not None and scope.charge_tool_call() > request_max_calls:
            scope.note_tool(agent, "rejected_cap")
            event.cancel_tool = (
                f"Request-wide tool call limit ({request_max_calls}) reached. Do not call any more tools - answer now "
                "with what you already have and say plainly what could not be determined."
            )
        else:
            telemetry().tool_call(agent=agent, tool_name=event.tool_use.get("name", ""), endpoint=scope.endpoint)

    return hook


def make_model_budget_hook(scope: RequestScope, *, worker: bool) -> Callable[[Any], None]:
    """Skip a model call that cannot finish in time: a specialist's once the final-answer reserve starts, an orchestrator's once the hard deadline passed.

    The skipped call ends the agent run with BUDGET_MODEL_NOTE as its reply.
    """

    def hook(event: Any) -> None:
        if scope.wrapping_up() if worker else scope.out_of_time():
            scope.phase()
            event.cancel = BUDGET_MODEL_NOTE

    return hook


def make_source_recorder(scope: RequestScope, source: str, agent: str = "") -> Callable[[Any], None]:
    def hook(event: Any) -> None:
        if getattr(event, "cancel_message", None):
            return
        failed = getattr(event, "exception", None) is not None
        if agent:
            result = getattr(event, "result", None) or {}
            scope.note_tool(agent, "error" if failed or result.get("status") == "error" else "ok")
        if not failed:
            scope.note_tool_used(source)

    return hook


def make_result_compactor(max_chars: int, *, agent: str) -> Callable[[Any], None]:
    """Shrink every successful tool result (see compaction.py); each later turn resends it as input tokens."""

    def hook(event: Any) -> None:
        result = event.result
        if result.get("status") != "success":
            return
        name = event.tool_use.get("name", "")
        before = after = 0
        for block in result.get("content", []):
            text = block.get("text")
            if isinstance(text, str):
                block["text"] = compact_text(name, text, max_chars)
                before += len(text)
                after += len(block["text"])
        if after < before:
            log("tool_result_shrunk", agent=agent, tool=name, chars_before=before, chars_after=after)

    return hook


def make_manager_passthrough(scope: RequestScope) -> Callable[[Any], None]:
    """End Prime's chat turn with the Incident Manager's answer instead of paying for a second model call that rewrites it.

    Only when the Incident Manager was the sole tool of the turn and answered; errors, out-of-scope
    replies and mixed batches still go back to Prime.
    """

    def hook(event: Any) -> None:
        blocks = event.message.get("content", [])
        if len(blocks) != 1 or "toolResult" not in blocks[0]:
            return
        result = blocks[0]["toolResult"]
        wrapped = "".join(part.get("text", "") for part in result.get("content", []))
        reply = (scope.replies.get("incident_manager") or "").strip()
        if result.get("status") != "success" or not wrapped.startswith(MANAGER_REPLY_TAG) or not reply:
            return
        if reply.upper().startswith(("OUT_OF_SCOPE", "ERROR:", "UNAVAILABLE:")):
            return
        event.end_turn = reply

    return hook


def compact_restart_status(event: Any) -> None:
    if event.tool_use.get("name") not in ("pods_list", "pods_list_in_namespace") or event.result.get("status") != "success":
        return
    for block in event.result.get("content", []):
        if "text" not in block:
            continue
        try:
            payload = json.loads(block["text"])
        except (ValueError, TypeError):
            continue
        if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
            continue
        if any(not isinstance(pod, dict) or pod.get("kind", "Pod") != "Pod" for pod in payload["items"]):
            continue
        compact = []
        for pod in payload["items"]:
            metadata = pod.get("metadata", {})
            status = pod.get("status", {})
            if not isinstance(metadata, dict) or not isinstance(status, dict):
                break
            compact.append({
                "metadata": {field: metadata[field] for field in ("namespace", "name", "uid") if field in metadata},
                "status": {field: status[field] for field in
                           ("containerStatuses", "initContainerStatuses", "ephemeralContainerStatuses") if field in status},
            })
        else:
            result = {field: payload[field] for field in ("kind", "apiVersion", "metadata") if field in payload}
            result["items"] = compact
            block["text"] = json.dumps(result, separators=(",", ":"))
