"""A reply the model cut off at its output limit is asked for again as a short final answer, then salvaged from what was written."""

from __future__ import annotations

import re
import threading
from typing import Any

from strands.types.exceptions import MaxTokensReachedException

from .telemetry import log

# What Strands writes in place of a tool call the model did not finish.
_DROPPED_TOOL_NOTE = re.compile(r"^The selected tool .* tool use was incomplete due to maximum token limits being reached\.?$", re.DOTALL)

# The partial reply is already in the agent's messages, so the follow-up continues the same conversation.
CHAT_FOLLOW_UP = (
    "Your previous reply was cut off by the output length limit. Do not call any more tools. Reply again with only the final "
    "answer, at most 12 short lines in plain markdown: the root cause or finding, at most four evidence bullets with the real "
    "names and values, and at most three actions. Say plainly what you could not determine instead of explaining at length."
)
FINDINGS_FOLLOW_UP = (
    "Your previous reply was cut off by the output length limit. Do not call any more tools. Reply again with only the findings "
    "JSON object from your instructions, kept short: every string under 200 characters, at most three root causes, three "
    "recommendations and four evidence entries."
)
FACTS_FOLLOW_UP = (
    "Your previous reply was cut off by the output length limit. Do not call any more tools. Reply again with only the facts you "
    "already collected, at most 12 short lines in your reply format, and list under GAPS what you could not determine."
)


def partial_text(agent: Any) -> str:
    """The text of the newest assistant message, without Strands' notes about tool calls it dropped from a cut-off reply."""
    for message in reversed(getattr(agent, "messages", None) or []):
        if message.get("role") != "assistant":
            continue
        blocks = [block.get("text", "") for block in message.get("content", []) if isinstance(block, dict)]
        return "\n".join(text.strip() for text in blocks if text.strip() and not _DROPPED_TOOL_NOTE.match(text.strip())).strip()
    return ""


def run_with_output_limit(
    agent: Any, message: str, *, name: str, follow_up: str, cancel_signal: threading.Event | None = None
) -> tuple[Any, str]:
    """Run the agent; on an output-limit stop ask once for a short final answer, then fall back to the partial text.

    Returns (result, text). `result` is None when the text is a salvage of a cut-off reply. Anything else raises as before,
    and so does an output-limit stop that left no text at all. `cancel_signal` stops the run when set (result.stop_reason is
    then "cancelled"); a cut-off reply is not asked for again after it.
    """
    def call(prompt: str) -> Any:
        return agent(prompt) if cancel_signal is None else agent(prompt, cancel_signal=cancel_signal)

    try:
        result = call(message)
        return result, str(result).strip()
    except MaxTokensReachedException:
        log("agent_output_limit", agent=name, outcome="retry")
    try:
        if cancel_signal is not None and cancel_signal.is_set():
            raise MaxTokensReachedException("the time limit was reached before the short answer could be requested")
        result = call(follow_up)
        return result, str(result).strip()
    except MaxTokensReachedException:
        text = partial_text(agent)
        log("agent_output_limit", agent=name, outcome="salvaged" if text else "failed")
        if not text:
            raise
        return None, f"{text}\n\n(This reply was cut off by the output length limit.)"
