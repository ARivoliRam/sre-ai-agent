"""Delegation tools: the only way one agent reaches another."""

import re
import threading
import time
from contextlib import nullcontext
from typing import Any, Callable

from strands import tool

from .config import load_settings
from .hooks import BUDGET_EXHAUSTED
from .mcp_sources import SourceUnavailable
from .registry import WRITE_MODES, AgentSpec, Profile, delegation_doc
from .scope import RequestScope
from .telemetry import annotate_span, log, telemetry

Runner = Callable[[AgentSpec, str, str, str], str]

_DELIMITER = re.compile(r"<\s*/?\s*subagent_result", re.IGNORECASE)


def clip(text: str, limit: int) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else text[:limit].rstrip() + f"\n[... truncated at {limit} characters]"


def wrap_reply(agent: str, mode: str, text: str, limit: int) -> str:
    body = _DELIMITER.sub(lambda match: match.group(0).replace("<", "&lt;"), clip(text, limit))
    return f'<subagent_result agent="{agent}" mode="{mode}">\n{body}\n</subagent_result>'


def _short(exc: BaseException) -> str:
    return " ".join(str(exc).split())[:200] or exc.__class__.__name__


def make_delegation_tool(*, scope: RequestScope, profile: Profile, spec: AgentSpec, mode: str, run: Runner) -> Any:
    settings = load_settings()

    def delegate(task: str, context: str = "") -> str:
        brief = clip(task, settings.max_brief_chars)
        facts = clip(context, settings.max_brief_chars)
        key = (spec.name, mode, task.strip(), context.strip())
        reusable = spec.kind == "subagent" and mode not in WRITE_MODES
        with scope.lock:
            guard = scope.read_locks.setdefault(key, threading.Lock()) if reusable else nullcontext()
        with guard:
            if reusable and key in scope.read_replies:
                return scope.read_replies[key]
            reply = execute(brief, facts)
            if reusable and reply.startswith("<subagent_result") and not reply.split("\n", 1)[-1].lstrip().upper().startswith(
                ("OUT_OF_SCOPE", "ERROR:", "UNAVAILABLE:", BUDGET_EXHAUSTED)
            ):
                scope.read_replies[key] = reply
            return reply

    def execute(task: str, context: str) -> str:
        started = time.monotonic()
        entry = scope.begin_delegation(profile.parent, spec.name, mode, task)
        outcome = "ok"
        try:
            if scope.wrapping_up():
                outcome = "deadline"
                scope.phase()
                scope.note_tool(profile.parent, "rejected_budget")
                return (
                    f"{BUDGET_EXHAUSTED} the request time budget is exhausted. Do not ask any specialist again: write the final "
                    "answer from what you already have and list the missing evidence under gaps."
                )
            reply = run(spec, task, context, mode)
            scope.replies[spec.name] = reply
            if reply.lstrip().upper().startswith("OUT_OF_SCOPE"):
                outcome = "out_of_scope"
            elif reply.lstrip().startswith(BUDGET_EXHAUSTED):
                outcome = "deadline"
            return wrap_reply(spec.name, mode, reply, settings.max_reply_chars)
        except SourceUnavailable as exc:
            outcome = "unavailable"
            return f"UNAVAILABLE: {spec.display} cannot be reached ({_short(exc)}). Continue without it and list this under gaps."
        except Exception as exc:
            outcome = "error"
            log("delegation_failed", caller=profile.parent, callee=spec.name, error=_short(exc))
            return f"ERROR: {spec.display} failed ({_short(exc)}). Continue without it and list this under gaps."
        finally:
            duration_ms = int((time.monotonic() - started) * 1000)
            scope.finish_delegation(entry, outcome, duration_ms)
            annotate_span(**{"sre_agent.delegation.outcome": outcome})
            telemetry().delegation(caller=profile.parent, callee=spec.name, mode=mode, outcome=outcome, duration_ms=duration_ms)

    delegate.__name__ = spec.tool_name
    delegate.__doc__ = delegation_doc(spec, mode)
    return tool(delegate)
