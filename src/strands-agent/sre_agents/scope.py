"""Per-request state shared by every agent working on the same request."""

from __future__ import annotations

import contextvars
import threading
import time
from contextlib import ExitStack
from typing import Any, Callable

from . import mcp_sources
from .config import load_settings
from .telemetry import log, span

INVESTIGATING, WRAPPING_UP, EXHAUSTED = "investigating", "wrapping_up", "budget_exhausted"
_PHASE_RANK = {INVESTIGATING: 0, WRAPPING_UP: 1, EXHAUSTED: 2}


def new_usage_ctx() -> dict[str, Any]:
    return {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0, "model_ids": set(), "tools_used": set()}


ABANDONED = object()
# How long a run may take to return on its own after its limit fired, before it is given up on.
ABANDON_GRACE_SECONDS = 1.0


class Branch:
    """A time limit for one agent run (one `run` per branch).

    The event is handed to the agent as its cancel signal. A run blocked in a model call cannot be interrupted (the SDK
    waits for the blocked thread before it returns), so `run` stops waiting for it instead and the thread ends on its own.
    """

    def __init__(self, limit_in: float) -> None:
        self.event = threading.Event()
        self.started_at = time.monotonic()
        self._wake = threading.Event()
        self._timer = threading.Timer(max(0.0, limit_in), self._fire)
        self._timer.daemon = True
        self._timer.start()

    def _fire(self) -> None:
        self.event.set()
        self._wake.set()

    @property
    def fired(self) -> bool:
        return self.event.is_set()

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.started_at

    def run(self, work: Callable[[], Any]) -> Any:
        """Run `work` on a daemon thread; its value, or ABANDONED when it is still running a moment after the limit fired."""
        box: dict[str, Any] = {}
        context = contextvars.copy_context()

        def target() -> None:
            try:
                box["value"] = context.run(work)
            except BaseException as exc:  # handed to the waiting thread
                box["error"] = exc
            finally:
                done.set()
                self._wake.set()

        done = threading.Event()
        threading.Thread(target=target, name="agent-run", daemon=True).start()
        self._wake.wait()
        if not done.is_set() and self.event.is_set():
            done.wait(ABANDON_GRACE_SECONDS)
        if not done.is_set():
            self.event.set()
            return ABANDONED
        if "error" in box:
            raise box["error"]
        return box["value"]

    def stop(self) -> None:
        self._timer.cancel()

    def __enter__(self) -> "Branch":
        return self

    def __exit__(self, *_exc: Any) -> bool:
        self.stop()
        return False


class RequestScope:
    def __init__(
        self,
        *,
        endpoint: str,
        profile: str,
        deadline_seconds: float,
        write_intent: bool = False,
        incident_brief: str = "",
        client_factory: Callable[[str], Any] | None = None,
        ctx: dict[str, Any] | None = None,
    ) -> None:
        self.endpoint = endpoint
        self.profile = profile
        self.write_intent = write_intent
        self.incident_brief = incident_brief
        self.user_question = ""
        self.workflow = ""
        self.code_changes: Any = None  # a CodeChangeBackend, set by the host only when the user asked for a pull request
        self.code_intent = False  # the user's own words asked for a pull request or an update: the Code Analyser Agent may write
        self._started_at = time.monotonic()
        self.deadline_at = self._started_at + deadline_seconds
        # The tail of the budget is kept for the final answer: no new investigative work starts once it is reached.
        self.reserve_seconds = min(load_settings().final_answer_reserve_seconds, 0.25 * deadline_seconds)
        self.soft_deadline_at = self.deadline_at - self.reserve_seconds
        self._phase = INVESTIGATING
        self._cancelled = threading.Event()
        self.lock = threading.RLock()
        self.tool_calls = 0
        self.tool_outcomes: dict[str, dict[str, int]] = {}
        self.ctx = ctx if ctx is not None else new_usage_ctx()
        self.trace: list[dict[str, Any]] = []
        self.replies: dict[str, str] = {}
        self.charts: list[dict[str, Any]] = []
        self.read_replies: dict[tuple[str, ...], str] = {}
        self.read_locks: dict[tuple[str, ...], threading.Lock] = {}
        self._root = ""
        self._client_factory = client_factory or mcp_sources.build_client
        self._stack = ExitStack()
        self._tools: dict[str, list[Any]] = {}
        self._source_locks: dict[str, threading.Lock] = {}

    def __enter__(self) -> "RequestScope":
        return self

    def __exit__(self, *_exc: Any) -> bool:
        self.close()
        return False

    def close(self) -> None:
        with self.lock:
            self._stack.close()

    def expired(self) -> bool:
        return self._cancelled.is_set() or time.monotonic() >= self.deadline_at

    def remaining(self) -> float:
        return max(0.0, self.deadline_at - time.monotonic())

    def elapsed_ms(self) -> int:
        return int((time.monotonic() - self._started_at) * 1000)

    def out_of_time(self) -> bool:
        """The hard deadline passed (a user's stop does not count): not even the final answer may start."""
        return time.monotonic() >= self.deadline_at

    def wrapping_up(self) -> bool:
        """No new tool call, delegation or specialist model call may start: only the final answer is left to write."""
        return self._cancelled.is_set() or time.monotonic() >= self.soft_deadline_at

    def phase(self) -> str:
        """investigating, then wrapping_up, then budget_exhausted; it never goes back."""
        now = time.monotonic()
        seen = EXHAUSTED if self.out_of_time() else WRAPPING_UP if self.wrapping_up() else INVESTIGATING
        with self.lock:
            if _PHASE_RANK[seen] > _PHASE_RANK[self._phase]:
                self._phase = seen
                log("budget_phase", endpoint=self.endpoint, phase=seen, elapsed_ms=int((now - self._started_at) * 1000))
            return self._phase

    def branch(self, *, max_seconds: float | None = None, hard: bool = False) -> Branch:
        """A cancel signal for one agent run: it fires at the soft deadline (the hard one for `hard`) or after `max_seconds`."""
        limit_at = self.deadline_at if hard else self.soft_deadline_at
        if max_seconds is not None:
            limit_at = min(limit_at, time.monotonic() + max_seconds)
        return Branch(limit_at - time.monotonic())

    def note_tool(self, agent: str, outcome: str) -> None:
        """Count one tool call of `agent` as ok, error, rejected_budget or rejected_cap."""
        with self.lock:
            counts = self.tool_outcomes.setdefault(agent, {})
            counts[outcome] = counts.get(outcome, 0) + 1

    def cancel(self) -> None:
        """The person stopped the request: no further tool call or delegation starts, so the agents wrap up with what they have."""
        self._cancelled.set()

    def cancelled(self) -> bool:
        return self._cancelled.is_set()

    def mark_root(self, agent: str) -> None:
        self._root = agent

    @property
    def root(self) -> str:
        return self._root

    @property
    def agents_used(self) -> list[str]:
        with self.lock:
            used = [self._root] if self._root else []
            for entry in self.trace:
                if entry["to"] not in used:
                    used.append(entry["to"])
            return used

    def called(self, agent: str) -> bool:
        with self.lock:
            return any(entry["to"] == agent for entry in self.trace)

    def charge_tool_call(self) -> int:
        """Count one specialist tool call against the whole request, whichever agent makes it; returns the running total."""
        with self.lock:
            self.tool_calls += 1
            return self.tool_calls

    def begin_delegation(self, caller: str, callee: str, mode: str, task: str) -> dict[str, Any]:
        entry = {
            "from": caller, "to": callee, "mode": mode, "task": task[:160], "outcome": "running", "duration_ms": 0,
            "started_ms": int((time.monotonic() - self._started_at) * 1000),
        }
        with self.lock:
            self.trace.append(entry)
        return entry

    def finish_delegation(self, entry: dict[str, Any], outcome: str, duration_ms: int) -> None:
        with self.lock:
            entry["outcome"] = outcome
            entry["duration_ms"] = duration_ms

    def note_tool_used(self, name: str) -> None:
        with self.lock:
            self.ctx["tools_used"].add(name)

    def add_chart(self, payload: dict[str, Any], limit: int) -> str | None:
        """Store a chart payload for the response and return its id, or None once `limit` charts exist."""
        with self.lock:
            if len(self.charts) >= limit:
                return None
            chart_id = f"c{len(self.charts) + 1}"
            self.charts.append({**payload, "id": chart_id})
            return chart_id

    def connect(self, source: str) -> list[Any]:
        """Open the MCP client for `source` once per request and return its raw tool list."""
        with self.lock:
            source_lock = self._source_locks.setdefault(source, threading.Lock())
        with source_lock:
            cached = self._tools.get(source)
            if cached is not None:
                return cached
            with span("sre_agent.mcp.connect", {"mcp.source": source}) as active:
                client = self._client_factory(source)
                with self.lock:
                    self._stack.enter_context(client)
                tools = mcp_sources.list_all_tools(client)
                active.set_attribute("mcp.tool_count", len(tools))
            self._tools[source] = tools
            return tools
