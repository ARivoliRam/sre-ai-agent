"""Test doubles: a scripted model that answers per agent, fake MCP clients and fake tools."""

import asyncio
import json
import re
import threading
import time
from typing import Any

from strands import tool
from strands.models import Model


def agent_name_from_prompt(system_prompt: str) -> str:
    match = re.search(r"- Agent: (.+)", system_prompt or "")
    return match.group(1).strip() if match else "unknown"


def _first_user_text(messages: list[dict[str, Any]]) -> str:
    for message in messages:
        if message.get("role") == "user":
            return "".join(block.get("text", "") for block in message.get("content", []))
    return ""


class CutOff(str):
    """A scripted reply the model stops writing at its output limit (stop reason max_tokens)."""


class Stalled:
    """A scripted turn that produces nothing for `seconds` (a hung connection), then plays `then`.

    A cancel signal ends the wait, unless `blocked` (a thread stuck in a socket read, which the SDK cannot interrupt).
    """

    def __init__(self, seconds: float, then: Any = "(late reply)", *, blocked: bool = False) -> None:
        self.seconds = seconds
        self.then = then
        self.blocked = blocked


class DispatchModel(Model):
    """Replays the scripted turns of whichever agent owns the system prompt it was handed."""

    def __init__(self, scripts: dict[str, list], log: list[dict[str, Any]], lock: threading.Lock) -> None:
        self.scripts = scripts
        self.log = log
        self.lock = lock
        self.calls = 0
        self.agent: str | None = None

    def update_config(self, **kwargs: Any) -> None:
        pass

    def get_config(self) -> Any:
        return {"model_id": "dispatch"}

    def structured_output(self, output_model, prompt, system_prompt=None, **kwargs):
        raise NotImplementedError

    async def stream(self, messages, tool_specs=None, system_prompt=None, *, system_prompt_content=None, **kwargs):
        if self.agent is None:
            text = system_prompt or "".join(block.get("text", "") for block in (system_prompt_content or []))
            self.agent = agent_name_from_prompt(text)
            with self.lock:
                self.log.append(
                    {
                        "agent": self.agent,
                        "tools": sorted(spec["name"] for spec in (tool_specs or [])),
                        "first_user": _first_user_text(messages),
                        "system_prompt": text,
                    }
                )
        turns = self.scripts.get(self.agent, [f"(no script for {self.agent})"])
        turn = turns[min(self.calls, len(turns) - 1)]
        self.calls += 1
        if isinstance(turn, Stalled):
            cancel_signal = kwargs.get("cancel_signal")
            until = time.monotonic() + turn.seconds
            if turn.blocked:
                time.sleep(turn.seconds)
            while time.monotonic() < until:
                if cancel_signal is not None and cancel_signal.is_set():
                    return  # the real model also just stops yielding when its caller is cancelled
                await asyncio.sleep(0.01)
            turn = turn.then
        yield {"messageStart": {"role": "assistant"}}
        if isinstance(turn, str):
            yield {"contentBlockStart": {"start": {}}}
            yield {"contentBlockDelta": {"delta": {"text": turn}}}
            yield {"contentBlockStop": {}}
            stop = "max_tokens" if isinstance(turn, CutOff) else "end_turn"
        else:
            for index, (name, args) in enumerate(turn):
                yield {"contentBlockStart": {"start": {"toolUse": {"toolUseId": f"{self.agent}-{self.calls}-{index}", "name": name}}}}
                yield {"contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps(args)}}}}
                yield {"contentBlockStop": {}}
            stop = "tool_use"
        yield {"messageStop": {"stopReason": stop}}
        yield {"metadata": {"usage": {"inputTokens": 100, "outputTokens": 10, "totalTokens": 110}, "metrics": {"latencyMs": 1}}}


def make_tool(name: str, calls: list, reply: str = "ok") -> Any:
    def fn(query: str = "", kind: str = "", operation: str = "", namespace: str = "", resource: str = "", apiVersion: str = "", fieldSelector: str = "",
           cluster_name: str = "", field_selector: str = "", label_selector: str = "", api_version: str = "", name: str = "") -> str:
        calls.append((name_, {"query": query, "kind": kind, "operation": operation, "namespace": namespace, "resource": resource,
                              "apiVersion": apiVersion, "fieldSelector": fieldSelector, "cluster_name": cluster_name,
                              "field_selector": field_selector, "label_selector": label_selector, "api_version": api_version,
                              "name": name}))
        return reply

    name_ = name
    fn.__name__ = name
    fn.__doc__ = (
        f"{name} fake tool.\n\nArgs:\n    query: q\n    kind: k\n    operation: o\n    namespace: n\n    resource: r\n"
        "    cluster_name: c\n    field_selector: f\n    label_selector: l\n    api_version: a\n    name: n\n"
    )
    return tool(fn)


class FakeMcpClient:
    def __init__(self, tools: list[Any]) -> None:
        self.tools = tools
        self.entered = 0
        self.exited = 0

    def __enter__(self) -> "FakeMcpClient":
        self.entered += 1
        return self

    def __exit__(self, *exc: Any) -> bool:
        self.exited += 1
        return False

    def list_tools_sync(self, pagination_token: str | None = None) -> list[Any]:
        return list(self.tools)


class RecordingTelemetry:
    def __init__(self) -> None:
        self.results: list[dict[str, Any]] = []
        self.tool_calls: list[tuple[str, str]] = []
        self.delegations: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def agent_result(self, result, *, agent, model_id, endpoint, scope):
        usage = dict(result.metrics.accumulated_usage)
        with self._lock:
            self.results.append({"agent": agent, "model_id": model_id, "endpoint": endpoint, "usage": usage})

    def tool_call(self, *, agent, tool_name, endpoint):
        with self._lock:
            self.tool_calls.append((agent, tool_name))

    def delegation(self, *, caller, callee, mode, outcome, duration_ms):
        with self._lock:
            self.delegations.append({"caller": caller, "callee": callee, "mode": mode, "outcome": outcome})


class FakeEngine:
    """Stands in for the incident engine's read API behind IncidentDirectory."""

    def __init__(self) -> None:
        self.incidents: list[dict[str, Any]] = []
        self.pull_requests: list[dict[str, Any]] = []
        self.code_requests: list[tuple[str, dict[str, Any]]] = []
        self.code_change_error: tuple[int, str] | None = None
        self.vulnerabilities: list[dict[str, Any]] | None = None  # None: vulnerability management is off in this engine
        self.vulnerability_queries: list[dict[str, Any]] = []
        self.fixes_enabled = False
        self.images: list[dict[str, Any]] = []
        self.apps: list[dict[str, Any]] = []
        self.fix_requests: list[dict[str, Any]] = []
        self.fix_posts: list[dict[str, Any]] = []
        self.fix_error: tuple[int, str] | None = None
        self.down = False

    def add(self, **overrides: Any) -> dict[str, Any]:
        number = len(self.incidents) + 1
        incident = {
            "id": f"INC-20261022-{number:08X}",
            "fingerprint": f"fp{number}",
            "episode": 1,
            "state": "ACTIVE",
            "source_severity": "critical",
            "sev": "SEV2",
            "environment": "staging",
            "cluster": "eks-test",
            "namespace": "oom-test",
            "workload": "api",
            "failure_family": "oom",
            "summary": "Pod oom-test/api-x is failing (Running) reasons=['OOMKilled']",
            "first_seen": "2026-10-22T09:00:00+00:00",
            "last_seen": "2026-10-22T09:30:00+00:00",
            "resolved_at": None,
            "closed_at": None,
            "observation_count": 5,
            "flap_count": 0,
            "reopen_count": 0,
            "ado_id": None,
            "ado_url": None,
            "findings": {},
        }
        incident.update(overrides)
        self.incidents.append(incident)
        return incident

    def post(self, url: str, body: dict[str, Any], timeout: float) -> Any:
        import io
        import urllib.error
        from urllib.parse import unquote, urlparse

        if self.down:
            raise OSError("connection refused")
        if urlparse(url).path.startswith("/v1/vulnerabilities/"):
            if self.fix_error:
                status, detail = self.fix_error
                raise urllib.error.HTTPError(url, status, "error", {}, io.BytesIO(json.dumps({"detail": detail}).encode()))
            self.fix_posts.append(body)
            return {"status": "requested", "requests": [{"image": body.get("image") or "img-a", "status": "requested", "fix_id": "FIX-1"}]}
        incident_id = unquote(urlparse(url).path.split("/")[3])
        if self.code_change_error:
            status, detail = self.code_change_error
            raise urllib.error.HTTPError(url, status, "error", {}, io.BytesIO(json.dumps({"detail": detail}).encode()))
        self.code_requests.append((incident_id, body))
        return {"status": "requested", "incident_id": incident_id}

    def fetch(self, url: str, timeout: float) -> Any:
        import io
        import urllib.error
        from urllib.parse import parse_qs, unquote, urlparse

        if self.down:
            raise OSError("connection refused")
        parsed = urlparse(url)
        if parsed.path.startswith("/v1/vulnerabilities"):
            if self.vulnerabilities is None:
                return {"enabled": False}
            if parsed.path == "/v1/vulnerabilities/summary":
                return {"enabled": True, "cluster": "eks-test", "cves_by_severity": {"critical": len(self.vulnerabilities)}, "fixes": {"enabled": self.fixes_enabled}}
            if parsed.path == "/v1/vulnerabilities/images":
                return self.images
            if parsed.path == "/v1/vulnerabilities/apps":
                self.vulnerability_queries.append(parse_qs(parsed.query))
                return {"count": len(self.apps), "total": len(self.apps), "next_cursor": None, "applications": self.apps}
            if parsed.path == "/v1/vulnerabilities/apps/detail":
                self.vulnerability_queries.append(parse_qs(parsed.query))
                key = parse_qs(parsed.query).get("key", [""])[0]
                for row in self.apps:
                    if row["key"] == key:
                        return row
                raise urllib.error.HTTPError(url, 404, "not found", {}, io.BytesIO(b"{}"))
            if parsed.path == "/v1/vulnerabilities/fix-requests":
                self.vulnerability_queries.append(parse_qs(parsed.query))
                return {"count": len(self.fix_requests), "budget": {"remaining": 3}, "fix_requests": self.fix_requests}
            if parsed.path == "/v1/vulnerabilities":
                self.vulnerability_queries.append(parse_qs(parsed.query))
                return {"count": len(self.vulnerabilities), "total": len(self.vulnerabilities), "next_cursor": None, "vulnerabilities": self.vulnerabilities}
            cve_id = unquote(parsed.path.rsplit("/", 1)[1])
            for row in self.vulnerabilities:
                if row["cve_id"] == cve_id:
                    return row
            raise urllib.error.HTTPError(url, 404, "not found", {}, io.BytesIO(b"{}"))
        if parsed.path == "/v1/report":
            by_state: dict[str, int] = {}
            for incident in self.incidents:
                by_state[incident["state"]] = by_state.get(incident["state"], 0) + 1
            return {"mode": "active", "incidents_by_state": by_state}
        if parsed.path == "/v1/code-changes":
            return self.pull_requests[: int(parse_qs(parsed.query).get("limit", ["20"])[0])]
        if parsed.path == "/v1/incidents":
            query = parse_qs(parsed.query)
            states = set(query.get("state", []))
            rows = [i for i in self.incidents if not states or i["state"] in states]
            return rows[: int(query.get("limit", ["100"])[0])]
        incident_id = unquote(parsed.path.rsplit("/", 1)[1])
        for incident in self.incidents:
            if incident["id"] == incident_id:
                return {**incident, "events": []}
        raise urllib.error.HTTPError(url, 404, "not found", {}, io.BytesIO(b"{}"))
