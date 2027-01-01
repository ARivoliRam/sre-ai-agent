"""Tool isolation: per-mode allowlist binding and call-time guards."""

from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any, Callable, Iterator

from . import mcp_sources
from .registry import WRITE_MODES, AgentSpec, ToolPolicy
from .telemetry import log


@dataclass
class Selection:
    bound: list[Any] = field(default_factory=list)
    withheld: list[str] = field(default_factory=list)
    unlisted: list[str] = field(default_factory=list)
    denied: list[str] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)

    @property
    def bound_names(self) -> list[str]:
        return sorted(tool_name_of(tool) for tool in self.bound)


def tool_name_of(tool: Any) -> str:
    return str(getattr(tool, "tool_name", None) or getattr(tool, "name", None) or tool)


def _matches(name: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatchcase(name, pattern) for pattern in patterns)


def _is_glob(pattern: str) -> bool:
    return any(char in pattern for char in "*?[")


def select_tools(
    spec: AgentSpec,
    mode: str,
    server_tools: list[Any],
    *,
    is_configured: Callable[[str], bool] = mcp_sources.source_configured,
) -> Selection:
    """Bind only tools the policy lists for this mode; everything else is reported, never bound."""
    policy = spec.policy
    if policy is None:
        return Selection()
    drop_patterns = tuple(
        pattern for source, patterns in policy.drop_when_configured if is_configured(source) for pattern in patterns
    )
    selection = Selection()
    for tool in server_tools:
        name = tool_name_of(tool)
        if _matches(name, policy.denied):
            selection.denied.append(name)
        elif drop_patterns and _matches(name, drop_patterns):
            selection.dropped.append(name)
        else:
            is_write = _matches(name, policy.write)
            if not (is_write or _matches(name, policy.read)):
                selection.unlisted.append(name)
            elif is_write and mode not in WRITE_MODES:
                selection.withheld.append(name)
            else:
                selection.bound.append(tool)
    selection.bound.sort(key=tool_name_of)  # stable tool order keeps the Bedrock prompt-cache prefix identical
    server_names = {tool_name_of(tool) for tool in server_tools}
    dropped_exact = {name for name in selection.dropped}
    selection.missing = [
        pattern
        for pattern in (*policy.read, *policy.write)
        if not _is_glob(pattern) and pattern not in server_names and pattern not in dropped_exact
    ]
    return selection


_reported: set[tuple[str, str, str]] = set()
_reported_lock = threading.Lock()


def report_drift(spec: AgentSpec, selection: Selection) -> None:
    """Log server/allowlist mismatches once per process so image upgrades cannot silently change access."""
    with _reported_lock:
        fresh = [
            (kind, name)
            for kind, names in (("tool_not_allowlisted", selection.unlisted), ("allowlisted_tool_missing", selection.missing))
            for name in names
            if (spec.name, kind, name) not in _reported
        ]
        _reported.update((spec.name, kind, name) for kind, name in fresh)
    for kind, name in fresh:
        log(kind, agent=spec.name, source=spec.source, tool=name)


def _tool_input(event: Any) -> dict[str, Any]:
    raw = (getattr(event, "tool_use", None) or {}).get("input")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return {}
    return raw if isinstance(raw, dict) else {}


def _iter_strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _iter_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_strings(item)


def make_arg_guard(policy: ToolPolicy) -> Callable[[Any], None] | None:
    """Restrict multiplexed tools (one tool, many operations) to their read-only operations."""
    if not policy.arg_rules:
        return None

    def guard(event: Any) -> None:
        name = (getattr(event, "tool_use", None) or {}).get("name", "")
        args = _tool_input(event)
        for rule in policy.arg_rules:
            if fnmatchcase(name, rule.tool):
                value = str(args.get(rule.arg, "")).strip().lower()
                if value not in rule.allowed:
                    event.cancel_tool = (
                        f"{name} {rule.arg}={value!r} is not permitted for this agent; "
                        f"allowed read-only values: {sorted(rule.allowed)}."
                    )
                    return

    return guard


def make_scope_guard(policy: ToolPolicy) -> Callable[[Any], None] | None:
    """Reject bulk tools called without a scope: an unscoped result is huge and is resent as input on every later turn."""
    if not policy.scope_rules:
        return None

    def guard(event: Any) -> None:
        name = (getattr(event, "tool_use", None) or {}).get("name", "")
        args = _tool_input(event)
        for rule in policy.scope_rules:
            if fnmatchcase(name, rule.tool) and not any(
                str(args.get(arg) or "").strip() and needle in str(args.get(arg)) for arg, needle in rule.accepts
            ):
                event.cancel_tool = f"{name} must be scoped: {rule.hint}"
                return

    return guard


_SECRET_KINDS = {"secret", "secrets"}
_SECRET_IN_MANIFEST = re.compile(r"(?im)^\s*kind\s*:\s*['\"]?secret['\"]?\s*$")


def secret_kind_guard(event: Any) -> None:
    args = _tool_input(event)
    kind = str(args.get("kind", "")).strip().lower()
    if kind in _SECRET_KINDS or any(_SECRET_IN_MANIFEST.search(text) for text in _iter_strings(args)):
        event.cancel_tool = "Reading or writing Kubernetes Secrets is not permitted for this agent."


_NAMESPACE_IN_MANIFEST = re.compile(r"(?m)^\s*namespace\s*:\s*['\"]?([A-Za-z0-9.-]+)")


def make_cluster_guard(cluster: str, clusterless: frozenset[str]) -> Callable[[Any], None]:
    """The hosted EKS server reaches every cluster its caller may access; pin each call to this one."""

    def guard(event: Any) -> None:
        name = (getattr(event, "tool_use", None) or {}).get("name", "")
        if name in clusterless:
            return
        requested = str(_tool_input(event).get("cluster_name", "")).strip()
        if requested != cluster:
            event.cancel_tool = f"cluster_name must be '{cluster}', the cluster this agent serves (got {requested!r})."

    return guard


def make_namespace_guard(namespace: str, write_patterns: tuple[str, ...]) -> Callable[[Any], None]:
    """Pin remediation writes to the single namespace the human approved."""

    def guard(event: Any) -> None:
        name = (getattr(event, "tool_use", None) or {}).get("name", "")
        if not _matches(name, write_patterns):
            return
        args = _tool_input(event)
        targets = {str(args["namespace"]).strip()} if args.get("namespace") else set()
        for text in _iter_strings(args):
            targets.update(_NAMESPACE_IN_MANIFEST.findall(text))
        if targets != {namespace}:
            event.cancel_tool = f"Writes are only permitted in namespace '{namespace}' and the namespace must be explicit."

    return guard
