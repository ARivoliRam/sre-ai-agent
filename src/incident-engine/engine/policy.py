"""Versioned incident policy: severity timings, recurrence/stability windows and per-workload overrides."""
from __future__ import annotations

import copy
import hashlib
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any, Mapping

import yaml


@dataclass(frozen=True)
class SevPolicy:
    name: str
    confirm_seconds: int
    ticket_after_seconds: int | None
    min_observations: int
    heartbeat_seconds: int | None


@dataclass(frozen=True)
class Recurrence:
    same_episode_seconds: int
    stability_seconds: int
    reopen_window_seconds: int
    promote_repeat_count: int
    repeat_window_seconds: int


@dataclass(frozen=True)
class Investigation:
    min_interval_seconds: int
    max_per_incident: int
    reuse_findings_seconds: int = 0


@dataclass(frozen=True)
class NodeGrouping:
    """Failures that share a node are linked under one suspected-node-disruption parent (see Engine.evaluate_groups)."""

    enabled: bool = False
    min_workloads: int = 3
    min_namespaces: int = 2
    window_seconds: int = 300
    evidence_min_workloads: int = 2
    evidence_families: frozenset = frozenset(
        {"alert:nodenotready", "alert:nodememorypressure", "alert:nodediskpressure", "alert:nodepidpressure"}
    )
    keep_min_workloads: int = 2
    release_after_seconds: int = 600
    ticket_override_severity: str | None = "critical"


_CONFIDENCE = {"low": 0, "medium": 1, "high": 2}


@dataclass(frozen=True)
class CodeChange:
    """When the engine asks the code analyser for a pull request that fixes the cause. Off unless an operator turns it on."""

    enabled: bool = False
    # "*" asks about every failure family: the analyser's runbooks, not this list, then decide what is fixed.
    failure_families: frozenset = frozenset({"oom"})
    min_confidence: str = "medium"
    verify_after_seconds: int = 3600

    def allows(self, failure_family: str, confidence: object) -> bool:
        rank = _CONFIDENCE.get(str(confidence or "").lower(), 0)
        family_ok = "*" in self.failure_families or failure_family.lower() in self.failure_families
        return self.enabled and family_ok and rank >= _CONFIDENCE[self.min_confidence]


@dataclass(frozen=True)
class ResolvedPolicy:
    version: str
    severity_map: Mapping[str, str]
    sev: Mapping[str, SevPolicy]
    recurrence: Recurrence
    investigation: Investigation
    evaluation_interval_seconds: int
    source_stale_seconds: Mapping[str, int]
    node_grouping: NodeGrouping = NodeGrouping()
    code_change: CodeChange = CodeChange()

    def for_severity(self, source_severity: str) -> SevPolicy:
        return self.sev[self.severity_map.get(source_severity, self.severity_map["warning"])]

    def stale_seconds(self, source: str) -> int:
        return self.source_stale_seconds.get(source, self.source_stale_seconds.get("default", 0))


def _merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def _int(cfg: Mapping[str, Any], key: str, where: str, optional: bool = False) -> int | None:
    value = cfg.get(key)
    if value is None:
        if optional:
            return None
        raise ValueError(f"policy: {where}.{key} is required")
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"policy: {where}.{key} must be a non-negative integer")
    return value


def _node_grouping(cfg: Mapping[str, Any]) -> NodeGrouping:
    node = (cfg.get("grouping") or {}).get("node")
    if node is None:
        return NodeGrouping()
    base = NodeGrouping()
    enabled = node.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError("policy: grouping.node.enabled must be true or false")
    numbers = {}
    for key in ("min_workloads", "min_namespaces", "window_seconds", "evidence_min_workloads", "keep_min_workloads", "release_after_seconds"):
        value = _int(node, key, "grouping.node", optional=True)
        numbers[key] = getattr(base, key) if value is None else value
    if numbers["min_workloads"] < 2 or numbers["min_namespaces"] < 1:
        raise ValueError("policy: grouping.node.min_workloads must be at least 2 and min_namespaces at least 1")
    families = node.get("evidence_families", base.evidence_families)
    if isinstance(families, str) or not all(isinstance(f, str) for f in families):
        raise ValueError("policy: grouping.node.evidence_families must be a list of failure families")
    override = node.get("ticket_override_severity", base.ticket_override_severity)
    if override not in (None, "info", "warning", "critical"):
        raise ValueError("policy: grouping.node.ticket_override_severity must be info, warning, critical or null")
    return NodeGrouping(
        enabled=enabled,
        evidence_families=frozenset(f.lower() for f in families),
        ticket_override_severity=override,
        **numbers,
    )


def _code_change(cfg: Mapping[str, Any]) -> CodeChange:
    raw = cfg.get("code_change")
    if raw is None:
        return CodeChange()
    base = CodeChange()
    enabled = raw.get("enabled", base.enabled)
    if not isinstance(enabled, bool):
        raise ValueError("policy: code_change.enabled must be true or false")
    families = raw.get("failure_families", sorted(base.failure_families))
    if isinstance(families, str) or not all(isinstance(f, str) and f for f in families):
        raise ValueError("policy: code_change.failure_families must be a list of failure families")
    confidence = raw.get("min_confidence", base.min_confidence)
    if confidence not in _CONFIDENCE:
        raise ValueError("policy: code_change.min_confidence must be low, medium or high")
    verify = _int(raw, "verify_after_seconds", "code_change", optional=True)
    return CodeChange(
        enabled=enabled,
        failure_families=frozenset(f.lower() for f in families),
        min_confidence=confidence,
        verify_after_seconds=base.verify_after_seconds if verify is None else verify,
    )


class Policy:
    def __init__(self, raw: dict[str, Any], version: str):
        self._raw = raw
        self.version = version
        self._cache: dict[tuple[str, str, str], ResolvedPolicy] = {}
        self.resolve("", "")  # fail at startup, not on the first signal

    @classmethod
    def load(cls, path: str) -> "Policy":
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        return cls(yaml.safe_load(text) or {}, hashlib.sha256(text.encode()).hexdigest()[:12])

    def resolve(self, namespace: str, workload: str, failure_family: str = "") -> ResolvedPolicy:
        cache_key = (namespace, workload, failure_family)
        if cache_key not in self._cache:
            merged = self._raw
            for override in self._raw.get("overrides") or []:
                match = override.get("match") or {}
                if (
                    fnmatchcase(namespace, match.get("namespace", "*"))
                    and fnmatchcase(workload, match.get("workload", "*"))
                    and fnmatchcase(failure_family, match.get("failure_family", "*"))
                ):
                    merged = _merge(merged, {k: v for k, v in override.items() if k != "match"})
            self._cache[cache_key] = self._build(merged)
        return self._cache[cache_key]

    def _build(self, cfg: dict[str, Any]) -> ResolvedPolicy:
        sev = {
            name: SevPolicy(
                name=name,
                confirm_seconds=_int(body, "confirm_seconds", f"sev.{name}"),
                ticket_after_seconds=_int(body, "ticket_after_seconds", f"sev.{name}", optional=True),
                min_observations=_int(body, "min_observations", f"sev.{name}"),
                heartbeat_seconds=_int(body, "heartbeat_seconds", f"sev.{name}", optional=True),
            )
            for name, body in (cfg.get("sev") or {}).items()
        }
        severity_map = dict(cfg.get("severity_map") or {})
        for source_severity in ("info", "warning", "critical"):
            if severity_map.get(source_severity) not in sev:
                raise ValueError(f"policy: severity_map.{source_severity} must name a defined sev")
        rec = cfg.get("recurrence") or {}
        recurrence = Recurrence(
            **{key: _int(rec, key, "recurrence") for key in (
                "same_episode_seconds", "stability_seconds", "reopen_window_seconds",
                "promote_repeat_count", "repeat_window_seconds",
            )}
        )
        interval = _int(cfg, "evaluation_interval_seconds", "policy")
        if not interval:
            raise ValueError("policy: evaluation_interval_seconds must be > 0")
        inv = cfg.get("investigation") or {}
        investigation = Investigation(
            min_interval_seconds=_int(inv, "min_interval_seconds", "investigation"),
            max_per_incident=_int(inv, "max_per_incident", "investigation"),
            reuse_findings_seconds=_int(inv, "reuse_findings_seconds", "investigation", optional=True) or 0,
        )
        return ResolvedPolicy(
            version=self.version,
            severity_map=severity_map,
            sev=sev,
            recurrence=recurrence,
            investigation=investigation,
            evaluation_interval_seconds=interval,
            source_stale_seconds=dict(cfg.get("source_stale_seconds") or {}),
            node_grouping=_node_grouping(cfg),
            code_change=_code_change(cfg),
        )
