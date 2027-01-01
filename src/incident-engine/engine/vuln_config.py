"""Operator limits of vulnerability management (scope and ticket budgets), read once from VULNERABILITY_CONFIG (JSON).

Terraform renders the document; nothing in the UI or the chat can change it. A bad document stops the engine at start.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any, Iterable, Mapping

SEVERITIES = ("unknown", "low", "medium", "high", "critical")
RANK = {name: i for i, name in enumerate(SEVERITIES)}
IMAGE_CLASSES = ("own", "third_party", "addon", "unknown")


@dataclass(frozen=True)
class Tickets:
    enabled: bool = True
    min_severity: str = "critical"
    max_new_per_day: int = 10
    max_open: int = 50
    # Narrows the scope for tickets; empty means every namespace in scope.
    namespaces: tuple[str, ...] = ()
    # (pattern, team): a namespace or the image repository of an application is matched against the patterns, and the most specific
    # (longest) pattern that matches names its owner. The order does not matter: Terraform and Helm sort maps by key anyway.
    owners: tuple[tuple[str, str], ...] = ()

    def owner_of(self, names: Iterable[str]) -> str:
        candidates = [n for n in names if n]
        hits = [(pattern, team) for pattern, team in self.owners if any(fnmatchcase(n, pattern) for n in candidates)]
        return min(hits, key=lambda hit: (-len(hit[0]), hit[0]))[1] if hits else ""


@dataclass(frozen=True)
class Remediation:
    # Fix pull requests are asked for by a person (the Vulnerabilities page); off until an operator turns them on.
    enabled: bool = False
    max_prs_per_day: int = 3
    max_open_prs: int = 3
    cooldown_days_after_abandon: int = 7
    # Narrows the scope for fix requests; empty means every namespace in scope.
    namespaces: tuple[str, ...] = ()


@dataclass(frozen=True)
class VulnConfig:
    enabled: bool = False
    # Records what would be opened and opens nothing.
    dry_run: bool = True
    # An empty include list ingests nothing: namespaces are opted in, never assumed.
    namespaces_include: tuple[str, ...] = ()
    namespaces_exclude: tuple[str, ...] = ()
    image_classes: tuple[str, ...] = ("own", "third_party", "addon")
    register_min_severity: str = "high"
    tickets: Tickets = Tickets()
    remediation: Remediation = Remediation()
    # A snapshot older than this stops recoveries: a silent collector must not close tickets.
    stale_after_seconds: int = 3600
    dispatch_interval_seconds: int = 300

    def in_scope(self, namespace: str) -> bool:
        if any(fnmatchcase(namespace, p) for p in self.namespaces_exclude):
            return False
        return any(fnmatchcase(namespace, p) for p in self.namespaces_include)

    def ticket_scope(self, namespace: str) -> bool:
        if not self.in_scope(namespace):
            return False
        return not self.tickets.namespaces or any(fnmatchcase(namespace, p) for p in self.tickets.namespaces)

    def remediation_scope(self, namespace: str) -> bool:
        if not self.in_scope(namespace):
            return False
        return not self.remediation.namespaces or any(fnmatchcase(namespace, p) for p in self.remediation.namespaces)


def _bool(raw: Mapping[str, Any], key: str, default: bool, where: str) -> bool:
    value = raw.get(key, default)
    if not isinstance(value, bool):
        raise ValueError(f"vulnerability config: {where}{key} must be true or false")
    return value


def _count(raw: Mapping[str, Any], key: str, default: int, where: str) -> int:
    value = raw.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"vulnerability config: {where}{key} must be a non-negative integer")
    return value


def _globs(raw: Mapping[str, Any], key: str, default: tuple[str, ...], where: str) -> tuple[str, ...]:
    value = raw.get(key, list(default))
    if isinstance(value, str) or not isinstance(value, (list, tuple)) or not all(isinstance(v, str) and v for v in value):
        raise ValueError(f"vulnerability config: {where}{key} must be a list of namespace patterns")
    return tuple(value)


def _owners(raw: Mapping[str, Any]) -> tuple[tuple[str, str], ...]:
    value = raw.get("owners") or {}
    if not isinstance(value, Mapping) or not all(isinstance(k, str) and k and isinstance(v, str) and v.strip() for k, v in value.items()):
        raise ValueError("vulnerability config: tickets.owners must map a namespace or image pattern to a team name")
    return tuple((k, " ".join(v.split())[:80]) for k, v in value.items())


def _severity(raw: Mapping[str, Any], key: str, default: str, where: str) -> str:
    value = raw.get(key, default)
    if value not in SEVERITIES:
        raise ValueError(f"vulnerability config: {where}{key} must be one of {', '.join(SEVERITIES)}")
    return value


def parse_config(source: str | Mapping[str, Any] | None) -> VulnConfig:
    """Build the config from a JSON document (or dict); empty means everything off."""
    if source is None or (isinstance(source, str) and not source.strip()):
        return VulnConfig()
    raw = json.loads(source) if isinstance(source, str) else dict(source)
    scope = raw.get("scope") or {}
    tickets = raw.get("tickets") or {}
    remediation = raw.get("remediation") or {}
    base_tickets = Tickets()
    base_fix = Remediation()
    classes = scope.get("image_classes", list(VulnConfig.image_classes))
    if isinstance(classes, str) or not all(c in IMAGE_CLASSES for c in classes):
        raise ValueError(f"vulnerability config: scope.image_classes must list some of {', '.join(IMAGE_CLASSES)}")
    config = VulnConfig(
        enabled=_bool(raw, "enabled", False, ""),
        dry_run=_bool(raw, "dry_run", True, ""),
        namespaces_include=_globs(scope, "namespaces_include", (), "scope."),
        namespaces_exclude=_globs(scope, "namespaces_exclude", (), "scope."),
        image_classes=tuple(classes),
        register_min_severity=_severity(scope, "register_min_severity", "high", "scope."),
        tickets=Tickets(
            enabled=_bool(tickets, "enabled", base_tickets.enabled, "tickets."),
            min_severity=_severity(tickets, "min_severity", base_tickets.min_severity, "tickets."),
            max_new_per_day=_count(tickets, "max_new_per_day", base_tickets.max_new_per_day, "tickets."),
            max_open=_count(tickets, "max_open", base_tickets.max_open, "tickets."),
            namespaces=_globs(tickets, "namespaces", (), "tickets."),
            owners=_owners(tickets),
        ),
        remediation=Remediation(
            enabled=_bool(remediation, "enabled", base_fix.enabled, "remediation."),
            max_prs_per_day=_count(remediation, "max_prs_per_day", base_fix.max_prs_per_day, "remediation."),
            max_open_prs=_count(remediation, "max_open_prs", base_fix.max_open_prs, "remediation."),
            cooldown_days_after_abandon=_count(remediation, "cooldown_days_after_abandon", base_fix.cooldown_days_after_abandon, "remediation."),
            namespaces=_globs(remediation, "namespaces", (), "remediation."),
        ),
        stale_after_seconds=_count(raw, "stale_after_seconds", 3600, ""),
        dispatch_interval_seconds=_count(raw, "dispatch_interval_seconds", 300, "") or 300,
    )
    if config.enabled and not config.namespaces_include:
        raise ValueError("vulnerability config: scope.namespaces_include must name at least one namespace when enabled")
    return config
