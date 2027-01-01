"""Exception runbooks at work: the engine ignores known, harmless log lines and alerts before they become incidents.

The rules are the `exceptions` entries of the runbook table (engine/runbooks.py is the write-side gate). A log line is ignored when
a rule covers its namespace, workload and family and the line contains every text of the rule. Only the `log_error` family and
alerts can be ignored; a pod that crashes, is OOMKilled, cannot pull its image or cannot be scheduled is never screened. When some
lines of a signal are ignored and others are not, the signal goes on with the others only.

Ignoring is the unsafe direction, so every failure here ends in "investigate as usual": an unreadable table keeps the last rules
read (or none), and an entry that no longer passes the gate is skipped whole.
"""
from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from fnmatch import fnmatchcase
from typing import Callable

from .events import Event
from .redact import redact
from .runbooks import RunbookInvalid, normalize_runbook
from .sources import K8sEngineIncident

LOG = logging.getLogger("incident_engine")


@dataclass(frozen=True)
class ExceptionRule:
    entry: str
    name: str
    namespaces: tuple[str, ...]
    workloads: tuple[str, ...]
    families: frozenset[str]
    terms: tuple[str, ...]  # lower-case: a line matches when it contains every one of them

    @property
    def key(self) -> str:
        return f"{self.entry}/{self.name}"

    def covers(self, namespace: str, workload: str, family: str) -> bool:
        return (
            family in self.families
            and any(fnmatchcase(namespace, p) for p in self.namespaces)
            and any(fnmatchcase(workload, p) for p in self.workloads)
        )

    def matches(self, text: str) -> bool:
        lowered = text.lower()
        return all(term in lowered for term in self.terms)


@dataclass
class Screening:
    kept: list[str] = field(default_factory=list)
    ignored: list[tuple[ExceptionRule, str]] = field(default_factory=list)

    @property
    def all_ignored(self) -> bool:
        return bool(self.ignored) and not self.kept


def load_rules(rows: list[dict]) -> list[ExceptionRule]:
    """The enabled rules of the enabled exception runbooks; an entry that fails the write-side gate again is skipped whole."""
    rules: list[ExceptionRule] = []
    for row in rows:
        spec = row.get("spec") or {}
        if spec.get("exceptions") is None or spec.get("enabled") is False:
            continue
        try:
            doc = normalize_runbook(spec)
        except RunbookInvalid as exc:
            LOG.warning(json.dumps({"type": "exception_runbook_skipped", "name": str(spec.get("name"))[:80], "reason": str(exc)[:200]}))
            continue
        for rule in doc["exceptions"]:
            if rule["enabled"]:
                rules.append(
                    ExceptionRule(
                        entry=doc["name"],
                        name=rule["name"],
                        namespaces=tuple(rule["namespaces"]),
                        workloads=tuple(rule["workloads"]),
                        families=frozenset(rule["failure_families"]),
                        terms=tuple(t.lower() for t in rule["contains"]),
                    )
                )
    return rules


class ExceptionBook:
    """The rules, read from the runbook table and kept for a short time."""

    def __init__(self, store, *, ttl_seconds: float = 30.0, clock: Callable[[], float] = time.monotonic) -> None:
        self.store, self.ttl, self._clock = store, ttl_seconds, clock
        self._lock = threading.Lock()
        self._rules: list[ExceptionRule] = []
        self._loaded_at: float | None = None

    def refresh(self) -> None:
        """Read the table again on the next lookup (called after a runbook is saved or deleted)."""
        with self._lock:
            self._loaded_at = None

    def rules(self) -> list[ExceptionRule]:
        with self._lock:
            now = self._clock()
            if self._loaded_at is None or now - self._loaded_at >= self.ttl:
                try:
                    self._rules = load_rules(self.store.list_runbooks())
                except Exception:
                    LOG.exception("exception_rules_unavailable: keeping the rules read last")
                self._loaded_at = now
            return list(self._rules)

    def screen(self, namespace: str, workload: str, family: str, lines: list[str]) -> Screening:
        scoped = [r for r in self.rules() if r.covers(namespace, workload, family)]
        if not scoped or not lines:
            return Screening(kept=list(lines))
        result = Screening()
        for line in lines:
            rule = next((r for r in scoped if r.matches(line)), None)
            if rule is None:
                result.kept.append(line)
            else:
                result.ignored.append((rule, line))
        return result


def screen_k8sengine(book: ExceptionBook, incident: K8sEngineIncident, event: Event) -> tuple[Event | None, Screening]:
    """(the event to go on with or None when every matched log line is ignored, what was screened)."""
    if event.kind != "unhealthy" or event.failure_family != "log_error":
        return event, Screening()
    lines = [line for line in incident.signals.log_error_matches if line.strip()]
    result = book.screen(event.namespace, event.workload, "log_error", lines)
    if not result.ignored:
        return event, result
    if result.all_ignored:
        return None, result
    summary = f"Pod {event.namespace}/{event.pod} logs contain {event.severity} error patterns: {result.kept[:3]}"
    return event.model_copy(update={"error_template": result.kept[0], "summary": summary}), result


def screen_event(book: ExceptionBook, event: Event) -> Screening:
    """Alerts and normalized signals: the text screened is the error template, or the summary when there is none."""
    family = event.failure_family
    if event.kind != "unhealthy" or not (family == "log_error" or family.startswith("alert:")):
        return Screening()
    text = event.error_template or event.summary
    return book.screen(event.namespace, event.workload, family, [text] if text else [])


def record_hits(store, screening: Screening, namespace: str, workload: str, at: datetime) -> None:
    """Count one hit per rule that ignored something, and say so in the log; never lets a counting problem reach the signal."""
    done: set[str] = set()
    for rule, line in screening.ignored:
        if rule.key in done:
            continue
        done.add(rule.key)
        try:
            store.record_exception_hit(rule.entry, rule.name, namespace, workload, redact(line)[:300], at)
        except Exception:
            LOG.exception("exception_hit_not_recorded rule=%s", rule.key)
        LOG.info(json.dumps({"type": "signal_ignored", "rule": rule.key, "namespace": namespace, "workload": workload}))
