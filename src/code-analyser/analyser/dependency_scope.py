"""What the dependency bot may work on, from the dependency update runbook in the incident engine.

The runbook lists scopes: a repository, optionally a branch, the paths of it to include or exclude and the ecosystems (terraform, docker,
python, dotnet, ...) to update. The engine resolves each ecosystem to Renovate managers; this module only reads the answer (cached briefly)
and builds the per-repository configuration Renovate is started with.

Three states, never confused: `ok` (at least one enabled scope: it is the whole permission), `none` (the engine answered and no dependency
update runbook is enabled: the caller falls back to the static `renovate.repositories` setting) and `unavailable` (the engine could not be
read: nothing is started or updated, the answer is never guessed from older data).
"""
from __future__ import annotations

import json
import logging
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Callable

LOG = logging.getLogger("code_analyser")


@dataclass(frozen=True)
class Upgrade:
    """Whether the analyser may open draft pull requests that move the repository to a new major version, and the budget of one such change."""

    enabled: bool = False
    max_files: int = 40
    max_changed_lines: int = 400


@dataclass(frozen=True)
class Scope:
    name: str
    repository: str
    branch: str = ""
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    ecosystems: tuple[str, ...] = ()
    managers: tuple[str, ...] = ()
    upgrade: Upgrade = Upgrade()

    def renovate_config(self, project: str) -> dict:
        """The entry of Renovate's `repositories`: the repository plus the config that narrows it to this scope."""
        out: dict = {"repository": f"{project}/{self.repository}" if project else self.repository, "enabledManagers": list(self.managers)}
        if self.include:
            out["includePaths"] = list(self.include)
        if self.exclude:
            out["ignorePaths"] = list(self.exclude)
        if self.branch:
            out["baseBranchPatterns"] = [self.branch]
        return out


@dataclass(frozen=True)
class ScopeView:
    status: str  # ok | none | unavailable
    scopes: tuple[Scope, ...] = field(default_factory=tuple)
    detail: str = ""

    def of(self, repository: str) -> Scope | None:
        return next((s for s in self.scopes if s.repository.lower() == repository.lower()), None)

    def repositories(self) -> list[str]:
        return list(dict.fromkeys(s.repository for s in self.scopes))

    def as_dict(self) -> dict:
        return {
            "source": {"ok": "runbook", "none": "settings", "unavailable": "unavailable"}[self.status],
            **({"detail": self.detail} if self.detail else {}),
            "scopes": [
                {"name": s.name, "repository": s.repository, "branch": s.branch, "include": list(s.include), "exclude": list(s.exclude), "ecosystems": list(s.ecosystems), "major_upgrade": s.upgrade.enabled}
                for s in self.scopes
            ],
        }


def _scope(row: dict) -> Scope | None:
    if not isinstance(row, dict) or not isinstance(row.get("repository"), str) or not row["repository"]:
        return None
    paths = row.get("paths") if isinstance(row.get("paths"), dict) else {}
    texts = lambda value: tuple(str(v) for v in value if isinstance(v, str) and v) if isinstance(value, list) else ()  # noqa: E731
    block = row.get("upgrade") if isinstance(row.get("upgrade"), dict) else {}
    count = lambda key, default: block[key] if isinstance(block.get(key), int) and not isinstance(block.get(key), bool) and block[key] > 0 else default  # noqa: E731
    upgrade = Upgrade(block.get("enabled") is True, count("max_files", 40), count("max_changed_lines", 400))
    return Scope(
        name=str(row.get("name", ""))[:80], repository=row["repository"], branch=str(row.get("branch") or ""),
        include=texts(paths.get("include")), exclude=texts(paths.get("exclude")), ecosystems=texts(row.get("ecosystems")), managers=texts(row.get("managers")),
        upgrade=upgrade,
    )


class DependencyScopes:
    def __init__(self, base_url: str, *, ttl_seconds: float = 30.0, timeout: float = 5.0, opener: Callable | None = None, clock: Callable[[], float] = time.monotonic) -> None:
        self.url = base_url.rstrip("/") + "/v1/dependency-scope"
        self.ttl, self.timeout, self._open, self._clock = ttl_seconds, timeout, opener or urllib.request.urlopen, clock
        self._lock = threading.Lock()
        self._view: ScopeView | None = None
        self._at: float | None = None

    def view(self) -> ScopeView:
        with self._lock:
            now = self._clock()
            if self._view is not None and self._at is not None and now - self._at < self.ttl:
                return self._view
            self._view, self._at = self._fetch(), now
            return self._view

    def _fetch(self) -> ScopeView:
        try:
            with self._open(urllib.request.Request(self.url, method="GET"), timeout=self.timeout) as response:
                rows = json.load(response)["scopes"]
        except Exception as exc:
            LOG.warning("dependency_scope_unavailable error=%s", type(exc).__name__)
            return ScopeView("unavailable", detail=f"the dependency update scope cannot be read from the incident engine ({type(exc).__name__}); nothing is started or updated")
        scopes = tuple(s for s in (_scope(r) for r in rows if isinstance(r, dict)) if s and s.managers)
        return ScopeView("ok", scopes) if scopes else ScopeView("none")
