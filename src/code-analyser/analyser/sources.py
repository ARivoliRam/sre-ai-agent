"""Where the analyser gets its runbooks from: the incident engine's table in the cluster, or a file for local runs.

The table is the source of truth, so every lookup asks it (answers are cached for a short time). A runbook that cannot be read or
that exceeds the hard limits is never used, and an unreachable table means no change at all: the analyser does not fall back to
older or built-in rules, because "no relevant runbook" has to mean "no change".

The table holds runbooks that change code and repository maps whose apps say which repository owns a workload; its dependency update
and exception entries are read elsewhere and skipped here.
"""
from __future__ import annotations

import json
import logging
import threading
import time
import urllib.error
import urllib.request
from typing import Callable

from .recipes import Recipe, RecipeBook, Route, parse_recipe, parse_routes

LOG = logging.getLogger("code_analyser")


class SourceUnavailable(Exception):
    """The runbooks could not be read; the request should be retried, not answered as 'no runbook'."""


class FileRecipes:
    """Recipes from a YAML file read at start-up (a bad file fails the start, as before). File-backed GitHub deployments also list the configured repository."""

    kind = "file"
    skipped: list[dict] = []

    def __init__(self, path: str) -> None:
        self.book = RecipeBook.load(path)
        self.file_routes = []

    def candidates(self, *, failure_family: str, namespace: str, workload: str) -> list[Recipe]:
        return self.book.candidates(failure_family=failure_family, namespace=namespace, workload=workload)

    def routes(self, *, failure_family: str, namespace: str, workload: str) -> None:
        return None

    def apps(self) -> list[Route]:
        return self.file_routes

    def count(self) -> int:
        return len(self.book.recipes)


class HttpRunbooks:
    """Runbooks and repository routes from the incident engine (GET /v1/runbooks?enabled=true), parsed and re-checked here."""

    kind = "incident-engine"

    def __init__(
        self,
        base_url: str,
        *,
        own_repository: str = "",
        ttl_seconds: float = 30.0,
        timeout: float = 5.0,
        opener: Callable | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.url = base_url.rstrip("/") + "/v1/runbooks?enabled=true"
        self.own_repository = own_repository
        self.ttl, self.timeout, self._open, self._clock = ttl_seconds, timeout, opener or urllib.request.urlopen, clock
        self._lock = threading.Lock()
        self._recipes: list[Recipe] = []
        self._routes: list[Route] = []
        self._fetched_at: float | None = None
        self.skipped: list[dict] = []

    def _fetch(self) -> tuple[list[Recipe], list[Route], list[dict]]:
        try:
            with self._open(urllib.request.Request(self.url, method="GET"), timeout=self.timeout) as response:
                body = json.load(response)
            rows = body["runbooks"]
        except urllib.error.HTTPError as exc:
            raise SourceUnavailable(f"the runbook store answered {exc.code}") from exc
        except Exception as exc:
            raise SourceUnavailable(f"the runbook store is unreachable: {type(exc).__name__}") from exc
        recipes: list[Recipe] = []
        routes: list[Route] = []
        skipped: list[dict] = []

        def skip(name: str, reason: str) -> None:
            skipped.append({"name": name[:80], "reason": reason[:200]})
            LOG.warning(json.dumps({"type": "runbook_skipped", "name": name[:80], "reason": reason[:200]}))

        for row in rows if isinstance(rows, list) else []:
            name = str(row.get("name") if isinstance(row, dict) else row)[:80]
            try:
                if row.get("exceptions") is not None:
                    continue  # exception runbooks are the incident engine's: they decide what is investigated, not what is changed
                if row.get("dependencies") is not None:
                    continue  # the dependency update runbook scopes Renovate and the version updates (dependency_scope.py): it never selects a code change
                if row.get("route") is not None:
                    apps, unreadable = parse_routes(row)
                    for app_name, reason in unreadable:
                        skip(app_name, reason)
                    for app in apps:
                        problems = app.problems(own_repository=self.own_repository)
                        if problems:
                            skip(app.name, "; ".join(problems))
                        elif app.enabled:
                            routes.append(app)
                    continue
                recipe = parse_recipe(row)
                problems = recipe.hard_limit_problems()
                if problems:
                    raise ValueError("; ".join(problems))
            except (ValueError, TypeError, AttributeError) as exc:
                skip(name, str(exc))
                continue
            if recipe.enabled:
                recipes.append(recipe)
        return recipes, routes, skipped

    def _load(self) -> None:
        with self._lock:
            now = self._clock()
            if self._fetched_at is None or now - self._fetched_at >= self.ttl:
                self._recipes, self._routes, self.skipped = self._fetch()
                self._fetched_at = now

    def candidates(self, *, failure_family: str, namespace: str, workload: str) -> list[Recipe]:
        self._load()
        return [r for r in list(self._recipes) if r.applies_to(failure_family, namespace, workload)]

    def routes(self, *, failure_family: str, namespace: str, workload: str) -> list[Route]:
        self._load()
        return [r for r in list(self._routes) if r.applies_to(failure_family, namespace, workload)]

    def apps(self) -> list[Route]:
        """Every enabled, valid app of the repository map: which workloads are deployed from which repository."""
        self._load()
        return list(self._routes)

    def count(self) -> int:
        self._load()
        return len(self._recipes)
