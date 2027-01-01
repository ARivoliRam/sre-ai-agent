"""Recipes (shown to people as runbooks): which incidents the analyser may act on, where it may write, and what kind of change it may make."""
from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
import re
from typing import Any

import yaml

from .guard import ChangeRule, EditRule, NumberRule, QuantityRule, parse_quantity_text

MODES = ("dry_run", "pr")
DIRECTIONS = ("increase", "decrease", "either")
LINE_CHANGES = ("replace", "any")

# What no runbook may exceed, whoever wrote it (the incident engine refuses such documents at write time; this is the second check).
HARD_MAX_FILES = 5
HARD_MAX_CHANGED_LINES = 20
HARD_MAX_FACTOR = 4.0
HARD_ABSOLUTE_MAX = {"memory": 64 * 2**30, "cpu": 64.0}
# A free edit has no per-line condition, so its budget is tighter.
HARD_EDIT_MAX_FILES = 3
HARD_EDIT_MAX_CHANGED_LINES = 10
_NEVER_WRITABLE = (".git", ".github", ".pipeline")


@dataclass(frozen=True)
class Recipe:
    name: str
    failure_families: frozenset[str]
    namespaces: tuple[str, ...]
    workloads: tuple[str, ...]
    allow: tuple[str, ...]
    deny: tuple[str, ...]
    max_files: int
    max_changed_lines: int
    rule: ChangeRule
    instructions: str
    description: str = ""
    # "pr" opens a pull request (when the service is not in dry run); "dry_run" only reports the diff.
    mode: str = "pr"
    enabled: bool = True
    version: int = 0
    updated_by: str = ""

    @property
    def change_type(self) -> str:
        return "quantity" if isinstance(self.rule, QuantityRule) else "number" if isinstance(self.rule, NumberRule) else "edit"

    def applies_to(self, failure_family: str, namespace: str, workload: str) -> bool:
        return (
            failure_family.lower() in self.failure_families
            and any(fnmatchcase(namespace, p) for p in self.namespaces)
            and any(fnmatchcase(workload, p) for p in self.workloads)
        )

    def hard_limit_problems(self) -> list[str]:
        problems = []
        files_cap, lines_cap = (
            (HARD_EDIT_MAX_FILES, HARD_EDIT_MAX_CHANGED_LINES) if isinstance(self.rule, EditRule) else (HARD_MAX_FILES, HARD_MAX_CHANGED_LINES)
        )
        if self.max_files > files_cap:
            problems.append(f"max_files {self.max_files} is above {files_cap}")
        if self.max_changed_lines > lines_cap:
            problems.append(f"max_changed_lines {self.max_changed_lines} is above {lines_cap}")
        if isinstance(self.rule, QuantityRule):
            if self.rule.max_factor > HARD_MAX_FACTOR:
                problems.append(f"quantity.max_factor {self.rule.max_factor:g} is above {HARD_MAX_FACTOR:g}")
            if self.rule.absolute_max > HARD_ABSOLUTE_MAX[self.rule.resource]:
                problems.append("quantity.absolute_max is above the platform cap")
        if any(ns.strip("*") == "" for ns in self.namespaces):
            problems.append("match.namespaces has a bare wildcard")
        for pattern in self.allow:
            parts = pattern.split("/")
            if pattern.startswith("/") or ".." in parts or "" in parts or parts[0] in _NEVER_WRITABLE or any(c in parts[0] for c in "*?") or len(parts) < 2:
                problems.append(f"paths.allow {pattern!r} is too broad or not writable")
        return problems


def _strings(body: dict[str, Any], key: str, where: str, *, required: bool) -> tuple[str, ...]:
    value = body.get(key)
    if value is None:
        if required:
            raise ValueError(f"recipe {where}: {key} is required")
        return ()
    if isinstance(value, str) or not all(isinstance(v, str) and v for v in value):
        raise ValueError(f"recipe {where}: {key} must be a list of non-empty strings")
    if required and not value:
        raise ValueError(f"recipe {where}: {key} must not be empty")
    return tuple(value)


def _positive_int(body: dict[str, Any], key: str, where: str) -> int:
    value = body.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"recipe {where}: {key} must be a positive integer")
    return value


def _bound(cfg: dict[str, Any], key: str, where: str) -> float | None:
    value = cfg.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"recipe {where}: number.{key} must be a number")
    return float(value)


def _rule(body: dict[str, Any], where: str) -> ChangeRule:
    """The one kind of change the recipe allows: a `quantity`, a `number` or an `edit` block, never more than one."""
    present = [kind for kind in ("quantity", "number", "edit") if body.get(kind) is not None]
    if len(present) != 1:
        raise ValueError(f"recipe {where}: exactly one of quantity, number or edit is required")
    kind, cfg = present[0], body[present[0]]
    if not isinstance(cfg, dict):
        raise ValueError(f"recipe {where}: {kind} must be a mapping")
    if kind == "quantity":
        resource = cfg.get("resource")
        if resource not in ("memory", "cpu"):
            raise ValueError(f"recipe {where}: quantity.resource must be memory or cpu")
        factor = cfg.get("max_factor")
        if isinstance(factor, bool) or not isinstance(factor, (int, float)) or factor <= 1:
            raise ValueError(f"recipe {where}: quantity.max_factor must be a number above 1")
        keys = tuple(k.lower() for k in _strings(cfg, "key_patterns", f"{where}.quantity", required=True))
        return QuantityRule(resource, keys, float(factor), parse_quantity_text(str(cfg.get("absolute_max", "")), resource))
    if kind == "number":
        keys = tuple(k.lower() for k in _strings(cfg, "key_patterns", f"{where}.number", required=True))
        direction = cfg.get("direction", "increase")
        if direction not in DIRECTIONS:
            raise ValueError(f"recipe {where}: number.direction must be increase, decrease or either")
        low, high = _bound(cfg, "min", where), _bound(cfg, "max", where)
        if (direction in ("increase", "either") and high is None) or (direction in ("decrease", "either") and low is None):
            raise ValueError(f"recipe {where}: number.{'max' if direction == 'increase' else 'min'} is required (both for either)")
        if low is not None and high is not None and low > high:
            raise ValueError(f"recipe {where}: number.min is above number.max")
        return NumberRule(keys, direction, low, high)
    changes = cfg.get("line_changes", "replace")
    if changes not in LINE_CHANGES:
        raise ValueError(f"recipe {where}: edit.line_changes must be replace or any")
    return EditRule(allow_added_removed=changes == "any")


def parse_recipe(body: dict[str, Any]) -> Recipe:
    name = body.get("name")
    if not isinstance(name, str) or not name:
        raise ValueError("recipe: name is required")
    match = body.get("match") or {}
    paths = body.get("paths") or {}
    mode = body.get("mode", "pr")
    if mode not in MODES:
        raise ValueError(f"recipe {name}: mode must be dry_run or pr")
    enabled = body.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError(f"recipe {name}: enabled must be true or false")
    version = body.get("version", 0)
    return Recipe(
        name=name,
        failure_families=frozenset(f.lower() for f in _strings(match, "failure_families", name, required=True)),
        namespaces=_strings(match, "namespaces", name, required=True),
        workloads=_strings(match, "workloads", name, required=False) or ("*",),
        allow=_strings(paths, "allow", name, required=True),
        deny=_strings(paths, "deny", name, required=False),
        max_files=_positive_int(body, "max_files", name),
        max_changed_lines=_positive_int(body, "max_changed_lines", name),
        rule=_rule(body, name),
        instructions=str(body.get("instructions") or "").strip(),
        description=str(body.get("description") or "").strip()[:400],
        mode=mode,
        enabled=enabled,
        version=version if isinstance(version, int) and not isinstance(version, bool) else 0,
        updated_by=str(body.get("updated_by") or "")[:120],
    )


REPOSITORY_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_. \-]{0,99}$")
_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./\-]{0,99}$")


@dataclass(frozen=True)
class Route:
    """Which repository, branch and configuration path own the workloads it matches. It changes nothing; the runbooks do."""

    name: str
    failure_families: frozenset[str]
    namespaces: tuple[str, ...]
    workloads: tuple[str, ...]
    repository: str
    branch: str
    config_paths: tuple[str, ...]
    enabled: bool = True
    version: int = 0
    updated_by: str = ""

    def applies_to(self, failure_family: str, namespace: str, workload: str) -> bool:
        return (
            ("*" in self.failure_families or failure_family.lower() in self.failure_families)
            and any(fnmatchcase(namespace, p) for p in self.namespaces)
            and any(fnmatchcase(workload, p) for p in self.workloads)
        )

    def problems(self, *, own_repository: str) -> list[str]:
        """Why this route cannot be used; the branch may be left empty only for the analyser's own repository."""
        found = []
        if not REPOSITORY_NAME.match(self.repository):
            found.append(f"repository {self.repository!r} is not a repository name")
        if self.branch and (not _BRANCH.match(self.branch) or ".." in self.branch or self.branch.endswith("/")):
            found.append(f"branch {self.branch!r} is not a branch name")
        if not self.branch and self.repository.lower() != own_repository.lower():
            found.append("a route to another repository needs a branch")
        for pattern in self.config_paths:
            parts = pattern.split("/")
            if pattern.startswith("/") or ".." in parts or "" in parts or parts[0] in _NEVER_WRITABLE:
                found.append(f"config path {pattern!r} is not a relative, writable pattern")
        return found


def _route_of(entry: str, app: dict[str, Any], entry_enabled: bool, version: int, updated_by: str) -> Route:
    name = app.get("name")
    if not isinstance(name, str) or not name:
        raise ValueError("app name is required")
    label = entry if name == entry else f"{entry}/{name}"
    repository = app.get("repository")
    if not isinstance(repository, str) or not repository.strip():
        raise ValueError(f"app {label}: repository is required")
    branch = app.get("branch") or ""
    if not isinstance(branch, str):
        raise ValueError(f"app {label}: branch must be text")
    enabled = app.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError(f"app {label}: enabled must be true or false")
    return Route(
        name=label,
        failure_families=frozenset(f.lower() for f in _strings(app, "failure_families", label, required=False)) or frozenset({"*"}),
        namespaces=_strings(app, "namespaces", label, required=True),
        workloads=_strings(app, "workloads", label, required=False) or ("*",),
        repository=repository.strip(),
        branch=branch.strip(),
        config_paths=_strings(app, "config_paths", label, required=False),
        enabled=entry_enabled and enabled,
        version=version,
        updated_by=updated_by,
    )


def parse_routes(body: dict[str, Any]) -> tuple[list[Route], list[tuple[str, str]]]:
    """The apps of a repository map as routes, plus (app, reason) for each app that cannot be read, so one bad app hides no other.

    An entry of the first shape (one `route {repository, ...}` with a `match`) is read as a map of one app named after the entry.
    """
    entry = body.get("name")
    if not isinstance(entry, str) or not entry:
        raise ValueError("repository map: name is required")
    route = body.get("route")
    if not isinstance(route, dict):
        raise ValueError(f"repository map {entry}: route must be a mapping")
    enabled = body.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError(f"repository map {entry}: enabled must be true or false")
    version = body.get("version", 0)
    version = version if isinstance(version, int) and not isinstance(version, bool) else 0
    updated_by = str(body.get("updated_by") or "")[:120]
    apps = route.get("apps")
    if apps is None:
        match = body.get("match") or {}
        apps = [{**route, "name": entry, **{k: match.get(k) for k in ("failure_families", "namespaces", "workloads")}}]
    elif not isinstance(apps, list):
        raise ValueError(f"repository map {entry}: route.apps must be a list")
    routes: list[Route] = []
    unreadable: list[tuple[str, str]] = []
    for index, app in enumerate(apps):
        label = f"{entry}/{app.get('name')}" if isinstance(app, dict) and app.get("name") else f"{entry}/apps[{index}]"
        try:
            routes.append(_route_of(entry, app, enabled, version, updated_by))
        except (ValueError, TypeError, AttributeError) as exc:
            unreadable.append((label, str(exc)))
    return routes, unreadable


class RecipeBook:
    """Recipes held in memory (loaded from a file at start-up, or built directly in tests)."""

    def __init__(self, recipes: list[Recipe]) -> None:
        names = [r.name for r in recipes]
        if len(set(names)) != len(names):
            raise ValueError("recipes: names must be unique")
        self.recipes = recipes

    @classmethod
    def load(cls, path: str) -> "RecipeBook":
        with open(path, encoding="utf-8") as handle:
            raw = yaml.safe_load(handle) or {}
        return cls([parse_recipe(r) for r in raw.get("recipes") or []])

    def routes(self, *, failure_family: str, namespace: str, workload: str) -> None:
        """A static book has no repository routes: the analyser's own repository is the only one."""
        return None

    def candidates(self, *, failure_family: str, namespace: str, workload: str) -> list[Recipe]:
        """Every enabled recipe whose scope covers the incident (the deterministic first cut)."""
        return [r for r in self.recipes if r.enabled and r.applies_to(failure_family, namespace, workload)]

    def match(self, *, failure_family: str, namespace: str, workload: str) -> Recipe | None:
        return next(iter(self.candidates(failure_family=failure_family, namespace=namespace, workload=workload)), None)
