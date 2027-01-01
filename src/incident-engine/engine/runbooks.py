"""Runbooks: the operator-written rules the code analyser works inside.

A runbook is the whole permission for a code change: which failure it covers, which files may change, what kind of change is allowed
and what the model is told. The kind is exactly one of three optional blocks: `quantity` (a bounded increase of a memory or cpu
quantity), `number` (a bounded change of one number such as replicas or a timeout) or `edit` (any edit of the allowed files within
the file and line budgets). This module is the write-side gate. It normalises a submitted document and rejects anything beyond
the hard limits below, whatever a person typed; the analyser checks every runbook again when it loads it.

A second kind of entry is the repository map (a `route` block listing `apps`, mode `analysis`): it never changes anything, it only
says, app by app, which repository, branch and configuration path own the workloads, so the analyser clones and opens its pull
request in the right place.

A third kind is the exception runbook (an `exceptions` list, mode `ignore`): central rules that make the engine ignore known,
harmless log lines (and alerts) for the namespaces they name instead of investigating them. It can only ever ignore log lines and
alerts, never a failing pod, in named namespaces, by text of a minimum length.

A fourth kind is the dependency update runbook (a `dependencies` block listing `scopes`, mode `dependency`): it never changes code
itself. Per repository it says which paths and which ecosystems (terraform, docker, python, dotnet, ...) the dependency bot (Renovate)
and the analyser's version updates may work on; the ecosystems map to Renovate managers here, in code, so a document cannot name a
manager that is not in the table.
"""
from __future__ import annotations

import re
from typing import Any

NAME = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
MODES = ("dry_run", "pr")
RESOURCES = ("memory", "cpu")
CHANGE_KINDS = ("quantity", "number", "edit")
DIRECTIONS = ("increase", "decrease", "either")
LINE_CHANGES = ("replace", "any")

# Hard limits: no runbook may exceed these, so a mistyped or malicious document cannot widen what the analyser may do.
MAX_FILES = 5
MAX_CHANGED_LINES = 20
MAX_FACTOR = 4.0
ABSOLUTE_MAX = {"memory": 64 * 2**30, "cpu": 64.0}
# A free edit has no per-line condition, so its budget is tighter.
EDIT_MAX_FILES = 3
EDIT_MAX_CHANGED_LINES = 10
MAX_BOUND = 1e12
MAX_PATTERNS = 20
MAX_INSTRUCTIONS = 4000
MIN_INSTRUCTIONS = 20
MAX_DESCRIPTION = 400
ROUTE_MODE = "analysis"
MAX_APPS = 100
DEPENDENCY_MODE = "dependency"
MAX_SCOPES = 100
MAX_SCOPE_PATHS = 20
# A scope may let the analyser take major upgrades itself (framework move and the packages tied to it): its own, larger budget, still bounded.
UPGRADE_MAX_FILES = 60
UPGRADE_MAX_CHANGED_LINES = 600
UPGRADE_DEFAULT_FILES = 40
UPGRADE_DEFAULT_CHANGED_LINES = 400
# Ecosystem -> the Renovate managers that handle it. The only managers a scope can switch on.
ECOSYSTEMS = {
    "terraform": ("terraform",),
    "docker": ("dockerfile", "docker-compose"),
    "python": ("pip_requirements", "pep621", "poetry", "pipenv"),
    "helm": ("helm-values", "helmv3"),
    "dotnet": ("nuget",),
    "npm": ("npm",),
    "github-actions": ("github-actions",),
    "azure-pipelines": ("azure-pipelines",),
}
EXCEPTION_MODE = "ignore"
MAX_EXCEPTIONS = 200
MAX_TERMS = 10
MIN_TERM_LENGTH = 8
MAX_TERM_LENGTH = 300
LIMITS = {
    "max_files": MAX_FILES,
    "max_changed_lines": MAX_CHANGED_LINES,
    "edit_max_files": EDIT_MAX_FILES,
    "edit_max_changed_lines": EDIT_MAX_CHANGED_LINES,
    "max_factor": MAX_FACTOR,
    "absolute_max": {"memory": "64Gi", "cpu": "64"},
    "change_types": list(CHANGE_KINDS),
    "resources": list(RESOURCES),
    "directions": list(DIRECTIONS),
    "line_changes": list(LINE_CHANGES),
    "modes": list(MODES),
    "route": {"mode": ROUTE_MODE, "max_apps": MAX_APPS},
    "dependency": {
        "mode": DEPENDENCY_MODE,
        "max_scopes": MAX_SCOPES,
        "max_paths": MAX_SCOPE_PATHS,
        "ecosystems": {k: list(v) for k, v in ECOSYSTEMS.items()},
        "upgrade": {"max_files": UPGRADE_MAX_FILES, "max_changed_lines": UPGRADE_MAX_CHANGED_LINES, "default_files": UPGRADE_DEFAULT_FILES, "default_changed_lines": UPGRADE_DEFAULT_CHANGED_LINES},
    },
    "exception": {
        "mode": EXCEPTION_MODE,
        "max_rules": MAX_EXCEPTIONS,
        "max_terms": MAX_TERMS,
        "min_term_length": MIN_TERM_LENGTH,
        "families": ["log_error", "alert:<alertname>"],
    },
}

# The checkout's own machinery: a runbook may not even ask to write these (the analyser denies them regardless).
_NEVER_WRITABLE = (".git", ".github", ".pipeline")

_FAMILY = re.compile(r"^[a-z0-9][a-z0-9_:\-]{0,59}$")
_FAMILY_OR_ANY = re.compile(r"^(\*|[a-z0-9][a-z0-9_:\-]{0,59})$")
# Only log lines and alerts can be ignored: a pod that crashes, is OOMKilled, cannot pull its image or cannot be scheduled never is.
_EXCEPTION_FAMILY = re.compile(r"^(log_error|alert:[a-z0-9_:\-]{1,80})$")
_APP = re.compile(r"^[a-z0-9][a-z0-9_.\-]{0,62}$")
_REPOSITORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_. \-]{0,99}$")
_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./\-]{0,99}$")
_PATH = re.compile(r"^[A-Za-z0-9_.\-/*?{}]{1,200}$")
_GLOB = re.compile(r"^[A-Za-z0-9_.\-*?]{1,100}$")
_KEY = re.compile(r"^[A-Za-z0-9_.\-]{1,40}$")
_QUANTITY = re.compile(r"^(\d+(?:\.\d+)?)(Ki|Mi|Gi|Ti|Pi|Ei|k|M|G|T|P|E|m)?$")
_BINARY = {"Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40, "Pi": 2**50, "Ei": 2**60}
_DECIMAL = {"k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15, "E": 1e18}


def runbook_view(row: dict) -> dict:
    """A stored row as the API shows it: the document plus its bookkeeping."""
    when = lambda value: value.isoformat() if hasattr(value, "isoformat") else value  # noqa: E731
    return {
        **row["spec"],
        "version": row["version"],
        "created_by": row["created_by"],
        "created_at": when(row["created_at"]),
        "updated_by": row["updated_by"],
        "updated_at": when(row["updated_at"]),
    }


class RunbookInvalid(ValueError):
    """Every reason a document cannot be stored, so a form can show them all at once."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


def quantity_value(text: str, resource: str) -> float | None:
    """Bytes (memory) or cores (cpu); None when the text is not a quantity of that resource."""
    found = _QUANTITY.match(text.strip())
    if not found:
        return None
    number, unit = float(found.group(1)), found.group(2) or ""
    if resource == "memory":
        if unit in _BINARY:
            return number * _BINARY[unit]
        if unit in _DECIMAL:
            return number * _DECIMAL[unit]
        return number if unit == "" and number >= 1_000_000 else None
    if unit == "m":
        return number / 1000
    return number if unit == "" else None


def _text_list(value: Any, where: str, problems: list[str], *, required: bool, pattern: re.Pattern, lower: bool = False) -> list[str]:
    if value is None or value == []:
        if required:
            problems.append(f"{where} is required")
        return []
    if isinstance(value, str) or not isinstance(value, list):
        problems.append(f"{where} must be a list")
        return []
    if len(value) > MAX_PATTERNS:
        problems.append(f"{where} has more than {MAX_PATTERNS} entries")
        return []
    out: list[str] = []
    for item in value:
        item = item.strip() if isinstance(item, str) else item
        item = item.lower() if lower and isinstance(item, str) else item
        if not isinstance(item, str) or not pattern.match(item):
            problems.append(f"{where}: {str(item)[:60]!r} is not allowed here")
        elif item not in out:
            out.append(item)
    return out


def _check_allow(patterns: list[str], problems: list[str]) -> None:
    for pattern in patterns:
        parts = pattern.split("/")
        if pattern.startswith("/") or ".." in parts or "" in parts:
            problems.append(f"paths.allow: {pattern!r} must be a relative path pattern")
        elif parts[0] in _NEVER_WRITABLE:
            problems.append(f"paths.allow: {pattern!r} is never writable")
        elif any(c in parts[0] for c in "*?") or len(parts) < 2:
            problems.append(f"paths.allow: {pattern!r} must start with a folder name, for example eks/files/**")


def _number(value: Any) -> float | None:
    return None if isinstance(value, bool) or not isinstance(value, (int, float)) else float(value)


def _positive_int(body: dict, key: str, cap: int, problems: list[str]) -> int:
    value = body.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        problems.append(f"{key} must be a positive whole number")
        return 1
    if value > cap:
        problems.append(f"{key} may be at most {cap}")
    return value


def _tidy(value: float) -> int | float:
    return int(value) if float(value).is_integer() else value


def _quantity_block(cfg: dict, problems: list[str]) -> dict:
    resource = cfg.get("resource")
    if resource not in RESOURCES:
        problems.append("quantity.resource must be memory or cpu")
        resource = "memory"
    keys = _text_list(cfg.get("key_patterns"), "quantity.key_patterns", problems, required=True, pattern=_KEY)
    factor = _number(cfg.get("max_factor"))
    if factor is None or factor <= 1:
        problems.append("quantity.max_factor must be a number above 1")
        factor = 2.0
    elif factor > MAX_FACTOR:
        problems.append(f"quantity.max_factor may be at most {MAX_FACTOR:g}")
    cap_text = str(cfg.get("absolute_max") or "").strip()
    cap = quantity_value(cap_text, resource)
    if cap is None:
        example = "8Gi" if resource == "memory" else "2 or 500m"
        problems.append(f"quantity.absolute_max {cap_text!r} is not a valid {resource} quantity, for example {example}")
    elif cap > ABSOLUTE_MAX[resource]:
        problems.append(f"quantity.absolute_max may be at most {LIMITS['absolute_max'][resource]}")
    return {"resource": resource, "key_patterns": keys, "max_factor": _tidy(factor), "absolute_max": cap_text}


def _bound(cfg: dict, key: str, problems: list[str]) -> tuple[float | None, bool]:
    """(value, malformed): an absent bound is (None, False)."""
    if cfg.get(key) is None:
        return None, False
    value = _number(cfg.get(key))
    if value is None or abs(value) > MAX_BOUND:
        problems.append(f"number.{key} must be a number")
        return None, True
    return value, False


def _number_block(cfg: dict, problems: list[str]) -> dict:
    keys = _text_list(cfg.get("key_patterns"), "number.key_patterns", problems, required=True, pattern=_KEY)
    direction = cfg.get("direction", "increase")
    if direction not in DIRECTIONS:
        problems.append("number.direction must be increase, decrease or either")
        direction = "increase"
    low, low_bad = _bound(cfg, "min", problems)
    high, high_bad = _bound(cfg, "max", problems)
    if direction in ("increase", "either") and high is None and not high_bad:
        problems.append("number.max is required when the number may increase")
    if direction in ("decrease", "either") and low is None and not low_bad:
        problems.append("number.min is required when the number may decrease")
    if low is not None and high is not None and low > high:
        problems.append("number.min is above number.max")
    block: dict[str, Any] = {"key_patterns": keys, "direction": direction}
    if low is not None:
        block["min"] = _tidy(low)
    if high is not None:
        block["max"] = _tidy(high)
    return block


def _edit_block(cfg: dict, problems: list[str]) -> dict:
    changes = cfg.get("line_changes", "replace")
    if changes not in LINE_CHANGES:
        problems.append("edit.line_changes must be replace or any")
        changes = "replace"
    return {"line_changes": changes}


_BLOCKS = {"quantity": _quantity_block, "number": _number_block, "edit": _edit_block}


def _relative_paths(patterns: list[str], where: str, problems: list[str]) -> None:
    for pattern in patterns:
        parts = pattern.split("/")
        if pattern.startswith("/") or ".." in parts or "" in parts:
            problems.append(f"{where}: {pattern!r} must be a relative path pattern")
        elif parts[0] in _NEVER_WRITABLE:
            problems.append(f"{where}: {pattern!r} is never writable")


def _normalize_app(app: Any, index: int, problems: list[str]) -> dict:
    """One app of a repository map: the workloads it covers and the repository, branch and configuration paths that own them."""
    if not isinstance(app, dict):
        problems.append(f"apps[{index}] must be an object")
        return {}
    name = app.get("name")
    name = name.strip() if isinstance(name, str) else name
    if isinstance(name, str) and _APP.match(name):
        label = f"app {name}"
    else:
        problems.append(f"apps[{index}].name must be 1-63 characters: lowercase letters, digits, dots, dashes and underscores")
        label, name = f"apps[{index}]", str(name)[:63]
    description = app.get("description") or ""
    if not isinstance(description, str) or len(description) > MAX_DESCRIPTION:
        problems.append(f"{label}.description must be text of at most {MAX_DESCRIPTION} characters")
        description = ""
    enabled = app.get("enabled", True)
    if not isinstance(enabled, bool):
        problems.append(f"{label}.enabled must be true or false")
        enabled = True
    families = _text_list(app.get("failure_families"), f"{label}.failure_families", problems, required=False, pattern=_FAMILY_OR_ANY, lower=True) or ["*"]
    namespaces = _text_list(app.get("namespaces"), f"{label}.namespaces", problems, required=True, pattern=_GLOB)
    workloads = _text_list(app.get("workloads"), f"{label}.workloads", problems, required=False, pattern=_GLOB) or ["*"]
    repository = app.get("repository")
    repository = repository.strip() if isinstance(repository, str) else ""
    if not _REPOSITORY.match(repository):
        problems.append(f"{label}.repository must be the name of a repository in the project")
    branch = app.get("branch")
    branch = branch.strip() if isinstance(branch, str) else ""
    if branch and (not _BRANCH.match(branch) or ".." in branch or branch.endswith("/")):
        problems.append(f"{label}.branch is not a valid branch name; leave it empty only for the analyser's own repository")
    config_paths = _text_list(app.get("config_paths"), f"{label}.config_paths", problems, required=False, pattern=_PATH)
    _relative_paths(config_paths, f"{label}.config_paths", problems)
    out: dict[str, Any] = {"name": name}
    if description.strip():
        out["description"] = description.strip()
    out.update(enabled=enabled, failure_families=families, namespaces=namespaces, workloads=workloads, repository=repository)
    if branch:
        out["branch"] = branch
    out["config_paths"] = config_paths
    return out


def _normalize_route(body: dict) -> dict:
    """The repository map: one entry that says, app by app, which repository, branch and configuration path own its workloads.

    A document of the first shape (one `route {repository, ...}` plus `match`) is read as a map of one app named after the entry.
    """
    problems: list[str] = []
    name = body.get("name")
    if not isinstance(name, str) or not NAME.match(name):
        problems.append("name must be 2-63 characters: lowercase letters, digits and dashes, starting with a letter or digit")
        name = str(name)[:63]
    description = body.get("description") or ""
    if not isinstance(description, str) or len(description) > MAX_DESCRIPTION:
        problems.append(f"description must be text of at most {MAX_DESCRIPTION} characters")
        description = ""
    enabled = body.get("enabled", True)
    if not isinstance(enabled, bool):
        problems.append("enabled must be true or false")
        enabled = True
    if body.get("mode", ROUTE_MODE) != ROUTE_MODE:
        problems.append("a repository map has mode analysis: it never changes code")
    for key in ("paths", "max_files", "max_changed_lines", "quantity", "number", "edit"):
        if body.get(key) is not None:
            problems.append(f"a repository map does not take {key}: the runbooks that change code do")

    route = body.get("route")
    apps_in: list[Any] = []
    if not isinstance(route, dict):
        problems.append("route must be an object")
    elif route.get("apps") is not None:
        if body.get("match") is not None or any(route.get(k) is not None for k in ("repository", "branch", "config_paths")):
            problems.append("a repository map lists its apps in route.apps; match, repository, branch and config_paths belong to each app")
        if not isinstance(route["apps"], list) or not route["apps"]:
            problems.append("route.apps must list at least one app")
        elif len(route["apps"]) > MAX_APPS:
            problems.append(f"route.apps has more than {MAX_APPS} apps")
        else:
            apps_in = route["apps"]
    else:
        match = body.get("match") if isinstance(body.get("match"), dict) else {}
        apps_in = [{**route, "name": name, "enabled": True, **{k: match.get(k) for k in ("failure_families", "namespaces", "workloads")}}]

    apps = [_normalize_app(app, index, problems) for index, app in enumerate(apps_in)]
    seen: set[str] = set()
    for app in apps:
        key = str(app.get("name", "")).lower()
        if key in seen:
            problems.append(f"app {app['name']} is listed twice")
        seen.add(key)

    notes = body.get("instructions") or ""
    notes = notes.strip() if isinstance(notes, str) else ""
    if len(notes) > MAX_INSTRUCTIONS:
        problems.append(f"instructions may be at most {MAX_INSTRUCTIONS} characters")

    if problems:
        raise RunbookInvalid(problems)
    return {
        "name": name,
        "description": description.strip(),
        "enabled": enabled,
        "mode": ROUTE_MODE,
        "route": {"apps": apps},
        "instructions": notes,
    }


def _normalize_exception(rule: Any, index: int, problems: list[str]) -> dict:
    """One rule of an exception runbook: the namespaces and workloads it covers, and the text that makes a log line known and harmless."""
    if not isinstance(rule, dict):
        problems.append(f"exceptions[{index}] must be an object")
        return {}
    name = rule.get("name")
    name = name.strip() if isinstance(name, str) else name
    if isinstance(name, str) and _APP.match(name):
        label = f"exception {name}"
    else:
        problems.append(f"exceptions[{index}].name must be 1-63 characters: lowercase letters, digits, dots, dashes and underscores")
        label, name = f"exceptions[{index}]", str(name)[:63]
    description = rule.get("description") or ""
    if not isinstance(description, str) or len(description) > MAX_DESCRIPTION:
        problems.append(f"{label}.description must be text of at most {MAX_DESCRIPTION} characters")
        description = ""
    enabled = rule.get("enabled", True)
    if not isinstance(enabled, bool):
        problems.append(f"{label}.enabled must be true or false")
        enabled = True
    families = _text_list(rule.get("failure_families"), f"{label}.failure_families", problems, required=False, pattern=_EXCEPTION_FAMILY, lower=True) or ["log_error"]
    namespaces = _text_list(rule.get("namespaces"), f"{label}.namespaces", problems, required=True, pattern=_GLOB)
    if "*" in namespaces:
        problems.append(f"{label}.namespaces: a bare * is not allowed, name the namespaces or use a prefix such as demo-*")
    workloads = _text_list(rule.get("workloads"), f"{label}.workloads", problems, required=False, pattern=_GLOB) or ["*"]
    terms = rule.get("contains")
    clean: list[str] = []
    if not isinstance(terms, list) or not terms:
        problems.append(f"{label}.contains is required: the text a log line must contain")
    elif len(terms) > MAX_TERMS:
        problems.append(f"{label}.contains has more than {MAX_TERMS} texts")
    else:
        for term in terms:
            term = term.strip() if isinstance(term, str) else term
            if not isinstance(term, str) or not term or len(term) > MAX_TERM_LENGTH or not term.isprintable():
                problems.append(f"{label}.contains: {str(term)[:40]!r} must be printable text of 1-{MAX_TERM_LENGTH} characters")
            elif term not in clean:
                clean.append(term)
        if clean and max(len(t) for t in clean) < MIN_TERM_LENGTH:
            problems.append(f"{label}.contains needs at least one text of {MIN_TERM_LENGTH} characters or more, so the rule cannot match every line")
    out: dict[str, Any] = {"name": name}
    if description.strip():
        out["description"] = description.strip()
    out.update(enabled=enabled, failure_families=families, namespaces=namespaces, workloads=workloads, contains=clean)
    return out


def _normalize_exceptions(body: dict) -> dict:
    """The exception runbook: central rules that make the engine ignore known log lines (and alerts) instead of investigating them."""
    problems: list[str] = []
    name = body.get("name")
    if not isinstance(name, str) or not NAME.match(name):
        problems.append("name must be 2-63 characters: lowercase letters, digits and dashes, starting with a letter or digit")
        name = str(name)[:63]
    description = body.get("description") or ""
    if not isinstance(description, str) or len(description) > MAX_DESCRIPTION:
        problems.append(f"description must be text of at most {MAX_DESCRIPTION} characters")
        description = ""
    enabled = body.get("enabled", True)
    if not isinstance(enabled, bool):
        problems.append("enabled must be true or false")
        enabled = True
    if body.get("mode", EXCEPTION_MODE) != EXCEPTION_MODE:
        problems.append("an exception runbook has mode ignore: it never changes code")
    for key in ("paths", "max_files", "max_changed_lines", "quantity", "number", "edit", "route", "match"):
        if body.get(key) is not None:
            problems.append(f"an exception runbook does not take {key}: its rules carry their own scope")
    rules_in = body.get("exceptions")
    if not isinstance(rules_in, list) or not rules_in:
        problems.append("exceptions must list at least one rule")
        rules_in = []
    elif len(rules_in) > MAX_EXCEPTIONS:
        problems.append(f"exceptions has more than {MAX_EXCEPTIONS} rules")
        rules_in = []
    rules = [_normalize_exception(rule, index, problems) for index, rule in enumerate(rules_in)]
    seen: set[str] = set()
    for rule in rules:
        key = str(rule.get("name", "")).lower()
        if key in seen:
            problems.append(f"exception {rule['name']} is listed twice")
        seen.add(key)
    notes = body.get("instructions") or ""
    notes = notes.strip() if isinstance(notes, str) else ""
    if len(notes) > MAX_INSTRUCTIONS:
        problems.append(f"instructions may be at most {MAX_INSTRUCTIONS} characters")
    if problems:
        raise RunbookInvalid(problems)
    return {
        "name": name,
        "description": description.strip(),
        "enabled": enabled,
        "mode": EXCEPTION_MODE,
        "exceptions": rules,
        "instructions": notes,
    }


def _normalize_upgrade(value: Any, label: str, problems: list[str]) -> dict:
    """The optional `upgrade` block of a scope: the analyser may open draft pull requests that move the repository to a new major version."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        problems.append(f"{label}.upgrade must be an object")
        return {}
    unknown = sorted(set(value) - {"enabled", "max_files", "max_changed_lines"})
    if unknown:
        problems.append(f"{label}.upgrade does not take {', '.join(unknown)}")
    enabled = value.get("enabled", True)
    if not isinstance(enabled, bool):
        problems.append(f"{label}.upgrade.enabled must be true or false")
        enabled = False
    out: dict[str, Any] = {"enabled": enabled}
    for key, default, cap in (("max_files", UPGRADE_DEFAULT_FILES, UPGRADE_MAX_FILES), ("max_changed_lines", UPGRADE_DEFAULT_CHANGED_LINES, UPGRADE_MAX_CHANGED_LINES)):
        number = value.get(key, default)
        if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= cap:
            problems.append(f"{label}.upgrade.{key} must be a whole number from 1 to {cap}")
            number = default
        out[key] = number
    return out


def _normalize_scope(scope: Any, index: int, problems: list[str]) -> dict:
    """One scope of a dependency update runbook: a repository, the paths in it and the ecosystems the bot may update there."""
    if not isinstance(scope, dict):
        problems.append(f"scopes[{index}] must be an object")
        return {}
    name = scope.get("name")
    name = name.strip() if isinstance(name, str) else name
    if isinstance(name, str) and _APP.match(name):
        label = f"scope {name}"
    else:
        problems.append(f"scopes[{index}].name must be 1-63 characters: lowercase letters, digits, dots, dashes and underscores")
        label, name = f"scopes[{index}]", str(name)[:63]
    description = scope.get("description") or ""
    if not isinstance(description, str) or len(description) > MAX_DESCRIPTION:
        problems.append(f"{label}.description must be text of at most {MAX_DESCRIPTION} characters")
        description = ""
    enabled = scope.get("enabled", True)
    if not isinstance(enabled, bool):
        problems.append(f"{label}.enabled must be true or false")
        enabled = True
    repository = scope.get("repository")
    repository = repository.strip() if isinstance(repository, str) else ""
    if not _REPOSITORY.match(repository):
        problems.append(f"{label}.repository must be the name of a repository in the project")
    branch = scope.get("branch")
    branch = branch.strip() if isinstance(branch, str) else ""
    if branch and (not _BRANCH.match(branch) or ".." in branch or branch.endswith("/")):
        problems.append(f"{label}.branch is not a valid branch name; leave it empty for the default branch")
    paths = scope.get("paths") if isinstance(scope.get("paths"), dict) else {}
    if scope.get("paths") is not None and not isinstance(scope.get("paths"), dict):
        problems.append(f"{label}.paths must be an object with include and exclude")
    include = _text_list(paths.get("include"), f"{label}.paths.include", problems, required=False, pattern=_PATH)
    exclude = _text_list(paths.get("exclude"), f"{label}.paths.exclude", problems, required=False, pattern=_PATH)
    for where, patterns in (("include", include), ("exclude", exclude)):
        if len(patterns) > MAX_SCOPE_PATHS:
            problems.append(f"{label}.paths.{where} has more than {MAX_SCOPE_PATHS} patterns")
        for pattern in patterns:
            parts = pattern.split("/")
            if pattern.startswith("/") or ".." in parts or "" in parts:
                problems.append(f"{label}.paths.{where}: {pattern!r} must be a relative path pattern")
    ecosystems = _text_list(scope.get("ecosystems"), f"{label}.ecosystems", problems, required=True, pattern=_APP, lower=True)
    for ecosystem in ecosystems:
        if ecosystem not in ECOSYSTEMS:
            problems.append(f"{label}.ecosystems: {ecosystem!r} is not one of {', '.join(ECOSYSTEMS)}")
    upgrade = _normalize_upgrade(scope.get("upgrade"), label, problems)
    out: dict[str, Any] = {"name": name}
    if description.strip():
        out["description"] = description.strip()
    out.update(enabled=enabled, repository=repository)
    if branch:
        out["branch"] = branch
    out["paths"] = {"include": include, "exclude": exclude}
    out["ecosystems"] = list(dict.fromkeys(ecosystems))
    if upgrade:
        out["upgrade"] = upgrade
    return out


def _normalize_dependencies(body: dict) -> dict:
    """The dependency update runbook: per repository, the paths and ecosystems the dependency bot and the version updates may work on."""
    problems: list[str] = []
    name = body.get("name")
    if not isinstance(name, str) or not NAME.match(name):
        problems.append("name must be 2-63 characters: lowercase letters, digits and dashes, starting with a letter or digit")
        name = str(name)[:63]
    description = body.get("description") or ""
    if not isinstance(description, str) or len(description) > MAX_DESCRIPTION:
        problems.append(f"description must be text of at most {MAX_DESCRIPTION} characters")
        description = ""
    enabled = body.get("enabled", True)
    if not isinstance(enabled, bool):
        problems.append("enabled must be true or false")
        enabled = True
    if body.get("mode", DEPENDENCY_MODE) != DEPENDENCY_MODE:
        problems.append("a dependency update runbook has mode dependency: it never changes code itself")
    for key in ("paths", "max_files", "max_changed_lines", "quantity", "number", "edit", "route", "match", "exceptions"):
        if body.get(key) is not None:
            problems.append(f"a dependency update runbook does not take {key}: each scope carries its own paths and ecosystems")
    block = body.get("dependencies")
    scopes_in: list[Any] = []
    if not isinstance(block, dict) or not isinstance(block.get("scopes"), list) or not block["scopes"]:
        problems.append("dependencies.scopes must list at least one scope")
    elif len(block["scopes"]) > MAX_SCOPES:
        problems.append(f"dependencies.scopes has more than {MAX_SCOPES} scopes")
    else:
        scopes_in = block["scopes"]
    scopes = [_normalize_scope(scope, index, problems) for index, scope in enumerate(scopes_in)]
    names: set[str] = set()
    targets: set[tuple[str, str]] = set()
    for scope in scopes:
        if not scope:
            continue
        if (key := str(scope.get("name", "")).lower()) in names:
            problems.append(f"scope {scope['name']} is listed twice")
        names.add(key)
        target = (str(scope.get("repository", "")).lower(), str(scope.get("branch", "")))
        if target in targets:
            problems.append(f"scope {scope['name']}: the repository {scope.get('repository')} is already scoped" + (f" on branch {target[1]}" if target[1] else ""))
        targets.add(target)
    notes = body.get("instructions") or ""
    notes = notes.strip() if isinstance(notes, str) else ""
    if len(notes) > MAX_INSTRUCTIONS:
        problems.append(f"instructions may be at most {MAX_INSTRUCTIONS} characters")
    if problems:
        raise RunbookInvalid(problems)
    return {
        "name": name,
        "description": description.strip(),
        "enabled": enabled,
        "mode": DEPENDENCY_MODE,
        "dependencies": {"scopes": scopes},
        "instructions": notes,
    }


def dependency_scopes(rows: list[dict]) -> list[dict]:
    """The enabled scopes of every enabled dependency update runbook, each with the Renovate managers its ecosystems switch on."""
    out: list[dict] = []
    for row in rows:
        spec = row.get("spec") or {}
        if spec.get("enabled") is False or not isinstance(spec.get("dependencies"), dict):
            continue
        for scope in spec["dependencies"].get("scopes") or []:
            if scope.get("enabled", True) is False:
                continue
            managers = [m for e in scope.get("ecosystems") or [] for m in ECOSYSTEMS.get(e, ())]
            out.append({**scope, "runbook": spec.get("name", ""), "managers": list(dict.fromkeys(managers))})
    return out


def normalize_runbook(body: Any) -> dict:
    """The canonical runbook document, or RunbookInvalid listing every problem."""
    if isinstance(body, dict) and body.get("dependencies") is not None:
        return _normalize_dependencies(body)
    if isinstance(body, dict) and body.get("exceptions") is not None:
        return _normalize_exceptions(body)
    if isinstance(body, dict) and body.get("route") is not None:
        return _normalize_route(body)
    problems: list[str] = []
    if not isinstance(body, dict):
        raise RunbookInvalid(["the runbook must be an object"])
    name = body.get("name")
    if not isinstance(name, str) or not NAME.match(name):
        problems.append("name must be 2-63 characters: lowercase letters, digits and dashes, starting with a letter or digit")
        name = str(name)[:63]
    description = body.get("description") or ""
    if not isinstance(description, str) or len(description) > MAX_DESCRIPTION:
        problems.append(f"description must be text of at most {MAX_DESCRIPTION} characters")
        description = ""
    enabled = body.get("enabled", True)
    if not isinstance(enabled, bool):
        problems.append("enabled must be true or false")
        enabled = True
    mode = body.get("mode", "dry_run")
    if mode not in MODES:
        problems.append("mode must be dry_run or pr")
        mode = "dry_run"

    match = body.get("match") if isinstance(body.get("match"), dict) else {}
    families = _text_list(match.get("failure_families"), "match.failure_families", problems, required=True, pattern=_FAMILY, lower=True)
    namespaces = _text_list(match.get("namespaces"), "match.namespaces", problems, required=True, pattern=_GLOB)
    workloads = _text_list(match.get("workloads"), "match.workloads", problems, required=False, pattern=_GLOB) or ["*"]
    if any(ns.strip("*") == "" for ns in namespaces):
        problems.append("match.namespaces: name the namespaces or a prefix such as oom-*, not a bare wildcard")

    paths = body.get("paths") if isinstance(body.get("paths"), dict) else {}
    allow = _text_list(paths.get("allow"), "paths.allow", problems, required=True, pattern=_PATH)
    deny = _text_list(paths.get("deny"), "paths.deny", problems, required=False, pattern=_PATH)
    _check_allow(allow, problems)

    present = [kind for kind in CHANGE_KINDS if body.get(kind) is not None]
    if len(present) != 1:
        problems.append("choose what the analyser may change: exactly one of quantity, number or edit")
    kind = present[0] if len(present) == 1 else None
    files_cap, lines_cap = (EDIT_MAX_FILES, EDIT_MAX_CHANGED_LINES) if kind == "edit" else (MAX_FILES, MAX_CHANGED_LINES)
    max_files = _positive_int(body, "max_files", files_cap, problems)
    max_changed_lines = _positive_int(body, "max_changed_lines", lines_cap, problems)

    change: dict[str, Any] = {}
    if kind is not None:
        if isinstance(body[kind], dict):
            change = {kind: _BLOCKS[kind](body[kind], problems)}
        else:
            problems.append(f"{kind} must be an object")

    instructions = body.get("instructions")
    instructions = instructions.strip() if isinstance(instructions, str) else ""
    if not (MIN_INSTRUCTIONS <= len(instructions) <= MAX_INSTRUCTIONS):
        problems.append(f"instructions must be {MIN_INSTRUCTIONS}-{MAX_INSTRUCTIONS} characters: tell the model what to find and what to change")

    if problems:
        raise RunbookInvalid(problems)
    return {
        "name": name,
        "description": description.strip(),
        "enabled": enabled,
        "mode": mode,
        "match": {"failure_families": families, "namespaces": namespaces, "workloads": workloads},
        "paths": {"allow": allow, "deny": deny},
        "max_files": max_files,
        "max_changed_lines": max_changed_lines,
        **change,
        "instructions": instructions,
    }
