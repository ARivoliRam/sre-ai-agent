"""Deterministic checks on a change before it leaves the pod.

The model only proposes edits; this module decides whether they are allowed. What counts as allowed is the runbook's rule: a plain
increase of one resource quantity, a bounded change of one number, or an edit of existing lines (optionally adding or removing
lines). Whatever the rule, files outside the allowed paths, added or deleted files, too many files or lines and credentials are
rejected, whatever the model says about them.
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Iterable

# Never writable, whatever a recipe allows: state, locks, downloaded modules, backend wiring, the pipelines that deploy this repo.
ALWAYS_DENY = (
    ".git/**",
    "**/.terraform/**",
    "**/.terraform.lock.hcl",
    "**/*.tfstate",
    "**/*.tfstate.*",
    "**/backend_config.tfvars",
    ".pipeline/**",
    ".github/**",
    "**/*.pem",
    "**/*.key",
)

_BINARY_UNITS = {"Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40, "Pi": 2**50, "Ei": 2**60}
_DECIMAL_UNITS = {"k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15, "E": 1e18}
_QUANTITY = re.compile(r"(?<![A-Za-z0-9_.\-])(\d+(?:\.\d+)?)(Ki|Mi|Gi|Ti|Pi|Ei|k|M|G|T|P|E|m)?(?![A-Za-z0-9_.])")
# A plain number with an optional short unit (30s, 5, 10%), for the numeric-value rule.
_NUMBER = re.compile(r"(?<![A-Za-z0-9_.\-])(-?\d+(?:\.\d+)?)([A-Za-z]{1,2}|%)?(?![A-Za-z0-9_.])")
_ENVIRONMENT = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")

_SECRETS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|pat)\b\s*[:=]\s*[\"']?[A-Za-z0-9+/=_\-]{16,}"),
)


@dataclass(frozen=True)
class FileChange:
    path: str
    old: str | None  # None: the file did not exist
    new: str | None  # None: the file was deleted


@lru_cache(maxsize=256)
def _regex(pattern: str) -> re.Pattern:
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def matches(path: str, patterns: Iterable[str]) -> bool:
    return any(_regex(p).match(path) for p in patterns)


def unsafe_path(path: str) -> bool:
    return not path or path.startswith("/") or "\\" in path or "\x00" in path or any(part in ("..", ".", "") for part in path.split("/"))


def path_allowed(path: str, allow: Iterable[str], deny: Iterable[str] = ()) -> bool:
    if unsafe_path(path) or matches(path, ALWAYS_DENY) or matches(path, deny):
        return False
    return matches(path, allow)


def expand_environment(patterns: Iterable[str], environment: str) -> tuple[str, ...]:
    """Fill `{environment}`; a pattern that needs it is dropped when the incident carries no valid environment name."""
    valid = bool(_ENVIRONMENT.match(environment or ""))
    return tuple(p.replace("{environment}", environment) for p in patterns if valid or "{environment}" not in p)


def parse_quantity(number: str, unit: str | None, resource: str) -> float | None:
    """Value in bytes (memory) or cores (cpu); None when the token does not look like a quantity of that resource."""
    value, unit = float(number), unit or ""
    if resource == "memory":
        if unit in _BINARY_UNITS:
            return value * _BINARY_UNITS[unit]
        if unit in _DECIMAL_UNITS:
            return value * _DECIMAL_UNITS[unit]
        return value if unit == "" and value >= 1_000_000 else None
    if resource == "cpu":
        if unit == "m":
            return value / 1000
        return value if unit == "" and value <= 256 else None
    raise ValueError(f"unsupported resource {resource!r}")


def parse_quantity_text(text: str, resource: str) -> float:
    match = _QUANTITY.fullmatch(text.strip())
    parsed = parse_quantity(match.group(1), match.group(2), resource) if match else None
    if parsed is None:
        raise ValueError(f"{text!r} is not a valid {resource} quantity")
    return parsed


@dataclass(frozen=True)
class QuantityRule:
    resource: str
    key_patterns: tuple[str, ...]
    max_factor: float
    absolute_max: float


def check_quantity_line(old: str, new: str, rule: QuantityRule) -> str | None:
    if not any(key in new.lower() for key in rule.key_patterns):
        return f"line does not name {'/'.join(rule.key_patterns)}"
    old_tokens, new_tokens = list(_QUANTITY.finditer(old)), list(_QUANTITY.finditer(new))
    if len(old_tokens) != len(new_tokens) or _QUANTITY.sub("\0", old) != _QUANTITY.sub("\0", new):
        return "line changed by more than a quantity"
    changed = [(o, n) for o, n in zip(old_tokens, new_tokens) if o.group(0) != n.group(0)]
    if len(changed) != 1:
        return "exactly one quantity must change on a line"
    before = parse_quantity(changed[0][0].group(1), changed[0][0].group(2), rule.resource)
    after = parse_quantity(changed[0][1].group(1), changed[0][1].group(2), rule.resource)
    if before is None or after is None:
        return f"{changed[0][0].group(0)} -> {changed[0][1].group(0)} is not a {rule.resource} quantity"
    if after <= before:
        return f"{changed[0][0].group(0)} -> {changed[0][1].group(0)} is not an increase"
    if after > before * rule.max_factor:
        return f"{changed[0][0].group(0)} -> {changed[0][1].group(0)} exceeds {rule.max_factor:g}x the current value"
    if after > rule.absolute_max:
        return f"{changed[0][1].group(0)} exceeds the absolute cap for {rule.resource}"
    return None


@dataclass(frozen=True)
class NumberRule:
    """One number on a line that names a key may change, in one direction, within bounds (replicas, timeouts, retries)."""

    key_patterns: tuple[str, ...]
    direction: str  # increase, decrease or either
    minimum: float | None
    maximum: float | None


@dataclass(frozen=True)
class EditRule:
    """Any edit of the allowed files, bounded only by the runbook's file and line budgets; `allow_added_removed` lets lines come and go."""

    allow_added_removed: bool = False


ChangeRule = QuantityRule | NumberRule | EditRule


def check_number_line(old: str, new: str, rule: NumberRule) -> str | None:
    if not any(key in new.lower() for key in rule.key_patterns):
        return f"line does not name {'/'.join(rule.key_patterns)}"
    old_tokens, new_tokens = list(_NUMBER.finditer(old)), list(_NUMBER.finditer(new))
    if len(old_tokens) != len(new_tokens) or _NUMBER.sub("\0", old) != _NUMBER.sub("\0", new):
        return "line changed by more than a number"
    changed = [(o, n) for o, n in zip(old_tokens, new_tokens) if o.group(0) != n.group(0)]
    if len(changed) != 1:
        return "exactly one number must change on a line"
    (was, now) = changed[0]
    label = f"{was.group(0)} -> {now.group(0)}"
    if was.group(2) != now.group(2):
        return f"{label} changes the unit"
    before, after = float(was.group(1)), float(now.group(1))
    if rule.direction == "increase" and after <= before:
        return f"{label} is not an increase"
    if rule.direction == "decrease" and after >= before:
        return f"{label} is not a decrease"
    if rule.maximum is not None and after > rule.maximum:
        return f"{now.group(0)} is above the maximum of {rule.maximum:g}"
    if rule.minimum is not None and after < rule.minimum:
        return f"{now.group(0)} is below the minimum of {rule.minimum:g}"
    return None


def check_line(old: str, new: str, rule: ChangeRule) -> str | None:
    """Why replacing `old` with `new` breaks the rule; None when it does not. An edit rule has no per-line condition."""
    if isinstance(rule, QuantityRule):
        return check_quantity_line(old, new, rule)
    if isinstance(rule, NumberRule):
        return check_number_line(old, new, rule)
    return None


def _lines(text: str) -> list[str]:
    return text.splitlines()


def validate(
    changes: list[FileChange],
    *,
    allow: Iterable[str],
    deny: Iterable[str],
    max_files: int,
    max_changed_lines: int,
    rule: ChangeRule,
    within: Iterable[str] = (),
) -> list[str]:
    """Every reason the change must not be published; empty means it may be. `within` is the route's configuration path (empty: any)."""
    allow, deny, within = tuple(allow), tuple(deny), tuple(within)
    lines_may_come_and_go = isinstance(rule, EditRule) and rule.allow_added_removed
    problems: list[str] = []
    if len(changes) > max_files:
        problems.append(f"{len(changes)} files changed, at most {max_files} allowed")
    changed_lines = 0
    for change in changes:
        if not path_allowed(change.path, allow, deny):
            problems.append(f"{change.path}: path is not writable for this recipe")
            continue
        if within and not matches(change.path, within):
            problems.append(f"{change.path}: outside the configuration path of the route")
            continue
        if change.old is None or change.new is None:
            problems.append(f"{change.path}: files may be edited, not added or deleted")
            continue
        old, new = _lines(change.old), _lines(change.new)
        for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
            if tag == "equal":
                continue
            replaced = tag == "replace" and i2 - i1 == j2 - j1
            if not replaced and not lines_may_come_and_go:
                problems.append(f"{change.path}:{i1 + 1}: lines were added or removed, only a value may change")
                continue
            changed_lines += max(i2 - i1, j2 - j1)
            if replaced:
                for offset in range(j2 - j1):
                    reason = check_line(old[i1 + offset], new[j1 + offset], rule)
                    if reason:
                        problems.append(f"{change.path}:{i1 + offset + 1}: {reason}")
            for index in range(j1, j2):
                if any(pattern.search(new[index]) for pattern in _SECRETS):
                    problems.append(f"{change.path}:{index + 1}: the new line looks like a credential")
    if changed_lines > max_changed_lines:
        problems.append(f"{changed_lines} lines changed, at most {max_changed_lines} allowed")
    return problems


def unified_diff(changes: list[FileChange], limit: int = 6000) -> str:
    parts = []
    for change in changes:
        parts.extend(
            difflib.unified_diff(
                _lines(change.old or ""), _lines(change.new or ""), f"a/{change.path}", f"b/{change.path}", lineterm="", n=2
            )
        )
    text = "\n".join(parts)
    return text if len(text) <= limit else text[:limit] + "\n... (truncated)"
