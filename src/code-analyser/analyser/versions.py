"""Terraform version pins in HCL text, and the rule that decides whether bumping one is allowed.

The scanner reads only what a change needs: module blocks (`source`, `version`), `required_version` and the providers of
`required_providers`. It is line based on purpose: an edit replaces the quoted constraint on one line and nothing else, so the
diff stays a one-line change that the guard can check.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

_CONSTRAINT = re.compile(r"^(?P<op>=|!=|>=|<=|>|<|~>)?\s*(?P<v>v?)(?P<num>\d+(?:\.\d+){0,2})(?P<rest>[-+][0-9A-Za-z.\-+]*)?$")
_TARGET = re.compile(r"^(?P<v>v?)(?P<num>\d+\.\d+\.\d+)$")
_LEVELS = ("patch", "minor", "major")

_MODULE_OPEN = re.compile(r'^\s*module\s+"([^"]+)"\s*\{')
_TERRAFORM_OPEN = re.compile(r"^\s*terraform\s*\{")
_PROVIDERS_OPEN = re.compile(r"^\s*required_providers\s*\{")
_PROVIDER_OBJECT_OPEN = re.compile(r'^\s*"?([A-Za-z0-9_-]+)"?\s*=\s*\{')
_PROVIDER_SHORTHAND = re.compile(r'^\s*"?([A-Za-z0-9_-]+)"?\s*=\s*"([^"]+)"\s*$')
_ATTRIBUTE = re.compile(r'^\s*(source|version|required_version)\s*=\s*"([^"]*)"')
_INLINE = re.compile(r'(source|version)\s*=\s*"([^"]*)"')


@dataclass(frozen=True)
class Pin:
    kind: str  # module, provider or terraform
    name: str  # module label, provider local name, or "terraform"
    source: str  # module source or provider source; empty for terraform and for a provider given as a bare constraint
    constraint: str  # the text inside the quotes
    path: str
    line: int  # 1-based line that holds the constraint

    def as_dict(self) -> dict:
        return {"kind": self.kind, "name": self.name, "source": self.source, "constraint": self.constraint, "file": self.path, "line": self.line}


@dataclass(frozen=True)
class Constraint:
    op: str
    prefix: str  # "v" when the pin is written v1.2.3
    parts: tuple[int, ...]
    rest: str  # pre-release or build suffix

    @property
    def exact(self) -> bool:
        return self.op in ("", "=")


def parse_constraint(text: str) -> Constraint | None:
    """A single constraint (`1.2.3`, `~> 5.0`, `>= 1.9.2`, `v4.3.0`); None for lists such as `>= 1.0, < 2.0` or anything else."""
    match = _CONSTRAINT.match(text.strip())
    if not match:
        return None
    return Constraint(match.group("op") or "", match.group("v"), tuple(int(p) for p in match.group("num").split(".")), match.group("rest") or "")


def parse_target(text: str) -> tuple[int, int, int] | None:
    match = _TARGET.match(text.strip())
    if not match:
        return None
    major, minor, patch = (int(p) for p in match.group("num").split("."))
    return major, minor, patch


def _padded(parts: tuple[int, ...]) -> tuple[int, int, int]:
    return (parts + (0, 0, 0))[:3]  # type: ignore[return-value]


def bump_level(old: tuple[int, ...], new: tuple[int, ...]) -> str | None:
    """How big the step from `old` to `new` is; None when `new` is not above `old`."""
    a, b = _padded(old), _padded(new)
    if b <= a:
        return None
    if b[0] != a[0]:
        return "major"
    return "minor" if b[1] != a[1] else "patch"


def new_constraint(old: Constraint, target: tuple[int, int, int], target_text: str) -> str:
    """The constraint written with the target version: same operator, same `v` prefix and as many components as the old one had."""
    prefix = old.prefix if old.prefix else ("v" if target_text.startswith("v") and not old.op else "")
    parts = target[: len(old.parts)] if old.parts else target
    text = ".".join(str(p) for p in parts)
    op = f"{old.op} " if old.op and old.op != "=" else ""
    return f"{op}{prefix}{text}"


def _strip(code: str) -> str:
    """The line without quoted text and comments, for counting braces and recognising block openers."""
    out, quote, i = [], False, 0
    while i < len(code):
        ch = code[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                quote = False
            i += 1
            continue
        if ch == '"':
            quote = True
        elif ch == "#" or code.startswith("//", i):
            break
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _without_comment(line: str) -> str:
    quote, i = False, 0
    while i < len(line):
        ch = line[i]
        if quote and ch == "\\":
            i += 2
            continue
        if ch == '"':
            quote = not quote
        elif not quote and (ch == "#" or line.startswith("//", i)):
            return line[:i]
        i += 1
    return line


def scan_terraform(path: str, text: str) -> list[Pin]:
    """Every version constraint written as a string literal in one Terraform file."""
    pins: list[Pin] = []
    stack: list[tuple[str, str]] = []  # (kind, label) of every open block
    sources: dict[int, str] = {}  # block depth -> its `source`
    versions: dict[int, list[tuple[str, int]]] = {}  # block depth -> its `version` literals, reported once the source is known
    for number, raw in enumerate(text.splitlines(), start=1):
        line = _without_comment(raw)
        top = stack[-1][0] if stack else ""
        opener: tuple[str, str, int] | None = None
        if not stack and (m := _MODULE_OPEN.match(line)):
            opener = ("module", m.group(1), m.end())
        elif not stack and (m := _TERRAFORM_OPEN.match(line)):
            opener = ("terraform", "", m.end())
        elif top == "terraform" and (m := _PROVIDERS_OPEN.match(line)):
            opener = ("providers", "", m.end())
        elif top == "providers" and (m := _PROVIDER_OBJECT_OPEN.match(line)):
            if _strip(line).count("}") >= 1:  # one-line object: aws = { source = "...", version = "..." }
                found = dict(_INLINE.findall(line[line.find("{") + 1 :]))
                if "version" in found:
                    pins.append(Pin("provider", m.group(1), found.get("source", ""), found["version"], path, number))
                continue
            opener = ("provider", m.group(1), m.end())
        elif top == "providers" and (m := _PROVIDER_SHORTHAND.match(line)):
            pins.append(Pin("provider", m.group(1), "", m.group(2), path, number))
            continue
        remainder = line
        if opener:
            kind, label, end = opener
            stack.append((kind, label))
            if kind in ("module", "provider"):
                sources[len(stack)], versions[len(stack)] = "", []
            remainder = line[end:]
        elif stack and (attribute := _ATTRIBUTE.match(line)):
            kind, depth = stack[-1][0], len(stack)
            key, value = attribute.groups()
            if kind == "terraform" and key == "required_version":
                pins.append(Pin("terraform", "terraform", "", value, path, number))
            elif kind in ("module", "provider") and key == "source":
                sources[depth] = value
            elif kind in ("module", "provider") and key == "version":
                versions[depth].append((value, number))
        for ch in _strip(remainder):
            if ch == "{":
                stack.append(("other", ""))
            elif ch == "}" and stack:
                kind, label = stack.pop()
                depth = len(stack) + 1
                if kind in ("module", "provider"):
                    source = sources.pop(depth, "")
                    for value, at in versions.pop(depth, []):
                        pins.append(Pin(kind, label, source, value, path, at))
    return pins


def check_version_change(old_line: str, new_line: str, *, max_bump: str) -> str | None:
    """Why replacing `old_line` with `new_line` is not an allowed bump; None when it is.

    Exactly one quoted constraint may differ, it must go up, and the step must not exceed `max_bump` (patch, minor or major).
    """
    quoted = re.compile(r'"([^"]*)"')
    old_strings, new_strings = quoted.findall(old_line), quoted.findall(new_line)
    if quoted.sub('""', old_line) != quoted.sub('""', new_line) or len(old_strings) != len(new_strings):
        return "the line changed by more than a version"
    changed = [(o, n) for o, n in zip(old_strings, new_strings) if o != n]
    if len(changed) != 1:
        return "exactly one version must change on a line"
    was, now = parse_constraint(changed[0][0]), parse_constraint(changed[0][1])
    if was is None or now is None:
        return f"{changed[0][0]!r} -> {changed[0][1]!r} is not a single version constraint"
    if was.op != now.op:
        return "the constraint operator changed"
    level = bump_level(was.parts, now.parts)
    if level is None:
        return f"{changed[0][0]} -> {changed[0][1]} is not an increase"
    if _LEVELS.index(level) > _LEVELS.index(max_bump):
        return f"{changed[0][0]} -> {changed[0][1]} is a {level} update, the limit is {max_bump}"
    return None
