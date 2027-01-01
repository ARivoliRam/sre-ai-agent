"""What failed in a pipeline run: the compiler, restore and build errors of its failed steps, and what the common ones mean.

The pipeline log is untrusted text from a build: only lines that carry a known error code are kept, each cut short, and the output is data.
"""
from __future__ import annotations

import re

MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_LINES = 40
MAX_LENGTH = 400

_CODE = re.compile(r"\b(?P<code>(?:NU|CS|MSB|NETSDK|CA|IDE|BC|FS|TF|TS|NG)\d{3,5})\b")
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_STAMP = re.compile(r"^\d{4}-\d\d-\d\dT[\d:.]+Z\s*")
_INCOMPATIBLE = re.compile(r"Package (?P<package>\S+) (?P<version>\S+) is not compatible with (?P<project>\S+) .*?supports: (?P<supports>.+?)(?:\s*$)")
_PROJECT = re.compile(r"(?:Errors in|error.*?\[)\s*(?P<path>[^\]\s]+\.(?:csproj|fsproj|vbproj|sln))")

HINTS = {
    "NU1202": "A package version needs a newer target framework than the project uses: move the project to that framework or keep the package below that major version.",
    "NU1102": "No version of the package matches the requested range in the configured feed: check the feed has the version.",
    "NU1101": "The package is not in the configured feed at all.",
    "NU1103": "Only pre-release versions of the package exist in the feed for the requested range.",
    "NU1301": "The feed could not be reached or refused the credentials.",
    "NU1605": "A package downgrade: two dependencies need different versions of the same package; align them.",
    "NU1608": "A dependency constraint is violated by the chosen package version.",
    "NU1903": "A package with a known high-severity vulnerability is referenced.",
    "NU1904": "A package with a known critical vulnerability is referenced.",
    "CS0246": "A type or namespace is missing: a package was removed or renamed, or a using directive is no longer valid.",
    "CS0103": "A name no longer exists in this context: an API was renamed or removed by the upgrade.",
    "CS1061": "A member no longer exists on the type: an API was changed or removed by the upgrade.",
    "CS0234": "A namespace member is missing: the package layout changed.",
    "CS0619": "The code uses an API the new version marks as obsolete with an error.",
    "NETSDK1045": "The installed .NET SDK is older than the target framework: the build agent needs the newer SDK.",
    "NETSDK1100": "The target platform cannot be built on this agent.",
}


def _clean(line: str) -> str:
    return _STAMP.sub("", _ANSI.sub("", line)).replace("##[error]", "").strip()[:MAX_LENGTH]


def extract_errors(text: str) -> list[dict]:
    """The distinct error lines of a log that carry an error code, each with its code and how often it appeared (at most MAX_LINES)."""
    seen: dict[str, dict] = {}
    for raw in text.splitlines():
        line = _clean(raw)
        if not line or " warning " in line.lower() and "error" not in line.lower():
            continue
        found = _CODE.search(line)
        if not found or "error" not in line.lower() and not line.startswith(found.group("code")):
            continue
        key = line
        if key in seen:
            seen[key]["count"] += 1
        elif len(seen) < MAX_LINES:
            seen[key] = {"code": found.group("code"), "message": line, "count": 1}
    return list(seen.values())


def incompatible_packages(errors: list[dict]) -> list[dict]:
    """The NU1202 errors as data: the package, its version, the framework of the project and what the package supports."""
    out: dict[tuple, dict] = {}
    for error in errors:
        match = _INCOMPATIBLE.search(error["message"])
        if match:
            key = (match["package"], match["version"])
            out.setdefault(key, {"package": match["package"], "version": match["version"], "project_framework": match["project"].strip("()"), "supports": match["supports"].strip()})
    return list(out.values())


def hints_for(errors: list[dict]) -> list[str]:
    codes = list(dict.fromkeys(e["code"] for e in errors))
    return [f"{code}: {HINTS[code]}" for code in codes if code in HINTS]
