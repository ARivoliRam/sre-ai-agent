"""A .NET major upgrade as deterministic edits: the target framework of the projects and the packages that are versioned with the framework.

No model is involved. The analyser moves `net10.0` to `net11.0` in project files, and bumps a package only when it belongs to a framework family
(Microsoft.EntityFrameworkCore, Microsoft.Extensions, Microsoft.AspNetCore, System, ...), sits on the old framework major today and the feed has a
stable release of the new major. Everything else is reported, not guessed: code that needs API changes, the SDK pin in global.json and in the
pipeline, the base images of Dockerfiles. The result is a draft pull request; the pipeline of the repository builds it and a person decides.
"""
from __future__ import annotations

import gzip
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Callable

# Files the upgrade may change; everything else in the repository is left alone, whatever the scope allows.
ALLOW = ("**/*.csproj", "**/*.fsproj", "**/*.vbproj", "**/Directory.Build.props", "**/Directory.Packages.props")
# Packages released with the framework share its major version (EF Core 10.x goes with net10.0).
FAMILIES = ("Microsoft.EntityFrameworkCore", "Microsoft.Extensions.", "Microsoft.AspNetCore.", "Microsoft.NET.", "System.")
MAX_PAGES = 40
MAX_BYTES = 8 * 1024 * 1024

_FRAMEWORK = re.compile(r"^net(\d{1,2})\.0$")
_TOKEN = re.compile(r"^net(\d{1,2})\.0(-[A-Za-z0-9.]+)?$")
_TFM = re.compile(r"(<TargetFrameworks?>)([^<]*)(</TargetFrameworks?>)")
_REFERENCE = re.compile(r"<(?P<tag>PackageReference|PackageVersion)\b(?P<attrs>[^>]*?)(?P<close>/?)>")
_ATTR = re.compile(r"""\b(?P<key>Include|Update|Version)\s*=\s*(?P<quote>["'])(?P<value>.*?)(?P=quote)""", re.S)
_CHILD_VERSION = re.compile(r"<Version>(?P<value>[^<]*)</Version>")
_STABLE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:\.\d+)?$")


def framework_major(framework: str) -> int | None:
    found = _FRAMEWORK.match(framework.strip())
    return int(found.group(1)) if found else None


def _stable(version: str) -> tuple[int, int, int] | None:
    found = _STABLE.match(version.strip())
    return (int(found.group(1)), int(found.group(2)), int(found.group(3))) if found else None


def detect_framework(files: dict[str, str], below: int) -> int | None:
    """The highest net<N>.0 major the projects target today that is below the target (the framework they move away from)."""
    majors = {int(m.group(1)) for text in files.values() for t in _TFM.finditer(text) for part in t.group(2).split(";") if (m := _TOKEN.match(part.strip())) and int(m.group(1)) < below}
    return max(majors) if majors else None


def retarget(text: str, from_major: int, to_major: int) -> tuple[str, int]:
    """Move every net<from>.0 target of the project to net<to>.0 (keeping a platform suffix such as -windows); returns the new text and how many were moved."""
    moved = 0

    def swap(match: re.Match) -> str:
        nonlocal moved
        parts, out = [p for p in match.group(2).split(";")], []
        for part in parts:
            token = _TOKEN.match(part.strip())
            if token and int(token.group(1)) == from_major:
                part = part.replace(f"net{from_major}.0", f"net{to_major}.0", 1)
                moved += 1
            if part.strip() not in [o.strip() for o in out] or not part.strip():
                out.append(part)
        return f"{match.group(1)}{';'.join(out)}{match.group(3)}"

    return _TFM.sub(swap, text), moved


@dataclass(frozen=True)
class Reference:
    name: str
    version: str
    start: int  # span of the version text in the file
    end: int


def references(text: str) -> list[Reference]:
    """PackageReference and PackageVersion elements with a literal version (an attribute or a child element); a property or a range is not listed."""
    out: list[Reference] = []
    for match in _REFERENCE.finditer(text):
        attrs = {a.group("key"): a for a in _ATTR.finditer(match.group("attrs"))}
        name = (attrs.get("Include") or attrs.get("Update"))
        if name is None:
            continue
        version = attrs.get("Version")
        if version is not None:
            base = match.start("attrs") + version.start("value")
            out.append(Reference(name.group("value"), version.group("value"), base, match.start("attrs") + version.end("value")))
        elif not match.group("close"):
            closing = text.find(f"</{match.group('tag')}>", match.end())
            child = _CHILD_VERSION.search(text, match.end(), closing if closing != -1 else len(text))
            if child:
                out.append(Reference(name.group("value"), child.group("value"), child.start("value"), child.end("value")))
    return out


class NuGetVersions:
    """Published versions of a package, from a NuGet v3 feed: a private one with basic credentials (sent to that host only) or nuget.org."""

    def __init__(self, feed_url: str = "", username: str = "", password: str = "", *, opener: Callable | None = None, timeout: float = 15.0) -> None:
        self.index = self._index_url(feed_url)
        self._auth = None
        if username and password and feed_url:
            import base64

            self._auth = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()
        self._host = urllib.parse.urlsplit(self.index).netloc
        self._open, self._timeout = opener or urllib.request.urlopen, timeout
        self._registrations: str | None = None
        self._cache: dict[str, list[str]] = {}

    @staticmethod
    def _index_url(feed_url: str) -> str:
        url = (feed_url or "https://api.nuget.org/v3/index.json").strip().rstrip("/")
        if url.endswith("index.json"):
            return url
        if "/api/nuget/" in url and "/api/nuget/v3/" not in url:  # a JFrog repository URL: its v3 service index lives under /api/nuget/v3/<repo>
            url = url.replace("/api/nuget/", "/api/nuget/v3/", 1)
        return url + "/index.json"

    def _get(self, url: str) -> dict:
        if urllib.parse.urlsplit(url).netloc != self._host:
            raise ValueError("the feed pointed to another host")
        headers = {"Accept": "application/json", "Accept-Encoding": "gzip"}
        if self._auth:
            headers["Authorization"] = self._auth
        with self._open(urllib.request.Request(url, headers=headers), timeout=self._timeout) as response:
            raw = response.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("the feed answered with too much data")
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        return json.loads(raw)

    def versions(self, name: str) -> list[str]:
        key = name.lower()
        if key in self._cache:
            return self._cache[key]
        if self._registrations is None:
            resources = self._get(self.index).get("resources") or []
            self._registrations = next((r["@id"] for r in resources if r.get("@type") == "RegistrationsBaseUrl"), "")
            if not self._registrations:
                raise ValueError("the feed has no RegistrationsBaseUrl")
        found: list[str] = []
        try:
            root = self._get(f"{self._registrations.rstrip('/')}/{urllib.parse.quote(key)}/index.json")
            for page in (root.get("items") or [])[:MAX_PAGES]:
                items = page.get("items")
                if items is None:
                    items = self._get(page["@id"]).get("items") or []
                found += [str(i["catalogEntry"]["version"]) for i in items if (i.get("catalogEntry") or {}).get("version")]
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
        self._cache[key] = found
        return found

    def newest_of_major(self, name: str, major: int) -> str | None:
        stable = [(s, v) for v in self.versions(name) if (s := _stable(v)) and s[0] == major]
        return max(stable)[1] if stable else None


@dataclass
class UpgradePlan:
    from_major: int
    to_major: int
    files: dict[str, str] = field(default_factory=dict)  # path -> new text, only changed files
    retargeted: list[dict] = field(default_factory=list)
    bumped: list[dict] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"from_framework": f"net{self.from_major}.0", "to_framework": f"net{self.to_major}.0", "retargeted": self.retargeted, "bumped": self.bumped, "skipped": self.skipped}


def belongs(name: str, extra: tuple[str, ...]) -> bool:
    return any(name.startswith(prefix) for prefix in FAMILIES) or any(fnmatchcase(name.lower(), pattern.lower()) for pattern in extra)


def plan_upgrade(files: dict[str, str], *, from_major: int, to_major: int, versions: NuGetVersions, extra: tuple[str, ...] = ()) -> UpgradePlan:
    """The edits that move the projects from net<from_major>.0 to net<to_major>.0 and the framework-bound packages to the new major."""
    plan = UpgradePlan(from_major, to_major)
    latest: dict[str, str | None] = {}
    for path, text in sorted(files.items()):
        new, moved = retarget(text, from_major, to_major)
        if moved:
            plan.retargeted.append({"file": path, "targets": moved})
        edits: list[tuple[int, int, str]] = []
        for ref in references(new):
            current = _stable(ref.version)
            if current is None or not belongs(ref.name, extra) or current[0] != from_major:
                if current is None and belongs(ref.name, extra) and not ref.version.startswith("$"):
                    plan.skipped.append(f"{path}: {ref.name} {ref.version} is not a plain version")
                continue
            if ref.name not in latest:
                try:
                    latest[ref.name] = versions.newest_of_major(ref.name, to_major)
                except (OSError, ValueError) as exc:
                    latest[ref.name] = None
                    plan.skipped.append(f"{ref.name}: the feed could not be read ({type(exc).__name__})")
                    continue
            target = latest[ref.name]
            if target is None:
                if not any(s.startswith(f"{ref.name}:") for s in plan.skipped):
                    plan.skipped.append(f"{ref.name}: no stable {to_major}.x release in the feed, kept at {ref.version}")
                continue
            edits.append((ref.start, ref.end, target))
            plan.bumped.append({"file": path, "package": ref.name, "from": ref.version, "to": target})
        for start, end, version in sorted(edits, reverse=True):
            new = new[:start] + version + new[end:]
        if new != text:
            plan.files[path] = new
    return plan


_SDK_PIN = re.compile(r"(?i)\b(UseDotNet@\d|dotnet-version|DotNetVersion|dotnetVersion|\"sdk\"|\"version\"\s*:\s*\"\d+\.\d+\.\d+\")")
_BASE_IMAGE = re.compile(r"(?i)^\s*(FROM|image:)\s+.*mcr\.microsoft\.com/dotnet/\S+")


def manual_follow_ups(tracked: list[str], read: Callable[[str], str | None], to_major: int) -> list[str]:
    """What the upgrade does not change but a person has to: the SDK pin, the pipeline's SDK and the base images of Dockerfiles."""
    notes: list[str] = []
    if "global.json" in tracked:
        notes.append(f"`global.json` pins the SDK: set an SDK {to_major}.x version.")
    for path in tracked:
        name = path.rsplit("/", 1)[-1].lower()
        if name.endswith((".yml", ".yaml")) and (path.startswith(".pipeline/") or "pipeline" in name or "azure" in name):
            text = read(path) or ""
            lines = [f"{n}" for n, line in enumerate(text.splitlines(), 1) if _SDK_PIN.search(line)]
            if lines:
                notes.append(f"`{path}` installs or pins a .NET SDK (line {', '.join(lines[:3])}): the build agent needs SDK {to_major}.x.")
        if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
            text = read(path) or ""
            lines = [f"{n}" for n, line in enumerate(text.splitlines(), 1) if _BASE_IMAGE.search(line)]
            if lines:
                notes.append(f"`{path}` uses a .NET base image (line {', '.join(lines[:3])}): move it to {to_major}.0.")
    notes.append("Code that the new packages break (removed or renamed APIs) is not changed; read the build errors of the pull request with `get_pr_build_errors`.")
    return notes
