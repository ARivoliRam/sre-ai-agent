"""The newest release of a deployed container image: what the task of a third-party image has to move to.

The incident engine asks (GET /v1/latest-image) and puts the answer into the change request as the change that is needed; where the pin is
written and how much may change stay with the runbook and the repository map. Nothing here edits a file or opens a pull request. The image
reference comes from a running pod, so only public registry hosts are called, anonymously, on port 443, without following redirects.

The same goes for a tool that a Dockerfile downloads (GET /v1/latest-tool-release): only the sources of `TOOL_SOURCES` are called, never an
address that a caller names.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Callable

from .service import Unavailable

MAX_TAG_PAGES = 40  # 1000 tags a page; a longer list is not read in part, because a partial list cannot say which release is the newest
TAG_LIST_SECONDS = 30.0
_DOCKER_HUB = ("docker.io", "index.docker.io", "registry-1.docker.io")
_PATH = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$")
_TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
_VERSION = re.compile(r"^(?P<v>v?)(?P<nums>\d+(?:\.\d+){0,3})(?P<suffix>(?:[-_][A-Za-z0-9._-]+)?)$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_PRIVATE_SUFFIXES = (".local", ".internal", ".svc", ".localhost", ".lan", ".home", ".corp")
_MANIFEST_TYPES = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)


class ImageRegistryError(Exception):
    """The registry could not tell us; `retriable` says whether asking again later can help (a timeout) or not (it wants credentials)."""

    def __init__(self, message: str, *, retriable: bool = False) -> None:
        super().__init__(message)
        self.retriable = retriable


# ---------------------------------------------------------------------------------------------------------------------- references
@dataclass(frozen=True)
class ImageRef:
    host: str  # docker.io for Docker Hub
    path: str  # grafana/mcp-grafana, library/nginx for an official image
    tag: str = ""
    digest: str = ""

    @property
    def name(self) -> str:
        return f"{self.host}/{self.path}"

    @property
    def api_host(self) -> str:
        return "registry-1.docker.io" if self.host == "docker.io" else self.host


def parse_image(ref: str) -> ImageRef | None:
    text = ref.strip()
    if _DIGEST.match(text):  # a bare digest names no repository
        return None
    digest = ""
    if "@" in text:
        text, digest = text.split("@", 1)
        if not _DIGEST.match(digest):
            return None
    tag = ""
    if ":" in text.rsplit("/", 1)[-1]:
        text, tag = text.rsplit(":", 1)
        if not _TAG.match(tag):
            return None
    parts = text.split("/")
    host = ""
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        host, parts = parts[0].lower(), parts[1:]
    path = "/".join(parts).lower()
    host = host or "docker.io"
    if host in _DOCKER_HUB:
        host = "docker.io"
        if "/" not in path:
            path = f"library/{path}"
    if not _PATH.match(path):
        return None
    return ImageRef(host, path, tag, digest)


def public_registry_host(host: str) -> bool:
    """Only a public registry host may be called: the reference comes from a running pod, so it must not steer the analyser to an internal address."""
    name, _, port = host.lower().partition(":")
    if port and port != "443":
        return False
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+", name) or re.fullmatch(r"[\d.]+", name):
        return False
    return not name.endswith(_PRIVATE_SUFFIXES)


# ---------------------------------------------------------------------------------------------------------------------- versions
def parse_tag(tag: str) -> tuple[str, tuple[int, ...], str] | None:
    """(prefix, numbers, suffix) of a version tag such as 1.3.0, v0.8.1 or 2.3.0-alpine; None for latest, a digest, a date or a hash."""
    match = _VERSION.match(tag)
    if not match:
        return None
    numbers = tuple(int(n) for n in match.group("nums").split("."))
    if any(n > 99_999_999 for n in numbers):  # a date (20261111) or a build number is not a release number
        return None
    return match.group("v"), numbers, match.group("suffix")


@dataclass(frozen=True)
class Choice:
    tag: str
    bump: str  # major, minor or patch
    checked: int
    same_major: str = ""  # the newest release of the current major when the choice jumps to another one


def _bump(old: tuple[int, ...], new: tuple[int, ...]) -> str:
    if new[0] != old[0]:
        return "major"
    return "minor" if len(new) > 1 and new[1] != old[1] else "patch"


def newest_tag(current: str, tags: list[str]) -> Choice | None:
    """The newest stable release of the same line: same `v` prefix, same variant suffix (`-alpine`) and the same number of version parts."""
    here = parse_tag(current)
    if here is None:
        return None
    prefix, numbers, suffix = here
    better = []
    for tag in tags:
        parsed = parse_tag(tag)
        if parsed and parsed[0] == prefix and parsed[2] == suffix and len(parsed[1]) == len(numbers) and parsed[1] > numbers:
            better.append((parsed[1], tag))
    if not better:
        return None
    best = max(better)
    same = max((c for c in better if c[0][0] == numbers[0]), default=None)
    return Choice(best[1], _bump(numbers, best[0]), len(tags), same[1] if same and same[1] != best[1] else "")


# ---------------------------------------------------------------------------------------------------------------------- the registry
Fetch = Callable[[str, str, dict, float], tuple[int, dict, bytes]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # a tag list or a manifest head is never served from another host
        return None


def _http(method: str, url: str, headers: dict, timeout: float, limit: int = 4_000_000) -> tuple[int, dict, bytes]:
    request = urllib.request.Request(url, headers=headers, method=method)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, {k.lower(): v for k, v in response.headers.items()}, response.read(limit)
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read(100_000)
    except Exception as exc:
        raise ImageRegistryError(f"{urllib.parse.urlsplit(url).netloc} failed: {type(exc).__name__}", retriable=True) from exc


def _http_large(method: str, url: str, headers: dict, timeout: float) -> tuple[int, dict, bytes]:
    return _http(method, url, headers, timeout, limit=12_000_000)  # a release index lists every build of every release


class OciTags:
    """Tags and manifest digests from any registry that speaks the OCI distribution API, with the anonymous pull token the public ones hand out."""

    def __init__(self, *, fetch: Fetch = _http, timeout: float = 15.0) -> None:
        self._fetch, self._timeout = fetch, timeout

    def _token(self, challenge: str, image: ImageRef) -> str:
        params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        realm = urllib.parse.urlsplit(params.get("realm", ""))
        if realm.scheme != "https" or not public_registry_host(realm.netloc):
            raise ImageRegistryError(f"{image.api_host} asked for a login this analyser does not do")
        query = urllib.parse.urlencode({"service": params.get("service", ""), "scope": f"repository:{image.path}:pull"})
        status, _, body = self._fetch("GET", f"{params['realm']}?{query}", {"Accept": "application/json"}, self._timeout)
        if status != 200:
            raise ImageRegistryError(f"{image.api_host} gave no anonymous pull token ({status}): the image needs credentials")
        data = json.loads(body or b"{}")
        token = data.get("token") or data.get("access_token")
        if not token:
            raise ImageRegistryError(f"{image.api_host} gave no anonymous pull token")
        return str(token)

    def _get(self, method: str, url: str, image: ImageRef, headers: dict) -> tuple[int, dict, bytes]:
        """One request; a bearer challenge is answered once and the token stays in `headers` for the next page."""
        status, answer, body = self._fetch(method, url, headers, self._timeout)
        if status == 401 and "bearer" in answer.get("www-authenticate", "").lower() and "Authorization" not in headers:
            headers["Authorization"] = f"Bearer {self._token(answer['www-authenticate'], image)}"
            status, answer, body = self._fetch(method, url, headers, self._timeout)
        return status, answer, body

    def tags(self, image: ImageRef) -> list[str]:
        if not public_registry_host(image.api_host):
            raise ImageRegistryError(f"{image.host} is not a public registry host, so it is not looked up")
        url: str | None = f"https://{image.api_host}/v2/{image.path}/tags/list?n=1000"
        found: list[str] = []
        headers = {"Accept": "application/json"}
        deadline = time.monotonic() + TAG_LIST_SECONDS
        for _ in range(MAX_TAG_PAGES):
            if url is None:
                break
            if time.monotonic() > deadline:
                raise ImageRegistryError(f"{image.host} took longer than {TAG_LIST_SECONDS:.0f} s to list the tags of {image.path}", retriable=True)
            status, answer, body = self._get("GET", url, image, headers)
            if status in (401, 403):
                raise ImageRegistryError(f"{image.host} wants credentials for {image.path}")
            if status == 404:
                raise ImageRegistryError(f"{image.host} has no repository {image.path}")
            if status != 200:
                raise ImageRegistryError(f"{image.host} answered {status}", retriable=status >= 500 or status == 429)
            try:
                found += [t for t in (json.loads(body or b"{}").get("tags") or []) if isinstance(t, str) and _TAG.match(t)]
            except (ValueError, AttributeError) as exc:
                raise ImageRegistryError(f"{image.host} answered something that is not a tag list") from exc
            nxt = re.search(r'<([^>]+)>;\s*rel="next"', answer.get("link", ""))
            url = urllib.parse.urljoin(url, nxt.group(1)) if nxt else None
            if url and urllib.parse.urlsplit(url).netloc != image.api_host:
                raise ImageRegistryError(f"{image.host} paged to another host")
        if url is not None:
            raise ImageRegistryError(f"{image.host} lists more than {MAX_TAG_PAGES * 1000} tags for {image.path}, so the newest release cannot be told from a partial list")
        return found

    def digest(self, image: ImageRef, tag: str) -> str | None:
        status, headers, _ = self._get("HEAD", f"https://{image.api_host}/v2/{image.path}/manifests/{urllib.parse.quote(tag, safe='')}", image, {"Accept": _MANIFEST_TYPES})
        value = headers.get("docker-content-digest", "")
        return value if status == 200 and _DIGEST.match(value) else None


# ---------------------------------------------------------------------------------------------------------------------- the answer
class ImageReleases:
    """Which release a deployed image should move to, or why there is none. A registry that cannot be reached right now is `Unavailable` (retriable)."""

    def __init__(self, tags: OciTags) -> None:
        self.tags = tags

    def latest(self, ref: str) -> dict:
        image = parse_image(ref)
        if image is None or not image.tag:
            return {"status": "unknown", "image": ref.strip()[:120], "detail": f"{ref.strip()[:120]!r} has no tag to raise (a digest-only reference names no release)."}
        known = {"image": image.name, "current": image.tag}
        if parse_tag(image.tag) is None:
            return {"status": "unknown", **known, "detail": f"the tag {image.tag} is not a release number, so there is no newer release to move to; a moving tag such as latest picks up a new build when the pod restarts."}
        try:
            tags = self.tags.tags(image)
            choice = newest_tag(image.tag, tags)
            digest = self.tags.digest(image, choice.tag) if choice and image.digest else None
        except ImageRegistryError as exc:
            if exc.retriable:
                raise Unavailable(str(exc)) from exc
            return {"status": "unknown", **known, "detail": f"the newest release cannot be looked up: {exc}"[:300]}
        if choice is None:
            return {"status": "current", **known, "detail": f"{image.tag} is already the newest release of {image.name} in its line ({len(tags)} tags checked), so there is nothing to raise; the CVEs wait for a new release of the image."}
        if image.digest and digest is None:
            return {"status": "unknown", **known, "detail": f"the image is pinned by digest and the digest of {choice.tag} could not be read, so the pin cannot be raised."}
        return {"status": "newer", **known, "target": choice.tag, "bump": choice.bump, "same_major": choice.same_major, "checked": choice.checked, **({"digest": digest} if digest else {})}


# ---------------------------------------------------------------------------------------------------------------------- downloaded tools
@dataclass(frozen=True)
class ToolSource:
    index_url: str  # JSON with a "versions" object keyed by release number
    go_url: str  # text with the Go version a release is built with; {version} is filled with a release number


TOOL_SOURCES = {
    "terraform": ToolSource(
        "https://releases.hashicorp.com/terraform/index.json",
        "https://raw.githubusercontent.com/hashicorp/terraform/v{version}/.go-version",
    ),
}
TOOL_LINES = 6  # the newest release of each of this many minor lines is listed
TOOL_INDEX_SECONDS = 3600.0
_STABLE = re.compile(r"^\d+\.\d+\.\d+$")
_GO_VERSION = re.compile(r"^\d+\.\d+(?:\.\d+)?$")


class ToolReleases:
    """Which release of a tool that a Dockerfile downloads fixes what the Go runtime inside it is reported for: the newest stable release of each
    recent minor line with the Go version it is built with. A source that cannot be reached right now is `Unavailable` (retriable)."""

    def __init__(self, *, fetch: Fetch = _http_large, timeout: float = 20.0, sources: dict[str, ToolSource] | None = None, clock: Callable[[], float] = time.monotonic) -> None:
        self._fetch, self._timeout, self.sources, self._clock = fetch, timeout, sources or TOOL_SOURCES, clock
        self._index: dict[str, tuple[float, list[tuple[int, ...]]]] = {}
        self._go: dict[tuple[str, str], str] = {}

    def _get(self, url: str) -> bytes:
        status, _, body = self._fetch("GET", url, {"Accept": "application/json, text/plain"}, self._timeout)
        if status != 200:
            raise ImageRegistryError(f"{urllib.parse.urlsplit(url).netloc} answered {status}", retriable=status >= 500 or status == 429)
        return body

    def _versions(self, name: str, source: ToolSource) -> list[tuple[int, ...]]:
        cached = self._index.get(name)
        if cached and self._clock() - cached[0] < TOOL_INDEX_SECONDS:
            return cached[1]
        host = urllib.parse.urlsplit(source.index_url).netloc
        try:
            data = json.loads(self._get(source.index_url) or b"{}")
        except ValueError as exc:
            raise ImageRegistryError(f"{host} answered something that is not a release list") from exc
        listed = data.get("versions") if isinstance(data, dict) else None
        versions = sorted(tuple(int(n) for n in v.split(".")) for v in (listed or {}) if isinstance(v, str) and _STABLE.match(v))
        if not versions:
            raise ImageRegistryError(f"{host} listed no stable release of {name}")
        self._index[name] = (self._clock(), versions)
        return versions

    def _go_version(self, name: str, source: ToolSource, version: str) -> str:
        key = (name, version)
        if key not in self._go:
            try:
                text = self._get(source.go_url.format(version=version)).decode("utf-8", "replace").strip()
            except ImageRegistryError:
                return ""  # the Go version is evidence, not the answer: a release without it is still listed, and the next call tries again
            self._go[key] = text if _GO_VERSION.match(text) else ""
        return self._go[key]

    def latest(self, name: str, current: str = "") -> dict:
        tool = " ".join(str(name or "").lower().split())[:60]
        source = self.sources.get(tool)
        if source is None:
            return {"status": "unknown_tool", "tool": tool, "detail": f"releases of {tool!r} are not looked up; the tools known here are {', '.join(sorted(self.sources))}."}
        try:
            versions = self._versions(tool, source)
        except ImageRegistryError as exc:
            if exc.retriable:
                raise Unavailable(str(exc)) from exc
            return {"status": "unknown", "tool": tool, "detail": f"the releases cannot be looked up: {exc}"[:300]}
        newest_of_line: dict[tuple[int, ...], tuple[int, ...]] = {}
        for version in versions:
            newest_of_line[version[:2]] = max(newest_of_line.get(version[:2], version), version)
        lines = sorted(newest_of_line.values(), reverse=True)[:TOOL_LINES]
        releases = [{"version": ".".join(map(str, v)), "go": self._go_version(tool, source, ".".join(map(str, v)))} for v in lines]
        out: dict = {
            "status": "ok", "tool": tool, "newest": releases[0]["version"], "releases": releases,
            "detail": f"the newest stable release of each of the newest {len(releases)} minor lines, newest first, with the Go version it is built with (empty when it could not be read)",
        }
        here = _STABLE.match(str(current or "").strip()) and tuple(int(n) for n in str(current).strip().split("."))
        if here:
            out.update(current=str(current).strip(), status="newer" if versions[-1] > here else "current", **({"bump": _bump(here, versions[-1])} if versions[-1] > here else {}))
        return out
