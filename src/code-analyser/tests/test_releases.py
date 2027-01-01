from __future__ import annotations

import json
import re

import pytest

from analyser.releases import (
    Choice,
    ImageRegistryError,
    ImageReleases,
    OciTags,
    ToolReleases,
    ToolSource,
    newest_tag,
    parse_image,
    parse_tag,
    public_registry_host,
)
from analyser.service import Unavailable


# ---------------------------------------------------------------------------------------------------------------------- references and versions
def test_a_reference_is_split_into_registry_path_tag_and_digest():
    assert parse_image("docker.io/grafana/mcp-grafana:1.3.0") == parse_image("grafana/mcp-grafana:1.3.0") == parse_image("index.docker.io/grafana/mcp-grafana:1.3.0")
    assert parse_image("nginx:1.27.1").path == "library/nginx" and parse_image("nginx").tag == ""
    digest = "sha256:" + "a" * 64
    ref = parse_image(f"quay.io/kiwigrid/k8s-sidecar:2.14.1@{digest}")
    assert (ref.host, ref.path, ref.tag, ref.digest) == ("quay.io", "kiwigrid/k8s-sidecar", "2.14.1", digest)
    assert parse_image("registry.example.com:5000/team/app:1.0").host == "registry.example.com:5000"
    assert parse_image("UPPER/CASE:1") is not None and parse_image("a b:1") is None and parse_image("x@sha256:short") is None
    assert parse_image(digest) is None  # a bare digest names no repository


def test_only_public_registry_hosts_are_ever_called():
    assert public_registry_host("quay.io") and public_registry_host("registry.example.com") and public_registry_host("registry.example.com:443")
    for host in ("10.0.0.1", "169.254.169.254", "localhost", "registry", "registry.svc", "a.cluster.local", "reg.example.com:5000", "x.internal"):
        assert not public_registry_host(host), host


def test_a_release_tag_is_told_from_a_moving_or_hashed_one():
    assert parse_tag("1.3.0") == ("", (1, 3, 0), "") and parse_tag("v0.8.1") == ("v", (0, 8, 1), "") and parse_tag("2.3.0-alpine") == ("", (2, 3, 0), "-alpine")
    assert parse_tag("3.9") == ("", (3, 9), "")
    for tag in ("latest", "ui-20260907-215026", "sha256-abc", "main", "9999999999999"):
        assert parse_tag(tag) is None, tag


def test_the_newest_release_keeps_the_prefix_the_variant_and_the_shape_of_the_tag():
    tags = ["1.3.0", "1.3.1", "2.0.0", "2.3.0", "2.3.0-alpine", "2.4.0-rc1", "2.4", "latest", "v9.9.9"]
    choice = newest_tag("1.3.0", tags)
    assert choice == Choice("2.3.0", "major", len(tags), same_major="1.3.1")
    assert newest_tag("2.3.0-alpine", ["2.3.0-alpine", "2.4.0-alpine", "2.5.0"]).tag == "2.4.0-alpine"
    assert newest_tag("v0.8.1", ["v0.8.1", "v0.9.0", "0.9.5"]) == Choice("v0.9.0", "minor", 3)
    assert newest_tag("2.14.1", ["2.14.1", "2.14.3", "2.15.0"]).bump == "minor" and newest_tag("2.14.1", ["2.14.1", "2.14.3"]).bump == "patch"
    assert newest_tag("1.3.0", ["1.3.0", "1.2.9"]) is None and newest_tag("latest", ["1.0.0"]) is None


# ---------------------------------------------------------------------------------------------------------------------- the registry
class Registry:
    """A registry that hands out an anonymous token, serves the tag list in pages and answers manifest heads."""

    def __init__(self, tags, *, pages=1, want_login=False, digest=True, down=False):
        self.tags, self.pages, self.want_login, self.digest, self.down, self.calls = tags, pages, want_login, digest, down, []

    def __call__(self, method, url, headers, timeout):
        self.calls.append((method, url, dict(headers)))
        if url.startswith("https://auth.example.io/token"):
            return (403, {}, b"{}") if self.want_login else (200, {}, json.dumps({"token": "t0k"}).encode())
        if headers.get("Authorization") != "Bearer t0k":
            return 401, {"www-authenticate": 'Bearer realm="https://auth.example.io/token",service="registry.example.io"'}, b"{}"
        if self.down:
            return 503, {}, b"{}"
        if "/manifests/" in url:
            return (200, {"docker-content-digest": "sha256:" + "d" * 64}, b"") if self.digest else (404, {}, b"")
        page = int(url.split("page=")[1]) if "page=" in url else 0
        size = -(-len(self.tags) // self.pages)
        body = json.dumps({"tags": self.tags[page * size : (page + 1) * size]}).encode()
        link = {"link": f'</v2/team/app/tags/list?n=1000&page={page + 1}>; rel="next"'} if page + 1 < self.pages else {}
        return 200, link, body


def image(ref="registry.example.io/team/app:1.0.0"):
    return parse_image(ref)


def test_tags_are_read_with_an_anonymous_token_and_across_pages():
    web = Registry(["1.0.0", "1.1.0", "1.2.0", "latest"], pages=3)
    assert OciTags(fetch=web).tags(image()) == ["1.0.0", "1.1.0", "1.2.0", "latest"]
    tokens = [c for c in web.calls if c[1].startswith("https://auth.example.io")]
    assert len(tokens) == 1 and "scope=repository%3Ateam%2Fapp%3Apull" in tokens[0][1] and "service=registry.example.io" in tokens[0][1]
    assert sum(1 for c in web.calls if "/tags/list" in c[1] and c[2].get("Authorization")) == 3


def test_docker_hub_is_asked_at_its_registry_host():
    seen = []
    OciTags(fetch=lambda m, u, h, t: seen.append(u) or (200, {}, b'{"tags": []}')).tags(parse_image("grafana/mcp-grafana:1"))
    assert seen[0].startswith("https://registry-1.docker.io/v2/grafana/mcp-grafana/tags/list")


def test_a_registry_that_wants_credentials_or_is_not_public_is_not_asked_again_and_again():
    with pytest.raises(ImageRegistryError, match="credentials") as login:
        OciTags(fetch=Registry(["1.0.0"], want_login=True)).tags(image())
    assert not login.value.retriable
    for ref in ("10.0.0.5/team/app:1.0.0", "registry.svc/team/app:1.0.0", "localhost:5000/team/app:1.0.0"):
        with pytest.raises(ImageRegistryError, match="not a public registry"):
            OciTags(fetch=Registry([])).tags(parse_image(ref))


def test_a_token_realm_that_points_inside_the_cluster_is_refused():
    def web(method, url, headers, timeout):
        return 401, {"www-authenticate": 'Bearer realm="http://169.254.169.254/token",service="x"'}, b"{}"

    with pytest.raises(ImageRegistryError, match="login"):
        OciTags(fetch=web).tags(image())


def test_a_missing_repository_is_final_and_a_server_error_can_be_retried():
    with pytest.raises(ImageRegistryError, match="no repository") as missing:
        OciTags(fetch=lambda *a: (404, {}, b"{}")).tags(image())
    assert not missing.value.retriable
    with pytest.raises(ImageRegistryError) as down:
        OciTags(fetch=lambda *a: (503, {}, b"{}")).tags(image())
    assert down.value.retriable
    with pytest.raises(ImageRegistryError, match="not a tag list"):
        OciTags(fetch=lambda *a: (200, {}, b"[1,2]")).tags(image())


def test_a_partial_tag_list_is_never_taken_for_the_whole_one(monkeypatch):
    monkeypatch.setattr("analyser.releases.MAX_TAG_PAGES", 3)
    tags = [f"1.{n}.0" for n in range(10)]
    with pytest.raises(ImageRegistryError, match="partial list") as partial:
        OciTags(fetch=Registry(tags, pages=5)).tags(image())
    assert not partial.value.retriable
    assert OciTags(fetch=Registry(tags, pages=3)).tags(image()) == tags  # exactly the cap, nothing left over
    out = releases(Registry(tags, pages=5)).latest("registry.example.io/team/app:1.0.0")
    assert out["status"] == "unknown" and "partial list" in out["detail"] and "target" not in out


def test_a_registry_that_is_too_slow_is_retried_later(monkeypatch):
    monkeypatch.setattr("analyser.releases.TAG_LIST_SECONDS", -1.0)
    with pytest.raises(ImageRegistryError, match="took longer") as slow:
        OciTags(fetch=Registry(["1.0.0"])).tags(image())
    assert slow.value.retriable


def test_the_digest_of_a_tag_is_read_from_the_manifest_head():
    web = Registry([])
    assert OciTags(fetch=web).digest(image(), "1.1.0") == "sha256:" + "d" * 64
    assert any(c[0] == "HEAD" and "manifests/1.1.0" in c[1] and "application/vnd.oci.image.index.v1+json" in c[2]["Accept"] for c in web.calls)


# ---------------------------------------------------------------------------------------------------------------------- the answer
def releases(web):
    return ImageReleases(OciTags(fetch=web))


def test_a_newer_release_is_named_with_its_size_and_the_newest_of_the_current_major():
    web = Registry(["1.3.0", "1.3.1", "2.2.0", "2.3.0", "2.4.0-rc1", "latest"])
    assert releases(web).latest("registry.example.io/team/app:1.3.0") == {
        "status": "newer", "image": "registry.example.io/team/app", "current": "1.3.0", "target": "2.3.0", "bump": "major", "same_major": "1.3.1", "checked": 6,
    }
    assert releases(Registry(["1.3.0", "1.3.4"])).latest("registry.example.io/team/app:1.3.0")["bump"] == "patch"


def test_an_image_pinned_by_digest_gets_the_digest_of_the_new_tag_or_no_answer_at_all():
    pinned = "registry.example.io/team/app:1.0.0@sha256:" + "a" * 64
    assert releases(Registry(["1.0.0", "1.1.0"])).latest(pinned)["digest"] == "sha256:" + "d" * 64
    unreadable = releases(Registry(["1.0.0", "1.1.0"], digest=False)).latest(pinned)
    assert unreadable["status"] == "unknown" and "digest" in unreadable["detail"] and "digest" not in {k for k in unreadable if k == "digest"}
    assert "digest" not in releases(Registry(["1.0.0", "1.1.0"])).latest("registry.example.io/team/app:1.0.0")


def test_nothing_to_move_to_is_said_with_the_reason():
    assert releases(Registry(["1.3.0", "1.2.9"])).latest("registry.example.io/team/app:1.3.0")["status"] == "current"
    for ref, why in (
        ("registry.example.io/team/app:latest", "not a release number"),
        ("registry.example.io/team/app", "no tag"),
        ("sha256:" + "a" * 64, "digest-only"),
        ("10.0.0.5/team/app:1.0.0", "not a public registry"),
    ):
        out = releases(Registry([])).latest(ref)
        assert out["status"] == "unknown" and why in out["detail"], ref


# ---------------------------------------------------------------------------------------------------------------------- downloaded tools
INDEX_URL = "https://tools.example.io/terraform/index.json"
GO_URL = "https://tools.example.io/terraform/v{version}/.go-version"
SOURCES = {"terraform": ToolSource(INDEX_URL, GO_URL)}
TERRAFORM = ["1.9.1", "1.9.2", "1.9.8", "1.10.0", "1.10.0-rc1", "1.10.5", "1.14.0-alpha20250716", "1.14.9", "1.16.7", "1.17.0-beta1"]
GO_OF = {"1.16.7": "1.26.10", "1.14.9": "1.25.8", "1.10.5": "1.23.1", "1.9.8": "1.22.12"}


class ToolWeb:
    """A release index and the `.go-version` file of each release."""

    def __init__(self, versions=TERRAFORM, go=GO_OF, *, index_status=200, index_body=None, go_status=200, go_text=None):
        self.versions, self.go, self.index_status, self.index_body, self.go_status, self.go_text, self.calls = versions, go, index_status, index_body, go_status, go_text, []

    def __call__(self, method, url, headers, timeout):
        self.calls.append(url)
        if url == INDEX_URL:
            body = self.index_body if self.index_body is not None else json.dumps({"name": "terraform", "versions": {v: {"version": v} for v in self.versions}}).encode()
            return (200, {}, body) if self.index_status == 200 else (self.index_status, {}, b"{}")
        version = re.search(r"/v(\d+\.\d+\.\d+)/", url).group(1)
        text = self.go_text if self.go_text is not None else self.go.get(version, "") + "\n"
        return (200, {}, text.encode()) if self.go_status == 200 else (self.go_status, {}, b"")


def tools(web, now=None):
    clock = now if now is not None else [0.0]
    return ToolReleases(fetch=web, sources=SOURCES, clock=lambda: clock[0])


def test_the_newest_stable_release_of_each_recent_line_is_listed_with_the_go_version_it_is_built_with():
    out = tools(ToolWeb()).latest("Terraform")
    assert out["status"] == "ok" and out["tool"] == "terraform" and out["newest"] == "1.16.7"
    assert out["releases"] == [
        {"version": "1.16.7", "go": "1.26.10"}, {"version": "1.14.9", "go": "1.25.8"}, {"version": "1.10.5", "go": "1.23.1"}, {"version": "1.9.8", "go": "1.22.12"},
    ]  # no alpha, beta or release candidate, and one release per minor line
    assert "current" not in out


def test_the_release_a_dockerfile_pins_now_says_whether_a_newer_one_exists_and_how_big_the_step_is():
    newer = tools(ToolWeb()).latest("terraform", "1.9.2")
    assert (newer["status"], newer["bump"], newer["current"]) == ("newer", "minor", "1.9.2")
    assert tools(ToolWeb()).latest("terraform", "2.0.0")["status"] == "current" and "bump" not in tools(ToolWeb()).latest("terraform", "1.16.7")
    assert tools(ToolWeb()).latest("terraform", "latest")["status"] == "ok"  # not a release number: nothing to compare with


def test_only_the_configured_sources_are_ever_called():
    web = ToolWeb()
    assert tools(web).latest("kubectl")["status"] == "unknown_tool" and "terraform" in tools(web).latest("kubectl")["detail"]
    assert tools(web).latest("https://evil.example/x")["status"] == "unknown_tool" and web.calls == []
    tools(web).latest("terraform")
    assert web.calls[0] == INDEX_URL and all(url.startswith("https://tools.example.io/terraform/") for url in web.calls)


def test_a_release_whose_go_version_cannot_be_read_is_still_listed_and_asked_again_next_time():
    web = ToolWeb(go_status=404)
    releases = tools(web)
    assert [r["go"] for r in releases.latest("terraform")["releases"]] == ["", "", "", ""]
    before = len(web.calls)
    releases.latest("terraform")
    assert len(web.calls) == before + 4  # the index is cached, the missing Go versions are not
    assert [r["go"] for r in tools(ToolWeb(go_text="<html>blocked</html>")).latest("terraform")["releases"]] == ["", "", "", ""]


def test_the_release_index_is_kept_for_an_hour_and_a_go_version_for_good():
    web, now = ToolWeb(), [0.0]
    releases = tools(web, now)
    releases.latest("terraform")
    first = len(web.calls)
    releases.latest("terraform")
    assert len(web.calls) == first
    now[0] = 3601.0
    releases.latest("terraform")
    assert web.calls.count(INDEX_URL) == 2 and sum("/.go-version" in url for url in web.calls) == 4


def test_a_source_that_is_down_can_be_retried_and_one_that_says_no_is_final():
    with pytest.raises(Unavailable, match="503"):
        tools(ToolWeb(index_status=503)).latest("terraform")
    for web in (ToolWeb(index_status=404), ToolWeb(index_body=b"not json"), ToolWeb(index_body=b'{"versions": {"1.0.0-rc1": {}}}')):
        out = tools(web).latest("terraform")
        assert out["status"] == "unknown" and "cannot be looked up" in out["detail"]


def test_a_failing_fetch_is_retriable_through_the_registry_error():
    def broken(method, url, headers, timeout):
        raise ImageRegistryError("tools.example.io failed: TimeoutError", retriable=True)

    with pytest.raises(Unavailable, match="TimeoutError"):
        tools(broken).latest("terraform")


def test_a_registry_that_wants_a_login_is_final_and_one_that_is_down_is_retried_later():
    out = releases(Registry(["1.0.0"], want_login=True)).latest("registry.example.io/team/app:1.0.0")
    assert out["status"] == "unknown" and "cannot be looked up" in out["detail"]
    with pytest.raises(Unavailable) as down:
        releases(Registry(["1.0.0"], down=True)).latest("registry.example.io/team/app:1.0.0")
    assert down.value.retriable
