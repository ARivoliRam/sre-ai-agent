import asyncio
import base64
import json
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app
from analyser import openshell_workspace
from analyser.config import Settings
from analyser.github_repos import GitHubRepos, RepositoryError
from analyser.guard import FileChange
from analyser.mcp_server import build_mcp
from analyser.plan import FixPlan, PlanEdit
from analyser.selection import Selection
from conftest import git
from test_openshell_workspace import LocalBackend

PATH = "examples/github-demo/deployment.yaml"
KEY = "a" * 32
BASE = Settings(
    "",
    "",
    "",
    "",
    provider="github",
    github_owner="owner",
    github_repo="project",
    github_token="private-test-token",
    github_demo=True,
    recipes_path="recipes/github-demo.yaml",
    target_branch="main",
    branch_prefix="tars/",
    openshell_enabled=True,
    openshell_required=True,
    openshell_endpoint="gateway",
    openshell_tls_ca="ca",
    openshell_tls_cert="cert",
    openshell_tls_key="key",
    openshell_image="sandbox",
    openshell_providers=("github-readonly",),
)
PR = dict(
    number=4,
    state="open",
    title="Test",
    created_at="2026-01-01T00:00:00Z",
    draft=True,
    head={"repo": {"full_name": "owner/project"}, "ref": "tars/demo", "sha": "new"},
    base={"ref": "main", "sha": "old"},
)


@pytest.mark.parametrize(
    "bad",
    [
        dict(openshell_required=False),
        dict(openshell_tls_key=""),
        dict(dry_run=False),
        dict(github_repo="../bad"),
        dict(pr_merge_enabled=True),
        dict(local_llm_url="local"),
    ],
)
def test_fail_closed(bad):
    assert BASE.configured
    assert not replace(BASE, **bad).configured


def test_pr_reads():
    def serve(method, path, headers, data):
        assert method == "GET" and headers["Authorization"] == "Bearer " + BASE.github_token
        url = path.split("?")[0].removeprefix("/repos/owner/project/")
        response = {
            "pulls": [PR, dict(PR, number=3, state="closed", merged_at="today")],
            "pulls/4": PR,
            "compare/old...new": {"merge_base_commit": {"sha": "old"}, "files": [{"status": "modified", "filename": PATH}]},
            "contents/" + PATH: {
                "encoding": "base64",
                "content": base64.b64encode(b"after" if "ref=new" in path else b"before").decode(),
            },
        }
        return 200, json.dumps(response[url]).encode()

    service = app.build_service(BASE)
    service.repos._request = serve
    with TestClient(app.create_app(service)) as client:
        rows = client.get("/v1/pull-requests?repository=project&status=all").json()["pull_requests"]
        assert [r["status"] for r in rows] == ["pr_open", "merged"]
        diff = client.get("/v1/github/diff/4").json()
        assert "+after" in diff["files"][0]["diff"]
        assert client.get("/v1/pull-requests?repository=other").json()["status"] == "repo_unresolved"


@pytest.mark.parametrize("failed,dry", [(True, True), (False, True), (False, False)])
def test_demo(tmp_path, monkeypatch, failed, dry):
    source = tmp_path / "source"
    (source / PATH).parent.mkdir(parents=True)
    (source / PATH).write_bytes((Path(__file__).resolve().parents[3] / PATH).read_bytes())
    git(source, "init", "-b", "main")
    git(source, "add", ".")
    git(source, "commit", "-m", "initial")
    backend = LocalBackend(fail=failed)
    monkeypatch.setattr(openshell_workspace, "REMOTE_ROOT", str(tmp_path / "sandbox"))
    monkeypatch.setattr(app, "OpenShellBackend", lambda config: backend)
    service = app.build_service(replace(BASE, workspace_root=str(tmp_path / "work"), dry_run=dry, publish_token=KEY))
    service.repos.clone_url = str(source)

    def read(method, *args):
        assert method == "GET"
        return 200, b"[]"

    service.repos._request = read

    def analysis(sandbox, gate, req, recipe):
        return gate.submit(
            FixPlan(
                summary="Raise memory",
                root_cause="OOM",
                risk="More memory",
                edits=[PlanEdit(path=PATH, old="memory: 128Mi", new="memory: 256Mi")],
            )
        )

    service.deps = replace(service.deps, selector=lambda r, rs: Selection(rs[0], "OOM"), analysis=analysis)
    with TestClient(app.create_app(service)) as client:
        response = client.post("/v1/github/preview")
        assert backend.closed
        assert BASE.github_token not in str(backend.calls)
        if failed:
            assert response.status_code == 502 and "OpenShell" in response.text
            return
        result = response.json()
        assert result["status"] == "dry_run", result
        assert "256Mi" in result["diff"] and result["isolation"] == "openshell"
        assert ("preview_id" in result) == (not dry)
        assert client.post("/v1/github/publish/" + result.get("preview_id", "invalid")).status_code == 403
        if not dry:
            key = result["preview_id"]
            assert service.repos._pending[key][1] == git(source, "rev-parse", "HEAD").strip()
            monkeypatch.setattr(service, "publish", lambda k: {"approved": k})
            assert client.post("/v1/github/publish/" + key, headers={"Authorization": "Bearer " + KEY}).json() == {
                "approved": key
            }


def test_draft_and_retry():
    posts = []

    def api(method, path, headers, data):
        endpoint = path.split("?")[0].removeprefix("/repos/owner/project/")
        if method == "POST":
            posts.append((endpoint, json.loads(data)))
            return 201, json.dumps(PR if endpoint == "pulls" else {"sha": "created"}).encode()
        if endpoint == "git/ref/heads/tars/demo":
            return 404, b""
        return 200, json.dumps(
            {
                "pulls": [PR] if len(posts) == 4 else [],
                "git/ref/heads/main": {"object": {"sha": "base"}},
                "git/commits/base": {"tree": {"sha": "tree"}},
                "git/trees/tree": {"tree": [{"mode": "100644", "path": PATH}]},
                "contents/" + PATH: {"encoding": "base64", "content": "b2xk"},
            }[endpoint]
        ).encode()

    repos = GitHubRepos(replace(BASE, dry_run=False, publish_token=KEY), api)

    def preview(base):
        return repos.remember(base, "tars/demo", [FileChange(PATH, "old", "new")], "fix")["preview_id"]

    with pytest.raises(RepositoryError, match="Target changed"):
        repos.publish(preview("stale"))
    key = preview("base")
    assert repos.publish(key)["id"] == repos.publish(key)["id"] == 4
    assert [name for name, _ in posts] == ["git/trees", "git/commits", "git/refs", "pulls"]
    assert posts[2][1]["ref"] == "refs/heads/tars/demo"
    assert posts[-1][1]["draft"] is True


def test_remote_error_is_redacted():
    repos = GitHubRepos(BASE, lambda *args: (403, BASE.github_token.encode()))
    with pytest.raises(RepositoryError) as err:
        repos.list_prs()
    assert BASE.github_token not in str(err.value)


def test_github_tool_catalogue_excludes_publish_and_ado():
    for demo in (True, False):
        mcp = build_mcp(lambda: None, github=True, demo=demo)
        names = {tool.name for tool in asyncio.run(mcp.list_tools())}
        assert ("preview_github_demo" in names) == demo
        assert names - {"preview_github_demo"} == {
            "list_apps",
            "resolve_app",
            "list_version_pins",
            "list_pull_requests",
            "get_pull_request",
            "get_pr_diff",
            "get_dependency_change",
        }


def test_pagination_and_fork_filter():
    fork = dict(PR, head={"ref": "tars/demo", "repo": {"full_name": "other/project"}})

    def serve(method, path, headers, data):
        assert "per_page=100" in path
        return 200, json.dumps([fork] * 100 if "page=1&" in path or path.endswith("page=1") else [PR]).encode()

    repos = GitHubRepos(BASE, serve)
    assert repos.count_active("tars/") == 1
    assert repos.find_pr("tars/demo")["id"] == 4
