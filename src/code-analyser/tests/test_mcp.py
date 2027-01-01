from __future__ import annotations

import asyncio
import json
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient
from test_updates import Map, build, route, tf_remote  # noqa: F401  (fixtures)

from analyser.mcp_server import build_mcp

READ_TOOLS = {
    "list_apps", "resolve_app", "list_version_pins", "latest_version", "list_pull_requests", "get_pull_request", "renovate_status", "find_incidents",
    "get_pr_diff", "get_pr_checks", "get_pr_build_errors", "get_dependency_vulnerabilities", "get_dependency_change", "renovate_runs", "renovate_get_results",
}
WRITE_TOOLS = {"request_version_update", "request_major_upgrade", "codeql_scan", "request_incident_fix", "request_renovate_run", "renovate_scan", "renovate_trigger"}


def call(mcp, name, arguments):
    out = asyncio.run(mcp.call_tool(name, arguments))
    if isinstance(out, tuple):  # (content, structured content)
        out = out[1]
    if isinstance(out, dict):
        return out.get("result", out)
    return json.loads(out[0].text)


def test_the_server_offers_the_read_tools_and_the_write_tools(build):
    service, _ = build()
    tools = asyncio.run(build_mcp(lambda: service).list_tools())
    assert {t.name for t in tools} == READ_TOOLS | WRITE_TOOLS
    by_name = {t.name: t for t in tools}
    assert "WRITE." in by_name["request_version_update"].description and "WRITE." in by_name["request_incident_fix"].description
    assert all("WRITE." in by_name[name].description for name in WRITE_TOOLS)
    assert all("WRITE." not in by_name[name].description for name in READ_TOOLS)
    assert by_name["request_version_update"].inputSchema["required"] == ["repository", "kind", "to_version"]


def test_the_tools_answer_with_data(build):
    service, ado = build(renovate_repositories=("repo",))
    mcp = build_mcp(lambda: service)
    assert call(mcp, "list_apps", {})["apps"][0]["repository"] == "repo"
    assert call(mcp, "resolve_app", {"namespace": "monitoring"})["apps"][0]["app"] == "eks-infra"
    assert call(mcp, "renovate_status", {})["repositories"] == ["repo"]
    out = call(mcp, "request_version_update", {"repository": "repo", "kind": "module", "name": "example-eks-cert-manager", "to_version": "4.3.0", "dry_run": True})
    assert out["status"] == "dry_run" and ado.prs == {}


def test_a_tool_never_raises_into_the_model(build):
    service, _ = build()
    mcp = build_mcp(lambda: service)
    assert call(mcp, "request_version_update", {"repository": "repo", "kind": "module", "to_version": "latest"})["status"] == "invalid"
    assert call(mcp, "request_version_update", {"repository": "repo", "kind": "module", "name": "x", "to_version": "1.0.0"})["status"] == "no_change"
    assert call(mcp, "list_version_pins", {"repository": "elsewhere"})["status"] == "repo_unresolved"
    capped, _ = build(max_open_prs=0)
    full = call(build_mcp(lambda: capped), "request_version_update", {"repository": "repo", "kind": "terraform", "to_version": "1.10.0"})
    assert full["status"] == "capacity"

    def broken():
        raise RuntimeError("boom")

    assert call(build_mcp(broken), "list_apps", {})["status"] == "error"


def test_the_http_api_serves_the_same_answers_and_mounts_the_mcp_server(build):
    from app import create_app

    service, _ = build(renovate_repositories=("repo",))
    app = create_app(service.change, service)
    assert any(getattr(r, "path", "") == "/mcp" for r in app.routes)
    client = TestClient(app)
    assert client.get("/v1/apps").json()[0]["app"] == "eks-infra"
    assert client.get("/v1/renovate").json()["enabled"] is True
    assert client.get("/v1/latest-version", params={"kind": "provider", "source": "hashicorp/aws"}).json()["status"] == "unavailable"
    body = {"repository": "repo", "kind": "module", "name": "example-eks-cert-manager", "to_version": "4.3.0", "dry_run": True}
    assert client.post("/v1/updates", json=body).json()["status"] == "dry_run"
    assert client.post("/v1/updates", json={**body, "to_version": "soon"}).status_code == 422
    assert client.get("/v1/pull-requests", params={"repository": "repo"}).json()["count"] == 0
    assert client.get("/v1/pull-requests", params={"repository": "other"}).json()["status"] == "repo_unresolved"


def test_an_unconfigured_analyser_refuses_the_new_routes():
    from app import create_app

    client = TestClient(create_app(None, None))
    assert client.get("/v1/apps").status_code == 503
    assert client.post("/v1/updates", json={"repository": "r", "kind": "terraform", "to_version": "1.0.0"}).status_code == 503
