from __future__ import annotations

import json
import urllib.error
from datetime import datetime, timezone

import pytest
from test_renovate_runs import NS, FakeKube, quiet_history, runs_of  # noqa: F401  (fixtures)
from test_updates import Map, build, req, route, tf_remote  # noqa: F401  (fixtures)

from analyser.dependency_scope import DependencyScopes


def scope_row(name="repo-scope", repository="repo", **over):
    return {"name": name, "repository": repository, "branch": "master", "paths": {"include": ["eks/**"], "exclude": ["eks/addons.tf"]}, "ecosystems": ["terraform", "docker"], "managers": ["terraform", "dockerfile", "docker-compose"], **over}


class Engine:
    def __init__(self, rows=None, fail=False):
        self.rows, self.fail, self.calls = rows if rows is not None else [scope_row()], fail, 0

    def opener(self, request, timeout):
        self.calls += 1
        if self.fail:
            raise urllib.error.URLError("down")

        class Response:
            def __enter__(self_inner):
                return self_inner

            def __exit__(self_inner, *a):
                return False

            def read(self_inner, *a):
                return json.dumps({"scopes": engine_rows}).encode()

        engine_rows = self.rows
        return Response()


def scopes_of(engine, **kw):
    return DependencyScopes("http://engine", opener=engine.opener, **kw)


def test_the_view_is_ok_none_or_unavailable_and_is_cached_briefly():
    clock = [0.0]
    engine = Engine()
    scopes = scopes_of(engine, clock=lambda: clock[0])
    view = scopes.view()
    scope = view.of("REPO")  # the repository name is not case sensitive
    assert view.status == "ok" and scope.include == ("eks/**",) and scope.exclude == ("eks/addons.tf",) and scope.branch == "master"
    assert scope.renovate_config("proj") == {
        "repository": "proj/repo", "enabledManagers": ["terraform", "dockerfile", "docker-compose"], "includePaths": ["eks/**"], "ignorePaths": ["eks/addons.tf"], "baseBranchPatterns": ["master"],
    }
    scopes.view()
    assert engine.calls == 1
    clock[0] = 31
    scopes.view()
    assert engine.calls == 2
    assert scopes_of(Engine(rows=[])).view().status == "none"
    assert scopes_of(Engine(rows=[scope_row(managers=[])])).view().status == "none"  # no manager, nothing to run
    down = scopes_of(Engine(fail=True)).view()
    assert down.status == "unavailable" and "nothing is started or updated" in down.detail and down.as_dict()["source"] == "unavailable"


def test_a_version_update_stays_inside_the_scope_of_its_repository(build, tf_remote):
    service, _ = build(renovate_repositories=("repo",))
    service.scopes = scopes_of(Engine())
    out = service.request_update(req(dry_run=True))  # cert_manager lives in eks/main.tf: in scope
    assert out["status"] == "dry_run" and out["plan"]["changes"][0]["from"] == "4.2.0"
    excluded = service.request_update(req(name="terraform-aws-example-eks-keda", to_version="v4.4.0", dry_run=True))  # eks/addons.tf is excluded
    assert excluded["status"] == "no_change"


def test_a_version_update_needs_the_terraform_ecosystem_and_a_scope_and_a_readable_engine(build):
    service, _ = build()
    service.scopes = scopes_of(Engine(rows=[scope_row(ecosystems=["docker"])]))
    out = service.request_update(req(dry_run=True))
    assert out["status"] == "rejected" and "does not cover terraform" in out["detail"]
    service.scopes = scopes_of(Engine(rows=[scope_row(repository="elsewhere")]))
    out = service.request_update(req(dry_run=True))
    assert out["status"] == "rejected" and "no scope in the dependency update runbook" in out["detail"] and "elsewhere" in out["detail"]
    service.scopes = scopes_of(Engine(fail=True))
    assert service.request_update(req(dry_run=True))["status"] == "unavailable"
    service.scopes = scopes_of(Engine(rows=[]))
    assert service.request_update(req(dry_run=True))["status"] == "dry_run"  # no runbook yet: the repository map alone decides, as before


def test_the_repositories_and_the_status_come_from_the_runbook_then_the_settings(build):
    service, _ = build(renovate_repositories=("static-repo",))
    assert service.renovate_repositories() == ["static-repo"] and service.renovate_status()["scope"]["source"] == "settings"
    service.scopes = scopes_of(Engine())
    status = service.renovate_status()
    assert service.renovate_repositories() == ["repo"] and status["repositories"] == ["repo"] and status["scope"]["source"] == "runbook"
    assert status["scope"]["scopes"][0]["ecosystems"] == ["terraform", "docker"] and service.list_apps()[0]["renovate"] is True
    service.scopes = scopes_of(Engine(fail=True))
    assert service.renovate_repositories() == [] and service.renovate_status()["scope"]["source"] == "unavailable"


def test_a_scan_carries_the_scope_to_renovate_and_refuses_what_the_runbook_does_not_scope():
    kube = FakeKube(jobs=quiet_history())
    runs = runs_of(kube, project="demo", repositories=("static",), trigger_enabled=True, scopes=scopes_of(Engine(rows=[scope_row(repository="demo")])))
    out = runs.scan("demo", "x", "x")
    assert out["status"] == "started" and out["scope"]["include"] == ["eks/**"] and out["scope"]["ecosystems"] == ["terraform", "docker"]
    env = {e["name"]: e["value"] for e in kube.jobs[-1]["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert json.loads(env["RENOVATE_REPOSITORIES"]) == [{
        "repository": "demo/demo", "enabledManagers": ["terraform", "dockerfile", "docker-compose"], "includePaths": ["eks/**"],
        "ignorePaths": ["eks/addons.tf"], "baseBranchPatterns": ["master"],
    }]
    assert env["RENOVATE_DRY_RUN"] == "full"
    rejected = runs.scan("static", "x", "x")  # in the static list, but the runbook is the permission once it exists
    assert rejected["status"] == "rejected" and "no scope in the dependency update runbook" in rejected["detail"]


def test_a_scan_fails_closed_when_the_scope_cannot_be_read_and_falls_back_without_a_runbook():
    kube = FakeKube(jobs=quiet_history())
    down = runs_of(kube, project="p", trigger_enabled=True, scopes=scopes_of(Engine(fail=True))).scan("demo", "", "x")
    assert down["status"] == "unavailable" and not any(m == "POST" for m, _ in kube.calls)
    plain = runs_of(kube, project="p", trigger_enabled=True, scopes=scopes_of(Engine(rows=[]))).scan("demo", "", "x")
    assert plain["status"] == "started" and "scope" not in plain
    env = {e["name"]: e["value"] for e in kube.jobs[-1]["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["RENOVATE_REPOSITORIES"] == "p/demo"


def test_the_runbook_source_skips_a_dependency_update_entry_without_a_warning(caplog):
    import io

    from analyser.sources import HttpRunbooks

    rows = [{"name": "dependency-update", "mode": "dependency", "enabled": True, "dependencies": {"scopes": [scope_row()]}}]

    def opener(request, timeout):
        return io.BytesIO(json.dumps({"runbooks": rows}).encode())

    source = HttpRunbooks("http://engine", opener=opener)
    assert source.candidates(failure_family="oom", namespace="x", workload="y") == [] and source.apps() == [] and source.skipped == []
