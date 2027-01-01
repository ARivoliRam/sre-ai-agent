from __future__ import annotations

import io
import json
import subprocess
import urllib.error
from dataclasses import replace

import pytest
from conftest import FakeAdo, git
from test_registry import FakeWeb, versions

from analyser.ado_repos import AdoRepos
from analyser.recipes import Route
from analyser.registry import Registry
from analyser.schemas import UpdateRequest
from analyser.service import Capacity, ChangeService, Deps
from analyser.updates import EngineClient, UpdateService
from analyser.workspace import Workspace

MAIN_TF = '''terraform {
  required_version = ">= 1.9.2"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.37"
    }
  }
}

module "cert_manager" {
  source  = "registry.example.com/pf__platform/example-eks-cert-manager/aws"
  version = "4.2.0"
}
'''
ADDONS_TF = '''module "keda" {
  source  = "registry.example.com/pf__platform/terraform-aws-example-eks-keda/aws"
  version = "v4.3.0"
}
'''
OUTSIDE_TF = '''module "outside" {
  source  = "registry.example.com/pf__platform/example-eks-cert-manager/aws"
  version = "1.0.0"
}
'''


@pytest.fixture
def tf_remote(tmp_path):
    seed = tmp_path / "tfseed"
    seed.mkdir()
    git(seed, "init", "-q", "-b", "master")
    files = {"eks/main.tf": MAIN_TF, "eks/addons.tf": ADDONS_TF, "other/x.tf": OUTSIDE_TF, "eks/.terraform.lock.hcl": "# lock\n"}
    for name, body in files.items():
        (seed / name).parent.mkdir(parents=True, exist_ok=True)
        (seed / name).write_text(body)
    git(seed, "add", "-A")
    git(seed, "commit", "-q", "-m", "seed")
    bare = tmp_path / "tfremote.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(bare)], check=True, capture_output=True)
    return bare


class Map:
    """A repository map with one app: namespaces of the platform, repository `repo`, code under eks/."""

    def __init__(self, *routes):
        self.routes, self.skipped = list(routes), []

    def apps(self):
        return list(self.routes)

    def candidates(self, **_):
        return []


def route(**over):
    base = dict(
        name="eks-infra", failure_families=frozenset({"*"}), namespaces=("monitoring", "sre-agent"), workloads=("*",),
        repository="repo", branch="", config_paths=("eks/**",),
    )
    base.update(over)
    return Route(**base)


class Engine:
    def __init__(self):
        self.calls = []
        self.fail = None

    def opener(self, request, timeout):
        self.calls.append((request.method, request.full_url, request.data))
        if self.fail:
            raise urllib.error.HTTPError(request.full_url, self.fail[0], "x", {}, io.BytesIO(json.dumps({"detail": self.fail[1]}).encode()))
        body = [{"id": "INC-1", "state": "ACTIVE", "failure_family": "oom", "namespace": "monitoring", "workload": "prom", "summary": "s", "findings": {"root_causes": ["x"]}}] if request.method == "GET" else {"status": "requested"}

        class Response:
            def __enter__(self_inner):
                return self_inner

            def __exit__(self_inner, *a):
                return False

            def read(self_inner, *a):
                return json.dumps(body).encode()

        return Response()


@pytest.fixture
def build(settings, tf_remote, tmp_path):
    def make(book=None, *, web=None, engine=None, **overrides):
        cfg = replace(settings, workspace_root=str(tmp_path / "work2"), **overrides)
        ado = FakeAdo(tf_remote)
        repos = AdoRepos("org", "proj", "repo", "pat", transport=ado.transport)
        deps = Deps(
            workspace=lambda target: Workspace(str(tf_remote), "pat", root=cfg.workspace_root, author_name="SRE Agent", author_email="sre@x"),
            analysis=None, pr_agent=None, publisher_scope=None, selector=None,
        )
        change = ChangeService(cfg, book or Map(route()), repos, deps)
        registry = Registry(fetch=web or FakeWeb({}), private_host="registry.example.com")
        return UpdateService(change, registry, EngineClient("http://engine", opener=engine.opener) if engine else None), ado

    return make


def heads(remote) -> str:
    return subprocess.run(["git", "for-each-ref", "--format=%(refname)"], cwd=remote, capture_output=True, text=True).stdout


def req(**over):
    base = dict(repository="repo", kind="module", name="example-eks-cert-manager", to_version="4.3.0", reason="platform patch", requested_by="ra@example.com")
    base.update(over)
    return UpdateRequest(**base)


# ---------------------------------------------------------------- the repository map
def test_the_map_says_which_repository_each_app_is_deployed_from(build):
    service, _ = build(Map(route(), route(name="payments", namespaces=("payments",), repository="demo-payments", branch="main", config_paths=())), renovate_repositories=("repo",))
    apps = {a["app"]: a for a in service.list_apps()}
    assert apps["eks-infra"]["repository"] == "repo" and apps["eks-infra"]["branch"] == "master" and apps["eks-infra"]["renovate"] is True
    assert apps["payments"]["branch"] == "main" and apps["payments"]["renovate"] is False
    assert [a["app"] for a in service.resolve_app("payments", "payments-api")] == ["payments"]
    assert [a["app"] for a in service.resolve_app("monitoring")] == ["eks-infra"] and service.resolve_app("nowhere") == []


# ---------------------------------------------------------------- pins
def test_the_pins_of_a_defined_repository_are_listed_inside_its_configuration_path(build):
    web = FakeWeb(
        {
            "https://checkpoint-api.hashicorp.com/v1/check/terraform": {"current_version": "1.14.0"},
            "https://registry.terraform.io/v1/providers/hashicorp/aws/versions": {"versions": versions("6.51.0")},
            "https://registry.example.com/.well-known/terraform.json": {"modules.v1": "/m/"},
            "https://registry.example.com/m/pf__platform/example-eks-cert-manager/aws/versions": {"modules": [{"versions": versions("4.2.0", "4.4.0")}]},
        }
    )
    service, _ = build(web=web)
    out = service.version_pins("repo", with_latest=True)
    names = {(p["kind"], p["name"]): p for p in out["pins"]}
    assert ("module", "outside") not in names  # other/x.tf is outside eks/**
    assert names[("terraform", "terraform")]["latest"] == "1.14.0" and names[("provider", "aws")]["latest"] == "6.51.0"
    assert names[("module", "cert_manager")]["latest"] == "4.4.0" and names[("module", "cert_manager")]["file"] == "eks/main.tf"
    assert names[("module", "keda")]["latest"].startswith("unknown")  # the lookup failed: the answer says so


def test_a_repository_that_is_not_in_the_map_is_not_touched(build):
    service, _ = build()
    for call in (lambda: service.version_pins("demo-other"), lambda: service.request_update(req(repository="demo-other")), lambda: service.list_pull_requests("demo-other")):
        out = call()
        assert out["status"] == "repo_unresolved" and "not in the repository map" in out["detail"]


# ---------------------------------------------------------------- the update
def test_a_requested_update_opens_a_pull_request_with_one_changed_line(build, tf_remote):
    service, ado = build()
    out = service.request_update(req())
    assert out["status"] == "pr_open" and out["pr_id"] == 1 and out["repository"] == "repo"
    assert "-  version = \"4.2.0\"" in out["diff"] and "+  version = \"4.3.0\"" in out["diff"] and "addons.tf" not in out["diff"]
    assert "refs/heads/sre-agent/update/repo-module-example-eks-cert-manager-4-3-0" in heads(tf_remote)
    pr = ado.prs[1]
    assert pr["title"].startswith("[SRE Agent] Update terraform module example-eks-cert-manager from 4.2.0 to 4.3.0")
    assert [label["name"] for label in pr["labels"]] == ["sre-agent", "dependency-update"] and pr["targetRefName"] == "refs/heads/master"
    assert "ra@example.com" in pr["description"] and "Revert this pull request" in pr["description"] and "lock file" not in pr["description"]
    again = service.request_update(req())  # the same request again finds the pull request
    assert again["status"] == "pr_open" and again["pr_id"] == 1 and len(ado.prs) == 1


def test_a_prefixed_pin_keeps_its_prefix_and_a_provider_keeps_its_operator_and_width(build):
    service, _ = build()
    assert "+  version = \"v4.4.0\"" in service.request_update(req(name="terraform-aws-example-eks-keda", to_version="v4.4.0", dry_run=True))["diff"]
    provider = service.request_update(req(kind="provider", name="aws", to_version="6.51.0", dry_run=True))
    assert "+      version = \">= 6.51\"" in provider["diff"]
    core = service.request_update(req(kind="terraform", name="", to_version="1.10.4", dry_run=True))
    assert "+  required_version = \">= 1.10.4\"" in core["diff"]


def test_a_dry_run_changes_nothing_remote_and_the_service_dry_run_cannot_be_overridden(build, tf_remote):
    service, ado = build()
    out = service.request_update(req(dry_run=True))
    assert out["status"] == "dry_run" and out["plan"]["changes"][0]["from"] == "4.2.0" and ado.prs == {}
    assert "sre-agent" not in heads(tf_remote)
    always, _ = build(dry_run=True)
    assert always.request_update(req())["status"] == "dry_run"  # the request did not ask for a dry run


def test_the_step_is_bounded_a_major_update_needs_the_explicit_flag(build):
    service, ado = build()
    out = service.request_update(req(to_version="5.0.0"))
    assert out["status"] == "rejected" and "is a major update, the limit is minor" in out["detail"] and ado.prs == {}
    assert service.request_update(req(to_version="5.0.0", allow_major=True, dry_run=True))["status"] == "dry_run"
    capped, _ = build(update_max_bump="patch")
    assert "limit is patch" in capped.request_update(req(to_version="4.3.0"))["detail"]


@pytest.mark.parametrize(
    "request_over,detail",
    [
        ({"name": "no-such-module"}, "no module no-such-module version is pinned"),
        ({"to_version": "4.2.0"}, "already"),
    ],
)
def test_nothing_to_change_is_said_plainly(build, request_over, detail):
    out = build()[0].request_update(req(**request_over))
    assert out["status"] == "no_change" and detail in out["detail"]


def test_a_downgrade_is_refused(build):
    out = build()[0].request_update(req(to_version="4.1.0"))
    assert out["status"] == "rejected" and "is not an increase" in out["detail"]


def test_a_module_outside_the_configuration_path_is_never_edited(build):
    service, _ = build()
    # `outside` exists in other/x.tf only; the same source name also exists under eks/, and only that one changes
    out = service.request_update(req(dry_run=True))
    assert "other/x.tf" not in out["diff"] and "eks/main.tf" in out["diff"]


def test_too_many_open_agent_pull_requests_make_the_request_wait(build):
    service, _ = build(max_open_prs=0)
    with pytest.raises(Capacity):
        service.request_update(req())


@pytest.mark.parametrize("bad", [{"to_version": "latest"}, {"to_version": "1.2"}, {"name": ""}, {"repository": "../x"}, {"name": "a b"}])
def test_a_malformed_request_is_refused_before_anything_runs(bad):
    with pytest.raises(ValueError):
        req(**bad)


# ---------------------------------------------------------------- pull requests and Renovate
def test_pull_requests_are_classified_by_who_opened_them(build):
    service, ado = build(renovate_repositories=("repo",), renovate_schedule="0 5 * * 1", renovate_dry_run=False)
    ado.prs = {
        1: {"pullRequestId": 1, "status": "active", "title": "Update Terraform aws to v6", "sourceRefName": "refs/heads/renovate/aws-6.x", "targetRefName": "refs/heads/master",
            "createdBy": {"displayName": "Ramachandran, Arivoli"}, "creationDate": "2026-10-20T08:00:00Z", "mergeStatus": "conflicts",
            "labels": [{"name": "dependencies"}, {"name": "major"}], "reviewers": [{"vote": 10}, {"vote": -5}]},
        2: {"pullRequestId": 2, "status": "active", "title": "[SRE Agent] fix", "sourceRefName": "refs/heads/sre-agent/inc-1", "targetRefName": "refs/heads/master", "createdBy": {"displayName": "x"}, "creationDate": "2026-10-29T08:00:00Z"},
        3: {"pullRequestId": 3, "status": "active", "title": "feature", "sourceRefName": "refs/heads/feat/x", "targetRefName": "refs/heads/master", "createdBy": {"displayName": "y"}, "creationDate": "2026-10-29T08:00:00Z"},
    }
    out = service.list_pull_requests("repo")
    assert [(p["id"], p["kind"]) for p in out["pull_requests"]] == [(3, "other"), (2, "sre-agent"), (1, "renovate")]
    renovate = service.list_pull_requests("repo", kind="renovate")["pull_requests"][0]
    assert renovate["update_type"] == "major" and renovate["merge_status"] == "conflicts" and (renovate["approved"], renovate["rejected"]) == (1, 1)
    assert renovate["age_days"] is not None and renovate["url"].endswith("/pullrequest/1")
    assert service.list_pull_requests("repo", status="bogus")["status"] == "invalid"
    detail = service.pull_request_detail("repo", 1)
    assert detail["kind"] == "renovate" and detail["title"] == "Update Terraform aws to v6"
    status = service.renovate_status()
    assert status["enabled"] and status["repositories"] == ["repo"] and status["schedule"] == "0 5 * * 1" and status["dry_run"] is False


def test_renovate_in_dry_run_says_it_opens_nothing(build):
    status = build(renovate_repositories=("repo",))[0].renovate_status()
    assert status["dry_run"] is True and "no branch or pull request is created" in status["note"]
    assert build()[0].renovate_status()["enabled"] is False


def test_the_list_names_the_application_and_when_a_pull_request_closed(build):
    service, ado = build()
    ado.prs = {4: {"pullRequestId": 4, "status": "completed", "title": "Update dependency x", "sourceRefName": "refs/heads/renovate/x", "targetRefName": "refs/heads/master",
                   "createdBy": {"displayName": "Renovate"}, "creationDate": "2026-11-01T08:00:00Z", "closedDate": "2026-11-02T09:30:00Z"}}
    out = service.list_pull_requests("repo", status="all")
    assert out["app"] == "eks-infra" and out["pull_requests"][0]["closed"] == "2026-11-02T09:30:00Z" and out["pull_requests"][0]["status"] == "merged"
    shared, _ = build(book=Map(route(), route(name="other-app")))
    assert shared.list_pull_requests("repo")["app"] == "repo"  # a repository with two apps is named by itself


STATS_PR = {"pullRequestId": 7, "status": "active", "title": "Update dependency boto3", "lastMergeSourceCommit": {"commitId": "head1"}, "lastMergeTargetCommit": {"commitId": "base1"}}


def stats_ado(ado):
    ado.prs = {7: STATS_PR}
    ado.diffs[("base1", "head1")] = {
        "allChangesIncluded": True,
        "changes": [
            {"changeType": "edit", "item": {"path": "/src", "isFolder": True, "gitObjectType": "tree", "objectId": "t2", "originalObjectId": "t1"}},
            {"changeType": "edit", "item": {"path": "/src/requirements.txt", "gitObjectType": "blob", "objectId": "new1", "originalObjectId": "old1"}},
            {"changeType": "add", "item": {"path": "/src/extra.txt", "gitObjectType": "blob", "objectId": "new2"}},
        ],
    }
    ado.blobs.update({"old1": b"boto3==1.0\nrequests==2.0\n", "new1": b"boto3==1.1\nrequests==2.0\nfastapi==1\n", "new2": b"a\nb\n"})
    ado.threads[7] = [
        {"comments": [{"commentType": "text", "content": "looks good"}, {"commentType": "text", "isDeleted": True}]},
        {"comments": [{"commentType": "system", "content": "voted"}]},
        {"comments": [{"commentType": "text", "content": "ship it"}]},
    ]


def test_the_statistics_of_a_pull_request_count_lines_files_and_comments(build):
    service, ado = build()
    stats_ado(ado)
    out = service.pull_request_stats("repo", 7)
    assert out["status"] == "pr_open" and out["comments"] == 2  # system messages and deleted comments are not comments
    assert out["changes"] == {"files": 2, "added": 4, "removed": 1}  # a replaced line and a new one, plus two added lines; folders are skipped


def test_a_diff_is_counted_once_and_a_failing_diff_does_not_hide_the_comments(build):
    service, ado = build()
    stats_ado(ado)
    service.pull_request_stats("repo", 7)
    blobs = sum(1 for _, path in ado.calls if "/blobs/" in path)
    service.pull_request_stats("repo", 7)
    assert sum(1 for _, path in ado.calls if "/blobs/" in path) == blobs  # the second call reads no blob again
    del ado.diffs[("base1", "head1")]
    ado.prs[7] = {**STATS_PR, "lastMergeSourceCommit": {"commitId": "head2"}}
    out = service.pull_request_stats("repo", 7)
    assert out["changes"] is None and out["comments"] == 2


def test_a_repository_outside_the_map_has_no_statistics(build):
    assert build()[0].pull_request_stats("demo-other", 1)["status"] == "repo_unresolved"


# ---------------------------------------------------------------- incidents
def test_incidents_are_found_and_a_fix_is_requested_through_the_engine(build):
    engine = Engine()
    service, _ = build(engine=engine)
    found = service.find_incidents("monitoring", "prom")
    assert found["count"] == 1 and found["incidents"][0]["id"] == "INC-1" and found["incidents"][0]["has_analysis"] is True
    assert service.find_incidents("payments")["count"] == 0
    assert service.request_incident_fix("INC-1", "raise it", "ra@example.com") == {"status": "requested"}
    method, url, body = engine.calls[-1]
    assert (method, url) == ("POST", "http://engine/v1/incidents/INC-1/code-change") and json.loads(body) == {"requested_by": "ra@example.com", "instruction": "raise it"}
    engine.fail = (409, "the analysis of this incident has not finished")
    refused = service.request_incident_fix("INC-1", "", "")
    assert refused["status"] == "not_requested" and "409" in refused["detail"] and "has not finished" in refused["detail"]


def test_without_an_engine_the_incident_tools_say_so(build):
    service, _ = build()
    assert service.find_incidents("monitoring")["status"] == "unavailable"
    assert service.request_incident_fix("INC-1", "", "")["status"] == "unavailable"


def test_latest_version_reports_an_unavailable_registry(build):
    service, _ = build(web=FakeWeb({}))
    out = service.latest_version("provider", source="hashicorp/aws")
    assert out["status"] == "unavailable"
