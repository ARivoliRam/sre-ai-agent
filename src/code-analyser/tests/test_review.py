from __future__ import annotations

import asyncio
import json

import pytest
from test_mcp import call
from test_updates import MAIN_TF, build, tf_remote  # noqa: F401  (fixtures)

from analyser.mcp_server import build_mcp
from analyser.review import MAX_FILE_CHARS, _bump, description_dependencies

NEW_MAIN_TF = MAIN_TF.replace('">= 6.37"', '">= 7.0"').replace('"4.2.0"', '"4.3.0"')
RENOVATE_BODY = """\
This PR contains the following updates:

| Package | Type | Update | Change |
|---|---|---|---|
| [aws](https://registry.terraform.io/providers/hashicorp/aws) ([source](https://github.com/hashicorp/terraform-provider-aws)) | required_provider | major | `>= 6.37` -> `>= 7.0` |
| [boto3](https://pypi.org/project/boto3/) | dependencies | minor | `==1.0` -> `==1.1` |
"""


def pr(number=7, **over):
    base = {
        "pullRequestId": number, "status": "active", "title": "Update Terraform aws to v7", "sourceRefName": "refs/heads/renovate/aws-7.x",
        "targetRefName": "refs/heads/master", "createdBy": {"displayName": "Renovate"}, "creationDate": "2026-11-01T08:00:00Z",
        "labels": [{"name": "dependencies"}, {"name": "major"}], "description": "",
        "lastMergeSourceCommit": {"commitId": f"head{number}"}, "lastMergeTargetCommit": {"commitId": f"base{number}"},
        "lastMergeCommit": {"commitId": f"merge{number}"}, "repository": {"project": {"id": "p1"}},
    }
    return {**base, **over}


def change(path, kind="edit", old=None, new=None):
    item = {"path": f"/{path}", "gitObjectType": "blob"}
    if new:
        item["objectId"] = new
    if old:
        item["originalObjectId"] = old
    return {"changeType": kind, "item": item}


def setup(ado, number=7, changes=None, blobs=None, **over):
    ado.prs[number] = pr(number, **over)
    ado.diffs[(f"base{number}", f"head{number}")] = {"allChangesIncluded": True, "changes": changes or []}
    ado.blobs.update(blobs or {})


def bump_all(ado):
    setup(
        ado,
        changes=[
            change(".terraform.lock.hcl", old="lock0", new="lock1"),
            change("requirements.txt", old="req0", new="req1"),
            change("eks/main.tf", old="tf0", new="tf1"),
        ],
        blobs={"lock0": b'provider "a" {\n  version = "1"\n}\n', "lock1": b'provider "a" {\n  version = "2"\n}\n', "req0": b"boto3==1.0\n", "req1": b"boto3==1.1\n",
               "tf0": MAIN_TF.encode(), "tf1": NEW_MAIN_TF.encode()},
        description=RENOVATE_BODY,
    )


# ---------------------------------------------------------------- the diff
def test_the_diff_has_commit_ids_hunks_with_line_numbers_and_lock_files_last(build):
    service, ado = build()
    bump_all(ado)
    out = service.pull_request_diff("repo", 7)
    assert out["status"] == "ok" and (out["base_commit"], out["source_commit"]) == ("base7", "head7") and out["kind"] == "renovate"
    assert [f["path"] for f in out["files"]] == ["eks/main.tf", "requirements.txt", ".terraform.lock.hcl"]
    main = out["files"][0]
    assert main["added"] == 2 and main["removed"] == 2 and main["diff"].startswith("@@ -")
    assert '-      version = ">= 6.37"' in main["diff"] and '+      version = ">= 7.0"' in main["diff"]
    assert out["complete"] is True and out["files_total"] == 3


def test_a_big_diff_is_cut_by_file_and_the_whole_file_is_read_with_a_path(build):
    service, ado = build()
    old, new = "".join(f"line {i}\n" for i in range(700)), "".join(f"changed {i}\n" for i in range(700))
    setup(ado, changes=[change("eks/big.txt", old="b0", new="b1"), change("eks/small.txt", old="s0", new="s1")],
          blobs={"b0": old.encode(), "b1": new.encode(), "s0": b"a\n", "s1": b"b\n"})
    cut = service.pull_request_diff("repo", 7)
    big = next(f for f in cut["files"] if f["path"] == "eks/big.txt")
    assert big["truncated"] is True and len(big["diff"]) <= MAX_FILE_CHARS and "path" in big["note"] and big["removed"] == 700
    assert cut["complete"] is False and next(f for f in cut["files"] if f["path"] == "eks/small.txt")["diff"]
    whole = service.pull_request_diff("repo", 7, path="/eks/big.txt")
    assert [f["path"] for f in whole["files"]] == ["eks/big.txt"] and "truncated" not in whole["files"][0] and whole["complete"] is True


def test_what_cannot_be_read_is_said_and_nothing_is_guessed(build):
    service, ado = build()
    setup(ado, changes=[change("eks/logo.png", old="p0", new="p1"), change("eks/gone.tf", kind="delete", old="g0")],
          blobs={"p0": b"\x89PNG\0\0", "p1": b"\x89PNG\0\1", "g0": b'module "x" {\n}\n'})
    out = service.pull_request_diff("repo", 7)
    png = next(f for f in out["files"] if f["path"] == "eks/logo.png")
    assert png["diff"] is None and png["note"] == "binary file" and out["complete"] is False
    gone = next(f for f in out["files"] if f["path"] == "eks/gone.tf")
    assert gone["removed"] == 2 and gone["added"] == 0


def test_a_missing_pull_request_file_or_merge_is_a_status_not_an_error(build):
    service, ado = build()
    bump_all(ado)
    assert service.pull_request_diff("repo", 99)["status"] == "not_found"
    missing = service.pull_request_diff("repo", 7, path="nope.tf")
    assert missing["status"] == "not_found" and "eks/main.tf" in missing["files"]
    ado.prs[8] = pr(8, lastMergeSourceCommit=None)
    assert service.pull_request_diff("repo", 8)["status"] == "unavailable"
    assert service.pull_request_diff("demo-other", 7)["status"] == "repo_unresolved"


# ---------------------------------------------------------------- the dependency change
def test_the_dependency_change_is_read_from_the_diff_and_flags_a_grouped_update(build):
    service, ado = build()
    bump_all(ado)
    out = service.pull_request_dependencies("repo", 7)
    deps = {d["name"]: d for d in out["dependencies"]}
    aws, cert = deps["aws"], deps["cert_manager"]
    assert (aws["type"], aws["source"], aws["from"], aws["to"], aws["bump"], aws["evidence"]) == ("provider", "hashicorp/aws", ">= 6.37", ">= 7.0", "major", "diff")
    assert aws["files"] == [{"file": "eks/main.tf", "line": 6}] and aws["update"] == "major"  # Renovate's own word, matched to the same pin
    assert (cert["type"], cert["from"], cert["to"], cert["bump"]) == ("module", "4.2.0", "4.3.0", "minor") and cert["source"].endswith("example-eks-cert-manager/aws")
    boto = deps["boto3"]
    assert boto["evidence"] == "description" and boto["files"] == [] and boto["bump"] == "minor"  # a file type the diff scan does not read
    assert out["grouped"] is True and out["lock_files"] == [".terraform.lock.hcl"] and out["unexplained_files"] == ["requirements.txt"]
    flags = " | ".join(out["flags"])
    assert "grouped update: 3 dependencies" in flags and "1 dependency is known only from Renovate's description" in flags and "files that explain no dependency" not in flags  # files are expected to be unattributed then


def test_a_single_plain_bump_has_no_flags(build):
    service, ado = build()
    setup(ado, changes=[change("eks/main.tf", old="tf0", new="tf1")], blobs={"tf0": MAIN_TF.encode(), "tf1": MAIN_TF.replace('"4.2.0"', '"4.2.1"').encode()})
    out = service.pull_request_dependencies("repo", 7)
    assert [(d["name"], d["bump"]) for d in out["dependencies"]] == [("cert_manager", "patch")] and out["grouped"] is False and out["flags"] == []


def test_a_change_that_is_not_a_plain_step_or_not_a_dependency_is_flagged(build):
    service, ado = build()
    ranged = MAIN_TF.replace('"4.2.0"', '"~> 4.2"')
    setup(ado, changes=[change("eks/main.tf", old="tf0", new="tf1")], blobs={"tf0": ranged.encode(), "tf1": MAIN_TF.replace('"4.2.0"', '">= 4.3"').encode()})
    out = service.pull_request_dependencies("repo", 7)
    assert out["dependencies"][0]["bump"] is None and "is not a plain version step" in out["flags"][0]
    setup(ado, 8, changes=[change("README.md", old="r0", new="r1")], blobs={"r0": b"a\n", "r1": b"b\n"})
    none = service.pull_request_dependencies("repo", 8)
    assert none["dependencies"] == [] and "no dependency version change could be derived" in none["flags"][0] and none["unexplained_files"] == ["README.md"]


@pytest.mark.parametrize(
    "old,new,expected",
    [
        ("==1.40.3", "==1.43.123", "minor"),
        ("^1.2.3", "^2.0.0", "major"),
        ("~> 5.0", "~> 5.1", "minor"),
        (">= 6.37", ">= 7.0", "major"),
        ("3.12-slim", "3.15-slim", "minor"),
        ("v0.0.65", "v0.1.2", "minor"),
        ("4.2.0", "4.2.1", "patch"),
        ("~> 4.2", ">= 4.3", None),  # a different operator
        (">= 1.0, < 2.0", ">= 1.1, < 2.0", None),  # a list
        ("1.2.3", "1.2.3", None),  # not an increase
        ("1.2.3", "1.2.2", None),
        ("sha256:aaaa", "sha256:bbbb", None),  # a digest has no size
    ],
)
def test_a_version_step_is_sized_whatever_its_operator(old, new, expected):
    assert _bump(old, new) == expected


def test_the_description_table_reads_package_type_update_and_change():
    rows = description_dependencies(RENOVATE_BODY)
    assert [(r["name"], r["type"], r["update"], r["from"], r["to"]) for r in rows] == [
        ("aws", "required_provider", "major", ">= 6.37", ">= 7.0"), ("boto3", "dependencies", "minor", "==1.0", "==1.1"),
    ]
    assert description_dependencies("no table here\n| a | b |\n|---|---|\n| `1` -> `2` | x |") == []  # without the Renovate header nothing is guessed


# ---------------------------------------------------------------- the checks
def policy(name, status, build_id=None, blocking=True, kind="Build"):
    context = {"buildId": build_id} if build_id else {}
    return {"status": status, "startedDate": "2026-11-02T08:00:00Z", "completedDate": "2026-11-02T08:09:00Z", "context": context,
            "configuration": {"isBlocking": blocking, "type": {"displayName": kind}, "settings": {"displayName": name}}}


def test_the_checks_tie_each_build_to_the_commit_it_tested(build):
    service, ado = build()
    bump_all(ado)
    ado.policies[7] = [
        policy("Terraform plan", "rejected", 101),
        policy("Checkov", "approved", 102),
        policy("Trivy", "approved", 103),
        policy("Minimum reviewers", "queued", kind="Minimum number of reviewers"),
    ]
    ado.builds[101] = {"id": 101, "buildNumber": "20261102.1", "definition": {"name": "plan"}, "status": "completed", "result": "failed", "sourceVersion": "oldmerge0001", "startTime": "t1", "finishTime": "t2"}
    ado.builds[102] = {"id": 102, "buildNumber": "20261102.2", "definition": {"name": "checkov"}, "status": "completed", "result": "succeeded", "sourceVersion": "merge7"}
    out = service.pull_request_checks("repo", 7)  # build 103 cannot be read: the PAT has no Build scope
    assert out["status"] == "ok" and out["merge_commit"] == "merge7" and out["overall"] == "failing" and out["builds_overall"] == "failing"
    plan, checkov, trivy, reviewers = out["checks"]
    assert (plan["name"], plan["state"], plan["blocking"], plan["build_id"]) == ("Terraform plan", "rejected", True, 101)
    assert plan["build"]["tested_commit"] == "oldmerge0001" and plan["build"]["current"] is False and plan["build"]["result"] == "failed"
    assert plan["build"]["finished"] == "t2" and plan["build_url"].endswith("/_build/results?buildId=101") and plan["started"] == "2026-11-02T08:00:00Z"
    assert checkov["build"]["current"] is True and checkov["build"]["pipeline"] == "checkov"
    assert trivy["build"] is None and "could not be read" in trivy["note"] and trivy["build_url"].endswith("buildId=103")
    assert reviewers["build_id"] is None and reviewers["state"] == "queued" and "build" not in reviewers
    assert len(out["flags"]) == 1 and "Terraform plan (run 101) tested oldmerge" in out["flags"][0]


def test_a_pull_request_without_policies_or_a_project_says_so(build):
    service, ado = build()
    bump_all(ado)
    out = service.pull_request_checks("repo", 7)
    assert out["overall"] == "none" and out["checks"] == [] and "no policy evaluation" in out["flags"][0]
    ado.policies[7] = [policy("Build", "running", 5), policy("Later", "notApplicable")]
    ado.builds[5] = {"id": 5, "sourceVersion": "head7", "status": "inProgress"}
    running = service.pull_request_checks("repo", 7)
    assert running["overall"] == "pending" and running["checks"][0]["build"]["current"] is True  # the source commit counts as current too
    ado.prs[9] = pr(9, repository={})
    assert service.pull_request_checks("repo", 9)["status"] == "unavailable"


# ---------------------------------------------------------------- the tools
def test_the_review_tools_answer_with_data_and_never_raise(build):
    service, ado = build()
    bump_all(ado)
    ado.policies[7] = [policy("Terraform plan", "approved", 102)]
    ado.builds[102] = {"id": 102, "sourceVersion": "merge7", "result": "succeeded"}
    mcp = build_mcp(lambda: service)
    tools = {t.name: t for t in asyncio.run(mcp.list_tools())}
    assert {"get_pr_diff", "get_pr_checks", "get_dependency_change"} <= set(tools) and all("WRITE." not in tools[n].description for n in ("get_pr_diff", "get_pr_checks", "get_dependency_change"))
    assert tools["get_pr_diff"].inputSchema["required"] == ["repository", "pr_id"]
    assert call(mcp, "get_pr_diff", {"repository": "repo", "pr_id": 7, "path": "eks/main.tf"})["files"][0]["added"] == 2
    assert call(mcp, "get_pr_checks", {"repository": "repo", "pr_id": 7})["overall"] == "passing"
    assert len(call(mcp, "get_dependency_change", {"repository": "repo", "pr_id": 7})["dependencies"]) == 3
    assert call(mcp, "get_pr_diff", {"repository": "elsewhere", "pr_id": 7})["status"] == "repo_unresolved"
    assert call(mcp, "get_pr_checks", {"repository": "repo", "pr_id": 404})["status"] == "not_found"
    json.dumps(call(mcp, "get_dependency_change", {"repository": "repo", "pr_id": 7}))  # plain data
