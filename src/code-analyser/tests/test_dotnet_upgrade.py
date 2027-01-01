from __future__ import annotations

import gzip
import json
import subprocess

import pytest
from test_dependency_scope import Engine, scope_row, scopes_of
from test_updates import Map, build, git, route  # noqa: F401  (fixtures)

from analyser import dotnet_upgrade as du
from analyser.schemas import UpgradeRequest

APP = """<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.EntityFrameworkCore" Version="10.0.1" />
    <PackageReference Include="Microsoft.EntityFrameworkCore.SqlServer">
      <Version>10.0.1</Version>
    </PackageReference>
    <PackageReference Include="Serilog" Version="4.2.0" />
    <PackageReference Include="System.Text.Json" Version="$(JsonVersion)" />
    <PackageReference Include="Microsoft.Extensions.Hosting" Version="[10.0.1,11.0.0)" />
    <PackageReference Include="Microsoft.Extensions.Http.Polly" Version="9.0.2" />
    <PackageReference Include="System.Runtime.Caching" Version="10.0.3" />
  </ItemGroup>
</Project>
"""
TESTS = """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFrameworks>net8.0;net10.0-windows</TargetFrameworks>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.EntityFrameworkCore" Version="10.0.1" />
  </ItemGroup>
</Project>
"""
GLOBAL = '{ "sdk": { "version": "10.0.100" } }\n'
PIPELINE = "steps:\n  - task: UseDotNet@2\n    inputs:\n      version: 10.0.x\n"
DOCKERFILE = "FROM mcr.microsoft.com/dotnet/aspnet:10.0\nCOPY . .\n"


class FakeFeed:
    """Newest stable release of a major per package, as the real feed answers."""

    def __init__(self, **releases):
        self.releases = releases

    def newest_of_major(self, name, major):
        return self.releases.get(name, {}).get(major)


FEED = FakeFeed(**{
    "Microsoft.EntityFrameworkCore": {11: "11.0.1"},
    "Microsoft.EntityFrameworkCore.SqlServer": {11: "11.0.1"},
    "System.Runtime.Caching": {},  # no 11.x yet
})


def test_the_target_framework_moves_and_keeps_its_platform_and_other_targets():
    assert du.retarget(APP, 10, 11)[0].count("<TargetFramework>net11.0</TargetFramework>") == 1
    new, moved = du.retarget(TESTS, 10, 11)
    assert moved == 1 and "<TargetFrameworks>net8.0;net11.0-windows</TargetFrameworks>" in new
    assert du.retarget('<TargetFrameworks>net10.0;net11.0</TargetFrameworks>', 10, 11)[0] == "<TargetFrameworks>net11.0</TargetFrameworks>"  # no duplicate target
    assert du.detect_framework({"a": APP, "b": TESTS}, below=11) == 10 and du.detect_framework({"a": APP}, below=10) is None


def test_references_are_read_with_attribute_and_child_versions_and_never_a_property():
    refs = {r.name: r.version for r in du.references(APP)}
    assert refs["Microsoft.EntityFrameworkCore.SqlServer"] == "10.0.1" and refs["Serilog"] == "4.2.0" and refs["System.Text.Json"] == "$(JsonVersion)"


def test_only_framework_packages_on_the_old_major_move_to_a_release_the_feed_has():
    plan = du.plan_upgrade({"src/App/App.csproj": APP, "src/Tests/Tests.csproj": TESTS}, from_major=10, to_major=11, versions=FEED)
    new = plan.files["src/App/App.csproj"]
    assert 'Include="Microsoft.EntityFrameworkCore" Version="11.0.1"' in new and "<Version>11.0.1</Version>" in new
    assert 'Serilog" Version="4.2.0"' in new  # not a framework package
    assert 'Microsoft.Extensions.Http.Polly" Version="9.0.2"' in new  # on another major: not tied to this framework
    assert 'Version="[10.0.1,11.0.0)"' in new and "$(JsonVersion)" in new  # a range and a property are left
    assert 'System.Runtime.Caching" Version="10.0.3"' in new  # the feed has no 11.x yet
    assert sorted(b["package"] for b in plan.bumped) == ["Microsoft.EntityFrameworkCore", "Microsoft.EntityFrameworkCore", "Microsoft.EntityFrameworkCore.SqlServer"]
    assert any("System.Runtime.Caching: no stable 11.x" in s for s in plan.skipped) and any("Microsoft.Extensions.Hosting" in s for s in plan.skipped)
    assert [r["file"] for r in plan.retargeted] == ["src/App/App.csproj", "src/Tests/Tests.csproj"]


def test_the_feed_is_read_through_its_registration_pages_with_credentials_for_its_host_only():
    seen = []
    index = {"resources": [{"@type": "RegistrationsBaseUrl", "@id": "https://feed.example/art/api/nuget/v3/repo/registration/"}]}
    pages = {
        "https://feed.example/art/api/nuget/v3/repo/index.json": index,
        "https://feed.example/art/api/nuget/v3/repo/registration/pkg/index.json": {"items": [
            {"items": [{"catalogEntry": {"version": "10.0.2"}}, {"catalogEntry": {"version": "11.0.0-rc.1"}}]},
            {"@id": "https://feed.example/art/api/nuget/v3/repo/registration/pkg/page2.json"},
        ]},
        "https://feed.example/art/api/nuget/v3/repo/registration/pkg/page2.json": {"items": [{"catalogEntry": {"version": "11.0.1"}}, {"catalogEntry": {"version": "11.0.0"}}]},
    }

    class Reply:
        def __init__(self, body):
            self.body = body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, *_):
            return gzip.compress(json.dumps(self.body).encode())

    def opener(request, timeout):
        seen.append((request.full_url, request.get_header("Authorization")))
        return Reply(pages[request.full_url])

    feed = du.NuGetVersions("https://feed.example/art/api/nuget/repo", "u", "p", opener=opener)  # a JFrog repository URL maps to its v3 index
    assert feed.newest_of_major("Pkg", 11) == "11.0.1" and feed.newest_of_major("pkg", 10) == "10.0.2" and feed.newest_of_major("pkg", 12) is None
    assert all(auth and auth.startswith("Basic ") for _, auth in seen) and len({u for u, _ in seen}) == 3  # the second question is answered from the cache
    foreign = {"resources": [{"@type": "RegistrationsBaseUrl", "@id": "https://evil.example/reg/"}]}
    pages["https://feed.example/art/api/nuget/v3/repo/index.json"] = foreign
    with pytest.raises(ValueError):
        du.NuGetVersions("https://feed.example/art/api/nuget/repo", "u", "p", opener=opener).versions("x")  # the credentials never leave the feed's host
    assert du.NuGetVersions()._index_url("") == "https://api.nuget.org/v3/index.json"


def test_what_a_person_must_still_do_is_listed_from_the_repository():
    files = {"global.json": GLOBAL, "azure-pipelines.yml": PIPELINE, "src/Dockerfile": DOCKERFILE}
    notes = du.manual_follow_ups(list(files), files.get, 11)
    assert any("global.json" in n for n in notes) and any("azure-pipelines.yml" in n and "line 2" in n for n in notes) and any("src/Dockerfile" in n for n in notes) and "get_pr_build_errors" in notes[-1]


# ---------------------------------------------------------------- the draft pull request
@pytest.fixture
def tf_remote(tmp_path):
    """The repository the shared `build` fixture clones: a .NET solution here."""
    seed = tmp_path / "dnseed"
    seed.mkdir()
    git(seed, "init", "-q", "-b", "master")
    files = {"src/App/App.csproj": APP, "src/Tests/Tests.csproj": TESTS, "global.json": GLOBAL, "azure-pipelines.yml": PIPELINE, "src/App/Program.cs": "class P {}\n"}
    for name, body in files.items():
        (seed / name).parent.mkdir(parents=True, exist_ok=True)
        (seed / name).write_text(body)
    git(seed, "add", "-A")
    git(seed, "commit", "-q", "-m", "seed")
    bare = tmp_path / "tfremote.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(bare)], check=True, capture_output=True)
    return bare


def upgrade(**over):
    return UpgradeRequest(**{"repository": "repo", "target_framework": "net11.0", "reason": "EF Core 11", "requested_by": "ra@example.com", **over})


def scoped(service, **over):
    row = scope_row(ecosystems=["dotnet"], managers=["nuget"], paths={"include": ["src/**"], "exclude": []}, upgrade={"enabled": True, "max_files": 5, "max_changed_lines": 20}, **over)
    service.scopes = scopes_of(Engine(rows=[row]))
    service.nuget = lambda: FEED


def test_a_draft_pull_request_moves_the_projects_and_lists_what_is_left(build, tf_remote):
    service, ado = build(Map(route(config_paths=())))
    scoped(service)
    out = service.request_major_upgrade(upgrade())
    assert out["status"] == "pr_open" and out["draft"] is True and out["plan"]["from_framework"] == "net10.0"
    [pr] = ado.prs.values()
    assert pr["isDraft"] is True and pr["title"].startswith("[SRE Agent] Move repo to net11.0") and {"name": "major-upgrade"} in pr["labels"]
    assert "Microsoft.EntityFrameworkCore | 10.0.1 | 11.0.1" in pr["description"] and "`global.json` pins the SDK" in pr["description"] and "azure-pipelines.yml" in pr["description"]
    show = subprocess.run(["git", "show", f"{pr['sourceRefName']}:src/App/App.csproj"], cwd=tf_remote, capture_output=True, text=True).stdout
    assert "<TargetFramework>net11.0</TargetFramework>" in show
    assert subprocess.run(["git", "show", f"{pr['sourceRefName']}:src/App/Program.cs"], cwd=tf_remote, capture_output=True, text=True).stdout == "class P {}\n"  # code is not touched
    again = service.request_major_upgrade(upgrade())
    assert again["status"] == "pr_open" and again["pr_id"] == out["pr_id"] and len(ado.prs) == 1  # the same upgrade is one pull request


def test_a_dry_run_shows_the_diff_and_opens_nothing(build):
    service, ado = build(Map(route(config_paths=())))
    scoped(service)
    out = service.request_major_upgrade(upgrade(dry_run=True))
    assert out["status"] == "dry_run" and "+    <TargetFramework>net11.0</TargetFramework>" in out["diff"] and ado.prs == {}
    assert all(c["status"] == "passed" for c in out["checks"])


def test_the_scope_decides_whether_and_how_far_the_analyser_may_upgrade(build):
    service, ado = build(Map(route(config_paths=())))
    scoped(service)
    service.scopes = scopes_of(Engine(rows=[scope_row(ecosystems=["dotnet"], managers=["nuget"], paths={"include": ["src/**"], "exclude": []})]))  # no upgrade block
    assert "not enabled" in service.request_major_upgrade(upgrade())["detail"]
    service.scopes = scopes_of(Engine(rows=[scope_row(ecosystems=["terraform"], upgrade={"enabled": True})]))
    assert "no dependency update scope that covers dotnet" in service.request_major_upgrade(upgrade())["detail"]
    service.scopes = scopes_of(Engine(rows=[]))
    assert service.request_major_upgrade(upgrade())["status"] == "rejected"  # without a runbook there is no permission
    service.scopes = scopes_of(Engine(fail=True))
    assert service.request_major_upgrade(upgrade())["status"] == "unavailable"
    scoped(service)
    service.scopes = scopes_of(Engine(rows=[scope_row(ecosystems=["dotnet"], managers=["nuget"], paths={"include": ["src/**"], "exclude": []}, upgrade={"enabled": True, "max_files": 1, "max_changed_lines": 20})]))
    big = service.request_major_upgrade(upgrade())
    assert big["status"] == "rejected" and "2 files changed, at most 1 allowed" in big["detail"] and ado.prs == {}
    scoped(service, name="narrow")
    service.scopes = scopes_of(Engine(rows=[scope_row(ecosystems=["dotnet"], managers=["nuget"], paths={"include": ["src/App/**"], "exclude": []}, upgrade={"enabled": True})]))
    assert service.request_major_upgrade(upgrade(dry_run=True))["plan"]["retargeted"] == [{"file": "src/App/App.csproj", "targets": 1}]  # only inside the scope's paths


def test_nothing_is_changed_when_no_project_is_older_than_the_target(build):
    service, _ = build(Map(route(config_paths=())))
    scoped(service)
    assert service.request_major_upgrade(upgrade(target_framework="net8.0"))["status"] == "no_change"
    assert service.request_major_upgrade(upgrade(from_framework="net11.0"))["status"] == "no_change"
    with pytest.raises(ValueError):
        upgrade(target_framework="net11")


# ---------------------------------------------------------------- known vulnerabilities (OSV)
def osv_sender(calls):
    def send(url, body):
        calls.append((url, body))
        if url.endswith("/v1/querybatch"):
            queries = body["queries"]
            return {"results": [{"vulns": [{"id": "GHSA-aaaa-bbbb-cccc"}]} if q["package"]["name"] == "Microsoft.EntityFrameworkCore" else {} for q in queries]}
        return {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2026-1111"], "summary": "Denial of service", "database_specific": {"severity": "HIGH"},
                "affected": [{"package": {"name": "Microsoft.EntityFrameworkCore", "ecosystem": "NuGet"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "10.0.2"}]}]}]}

    return send


def test_vulnerable_packages_are_reported_with_severity_aliases_and_fixed_versions():
    from analyser import osv_scan

    calls = []
    out = osv_scan.scan([("Microsoft.EntityFrameworkCore", "10.0.1"), ("Serilog", "4.2.0"), ("Serilog", "4.2.0")], osv_sender(calls))
    assert out["checked"] == 2 and out["vulnerable_packages"] == 1 and out["counts"]["high"] == 1
    [pkg] = out["packages"]
    assert pkg["package"] == "Microsoft.EntityFrameworkCore" and pkg["worst"] == "high"
    assert pkg["vulnerabilities"][0] == {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2026-1111"], "severity": "high", "summary": "Denial of service", "fixed_in": ["10.0.2"]}
    assert calls[0][1]["queries"][0] == {"package": {"name": "Microsoft.EntityFrameworkCore", "ecosystem": "NuGet"}, "version": "10.0.1"}  # names and versions only
    assert all(c[0].startswith("https://api.osv.dev/") for c in calls)


def test_an_advisory_id_that_is_not_an_id_is_never_requested():
    from analyser import osv_scan

    calls = []
    send = lambda url, body: calls.append(url) or ({"results": [{"vulns": [{"id": "../../evil"}, {"id": "GHSA-x"}]}]} if body else {})  # noqa: E731
    osv_scan.scan([("A", "1.0.0")], send)
    assert calls == ["https://api.osv.dev/v1/querybatch", "https://api.osv.dev/v1/vulns/GHSA-x"]  # the path-like id was dropped


def test_the_service_checks_the_packages_of_the_scope_and_counts_what_it_cannot(build):
    service, _ = build(Map(route(config_paths=())))
    scoped(service)
    service.osv = osv_sender([])
    out = service.dependency_vulnerabilities("repo")
    assert out["status"] == "ok" and out["projects"] == 2 and out["unchecked"] == 2 and out["packages"][0]["package"] == "Microsoft.EntityFrameworkCore"  # a property and a range are not checked
    service.scopes = scopes_of(Engine(rows=[scope_row(ecosystems=["terraform"])]))
    assert service.dependency_vulnerabilities("repo")["status"] == "rejected"

    def down(url, body):
        raise OSError("offline")

    scoped(service)
    service.osv = down
    assert service.dependency_vulnerabilities("repo")["status"] == "unavailable"


# ---------------------------------------------------------------- CodeQL in the sandbox
CSV = (
    '"cs/sql-injection","SQL query built from user input","error","This query depends on a user-provided value.","/src/App/Db.cs",12,5,12,40\n'
    '"cs/log-forging","Log entries created from user input","error","Log entry depends on a user-provided value.","/src/App/Log.cs",7,1,7,9\n'
    '"cs/unused-using","Useless using","recommendation","Unused using directive.","/src/App/Db.cs",1,1,1,20\n'
    '"cs/ignored","In an excluded folder","warning","x","/tools/x.cs",3,1,3,2\n'
)


def test_a_codeql_csv_becomes_a_summary_inside_the_scope():
    from analyser import codeql_scan
    from analyser.guard import matches

    out = codeql_scan.parse(CSV, within=("src/**",), matches=matches)
    assert out["findings"] == 3 and out["counts"] == {"high": 2, "medium": 0, "low": 1} and out["top"][0]["path"] == "src/App/Db.cs" and out["top"][0]["severity"] == "high"
    assert out["rules"][0]["count"] == 1 and all("tools" not in f["path"] for f in out["top"])
    assert codeql_scan.parse("not,a,csv\n")["findings"] == 0


class FakeCodeqlWorkspace:
    def __init__(self, text=CSV, error=None):
        self.text, self.error, self.cloned = text, error, None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def clone(self, branch):
        self.cloned = branch

    def run_codeql(self, language, *, timeout):
        if self.error:
            raise self.error
        assert language == "csharp" and timeout > 0
        return self.text


def test_the_service_scans_with_codeql_only_when_the_sandbox_has_it_and_the_scope_allows(build):
    from analyser.openshell_workspace import SandboxUnavailable
    from analyser.workspace import GitError

    service, _ = build(Map(route(config_paths=())))
    scoped(service)
    assert service.codeql_scan("repo")["status"] == "disabled"  # no CodeQL image wired
    workspace = FakeCodeqlWorkspace()
    service.codeql_workspace = lambda repos: workspace
    out = service.codeql_scan("repo")
    assert out["status"] == "ok" and out["language"] == "csharp" and out["build_mode"] == "none" and out["counts"]["high"] == 2 and workspace.cloned == "master"
    assert service.codeql_scan("repo", "cobol")["status"] == "rejected"
    service.codeql_workspace = lambda repos: FakeCodeqlWorkspace(error=SandboxUnavailable("the clone did not happen in the sandbox"))
    assert service.codeql_scan("repo")["status"] == "unavailable"
    service.codeql_workspace = lambda repos: FakeCodeqlWorkspace(error=GitError("codeql failed in the sandbox: no source code found"))
    assert service.codeql_scan("repo")["status"] == "failed"
    service.scopes = scopes_of(Engine(rows=[scope_row(ecosystems=["terraform"])]))
    assert service.codeql_scan("repo")["status"] == "rejected"  # the scope does not cover dotnet
