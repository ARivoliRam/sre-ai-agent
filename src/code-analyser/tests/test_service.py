import subprocess

import pytest

from analyser.ado_repos import AdoRepos
from analyser.plan import FixPlan, PlanEdit
from analyser.pr_agent import PrContext, PublishError, create_pull_request
from analyser.recipes import RecipeBook, parse_recipe, parse_routes
from analyser.schemas import ChangeRequest
from analyser.selection import Selection, SelectionFailed
from analyser.service import Capacity, ChangeService, Deps, Unavailable, rest_publisher_scope
from analyser.sources import SourceUnavailable
from analyser.workspace import Workspace

VALUES = "eks/files/observability/prometheus_stack_values.yaml"
LIMITS_321 = "      limits:\n        memory: 320Mi"
GOOD_RUNBOOK = {
    "name": "r",
    "match": {"failure_families": ["oom"], "namespaces": ["monitoring"]},
    "paths": {"allow": ["eks/files/**"]},
    "max_files": 1,
    "max_changed_lines": 2,
    "quantity": {"resource": "memory", "key_patterns": ["memory"], "max_factor": 2, "absolute_max": "4Gi"},
    "instructions": "Raise the memory limit.",
}


def request(**over) -> ChangeRequest:
    base = dict(
        incident_id="inc-1",
        evidence_hash="abcd1234ef567890",
        ado_id="42",
        environment="staging",
        namespace="monitoring",
        workload="prometheus-0",
        failure_family="oom",
        summary="prometheus-0 OOMKilled",
        findings={"root_causes": ["memory limit 320Mi is below the working set"]},
    )
    base.update(over)
    return ChangeRequest(**base)


def plan_runner(new="512Mi", path=VALUES):
    def run(sandbox, gate, req, recipe):
        reply = gate.submit(
            FixPlan(
                root_cause="limit too low",
                summary=f"{path}, memory limit, 320Mi -> {new}",
                risk="shared file",
                edits=[PlanEdit(path=path, old=LIMITS_321, new=LIMITS_321.replace("320Mi", new))],
            )
        )
        return "" if gate.plan else reply

    return run


def silent_runner(sandbox, gate, req, recipe):
    return "could not find the setting"


def first_candidate(request, candidates):
    return Selection(candidates[0], "the evidence points at the memory limit")


def opening_pr_agent(title="raise prometheus memory", description="## What changes\nmemory"):
    def run(ctx: PrContext) -> str:
        create_pull_request(ctx, title, description)
        return f"PR_OPENED: {ctx.pr['id']}"

    return run


@pytest.fixture
def build(settings, recipes, repos, remote, tmp_path):
    def make(*, analysis=None, pr_agent=None, selector=None, book=None, others=None, **setting_overrides):
        from dataclasses import replace

        cfg = replace(settings, **setting_overrides)
        others = others or {}  # repository name -> (AdoRepos, its fake Azure DevOps, bare remote)

        def remote_of(target):
            return str(others[target.repo][2]) if target.repo in others else str(remote)

        deps = Deps(
            workspace=lambda target: Workspace(remote_of(target), "pat", root=cfg.workspace_root, author_name="SRE Agent", author_email="sre@x"),
            analysis=analysis or plan_runner(),
            pr_agent=pr_agent or opening_pr_agent(),
            publisher_scope=lambda target, branch: rest_publisher_scope(target, cfg, branch),
            selector=selector or first_candidate,
            repos_for=(lambda name: others[name][0]) if others else None,
        )
        return ChangeService(cfg, book or recipes, repos, deps)

    return make


def heads(remote) -> str:
    return subprocess.run(["git", "for-each-ref", "--format=%(refname)"], cwd=remote, capture_output=True, text=True).stdout


def test_a_failure_no_recipe_covers_is_not_acted_on(build):
    out = build().request_change(request(namespace="payments", workload="payments-api"))
    assert out["status"] == "no_recipe" and "no runbook covers" in out["detail"]


def test_a_failure_the_selector_finds_no_runbook_relevant_for_changes_nothing(build, remote, ado):
    def declines(req, candidates):
        return Selection(None, "the evidence points at a memory leak, not the limit")

    out = build(selector=declines).request_change(request())
    assert out["status"] == "no_recipe" and "memory leak" in out["detail"] and out["considered"] == ["oom-memory-increase"]
    assert "sre-agent" not in heads(remote) and ado.prs == {}


def test_the_selector_chooses_among_every_runbook_whose_scope_covers_the_incident(build, recipes):
    other = parse_recipe({**GOOD_RUNBOOK, "name": "second-runbook", "match": {"failure_families": ["oom"], "namespaces": ["monitoring"]}})
    unrelated = parse_recipe({**GOOD_RUNBOOK, "name": "other-namespace", "match": {"failure_families": ["oom"], "namespaces": ["payments"]}})
    seen = []

    def pick_second(req, candidates):
        seen.append([r.name for r in candidates])
        return Selection(candidates[1], "fits better")

    book = RecipeBook([*recipes.recipes, other, unrelated])
    out = build(selector=pick_second, book=book).request_change(request())
    assert seen == [["oom-memory-increase", "second-runbook"]] and out["recipe"] == "second-runbook" and out["selection"] == "fits better"


def test_a_failed_selector_or_runbook_store_is_retriable_and_changes_nothing(build, remote):
    def broken(req, candidates):
        raise SelectionFailed("bedrock is down")

    with pytest.raises(Unavailable) as caught:
        build(selector=broken).request_change(request())
    assert caught.value.retriable

    class Down:
        def candidates(self, **kw):
            raise SourceUnavailable("the runbook store is unreachable")

    with pytest.raises(Unavailable, match="runbook store") as caught:
        build(book=Down()).request_change(request())
    assert caught.value.retriable and "sre-agent" not in heads(remote)


def test_a_dry_run_runbook_reports_the_diff_even_when_the_service_opens_pull_requests(build, recipes, remote, ado):
    dry = parse_recipe({**GOOD_RUNBOOK, "name": "dry-one", "mode": "dry_run", "match": {"failure_families": ["oom"], "namespaces": ["monitoring"]}, "paths": {"allow": ["eks/files/**"]}})
    out = build(book=RecipeBook([dry]), dry_run=False).request_change(request())
    assert out["status"] == "dry_run" and "+        memory: 512Mi" in out["diff"]
    assert "sre-agent" not in heads(remote) and ado.prs == {}


def test_happy_path_pushes_a_branch_and_opens_a_pull_request(build, remote, ado):
    out = build().request_change(request())
    assert out["status"] == "pr_open" and out["pr_id"] == 1 and out["branch"] == "sre-agent/inc-1-abcd1234"
    assert "refs/heads/sre-agent/inc-1-abcd1234" in heads(remote)
    assert "memory: 512Mi" in out["diff"] and out["plan"]["edits"][0]["path"] == VALUES
    pr = ado.prs[1]
    assert pr["sourceRefName"] == "refs/heads/sre-agent/inc-1-abcd1234" and pr["targetRefName"] == "refs/heads/master"
    assert pr["title"].startswith("[SRE Agent] ") and pr["workItemRefs"] == [{"id": "42"}]
    assert {"name": "sre-agent"} in pr["labels"]
    assert "**Incident** `inc-1` (work item #42)" in pr["description"] and "shared file" in pr["description"]
    assert "yaml" in pr["description"]
    assert "runbook `oom-memory-increase`" in pr["description"] and "**Why this runbook** the evidence points at the memory limit" in pr["description"]
    assert out["runbook_version"] == 0 and out["selection"] == "the evidence points at the memory limit"


def test_the_pushed_commit_contains_exactly_the_planned_change(build, remote):
    build().request_change(request())
    diff = subprocess.run(
        ["git", "diff", "master", "sre-agent/inc-1-abcd1234", "--stat"], cwd=remote, capture_output=True, text=True
    ).stdout
    assert VALUES in diff and "1 file changed, 1 insertion(+), 1 deletion(-)" in diff


def test_a_repeated_request_returns_the_existing_pull_request(build, ado):
    service = build()
    first = service.request_change(request())
    second = service.request_change(request())
    assert second["status"] == "pr_open" and second["pr_id"] == first["pr_id"] and len(ado.prs) == 1


def test_an_abandoned_pull_request_is_not_recreated(build, ado):
    service = build()
    service.request_change(request())
    ado.prs[1]["status"] = "abandoned"
    assert service.request_change(request())["status"] == "abandoned" and len(ado.prs) == 1


def test_dry_run_reports_the_diff_and_pushes_nothing(build, remote, ado):
    out = build(dry_run=True).request_change(request())
    assert out["status"] == "dry_run" and "+        memory: 512Mi" in out["diff"]
    assert "sre-agent" not in heads(remote) and ado.prs == {}


def test_a_plan_outside_the_bounds_never_leaves_the_pod(build, remote, ado):
    out = build(analysis=plan_runner(new="1Gi")).request_change(request())
    assert out["status"] == "no_change" and "exceeds 2x" in out["detail"]
    assert "sre-agent" not in heads(remote) and ado.prs == {}


def test_a_plan_for_a_file_the_recipe_does_not_allow_is_rejected(build):
    runner = plan_runner(path="eks/docs/README.md")
    out = build(analysis=runner).request_change(request())
    assert out["status"] == "no_change" and "not a file you may use" in out["detail"]


def test_an_agent_that_finds_nothing_changes_nothing(build, remote):
    out = build(analysis=silent_runner).request_change(request())
    assert out["status"] == "no_change" and out["recipe"] == "oom-memory-increase" and out["detail"] == "could not find the setting"
    assert "sre-agent" not in heads(remote)


def test_a_version_supplied_from_outside_the_repository_is_source_remote_and_pushes_nothing(build, remote, ado):
    said = "chart kube-prometheus-stack 92.3.0 from oci://registry.example.com/demo-infra-eks-addons (eks/observability.tf:107)"
    out = build(analysis=lambda sandbox, gate, req, recipe: f"REMOTE: {said}").request_change(request())
    assert out == {**out, "status": "source_remote", "recipe": "oom-memory-increase", "detail": said}
    assert "sre-agent" not in heads(remote) and ado.prs == {}


def test_a_proposal_the_repository_contradicts_is_answered_with_the_evidence_and_pushes_nothing(build, remote, ado):
    said = "src/code-analyser/Dockerfile:4 ARG TERRAFORM_VERSION=1.9.2 downloads the terraform binary; there is no Go builder"
    out = build(analysis=lambda sandbox, gate, req, recipe: f"REVISE: {said}").request_change(request())
    assert out == {**out, "status": "revise", "recipe": "oom-memory-increase", "detail": said}
    assert "sre-agent" not in heads(remote) and ado.prs == {}


def retagging_runner(sandbox, gate, req, recipe):
    old = "        cpu: 100m"
    plan = FixPlan(root_cause="the request is too low", summary="values, cpu, annotated", risk="none", edits=[PlanEdit(path=VALUES, old=old, new=old + " # tuned")])
    reply = gate.submit(plan)
    return "" if gate.plan else reply


def test_a_runbook_that_is_not_about_a_quantity_governs_the_change_by_its_own_rule(build, recipes):
    """The same plan: refused under the shipped quantity rule, accepted under a runbook that allows editing the file."""
    refused = build(analysis=retagging_runner).request_change(request())
    assert refused["status"] == "no_change" and "does not name memory" in refused["detail"]

    body = {k: v for k, v in GOOD_RUNBOOK.items() if k != "quantity"}
    edit = parse_recipe({**body, "name": "edit-values", "edit": {}, "max_changed_lines": 1})
    accepted = build(analysis=retagging_runner, book=RecipeBook([edit])).request_change(request())
    assert accepted["status"] == "pr_open" and accepted["recipe"] == "edit-values" and "# tuned" in accepted["diff"]


def test_too_many_open_agent_pull_requests_defers_the_request(build, ado):
    for n in range(3):
        ado.prs[n + 1] = {"pullRequestId": n + 1, "status": "active", "sourceRefName": f"refs/heads/sre-agent/other-{n}"}
    with pytest.raises(Capacity):
        build().request_change(request())


def test_a_branch_without_a_pull_request_is_repaired(build, remote, ado):
    service = build()
    subprocess.run(["git", "branch", "sre-agent/inc-1-abcd1234", "master"], cwd=remote, check=True)
    out = service.request_change(request())
    assert out["status"] == "pr_open" and "Recreated after an interrupted run" in ado.prs[1]["description"]


def test_an_agent_claiming_success_without_a_pull_request_is_not_believed(build, remote):
    lying = lambda ctx: "PR_OPENED: 99"  # noqa: E731
    with pytest.raises(Unavailable, match="no pull request exists"):
        build(pr_agent=lying).request_change(request())
    assert "refs/heads/sre-agent/inc-1-abcd1234" in heads(remote)


def test_a_failed_publish_is_reported_as_retriable(build, repos):
    def broken(ctx):
        raise PublishError("the MCP server is down")

    with pytest.raises(Unavailable) as caught:
        build(pr_agent=broken).request_change(request())
    assert caught.value.retriable


def test_the_pull_request_status_is_translated_for_the_engine(build, ado):
    service = build()
    service.request_change(request())
    assert service.pull_request(1)["status"] == "pr_open"
    ado.prs[1]["status"] = "completed"
    assert service.pull_request(1)["status"] == "merged"


# --------------------------------------------------------------------------- repository routes
class Routed:
    """A runbook source that has repository routes (the incident engine's table does)."""

    kind = "test"

    def __init__(self, book, routes, skipped=()):
        self.book, self._routes, self.skipped = book, list(routes), list(skipped)

    def candidates(self, **kw):
        return self.book.candidates(**kw)

    def routes(self, *, failure_family, namespace, workload):
        return [r for r in self._routes if r.applies_to(failure_family, namespace, workload)]


def route(name="own", repository="repo", branch="", config_paths=("eks/**",), namespaces=("monitoring",), families=("*",)):
    [found], unreadable = parse_routes(
        {
            "name": name,
            "mode": "analysis",
            "match": {"failure_families": list(families), "namespaces": list(namespaces)},
            "route": {"repository": repository, "branch": branch, "config_paths": list(config_paths)},
        }
    )
    assert unreadable == []
    return found


@pytest.fixture
def other_repo(tmp_path, remote, ado):
    """A second repository of the project, with its own Azure DevOps stand-in and a `release` branch."""
    bare = tmp_path / "other.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(remote), str(bare)], check=True, capture_output=True)
    subprocess.run(["git", "branch", "release", "master"], cwd=bare, check=True)
    fake = type(ado)(bare)
    return AdoRepos("org", "proj", "other", "pat", transport=fake.transport), fake, bare


def never_selects(req, candidates):
    raise AssertionError("no model call is made before the repository is known")


def test_one_map_entry_routes_each_of_its_apps_to_its_own_repository(build, recipes, remote, ado, other_repo):
    _, fake, bare = other_repo
    routes, unreadable = parse_routes(
        {
            "name": "workload-repo-routing",
            "mode": "analysis",
            "route": {
                "apps": [
                    {"name": "platform", "namespaces": ["monitoring"], "repository": "repo", "config_paths": ["eks/**"]},
                    {"name": "payments", "namespaces": ["payments"], "repository": "other", "branch": "release"},
                ]
            },
        }
    )
    assert unreadable == [] and [r.name for r in routes] == ["workload-repo-routing/platform", "workload-repo-routing/payments"]
    book = Routed(recipes, routes)
    own = build(book=book, others={"other": other_repo}).request_change(request())
    assert own["status"] == "pr_open" and own["repository"] == "repo" and own["route"] == "workload-repo-routing/platform"
    assert ado.prs[1]["targetRefName"] == "refs/heads/master" and fake.prs == {}
    wide = parse_recipe({**GOOD_RUNBOOK, "name": "any-namespace", "match": {"failure_families": ["oom"], "namespaces": ["payments"]}})
    elsewhere = build(book=Routed(RecipeBook([wide]), routes), others={"other": other_repo}).request_change(
        request(namespace="payments", workload="payments-api", incident_id="inc-2")
    )
    assert elsewhere["repository"] == "other" and elsewhere["route"] == "workload-repo-routing/payments"
    assert fake.prs[1]["targetRefName"] == "refs/heads/release" and "refs/heads/sre-agent/inc-2-abcd1234" in heads(bare)


def test_without_a_route_for_the_workload_nothing_is_done_and_no_model_is_called(build, recipes, remote, ado):
    out = build(book=Routed(recipes, [route(namespaces=("payments",))]), selector=never_selects).request_change(request())
    assert out["status"] == "repo_unresolved" and "no app of the repository map covers monitoring/prometheus-0" in out["detail"]
    assert "sre-agent" not in heads(remote) and ado.prs == {}


def test_a_route_that_was_skipped_as_invalid_is_named_in_the_outcome(build, recipes):
    skipped = [{"name": "eks-infra", "reason": "a route to another repository needs a branch"}]
    out = build(book=Routed(recipes, [], skipped), selector=never_selects).request_change(request())
    assert out["status"] == "repo_unresolved" and "eks-infra (a route to another repository needs a branch)" in out["detail"]


def test_a_route_to_the_analysers_own_repository_opens_the_pull_request_and_is_named_on_it(build, recipes, ado):
    out = build(book=Routed(recipes, [route()])).request_change(request())
    assert out["status"] == "pr_open" and out["repository"] == "repo" and out["route"] == "own"
    description = ado.prs[1]["description"]
    assert "**Repository** `repo` @ `master`" in description and "route `own`" in description and "confined to `eks/**`" in description


def test_routes_that_agree_on_the_target_are_not_ambiguous(build, recipes):
    book = Routed(recipes, [route("first"), route("second")])
    out = build(book=book).request_change(request())
    assert out["status"] == "pr_open" and out["route"] == "first, second"


def test_routes_that_name_different_targets_make_the_repository_ambiguous(build, recipes, remote, ado, other_repo):
    book = Routed(recipes, [route("own"), route("elsewhere", repository="other", branch="release")])
    out = build(book=book, selector=never_selects, others={"other": other_repo}).request_change(request())
    assert out["status"] == "repo_ambiguous" and "own -> repo@master" in out["detail"] and "elsewhere -> other@release" in out["detail"]
    assert [c["repository"] for c in out["candidates"]] == ["repo", "other"]
    assert "sre-agent" not in heads(remote) and ado.prs == {} and other_repo[1].prs == {}


def test_a_route_can_name_another_repository_and_branch_and_the_change_goes_there(build, recipes, remote, ado, other_repo):
    _, fake, bare = other_repo
    book = Routed(recipes, [route("elsewhere", repository="other", branch="release")])
    out = build(book=book, others={"other": other_repo}).request_change(request())
    assert out["status"] == "pr_open" and out["repository"] == "other" and out["branch"] == "sre-agent/inc-1-abcd1234"
    assert "refs/heads/sre-agent/inc-1-abcd1234" in heads(bare) and "sre-agent" not in heads(remote)
    assert ado.prs == {} and fake.prs[1]["targetRefName"] == "refs/heads/release"
    assert "**Repository** `other` @ `release`" in fake.prs[1]["description"]


def test_a_pull_request_is_followed_in_the_repository_it_was_opened_in(build, recipes, ado, other_repo):
    _, fake, _ = other_repo
    service = build(book=Routed(recipes, [route("elsewhere", repository="other", branch="release")]), others={"other": other_repo})
    service.request_change(request())
    fake.prs[1]["status"] = "completed"
    assert service.pull_request(1, "other")["status"] == "merged"
    with pytest.raises(Unavailable):  # the analyser's own repository has no such pull request
        service.pull_request(1)


def test_a_route_confines_the_change_to_its_configuration_path(build, recipes, remote, ado):
    out = build(book=Routed(recipes, [route(config_paths=("eks/env/**",))])).request_change(request())
    assert out["status"] == "no_change" and "not a file you may use" in out["detail"]
    assert "sre-agent" not in heads(remote) and ado.prs == {}


def test_a_repository_name_that_could_alter_the_request_is_refused(build, recipes):
    with pytest.raises(Unavailable) as caught:
        build(book=Routed(recipes, [])).pull_request(1, "../other")
    assert not caught.value.retriable
    with pytest.raises(Unavailable, match="only works on repo") as caught:
        build(book=Routed(recipes, [])).pull_request(1, "other")
    assert not caught.value.retriable


def test_an_unreachable_route_table_is_retriable_and_changes_nothing(build, recipes, remote):
    class Flaky(Routed):
        def routes(self, **kw):
            raise SourceUnavailable("the runbook store is unreachable")

    with pytest.raises(Unavailable) as caught:
        build(book=Flaky(recipes, [])).request_change(request())
    assert caught.value.retriable and "sre-agent" not in heads(remote)
