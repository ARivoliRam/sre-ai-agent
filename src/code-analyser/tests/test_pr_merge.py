from __future__ import annotations

import itertools
import json
import subprocess
from datetime import datetime, timedelta, timezone

import pytest
from conftest import git
from fastapi.testclient import TestClient
from test_review import RENOVATE_BODY, policy, pr
from test_updates import MAIN_TF, build, tf_remote  # noqa: F401  (fixtures)

from analyser.config import Settings
from analyser.pr_merge import NOT_RESOLVED, RESOLUTION, PrMerger, approval_state, confirmation

START = datetime(2026, 11, 10, 10, 0, tzinfo=timezone.utc)
BRANCH = "renovate/cert-manager-4.x"
CLEAN = 'version = "4.2.0"'


class Clock:
    def __init__(self):
        self.now = START

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)


class Resolver:
    """The model, as the merger calls it: facts in, a JSON answer out."""

    def __init__(self, answer=None):
        self.calls = []
        self.answer = answer or (lambda facts: {"decisions": [{"hunk": h["hunk"], "choice": "pull_request", "reason": "the pull request is the newer version"} for f in facts["files"] for h in f["hunks"]]})

    def __call__(self, facts):
        self.calls.append(facts)
        answer = self.answer(facts)
        return answer if isinstance(answer, str) else json.dumps(answer)


def make(build, resolver=None, **over):
    options = dict(renovate_repositories=("repo",), pr_merge_enabled=True, pr_merge_dry_run=False, pr_merge_max_per_hour=4)
    options.update(over)
    service, ado = build(**options)
    clock = Clock()
    return PrMerger(service, service.settings, resolver, clock=clock), service, ado, clock


def settle(ado, number=7, state="approved", build_state="succeeded"):
    ado.policies[number] = [policy("Terraform plan", state, 100 + number)]
    ado.builds[100 + number] = {"id": 100 + number, "buildNumber": "1", "definition": {"name": "plan"}, "status": "completed", "result": build_state, "sourceVersion": f"merge{number}"}


def approved(ado, number=7, votes=(10,), **over):
    reviewers = [{"id": f"u{i}", "displayName": f"Person {i}", "vote": vote} for i, vote in enumerate(votes, 1)]
    fields = dict(createdBy={"displayName": "Renovate", "id": "bot"}, mergeStatus="succeeded", reviewers=reviewers, description=RENOVATE_BODY)
    fields.update(over)
    ado.prs[number] = pr(number, **fields)
    settle(ado, number)


# ---------------------------------------------------------------- who approved
def test_only_a_person_other_than_the_author_who_approved_counts():
    def state(*reviewers, author="bot"):
        return approval_state({"createdBy": {"id": author}, "reviewers": list(reviewers)})

    person = {"id": "u1", "displayName": "A Person", "vote": 10}
    assert state(person) == ("approved", ["A Person"])
    assert state({**person, "vote": 5}) == ("approved", ["A Person"])  # approved with suggestions
    assert state({**person, "vote": 0}) == ("not_approved", [])
    assert state({"id": "bot", "displayName": "Renovate", "vote": 10}) == ("not_approved", [])  # the author's own vote
    assert state({"id": "grp", "isContainer": True, "vote": 10}) == ("not_approved", [])
    assert state(person, {"id": "u2", "vote": -5}) == ("rejected", [])  # one person waiting for the author blocks it
    assert state(person, {"id": "u2", "vote": -10}) == ("rejected", [])


def test_a_commit_the_agent_wrote_needs_its_thread_resolved():
    def thread(status, sha="abc12345", deleted=False):
        return {"id": 1, "status": status, "comments": [{"content": f"text\n<!-- sre-agent-conflict commit={sha} -->", "isDeleted": deleted}]}

    assert confirmation([], "abc12345") == "none"
    assert confirmation([thread("active")], "abc12345") == "waiting"
    assert confirmation([thread("pending")], "abc12345") == "waiting"
    assert confirmation([thread("fixed")], "abc12345") == "confirmed"
    assert confirmation([thread("closed")], "abc12345") == "confirmed"
    assert confirmation([thread("active")], "other999") == "none"  # a later commit by someone else is not the agent's
    assert confirmation([thread("active", deleted=True)], "abc12345") == "none"


# ---------------------------------------------------------------- completing
def test_an_approved_pull_request_with_settled_checks_is_completed_once(build):
    merger, _, ado, clock = make(build)
    approved(ado)
    assert merger.run_once() == {"completed": 1}
    assert ado.completions == [
        {"status": "completed", "lastMergeSourceCommit": {"commitId": "head7"}, "completionOptions": {"mergeStrategy": "squash", "deleteSourceBranch": True, "bypassPolicy": False}}
    ]
    note = ado.threads[7][0]
    assert note["status"] == "closed" and "Completed by the SRE agent" in note["comments"][0]["content"] and "Person 1" in note["comments"][0]["content"]
    assert merger.recent[0]["result"] == "completed" and merger.recent[0]["approvers"] == ["Person 1"]
    clock.advance(600)
    assert merger.run_once() == {}  # it is not active any more
    assert len(ado.completions) == 1


def test_the_merge_strategy_and_branch_deletion_come_from_the_settings(build):
    merger, _, ado, _ = make(build, pr_merge_strategy="noFastForward", pr_merge_delete_source_branch=False)
    approved(ado)
    merger.run_once()
    assert ado.completions[0]["completionOptions"] == {"mergeStrategy": "noFastForward", "deleteSourceBranch": False, "bypassPolicy": False}


def test_in_dry_run_it_only_records_what_it_would_do(build):
    merger, _, ado, clock = make(build, pr_merge_dry_run=True)
    approved(ado)
    assert merger.run_once() == {"dry_run": 1}
    assert ado.completions == [] and ado.threads == {} and merger.recent[0]["result"] == "dry_run"
    clock.advance(600)
    assert merger.run_once() == {"already_requested": 1}  # recorded once, not every ten minutes


@pytest.mark.parametrize(
    "setup, expected",
    [
        (lambda ado: approved(ado, votes=(0,)), {"not_approved": 1}),
        (lambda ado: approved(ado, votes=(10, -5)), {"rejected": 1}),
        (lambda ado: approved(ado, reviewers=[{"id": "bot", "vote": 10}]), {"not_approved": 1}),  # only the author voted
        (lambda ado: approved(ado, mergeStatus="queued"), {"merge_status_pending": 1}),
        (lambda ado: approved(ado, mergeStatus="rejectedByPolicy"), {"merge_status_pending": 1}),
        (lambda ado: approved(ado, autoCompleteSetBy={"id": "u1"}), {"auto_complete_set": 1}),
        (lambda ado: (approved(ado), settle(ado, state="running")), {"waiting_for_checks": 1}),
        (lambda ado: (approved(ado), settle(ado, state="rejected", build_state="failed")), {"checks_failing": 1}),
        (lambda ado: (approved(ado), ado.builds[107].update(sourceVersion="old-commit")), {"checks_outdated": 1}),
        (lambda ado: approved(ado, isDraft=True), {"skipped": 1}),
        (lambda ado: approved(ado, targetRefName="refs/heads/release"), {"skipped": 1}),
    ],
)
def test_it_completes_nothing_until_every_condition_holds(build, setup, expected):
    merger, _, ado, _ = make(build)
    setup(ado)
    assert merger.run_once() == expected
    assert ado.completions == []


def test_a_repository_without_policies_is_completed_on_the_approval_alone(build):
    merger, _, ado, _ = make(build)
    approved(ado)
    ado.policies[7] = []
    assert merger.run_once() == {"completed": 1}


def test_only_the_configured_kinds_are_touched_and_never_other_pull_requests(build):
    merger, _, ado, _ = make(build, pr_merge_kinds=("renovate",))
    approved(ado, 7)
    approved(ado, 8, sourceRefName="refs/heads/sre-agent/inc-1-abcd1234", createdBy={"displayName": "SRE Agent", "id": "bot"}, labels=[{"name": "sre-agent"}])
    approved(ado, 9, sourceRefName="refs/heads/feat/x", createdBy={"displayName": "A Person", "id": "u9"}, labels=[])
    assert merger.run_once() == {"completed": 1}
    assert len(ado.completions) == 1 and ado.prs[7]["status"] == "completed" and ado.prs[8]["status"] == "active" and ado.prs[9]["status"] == "active"

    merger, _, ado, _ = make(build)
    approved(ado, 8, sourceRefName="refs/heads/sre-agent/inc-1-abcd1234", createdBy={"displayName": "SRE Agent", "id": "bot"}, labels=[{"name": "sre-agent"}])
    approved(ado, 9, sourceRefName="refs/heads/feat/x", createdBy={"displayName": "A Person", "id": "u9"}, labels=[])
    assert merger.run_once() == {"completed": 1}  # the analyser's own pull request, and not the person's
    assert ado.prs[9]["status"] == "active"


def test_a_refusal_by_azure_devops_is_remembered_and_retried_after_an_hour(build):
    merger, _, ado, clock = make(build)
    approved(ado)
    ado.complete_status = 409
    assert merger.run_once() == {"refused": 1}
    assert merger.recent[0]["result"] == "refused" and "TF401027" in merger.recent[0]["error"] and ado.threads == {}
    clock.advance(1200)
    assert merger.run_once() == {"refused_recently": 1}
    ado.complete_status = 200
    clock.advance(2500)
    assert merger.run_once() == {"completed": 1}


def test_at_most_the_configured_number_is_completed_per_hour(build):
    merger, _, ado, clock = make(build, pr_merge_max_per_hour=1)
    approved(ado, 7)
    approved(ado, 8, sourceRefName="refs/heads/renovate/b")
    assert merger.run_once() == {"completed": 1, "capped": 1}
    clock.advance(3601)
    assert merger.run_once() == {"completed": 1}


# ---------------------------------------------------------------- conflicts
COUNTER = itertools.count()


def push_edit(remote, tmp_path, branch, path, old, new, *, create=False):
    """A commit on a branch of the bare remote, made from a throwaway clone."""
    work = tmp_path / f"w{next(COUNTER)}"
    subprocess.run(["git", "clone", "-q", str(remote), str(work)], check=True, capture_output=True)
    git(work, "checkout", "-q", *(["-b", branch, "origin/master"] if create else [branch]))
    target = work / path
    target.write_text(target.read_text().replace(old, new))
    git(work, "commit", "-qam", f"edit {path}")
    git(work, "push", "-q", "origin", f"HEAD:refs/heads/{branch}")
    return git(work, "rev-parse", "HEAD").strip()


def ref(remote, name):
    return subprocess.run(["git", "rev-parse", name], cwd=remote, capture_output=True, text=True, check=True).stdout.strip()


def conflict(ado, remote, tmp_path, *, path="eks/main.tf", old=CLEAN, mine='version = "4.3.0"', theirs='version = "4.2.5"', **over):
    """A pull request whose branch and whose target both changed the same lines; Azure DevOps reports it as conflicting."""
    head = push_edit(remote, tmp_path, BRANCH, path, old, mine, create=True)
    base = push_edit(remote, tmp_path, "master", path, old, theirs)
    approved(ado, 7, sourceRefName=f"refs/heads/{BRANCH}", mergeStatus="conflicts", lastMergeSourceCommit={"commitId": head}, lastMergeTargetCommit={"commitId": base}, **over)
    return head, base


def advance(ado, number, head):
    """Azure DevOps after the push: the new commit, merging cleanly, with the approval and the checks still in place."""
    pull = ado.prs[number]
    pull["lastMergeSourceCommit"], pull["mergeStatus"] = {"commitId": head}, "succeeded"


def test_an_approved_conflicting_pull_request_gets_the_target_merged_in_and_a_person_must_confirm(build, tf_remote, tmp_path):
    resolver = Resolver()
    merger, _, ado, clock = make(build, resolver)
    head, base = conflict(ado, tf_remote, tmp_path)
    assert merger.run_once() == {"conflicts_resolved": 1}
    [facts] = resolver.calls
    assert facts["pull_request"]["branch"] == BRANCH and facts["files"][0]["path"] == "eks/main.tf" and "4.3.0" in facts["files"][0]["hunks"][0]["pull_request"]

    pushed = ref(tf_remote, f"refs/heads/{BRANCH}")
    assert pushed != head and subprocess.run(["git", "rev-list", "--parents", "-n1", pushed], cwd=tf_remote, capture_output=True, text=True).stdout.split()[1:] == [head, base]  # a merge, not a rewrite
    text = subprocess.run(["git", "show", f"{pushed}:eks/main.tf"], cwd=tf_remote, capture_output=True, text=True).stdout
    assert 'version = "4.3.0"' in text and "<<<<<<<" not in text and "=======" not in text

    thread = ado.threads[7][0]
    content = thread["comments"][0]["content"]
    assert thread["status"] == "active" and RESOLUTION.search(content).group(1) == pushed
    assert "Merge conflicts resolved by the SRE agent" in content and "| `eks/main.tf` | 1 | pull_request |" in content and "will not complete this pull request until this thread is resolved" in content
    assert merger.recent[0]["result"] == "conflicts_resolved" and merger.recent[0]["resolution_commit"] == pushed

    advance(ado, 7, pushed)
    clock.advance(600)
    assert merger.run_once() == {"awaiting_confirmation": 1}
    assert ado.completions == []
    thread["status"] = "fixed"  # a person read the merge commit and resolved the thread
    clock.advance(600)
    assert merger.run_once() == {"completed": 1}
    assert ado.completions[0]["lastMergeSourceCommit"] == {"commitId": pushed}


def test_a_custom_resolution_combines_lines_of_both_sides(build, tf_remote, tmp_path):
    answer = lambda facts: {"decisions": [{"hunk": 1, "choice": "custom", "text": facts["files"][0]["hunks"][0]["target"].splitlines()[0] + "\n" + '  version = "4.3.0"', "reason": "new source and new version"}]}  # noqa: E731
    merger, _, ado, _ = make(build, Resolver(answer))
    # Adjacent lines of one block: git conflicts although the two sides changed different lines.
    head = push_edit(tf_remote, tmp_path, BRANCH, "eks/main.tf", f'module "cert_manager" {{\n  source  = "registry.example.com/pf__platform/example-eks-cert-manager/aws"\n  version = "4.2.0"', f'module "cert_manager" {{\n  source  = "registry.example.com/pf__platform/example-eks-cert-manager/aws"\n  version = "4.3.0"', create=True)
    base = push_edit(tf_remote, tmp_path, "master", "eks/main.tf", "pf__platform/example-eks-cert-manager/aws", "pf__platform/example-eks-cert-manager-v2/aws")
    approved(ado, 7, sourceRefName=f"refs/heads/{BRANCH}", mergeStatus="conflicts", lastMergeSourceCommit={"commitId": head}, lastMergeTargetCommit={"commitId": base})
    assert merger.run_once() == {"conflicts_resolved": 1}
    text = subprocess.run(["git", "show", f"{ref(tf_remote, f'refs/heads/{BRANCH}')}:eks/main.tf"], cwd=tf_remote, capture_output=True, text=True).stdout
    assert "example-eks-cert-manager-v2/aws" in text and 'version = "4.3.0"' in text and "4.2.0" not in text


def test_a_clean_merge_that_azure_devops_called_a_conflict_needs_no_model(build, tf_remote, tmp_path):
    resolver = Resolver()
    merger, _, ado, _ = make(build, resolver)
    head = push_edit(tf_remote, tmp_path, BRANCH, "eks/main.tf", CLEAN, 'version = "4.3.0"', create=True)
    base = push_edit(tf_remote, tmp_path, "master", "eks/main.tf", '">= 6.37"', '">= 6.51"')
    approved(ado, 7, sourceRefName=f"refs/heads/{BRANCH}", mergeStatus="conflicts", lastMergeSourceCommit={"commitId": head}, lastMergeTargetCommit={"commitId": base})
    assert merger.run_once() == {"conflicts_resolved": 1} and resolver.calls == []
    assert "git merged it without conflicts" in ado.threads[7][0]["comments"][0]["content"]


def test_in_dry_run_the_resolution_is_recorded_and_nothing_is_pushed(build, tf_remote, tmp_path):
    merger, _, ado, clock = make(build, Resolver(), pr_merge_dry_run=True)
    head, _ = conflict(ado, tf_remote, tmp_path)
    assert merger.run_once() == {"conflicts_resolved_dry_run": 1}
    assert ref(tf_remote, f"refs/heads/{BRANCH}") == head and ado.threads == {} and ado.completions == []
    record = merger.recent[0]
    assert record["files"] == ["eks/main.tf"] and record["decisions"][0]["choice"] == "pull_request"
    clock.advance(600)
    assert merger.run_once() == {"conflicts_resolved_dry_run": 1} and len(merger.recent) == 1  # the same state is not worked on twice


def test_a_conflict_the_model_is_unsure_about_is_left_to_a_person_and_said_once(build, tf_remote, tmp_path):
    resolver = Resolver(lambda facts: {"decisions": [{"hunk": 1, "choice": "unsure", "reason": "two different versions"}]})
    merger, service, ado, clock = make(build, resolver)
    head, base = conflict(ado, tf_remote, tmp_path)
    assert merger.run_once() == {"conflict_needs_person": 1}
    assert ref(tf_remote, f"refs/heads/{BRANCH}") == head and ado.completions == []
    [thread] = ado.threads[7]
    content = thread["comments"][0]["content"]
    assert thread["status"] == "closed" and "could not resolve the merge conflicts" in content and "two different versions" in content
    assert NOT_RESOLVED.search(content).groups() == (base, head)
    clock.advance(600)
    assert merger.run_once() == {"conflict_needs_person": 1} and len(resolver.calls) == 1 and len(ado.threads[7]) == 1
    restarted = PrMerger(service, service.settings, resolver, clock=clock)  # a restarted pod finds the marker in the pull request
    assert restarted.run_once() == {"conflict_needs_person": 1} and len(resolver.calls) == 1 and len(ado.threads[7]) == 1


@pytest.mark.parametrize(
    "answer, reason",
    [
        ("I think we should keep the target.", "did not answer with JSON"),
        ({"decisions": [{"hunk": 1, "choice": "custom", "text": 'version = "9.9.9"'}]}, "neither side"),
        ({"decisions": []}, "every conflict exactly once"),
    ],
)
def test_an_answer_that_is_not_a_clean_resolution_changes_nothing(build, tf_remote, tmp_path, answer, reason):
    merger, _, ado, _ = make(build, Resolver(lambda facts: answer))
    head, _ = conflict(ado, tf_remote, tmp_path)
    assert merger.run_once() == {"conflict_needs_person": 1}
    assert ref(tf_remote, f"refs/heads/{BRANCH}") == head and reason in merger.recent[0]["reason"]


def test_a_lock_file_is_never_edited_and_the_model_is_not_asked(build, tf_remote, tmp_path):
    resolver = Resolver()
    merger, _, ado, _ = make(build, resolver)
    head, _ = conflict(ado, tf_remote, tmp_path, path="eks/.terraform.lock.hcl", old="# lock", mine="# lock a", theirs="# lock b")
    assert merger.run_once() == {"conflict_needs_person": 1} and resolver.calls == []
    assert "never edits" in merger.recent[0]["reason"] and ref(tf_remote, f"refs/heads/{BRANCH}") == head


def test_a_file_deleted_on_one_side_is_left_to_a_person(build, tf_remote, tmp_path):
    work = tmp_path / "wd"
    subprocess.run(["git", "clone", "-q", str(tf_remote), str(work)], check=True, capture_output=True)
    git(work, "checkout", "-q", "-b", BRANCH, "origin/master")
    (work / "eks/addons.tf").write_text((work / "eks/addons.tf").read_text() + "# x\n")
    git(work, "commit", "-qam", "edit")
    git(work, "push", "-q", "origin", f"HEAD:refs/heads/{BRANCH}")
    head = git(work, "rev-parse", "HEAD").strip()
    git(work, "checkout", "-q", "master")
    git(work, "rm", "-q", "eks/addons.tf")
    git(work, "commit", "-qm", "remove")
    git(work, "push", "-q", "origin", "HEAD:refs/heads/master")
    merger, _, ado, _ = make(build, Resolver())
    approved(ado, 7, sourceRefName=f"refs/heads/{BRANCH}", mergeStatus="conflicts", lastMergeSourceCommit={"commitId": head}, lastMergeTargetCommit={"commitId": git(work, "rev-parse", "HEAD").strip()})
    assert merger.run_once() == {"conflict_needs_person": 1} and "deleted or renamed" in merger.recent[0]["reason"]


def test_a_conflict_that_is_not_approved_yet_is_left_alone(build, tf_remote, tmp_path):
    resolver = Resolver()
    merger, _, ado, _ = make(build, resolver)
    head, _ = conflict(ado, tf_remote, tmp_path, votes=(0,))
    assert merger.run_once() == {"not_approved": 1} and resolver.calls == [] and ref(tf_remote, f"refs/heads/{BRANCH}") == head  # Renovate rebases it on its next run


@pytest.mark.parametrize("model, resolve", [(True, False), (False, True)])
def test_with_conflict_resolution_off_or_no_model_a_conflict_is_only_reported(build, tf_remote, tmp_path, model, resolve):
    resolver = Resolver() if model else None
    merger, _, ado, _ = make(build, resolver, pr_merge_resolve_conflicts=resolve)
    head, _ = conflict(ado, tf_remote, tmp_path)
    assert merger.run_once() == {"conflict_left_to_person": 1}
    assert (resolver is None or resolver.calls == []) and ref(tf_remote, f"refs/heads/{BRANCH}") == head and ado.threads == {}


def test_the_agent_stops_after_two_resolutions_of_one_pull_request(build, tf_remote, tmp_path):
    resolver = Resolver()
    merger, _, ado, _ = make(build, resolver)
    conflict(ado, tf_remote, tmp_path)
    ado.threads[7] = [{"id": i, "status": "fixed", "comments": [{"id": 1, "content": f"<!-- sre-agent-conflict commit=aaaa000{i} -->"}]} for i in (1, 2)]
    assert merger.run_once() == {"conflict_needs_person": 1} and resolver.calls == []


def test_a_push_by_someone_else_during_the_resolution_makes_the_push_fail_cleanly(build, tf_remote, tmp_path):
    def answer(facts):  # Renovate pushes while the model is thinking
        push_edit(tf_remote, tmp_path, BRANCH, "eks/addons.tf", 'version = "v4.3.0"', 'version = "v4.3.1"')
        return {"decisions": [{"hunk": 1, "choice": "pull_request"}]}

    merger, _, ado, _ = make(build, Resolver(answer))
    conflict(ado, tf_remote, tmp_path)
    assert merger.run_once() == {"retry": 1}
    [thread] = ado.threads[7]
    assert thread["status"] == "closed"  # the agent's own thread must not stay active for a commit that never landed
    assert 'version = "v4.3.1"' in subprocess.run(["git", "show", f"refs/heads/{BRANCH}:eks/addons.tf"], cwd=tf_remote, capture_output=True, text=True).stdout


def test_a_model_that_cannot_be_reached_is_retried_not_reported(build, tf_remote, tmp_path):
    def down(facts):
        raise RuntimeError("throttled")

    merger, _, ado, clock = make(build, Resolver(down))
    head, _ = conflict(ado, tf_remote, tmp_path)
    assert merger.run_once() == {"retry": 1} and ado.threads == {}
    clock.advance(600)
    assert merger.run_once() == {"retry": 1}


# ---------------------------------------------------------------- settings, status and the loop
def test_a_branch_name_that_could_be_a_git_option_is_never_passed_to_git(build):
    resolver = Resolver()
    merger, _, ado, _ = make(build, resolver)
    approved(ado, 7, sourceRefName="refs/heads/-upload-pack=x", mergeStatus="conflicts")
    assert merger.run_once() == {"conflict_needs_person": 1} and resolver.calls == [] and "branch name" in merger.recent[0]["reason"]


def test_the_merge_settings_come_from_the_environment(monkeypatch):
    for name in ("PR_MERGE_ENABLED", "PR_MERGE_DRY_RUN", "PR_MERGE_POLL_SECONDS", "PR_MERGE_MAX_PER_HOUR", "PR_MERGE_KINDS", "PR_MERGE_STRATEGY", "PR_MERGE_DELETE_SOURCE_BRANCH", "PR_MERGE_RESOLVE_CONFLICTS"):
        monkeypatch.delenv(name, raising=False)
    s = Settings.from_env()
    assert (s.pr_merge_enabled, s.pr_merge_dry_run, s.pr_merge_poll_seconds, s.pr_merge_max_per_hour) == (False, True, 600, 4)
    assert (s.pr_merge_kinds, s.pr_merge_strategy, s.pr_merge_delete_source_branch, s.pr_merge_resolve_conflicts) == (("renovate", "sre-agent"), "squash", True, True)
    for name, value in {"PR_MERGE_ENABLED": "true", "PR_MERGE_DRY_RUN": "false", "PR_MERGE_POLL_SECONDS": "300", "PR_MERGE_KINDS": "renovate", "PR_MERGE_STRATEGY": "rebaseMerge", "PR_MERGE_DELETE_SOURCE_BRANCH": "false", "PR_MERGE_RESOLVE_CONFLICTS": "false"}.items():
        monkeypatch.setenv(name, value)
    s = Settings.from_env()
    assert (s.pr_merge_enabled, s.pr_merge_dry_run, s.pr_merge_poll_seconds, s.pr_merge_kinds, s.pr_merge_strategy) == (True, False, 300, ("renovate",), "rebaseMerge")
    assert (s.pr_merge_delete_source_branch, s.pr_merge_resolve_conflicts) == (False, False)
    monkeypatch.setenv("PR_MERGE_STRATEGY", "fast-forward")
    assert Settings.from_env().pr_merge_strategy == "squash"  # not a strategy Azure DevOps knows: the default


def test_the_status_and_the_http_api_show_what_it_did(build):
    from app import create_app

    merger, service, ado, _ = make(build, Resolver(), pr_merge_dry_run=True)
    approved(ado)
    merger.run_once()
    app = create_app(service.change, service)
    assert TestClient(app).get("/v1/merges").json() == {"enabled": False}
    app.state.merger = merger
    body = TestClient(app).get("/v1/merges").json()
    assert body["enabled"] is True and body["dry_run"] is True and body["poll_seconds"] == 600 and body["resolve_conflicts"] is True and body["recent"][0]["pr_id"] == 7
    assert service.renovate_status()["merge"] == {"enabled": True, "dry_run": True, "kinds": ["renovate", "sre-agent"], "resolve_conflicts": True}


def test_the_loop_starts_once_and_stops(build):
    merger, *_ = make(build)
    merger.start()
    thread = merger._thread
    merger.start()
    assert merger._thread is thread
    merger.stop()
    thread.join(timeout=10)
    assert not thread.is_alive()
