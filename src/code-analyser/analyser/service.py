"""The change request pipeline: repository route -> runbook -> analysis agent -> plan gate -> apply and check -> push -> PR agent -> verify.

A runbook is chosen first: its scope is matched deterministically, then the runbook selector (a model) picks the one that fits the
incident or none. With no runbook there is no change. When a runbook matched, the repository comes from the repository routes (the
runbook entries that name which repository, branch and configuration path own a workload): no route means no action, and two
different routes mean no action too. GitHub stores short-lived previews in memory for operator approval. The branch name is derived from the incident and its
evidence, so a retry finds the work already done.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import re
from dataclasses import dataclass
from typing import Callable, ContextManager, Protocol

from .ado_repos import AdoError, AdoRepos
from .github_repos import GitHubRepos

from .analysis import REMOTE, REVISE, AnalysisRunner, PlanGate
from .checks import Check
from .config import Settings
from .guard import expand_environment, matches, unified_diff, validate
from .pr_agent import PrContext, PrRunner, PublishError, PullRequestPublisher, RestPullRequests
from .recipes import REPOSITORY_NAME, Recipe, Route
from .repo_tools import Sandbox
from .schemas import ChangeRequest
from .selection import SelectionFailed, Selector
from .sources import SourceUnavailable
from .workspace import GitError, Workspace

Repository = AdoRepos | GitHubRepos

LOG = logging.getLogger("code_analyser")

_PR_STATUS = {"active": "pr_open", "completed": "merged", "abandoned": "abandoned"}


class Capacity(Exception):
    """Too many agent pull requests are open; retry later."""


class Unavailable(Exception):
    """A dependency failed; `retriable` tells the caller whether another attempt can help."""

    def __init__(self, message: str, *, retriable: bool = True) -> None:
        super().__init__(message)
        self.retriable = retriable


@dataclass(frozen=True)
class Deps:
    workspace: Callable[[AdoRepos], Workspace]
    analysis: AnalysisRunner
    pr_agent: PrRunner
    publisher_scope: Callable[[AdoRepos, str], ContextManager[PullRequestPublisher]]
    selector: Selector
    repos_for: Callable[[str], AdoRepos] | None = None


class RunbookProvider(Protocol):
    def candidates(self, *, failure_family: str, namespace: str, workload: str) -> list[Recipe]: ...

    def routes(self, *, failure_family: str, namespace: str, workload: str) -> list[Route] | None:
        """The repository routes covering the workload; None when the provider has none (the configured repository is used)."""

    skipped: list[dict]


@dataclass(frozen=True)
class Target:
    """Where a change goes: the repository, the branch to start from and open the PR against, and the paths a route confines it to."""

    repository: str
    branch: str
    config_paths: tuple[str, ...] = ()
    route: str = ""


def branch_name(prefix: str, request: ChangeRequest) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", request.incident_id.lower()).strip("-")[:60] or "incident"
    return f"{prefix}{slug}-{request.evidence_hash[:8]}"


def _outcome(status: str, recipe: str = "", **extra) -> dict:
    return {"status": status, "recipe": recipe, **extra}


class ChangeService:
    def __init__(self, settings: Settings, recipes: RunbookProvider, repos: Repository, deps: Deps) -> None:
        self.settings, self.recipes, self.repos, self.deps = settings, recipes, repos, deps
        self.last_clone = "not yet tested"

    def preview_demo(self) -> dict:
        if not self.settings.github_demo or self.settings.provider != "github":
            raise Unavailable("GitHub demo disabled", retriable=False)
        request = ChangeRequest(incident_id="demo-api-oom", evidence_hash=hashlib.sha256(b"demo-api-oom-v1").hexdigest(),
                                cluster="docker-desktop", environment="local", namespace="tars-demo",
                                workload="demo-api", failure_family="oom", summary="Simulated OOMKilled at the 128Mi memory limit",
                                findings={"root_causes": ["Container memory exceeded 128Mi"],
                                          "recommendations": ["Increase the demo-api memory limit to 256Mi."]})
        return self.request_change(request)

    def publish(self, key: str) -> dict:
        try:
            return self.repos.publish(key)
        except AdoError as exc:
            raise Unavailable(str(exc), retriable=exc.retriable) from exc

    def _repos(self, name: str | None) -> Repository:
        """The repository client for `name`; the analyser's own repository when it is that one or none is named."""
        if not name or name.lower() == self.settings.repository.lower():
            return self.repos
        if not REPOSITORY_NAME.match(name):
            raise Unavailable(f"{name[:40]!r} is not a repository name", retriable=False)
        if self.deps.repos_for is None:
            raise Unavailable(f"the repository {name} cannot be reached: this analyser only works on {self.settings.repository}", retriable=False)
        return self.deps.repos_for(name)

    # ------------------------------------------------------------------ queries
    def pull_request(self, pr_id: int, repository: str | None = None) -> dict:
        try:
            pr = self._repos(repository).get_pr(pr_id)
        except AdoError as exc:
            raise Unavailable(str(exc), retriable=exc.retriable) from exc
        return {**pr, "status": _PR_STATUS.get(pr["status"], pr["status"])}

    # ------------------------------------------------------------------ routing
    def _resolve(self, request: ChangeRequest) -> Target | dict:
        """The one target the routes name, or the outcome that says why there is none (no route, or routes that disagree)."""
        try:
            routes = self.recipes.routes(failure_family=request.failure_family, namespace=request.namespace, workload=request.workload)
        except SourceUnavailable as exc:
            raise Unavailable(str(exc)) from exc
        if routes is None:
            return Target(self.settings.repository, self.settings.target_branch)
        targets: dict[tuple, list[str]] = {}
        for route in routes:
            key = (route.repository, route.branch or self.settings.target_branch, route.config_paths)
            targets.setdefault(key, []).append(route.name)
        if not targets:
            skipped = list(getattr(self.recipes, "skipped", None) or [])
            note = " Skipped as invalid: " + "; ".join(f"{s['name']} ({s['reason']})" for s in skipped[:3]) + "." if skipped else ""
            return _outcome(
                "repo_unresolved",
                detail=f"no app of the repository map covers {request.namespace}/{request.workload} ({request.failure_family}); nothing was changed.{note}"[:300],
            )
        if len(targets) > 1:
            candidates = [{"route": ", ".join(names), "repository": repo, "branch": branch} for (repo, branch, _), names in targets.items()]
            return _outcome(
                "repo_ambiguous",
                detail=("more than one repository claims this workload: " + "; ".join(f"{c['route']} -> {c['repository']}@{c['branch']}" for c in candidates))[:300],
                candidates=candidates,
            )
        ((repository, branch, config_paths), names), = targets.items()
        return Target(repository, branch, config_paths, ", ".join(names))

    # ------------------------------------------------------------------ pipeline
    def request_change(self, request: ChangeRequest) -> dict:
        try:
            candidates = self.recipes.candidates(failure_family=request.failure_family, namespace=request.namespace, workload=request.workload)
        except SourceUnavailable as exc:
            raise Unavailable(str(exc)) from exc
        if not candidates:
            return _outcome("no_recipe", detail="no runbook covers this failure in this namespace")
        target = self._resolve(request)
        if isinstance(target, dict):
            LOG.info(json.dumps({"type": "route_not_resolved", "incident": request.incident_id, "status": target["status"]}))
            return target
        try:
            choice = self.deps.selector(request, candidates)
        except SelectionFailed as exc:
            raise Unavailable(str(exc)) from exc
        considered = [r.name for r in candidates]
        if choice.recipe is None:
            return _outcome("no_recipe", detail=f"no runbook was judged relevant: {choice.reason}"[:300], considered=considered)
        recipe = choice.recipe
        LOG.info(
            json.dumps(
                {
                    "type": "runbook_selected",
                    "incident": request.incident_id,
                    "runbook": recipe.name,
                    "version": recipe.version,
                    "considered": considered,
                    "repository": target.repository,
                    "branch": target.branch,
                    "route": target.route,
                }
            )
        )
        branch = branch_name(self.settings.branch_prefix, request)
        try:
            outcome = self._run(request, recipe, branch, choice.reason, target)
        except (AdoError, GitError, PublishError) as exc:
            raise Unavailable(str(exc), retriable=exc.retriable) from exc
        where = {"repository": target.repository, **({"route": target.route} if target.route else {})}
        return {**outcome, **where, "runbook_version": recipe.version, "selection": choice.reason, "considered": considered}

    def _run(self, request: ChangeRequest, recipe: Recipe, branch: str, selection: str, target: Target) -> dict:
        repos = self._repos(target.repository)
        existing = repos.find_pr(branch)
        if existing:
            return _outcome(_PR_STATUS.get(existing["status"], existing["status"]), recipe.name, branch=branch, pr_id=existing["id"], pr_url=existing["url"])
        if repos.count_active(self.settings.branch_prefix) >= self.settings.max_open_prs:
            raise Capacity(f"{self.settings.max_open_prs} agent pull requests are already open")
        if self.settings.provider == "github" and target.branch != self.settings.target_branch:
            raise Unavailable("Branch outside GitHub configuration", retriable=False)
        if self.settings.provider != "github" and repos.branch_exists(branch):
            return self._repair(repos, request, recipe, branch, selection, target)

        with self.deps.workspace(repos) as ws:
            try:
                ws.clone(target.branch)
                self.last_clone = getattr(ws, "isolation", "local")
            except GitError:
                self.last_clone = "failed"
                raise
            ws.create_branch(branch)
            allow = expand_environment(recipe.allow, request.environment)
            visible = [p for p in ws.tracked_files() if not target.config_paths or matches(p, target.config_paths)]
            if self.settings.github_demo and "examples/github-demo/deployment.yaml" not in visible:
                return _outcome("no_change", recipe.name, detail="Add examples/github-demo/deployment.yaml to the target branch first.")
            sandbox = Sandbox(
                ws.dir,
                visible,
                allow=allow,
                deny=recipe.deny,
                max_calls=self.settings.agent_max_tool_calls,
                deadline_seconds=self.settings.agent_deadline_seconds,
            )
            gate = PlanGate(sandbox, recipe, allow, within=target.config_paths)
            reason = self.deps.analysis(sandbox, gate, request, recipe)
            if gate.plan is None and reason.startswith(REMOTE):
                return _outcome("source_remote", recipe.name, detail=reason.removeprefix(REMOTE).strip())
            if gate.plan is None and reason.startswith(REVISE):
                return _outcome("revise", recipe.name, detail=reason.removeprefix(REVISE).strip())
            if gate.plan is None:
                return _outcome("no_change", recipe.name, detail=reason)

            sandbox.write(gate.changes)
            changes = ws.changes()
            problems = validate(
                changes,
                allow=allow,
                deny=recipe.deny,
                max_files=recipe.max_files,
                max_changed_lines=recipe.max_changed_lines,
                rule=recipe.rule,
                within=target.config_paths,
            )
            if self.settings.github_demo:
                if len(changes) != 1 or changes[0].path != "examples/github-demo/deployment.yaml":
                    problems.append("Demo permits only the demo-api deployment")
                else:
                    old = changes[0].old or ""
                    if old.count("memory: 128Mi") != 1 or changes[0].new != old.replace("memory: 128Mi", "memory: 256Mi"):
                        problems.append("Demo requires exactly the reviewed 128Mi to 256Mi change")
            checks = ws.run_checks(changes, terraform_bin=self.settings.terraform_bin)
            problems += [f"{c.name}: {c.detail}" for c in checks if c.status == "failed"]
            if self.settings.openshell_required:
                problems += [f"{c.name}: required check skipped" for c in checks if c.status == "skipped"]
            diff = unified_diff(changes)
            plan = gate.plan.model_dump()
            if problems:
                return _outcome("rejected", recipe.name, detail="; ".join(problems), plan=plan, diff=diff)
            if self.settings.provider == "github":
                if diff.endswith("\n... (truncated)"):
                    return _outcome("rejected", recipe.name, detail="Diff too large for complete review", diff=diff)
                if ws.isolation != "openshell":
                    raise Unavailable("An isolated clone is required")
                publication = {} if recipe.mode == "dry_run" else repos.remember(ws.source_sha, branch, changes, gate.plan.summary)
                return _outcome("dry_run", recipe.name, branch=branch, plan=plan, diff=diff, isolation=ws.isolation,
                                checks=[c.as_dict() for c in checks], **publication)
            if self.settings.dry_run or recipe.mode == "dry_run":
                return _outcome("dry_run", recipe.name, branch=branch, plan=plan, diff=diff, checks=[c.as_dict() for c in checks])

            ws.commit(f"{gate.plan.summary}\n\nIncident: {request.incident_id}\nRoot cause: {gate.plan.root_cause}")
            ws.push(branch)
            footer = self._footer(request, recipe, checks, selection, target, shared=any("/env/" not in c.path for c in changes))
            with self.deps.publisher_scope(repos, target.branch) as publisher:
                ctx = PrContext(request, gate.plan, branch, diff, checks, footer, publisher)
                self.deps.pr_agent(ctx)

        return self._verified(repos, branch, recipe, plan=plan, diff=diff)

    def _verified(self, repos: Repository, branch: str, recipe: Recipe, **extra) -> dict:
        """The agent's word is not enough: the pull request must exist in Azure DevOps."""
        found = repos.find_pr(branch)
        if found is None:
            raise Unavailable(f"the branch {branch} was pushed but no pull request exists for it")
        LOG.info(json.dumps({"type": "pull_request_opened", "branch": branch, "pr_id": found["id"], "recipe": recipe.name, "repository": repos.repo}))
        return _outcome("pr_open", recipe.name, branch=branch, pr_id=found["id"], pr_url=found["url"], **extra)

    def _repair(self, repos: Repository, request: ChangeRequest, recipe: Recipe, branch: str, selection: str, target: Target) -> dict:
        """The branch was pushed but its pull request was never created: open it deterministically from what the request carries."""
        causes = "; ".join(str(c)[:200] for c in (request.findings.get("root_causes") or [])[:3]) or request.summary[:300]
        body = (
            f"Recreated after an interrupted run. The branch `{branch}` carries the change; read its diff.\n\n"
            f"Root cause reported: {causes}\n\n---\n{self._footer(request, recipe, [], selection, target, shared=True)}"
        )
        publisher = RestPullRequests(repos, target=target.branch, reviewer_ids=self.settings.reviewer_ids)
        title = f"[SRE Agent] {recipe.name} for {request.namespace}/{request.workload}"[:100]
        publisher.create(branch=branch, title=title, description=body, work_item_id=request.ado_id)
        return self._verified(repos, branch, recipe)

    def _footer(self, request: ChangeRequest, recipe: Recipe, checks: list[Check], selection: str, target: Target, *, shared: bool) -> str:
        runbook = f"runbook `{recipe.name}`" + (f" v{recipe.version}" if recipe.version else "") + (f" (last edited by {recipe.updated_by})" if recipe.updated_by else "")
        owner = (
            f"**Repository** `{target.repository}` @ `{target.branch}`" + (f" · route `{target.route}`" if target.route else "")
            + (f" · confined to {', '.join(f'`{p}`' for p in target.config_paths)}" if target.config_paths else "")
        )
        lines = [
            f"**Incident** `{request.incident_id}`" + (f" (work item #{request.ado_id})" if request.ado_id else ""),
            f"**Where** {request.environment or request.cluster} / {request.namespace}/{request.workload} · {runbook} · evidence `{request.evidence_hash}`",
            *([owner] if target.route else []),
            *([f"**Why this runbook** {selection}"] if selection else []),
            "**Checks** " + (", ".join(f"{c.name} {c.status}" for c in checks) or "none ran"),
            "**Review notes** Opened by the SRE agent code analyser; nothing was applied anywhere. "
            + ("This touches a shared file, so it affects every environment that deploys it. " if shared else "")
            + "Merging runs the platform pipeline for these files. Revert this pull request to roll back.",
        ]
        return "\n\n".join(lines)


@contextlib.contextmanager
def rest_publisher_scope(repos: Repository, settings: Settings, target_branch: str | None = None):
    yield RestPullRequests(repos, target=target_branch or settings.target_branch, reviewer_ids=settings.reviewer_ids)
