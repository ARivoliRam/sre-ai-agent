"""Terraform and module version updates, the repository map, pull request lifecycle and Renovate status: what the Code Analyser Agent works with.

An update is deterministic, with no model in it: the pins are found by `versions.scan_terraform`, the new constraint is computed from the
operator and width of the old one, the change is checked by the same guard as every other change (replace-only, `*.tf` only, inside the
route's configuration path, at most 3 files and 6 lines) plus a rule that every changed line is a bounded increase, and the pull
request is opened with a fixed title and body. Only repositories that appear in the repository map are touched.
"""
from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from typing import Any, Callable

from .ado_repos import AdoError, AdoRepos
from .guard import ALWAYS_DENY, EditRule, matches, unified_diff, validate
from .pr_agent import PublishError, RestPullRequests
from .prstats import diff_stats
from .recipes import Route
from .registry import Registry, RegistryError
from . import renovate_results
from .build_errors import MAX_LOG_BYTES, extract_errors, hints_for, incompatible_packages
from . import codeql_scan, dotnet_upgrade, osv_scan
from .dependency_scope import DependencyScopes, ScopeView
from .renovate_runs import RenovateRuns
from .review import Changed, build_summary, dependency_changes, load_changes, overall, policy_row, render_diff
from .schemas import UpdateRequest, UpgradeRequest
from .service import Capacity, ChangeService, Unavailable
from .textio import read_text, write_text
from .versions import Pin, check_version_change, new_constraint, parse_constraint, parse_target, scan_terraform
from .openshell_workspace import SandboxUnavailable
from .workspace import GitError

LOG = logging.getLogger("code_analyser")

UPDATE_LABELS = ("sre-agent", "dependency-update")
UPGRADE_LABELS = ("sre-agent", "dependency-update", "major-upgrade")
MAX_PROJECT_FILES = 400
UPDATE_ALLOW = ("**/*.tf",)
MAX_FILES = 3
MAX_CHANGED_LINES = 6
MAX_PINS_WITH_LATEST = 25
MAX_CACHED_DIFFS = 500
MAX_BUILD_LOOKUPS = 8
_SKIPPED_OPERATORS = ("<", "<=", "!=")
_PR_STATUS = {"active": "pr_open", "completed": "merged", "abandoned": "abandoned"}
# The footer the analyser appends to the description of every incident fix it opens (service.py `_footer`).
_INCIDENT_FOOTER = re.compile(r"\*\*Incident\*\*\s*`([A-Za-z0-9_.:-]{1,80})`")


def _slug(text: str, limit: int) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:limit] or "x"


def _outcome(status: str, **extra: Any) -> dict:
    return {"status": status, **extra}


def _age_days(created: str, now: datetime) -> int | None:
    try:
        return max(0, (now - datetime.fromisoformat(created.replace("Z", "+00:00"))).days)
    except ValueError:
        return None


class EngineClient:
    """The incident engine, for the two things the analyser needs from it: the live incidents of a workload and the fix request."""

    def __init__(self, base_url: str, *, timeout: float = 30.0, opener: Callable | None = None) -> None:
        self.base_url, self.timeout, self._open = base_url.rstrip("/"), timeout, opener or urllib.request.urlopen

    def _call(self, method: str, path: str, body: dict | None = None) -> Any:
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json"},
            method=method,
        )
        with self._open(request, timeout=self.timeout) as response:
            return json.load(response)

    def live_incidents(self) -> list[dict]:
        states = "&".join(f"state={s}" for s in ("CANDIDATE", "ACTIVE", "VERIFYING", "MITIGATING"))
        return self._call("GET", f"/v1/incidents?{states}&limit=200")

    def request_fix(self, incident_id: str, requested_by: str, instruction: str) -> dict:
        path = f"/v1/incidents/{urllib.parse.quote(incident_id, safe='')}/code-change"
        return self._call("POST", path, {"requested_by": requested_by, "instruction": instruction})

    def incident(self, incident_id: str) -> dict:
        return self._call("GET", f"/v1/incidents/{urllib.parse.quote(incident_id, safe='')}")


@dataclass(frozen=True)
class Target:
    repository: str
    branch: str
    config_paths: tuple[str, ...]
    apps: tuple[str, ...]
    exclude_paths: tuple[str, ...] = ()


class UpdateService:
    def __init__(
        self, change: ChangeService, registry: Registry, engine: EngineClient | None = None, *, runs: RenovateRuns | None = None, scopes: DependencyScopes | None = None, clock: Callable[[], datetime] | None = None
    ) -> None:
        self.change, self.registry, self.engine, self.runs, self.scopes = change, registry, engine, runs, scopes
        self.settings = change.settings
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        s = self.settings
        self.osv: Callable[[str, dict | None], dict] = osv_scan._send
        # Builds a workspace whose sandbox carries CodeQL; None until the application wires it (it needs the OpenShell gateway and the CodeQL image).
        self.codeql_workspace: Callable[[AdoRepos], Any] | None = None
        self.nuget: Callable[[], dotnet_upgrade.NuGetVersions] = lambda: dotnet_upgrade.NuGetVersions(s.nuget_feed_url, s.nuget_username, s.nuget_password)
        self._diffs: dict[tuple[str, str, str], dict | None] = {}
        self.releases = None  # ImageReleases, set where the service is built
        self.tool_releases = None  # ToolReleases, set where the service is built

    def latest_image(self, image: str) -> dict:
        if self.releases is None:
            return _outcome("unavailable", detail="image releases are not looked up by this analyser")
        return self.releases.latest(image)

    def latest_tool_release(self, name: str, current: str = "") -> dict:
        if self.tool_releases is None:
            return _outcome("unavailable", detail="tool releases are not looked up by this analyser")
        return self.tool_releases.latest(name, current)

    # ------------------------------------------------------------------ the repository map
    def _apps(self) -> list[Route]:
        apps = getattr(self.change.recipes, "apps", None)
        try:
            routes = list(apps()) if apps else []
            if self.settings.provider == "github":
                return [r for r in routes if r.repository.lower() == self.settings.repository.lower()
                        and self._branch(r) == self.settings.target_branch]
            return routes
        except Exception as exc:
            raise Unavailable(f"the repository map cannot be read: {type(exc).__name__}") from exc

    def _branch(self, route: Route) -> str:
        return route.branch or self.settings.target_branch

    def scope_view(self) -> ScopeView:
        """What the dependency update runbook allows; `none` (no runbook) falls back to the static settings, `unavailable` allows nothing."""
        return self.scopes.view() if self.scopes else ScopeView("none")

    def renovate_repositories(self) -> list[str]:
        """The repositories Renovate works on: the scopes of the dependency update runbook, else the static setting, else (engine unreadable) none."""
        view = self.scope_view()
        if view.status == "ok":
            return view.repositories()
        return list(self.settings.renovate_repositories) if view.status == "none" else []

    def list_apps(self) -> list[dict]:
        renovated = {r.lower() for r in self.renovate_repositories()}
        return [
            {
                "app": route.name,
                "repository": route.repository,
                "branch": self._branch(route),
                "config_paths": list(route.config_paths),
                "namespaces": list(route.namespaces),
                "workloads": list(route.workloads),
                "failure_families": sorted(route.failure_families),
                "renovate": route.repository.lower() in renovated,
            }
            for route in self._apps()
        ]

    def resolve_app(self, namespace: str, workload: str = "") -> list[dict]:
        """The apps whose namespaces and workloads cover this workload, so which repository its code lives in."""
        hits = [
            app
            for route, app in zip(self._apps(), self.list_apps())
            if any(fnmatchcase(namespace, p) for p in route.namespaces) and (not workload or any(fnmatchcase(workload, p) for p in route.workloads))
        ]
        return hits

    def _target(self, repository: str) -> Target | dict:
        routes = [r for r in self._apps() if r.repository.lower() == repository.lower()]
        if not routes:
            return _outcome("repo_unresolved", detail=f"{repository} is not in the repository map, so it is not a defined repository; nothing was changed.")
        branches = {self._branch(r) for r in routes}
        if len(branches) > 1:
            return _outcome("repo_ambiguous", detail=f"the repository map names more than one branch for {repository}: {', '.join(sorted(branches))}.")
        paths: tuple[str, ...] = ()
        if all(r.config_paths for r in routes):
            paths = tuple(sorted({p for r in routes for p in r.config_paths}))
        return Target(routes[0].repository, branches.pop(), paths, tuple(r.name for r in routes))

    # ------------------------------------------------------------------ pins and versions
    def _tf_files(self, ws, target: Target) -> list[str]:
        return [p for p in ws.tracked_files() if p.endswith(".tf") and not matches(p, ALWAYS_DENY) and (not target.config_paths or matches(p, target.config_paths)) and not matches(p, target.exclude_paths)]

    def _scan(self, ws, target: Target) -> list[Pin]:
        pins: list[Pin] = []
        for path in self._tf_files(ws, target)[:600]:
            try:
                pins += scan_terraform(path, read_text(ws.dir / path))
            except (UnicodeDecodeError, OSError):
                continue
        return pins

    def version_pins(self, repository: str, with_latest: bool = False) -> dict:
        target = self._target(repository)
        if isinstance(target, dict):
            return target
        repos = self.change._repos(target.repository)
        try:
            with self.change.deps.workspace(repos) as ws:
                ws.clone(target.branch)
                self.change.last_clone = getattr(ws, "isolation", "local")
                pins = self._scan(ws, target)
        except (AdoError, GitError) as exc:
            if isinstance(exc, GitError):
                self.change.last_clone = "failed"
            raise Unavailable(str(exc), retriable=getattr(exc, "retriable", True)) from exc
        rows = [pin.as_dict() for pin in pins]
        if with_latest:
            self._add_latest(rows)
        return {"repository": target.repository, "branch": target.branch, "pins": rows}

    def _add_latest(self, rows: list[dict]) -> None:
        keys: dict[tuple, None] = {}
        for row in rows:
            keys.setdefault((row["kind"], row["name"], row["source"]), None)
        todo = list(keys)[:MAX_PINS_WITH_LATEST]

        def look(key: tuple) -> tuple[tuple, str]:
            kind, name, source = key
            try:
                return key, self.registry.latest(kind, name=name, source=source).version
            except RegistryError as exc:
                return key, f"unknown ({exc})"[:120]

        with ThreadPoolExecutor(max_workers=6) as pool:
            found = dict(pool.map(look, todo))
        for row in rows:
            row["latest"] = found.get((row["kind"], row["name"], row["source"]), "not looked up (limit)")

    def latest_version(self, kind: str, name: str = "", source: str = "") -> dict:
        try:
            latest = self.registry.latest(kind, name=name, source=source)
        except RegistryError as exc:
            return _outcome("unavailable", detail=str(exc)[:300])
        return {"status": "ok", "kind": kind, "name": name, "source": source, "latest": latest.version, "from": latest.source, "releases_checked": latest.checked}

    # ------------------------------------------------------------------ pull requests and Renovate
    def _kind_of(self, pr: dict) -> str:
        branch = str(pr.get("sourceRefName", "")).removeprefix("refs/heads/")
        who = str((pr.get("createdBy") or {}).get("displayName", "")).lower()
        labels = {str(label.get("name", "")).lower() for label in pr.get("labels") or []}
        if branch.startswith(self.settings.renovate_branch_prefix) or "renovate" in who or "renovate" in labels:
            return "renovate"
        if branch.startswith(self.settings.branch_prefix):
            return "sre-agent"
        return "other"

    def list_pull_requests(self, repository: str, status: str = "active", kind: str = "", top: int = 40) -> dict:
        if status not in ("active", "completed", "abandoned", "all"):
            return _outcome("invalid", detail="status must be active, completed, abandoned or all")
        target = self._target(repository)
        if isinstance(target, dict):
            return target
        repos = self.change._repos(target.repository)
        try:
            raw = repos.list_prs(status, 200)
        except AdoError as exc:
            raise Unavailable(str(exc), retriable=exc.retriable) from exc
        now, rows = self._clock(), []
        for pr in raw:
            row_kind = self._kind_of(pr)
            if kind and row_kind != kind:
                continue
            labels = [str(label.get("name")) for label in pr.get("labels") or []]
            votes = [r.get("vote", 0) for r in pr.get("reviewers") or []]
            rows.append(
                {
                    "id": pr["pullRequestId"],
                    "title": pr.get("title", ""),
                    "kind": row_kind,
                    "update_type": next((x for x in ("major", "minor", "patch", "digest", "pin") if x in {label.lower() for label in labels}), ""),
                    "status": _PR_STATUS.get(pr.get("status", ""), pr.get("status", "")),
                    "branch": str(pr.get("sourceRefName", "")).removeprefix("refs/heads/"),
                    "target": str(pr.get("targetRefName", "")).removeprefix("refs/heads/"),
                    "created_by": (pr.get("createdBy") or {}).get("displayName", ""),
                    "created": pr.get("creationDate", ""),
                    "closed": pr.get("closedDate", ""),
                    "age_days": _age_days(pr.get("creationDate", ""), now),
                    "draft": bool(pr.get("isDraft")),
                    "merge_status": pr.get("mergeStatus", ""),
                    "source_commit": (pr.get("lastMergeSourceCommit") or {}).get("commitId", ""),
                    "labels": labels,
                    "approved": sum(1 for v in votes if v > 0),
                    "rejected": sum(1 for v in votes if v < 0),
                    "url": repos.web_url(pr["pullRequestId"]),
                }
            )
        rows.sort(key=lambda r: r["id"], reverse=True)
        return {"repository": target.repository, "app": self._app_label(target), "status": status, "count": len(rows), "pull_requests": rows[: max(1, min(top, 100))]}

    @staticmethod
    def _app_label(target: Target) -> str:
        """The application a repository belongs to: its app of the repository map, or the repository name when it hosts several."""
        names = {name.rsplit("/", 1)[-1] for name in target.apps}
        return names.pop() if len(names) == 1 else target.repository

    def repos_of(self, repository: str) -> AdoRepos | dict:
        """The Azure DevOps client of a defined repository, or the outcome that says it is not one."""
        target = self._target(repository)
        return target if isinstance(target, dict) else self.change._repos(target.repository)

    def pull_request_stats(self, repository: str, pr_id: int) -> dict:
        """Lines added and removed, files changed and the number of comments of one pull request (what the pull request page shows)."""
        target = self._target(repository)
        if isinstance(target, dict):
            return target
        repos = self.change._repos(target.repository)
        try:
            pr = repos.get_pr_full(pr_id)
            if self.settings.provider == "github":
                return {"id": pr_id, "status": _PR_STATUS[pr["status"]], "comments": pr["comments"], "changes": pr["stats"]}
            comments = repos.comment_count(pr_id)
        except AdoError as exc:
            raise Unavailable(str(exc), retriable=exc.retriable) from exc
        head = (pr.get("lastMergeSourceCommit") or {}).get("commitId", "")
        base = (pr.get("lastMergeTargetCommit") or {}).get("commitId", "")
        return {
            "id": pr["pullRequestId"],
            "status": _PR_STATUS.get(pr.get("status", ""), pr.get("status", "")),
            "comments": comments,
            "changes": self._changes(repos, target.repository, base, head) if base and head else None,
        }

    def _changes(self, repos: AdoRepos, repository: str, base: str, head: str) -> dict | None:
        """The diff of two commits never changes, so it is counted once per pair and remembered."""
        key = (repository.lower(), base, head)
        if key in self._diffs:
            return self._diffs[key]
        try:
            stats = diff_stats(repos.commit_diff(base, head), repos.blob)
        except AdoError as exc:
            LOG.warning("pull_request_diff_unavailable repository=%s error=%s", repository, str(exc)[:200])
            return None
        if len(self._diffs) >= MAX_CACHED_DIFFS:
            self._diffs.pop(next(iter(self._diffs)))
        self._diffs[key] = stats
        return stats

    def pull_request_detail(self, repository: str, pr_id: int) -> dict:
        target = self._target(repository)
        if isinstance(target, dict):
            return target
        repos = self.change._repos(target.repository)
        try:
            pr = repos.get_pr_full(pr_id)
        except AdoError as exc:
            raise Unavailable(str(exc), retriable=exc.retriable) from exc
        detail = {
            "id": pr["pullRequestId"],
            "title": pr.get("title", ""),
            "kind": self._kind_of(pr),
            "status": _PR_STATUS.get(pr.get("status", ""), pr.get("status", "")),
            "merge_status": pr.get("mergeStatus", ""),
            "description": str(pr.get("description", ""))[:1500],
            "url": repos.web_url(pr["pullRequestId"]),
        }
        project_id = (pr.get("repository") or {}).get("project", {}).get("id")
        if project_id:
            try:
                detail["policies"] = [
                    {"policy": (e.get("configuration") or {}).get("type", {}).get("displayName", ""), "state": e.get("status", "")}
                    for e in repos.policy_evaluations(project_id, pr_id)
                ]
            except AdoError as exc:
                detail["policies"] = f"unavailable ({str(exc)[:120]})"
        return detail

    # ------------------------------------------------------------------ evidence for a reviewer
    def _review_pr(self, repository: str, pr_id: int) -> tuple[Target, AdoRepos, dict] | dict:
        target = self._target(repository)
        if isinstance(target, dict):
            return target
        repos = self.change._repos(target.repository)
        try:
            return target, repos, repos.get_pr_full(pr_id)
        except AdoError as exc:
            if exc.status == 404:
                return _outcome("not_found", detail=f"pull request {pr_id} does not exist in {target.repository}")
            raise Unavailable(str(exc), retriable=exc.retriable) from exc

    def _review_header(self, target: Target, repos: AdoRepos, pr: dict) -> dict:
        return {
            "repository": target.repository,
            "pr_id": pr["pullRequestId"],
            "title": pr.get("title", ""),
            "kind": self._kind_of(pr),
            "pr_state": _PR_STATUS.get(pr.get("status", ""), pr.get("status", "")),
            "branch": str(pr.get("sourceRefName", "")).removeprefix("refs/heads/"),
            "target": str(pr.get("targetRefName", "")).removeprefix("refs/heads/"),
            "base_commit": (pr.get("lastMergeTargetCommit") or {}).get("commitId", ""),
            "source_commit": (pr.get("lastMergeSourceCommit") or {}).get("commitId", ""),
            "url": repos.web_url(pr["pullRequestId"]),
        }

    def _changed_files(self, repos: AdoRepos, header: dict) -> tuple[list[Changed], bool] | dict:
        if not (header["base_commit"] and header["source_commit"]):
            return _outcome("unavailable", detail="The repository provider has no merge commits for this pull request yet; try again shortly.")
        try:
            return load_changes(repos.commit_diff(header["base_commit"], header["source_commit"]), repos.blob)
        except AdoError as exc:
            raise Unavailable(str(exc), retriable=exc.retriable) from exc

    def pull_request_diff(self, repository: str, pr_id: int, path: str = "") -> dict:
        """The changed files of a pull request with bounded diff hunks, between the base and the source commit the pull request names."""
        loaded = self._review_pr(repository, pr_id)
        if isinstance(loaded, dict):
            return loaded
        target, repos, pr = loaded
        header = self._review_header(target, repos, pr)
        changes = self._changed_files(repos, header)
        if isinstance(changes, dict):
            return changes
        files, complete = changes
        wanted = path.strip().lstrip("/")
        if wanted and wanted not in {f.path for f in files}:
            return _outcome("not_found", detail=f"{wanted} is not among the files read for this pull request", files=[f.path for f in files])
        return {"status": "ok", **header, **render_diff(files, complete, wanted)}

    def pull_request_dependencies(self, repository: str, pr_id: int) -> dict:
        """The package, source and old and new versions a pull request changes, from the Terraform pins of its diff and Renovate's description, with flags for what is ambiguous."""
        loaded = self._review_pr(repository, pr_id)
        if isinstance(loaded, dict):
            return loaded
        target, repos, pr = loaded
        header = self._review_header(target, repos, pr)
        changes = self._changed_files(repos, header)
        if isinstance(changes, dict):
            return changes
        files, complete = changes
        labels = [str(label.get("name")) for label in pr.get("labels") or []]
        return {"status": "ok", **header, "labels": labels, **dependency_changes(files, complete, str(pr.get("description", "")))}

    def pull_request_checks(self, repository: str, pr_id: int) -> dict:
        if self.settings.provider == "github":
            return _outcome("unsupported", detail="Unavailable for GitHub. Use the Pull requests page for reviewed fixes.")
        """The build validation and other policies of a pull request, each build with the commit it tested and whether that is the commit the pull request has now."""
        loaded = self._review_pr(repository, pr_id)
        if isinstance(loaded, dict):
            return loaded
        target, repos, pr = loaded
        header = self._review_header(target, repos, pr)
        project_id = ((pr.get("repository") or {}).get("project") or {}).get("id")
        if not project_id:
            return _outcome("unavailable", detail="the pull request names no project id, so its policy evaluations cannot be read")
        try:
            evaluations = repos.policy_evaluations(project_id, pr_id)
        except AdoError as exc:
            raise Unavailable(str(exc), retriable=exc.retriable) from exc
        merge_commit = (pr.get("lastMergeCommit") or {}).get("commitId", "")
        rows, looked_up, flags = [], 0, []
        for evaluation in evaluations:
            row = policy_row(evaluation)
            if row["build_id"] is not None:
                row["build_url"] = repos.build_web_url(row["build_id"])
                if looked_up < MAX_BUILD_LOOKUPS:
                    looked_up += 1
                    try:
                        row["build"] = build_summary(repos.build(row["build_id"]), merge_commit, header["source_commit"], row["build_url"])
                    except AdoError as exc:
                        row["build"] = None
                        row["note"] = f"the run could not be read, so the commit it tested is unknown ({str(exc)[:100]})"
                    if (row["build"] or {}).get("current") is False:
                        flags.append(f"{row['name']} (run {row['build_id']}) tested {row['build']['tested_commit'][:8]}, not the commit the pull request has now; its result may be old")
            rows.append(row)
        if not rows:
            flags.append("no policy evaluation: the target branch has no policy for this pull request, or none has started yet")
        builds = [r["state"] for r in rows if r["build_id"] is not None]
        return {
            "status": "ok",
            **header,
            "merge_commit": merge_commit,
            "overall": overall([r["state"] for r in rows]),
            "builds_overall": overall(builds),
            "checks": rows,
            "flags": flags,
        }

    def pull_request_build_errors(self, repository: str, pr_id: int) -> dict:
        if self.settings.provider == "github":
            return _outcome("unsupported", detail="Unavailable for GitHub. Use the Pull requests page for reviewed fixes.")
        """Why the builds of a pull request failed: the error lines (with their codes) of the failed steps, what the common codes mean and, for
        package-restore errors, which packages need a newer framework than the project targets."""
        loaded = self._review_pr(repository, pr_id)
        if isinstance(loaded, dict):
            return loaded
        _, repos, _ = loaded
        checks = self.pull_request_checks(repository, pr_id)
        if checks.get("status") != "ok":
            return checks
        failed = [c for c in checks["checks"] if c.get("build_id") is not None and c.get("state") in ("rejected", "broken")]
        if not failed:
            return {"status": "ok", "repository": repository, "pr_id": pr_id, "builds": [], "detail": "no build of this pull request is failing", "overall": checks["overall"]}
        builds: list[dict] = []
        for check in failed[:3]:
            entry: dict = {"policy": check["name"], "build_id": check["build_id"], "url": check.get("build_url", ""), "failed_steps": [], "errors": []}
            try:
                records = repos.build_timeline(check["build_id"]).get("records") or []
                steps = [r for r in records if r.get("result") == "failed" and r.get("type") == "Task"]
                entry["failed_steps"] = [str(r.get("name", ""))[:100] for r in steps][:10]
                text = ""
                for record in steps[:4]:
                    log_id = (record.get("log") or {}).get("id")
                    if log_id:
                        text += repos.build_log(check["build_id"], log_id)[:MAX_LOG_BYTES].decode("utf-8", "replace") + "\n"
                entry["errors"] = extract_errors(text)
            except AdoError as exc:
                entry["note"] = f"the log could not be read ({str(exc)[:100]}): the PAT needs the Build (read) scope"
            entry["hints"] = hints_for(entry["errors"])
            entry["incompatible_packages"] = incompatible_packages(entry["errors"])
            builds.append(entry)
        return {"status": "ok", "repository": repository, "pr_id": pr_id, "overall": checks["overall"], "builds": builds}

    def renovate_status(self) -> dict:
        s = self.settings
        view = self.scope_view()
        repositories = self.renovate_repositories()
        return {
            "enabled": bool(repositories) or view.status == "unavailable",
            "repositories": repositories,
            "scope": view.as_dict(),
            "schedule": s.renovate_schedule,
            "dry_run": s.renovate_dry_run,
            "branch_prefix": s.renovate_branch_prefix,
            "review": {"enabled": s.pr_review_enabled, "dry_run": s.pr_review_dry_run, "kinds": list(s.pr_review_kinds)},
            "merge": {"enabled": s.pr_merge_enabled, "dry_run": s.pr_merge_dry_run, "kinds": list(s.pr_merge_kinds), "resolve_conflicts": s.pr_merge_resolve_conflicts},
            "note": "In dry run Renovate only logs the updates it would propose; no branch or pull request is created."
            if s.renovate_dry_run
            else "Renovate opens one pull request per update (labels dependencies and major, minor, patch, digest or pin); a person reviews and merges.",
        }

    # ------------------------------------------------------------------ the Renovate job in the cluster
    def renovate_runs(self, with_log: bool = False) -> dict:
        if self.runs is None:
            return _outcome("unavailable", detail="Renovate is not deployed with this release, so there is no job to read.")
        return self.runs.runs(with_log)

    def request_renovate_run(self, reason: str, requested_by: str) -> dict:
        if self.settings.provider == "github":
            return _outcome("unsupported", detail="Unavailable for GitHub. Use the Pull requests page for reviewed fixes.")
        if self.runs is None:
            return _outcome("unavailable", detail="Renovate is not deployed with this release, so there is no job to start.")
        return self.runs.start(reason, requested_by)

    def renovate_job_status(self, job: str) -> dict:
        if self.runs is None:
            return _outcome("unavailable", detail="Renovate is not deployed with this release, so there is no job to read.")
        return self.runs.job_status(job)

    def renovate_scan(self, repository: str, reason: str, requested_by: str) -> dict:
        if self.runs is None:
            return _outcome("unavailable", detail="Renovate is not deployed with this release, so there is nothing to scan with.")
        return self.runs.scan(repository, reason, requested_by)

    def renovate_trigger(self, repository: str, reason: str, requested_by: str) -> dict:
        if self.runs is None:
            return _outcome("unavailable", detail="Renovate is not deployed with this release, so there is no job to start.")
        return self.runs.trigger(repository, reason, requested_by)

    def renovate_results(self, repository: str, job: str = "") -> dict:
        """The updates a finished scan found, each with the Renovate pull request that carries it, plus the Renovate pull requests no update explains."""
        if self.runs is None:
            return _outcome("unavailable", detail="Renovate is not deployed with this release, so there are no results.")
        logged = self.runs.result_log(repository, job)
        if logged.get("status") != "ok":
            return logged
        parsed = renovate_results.parse(logged["text"])
        listed = self.list_pull_requests(repository, "active", "renovate")
        rows = listed.get("pull_requests", []) if isinstance(listed, dict) else []
        updates, unmatched = renovate_results.match_pull_requests(parsed["updates"], rows)
        out = {"status": "ok", "repository": repository, "run": logged["run"], **parsed, "updates": updates}
        out["open_pull_requests"] = len(rows)
        out["pull_requests_without_update"] = [{k: pr[k] for k in ("id", "title", "status", "url")} for pr in unmatched[:20]]
        if isinstance(listed, dict) and listed.get("status") not in (None, "ok"):
            out["pull_requests_note"] = listed.get("detail", "the pull requests could not be listed")
        return out

    # ------------------------------------------------------------------ incidents
    def find_incidents(self, namespace: str, workload: str = "") -> dict:
        if self.engine is None:
            return _outcome("unavailable", detail="the incident engine is not configured for the analyser")
        try:
            rows = self.engine.live_incidents()
        except Exception as exc:
            return _outcome("unavailable", detail=f"the incident engine is unreachable: {type(exc).__name__}")
        found = [
            {k: i.get(k) for k in ("id", "state", "failure_family", "namespace", "workload", "summary", "ado_id")}
            | {"has_analysis": bool((i.get("findings") or {}).get("root_causes")), "code_change": (i.get("code_change") or {}).get("status")}
            for i in rows
            if i.get("namespace") == namespace and (not workload or i.get("workload") == workload)
        ]
        return {"count": len(found), "incidents": found[:10]}

    def incident_of_pull_request(self, repository: str, pr_id: int) -> str | None:
        """The incident id the analyser wrote into the description of an incident fix it opened, if the description has one."""
        loaded = self._review_pr(repository, pr_id)
        if isinstance(loaded, dict):
            return None
        found = _INCIDENT_FOOTER.search(str(loaded[2].get("description", "")))
        return found.group(1) if found else None

    def incident_record(self, incident_id: str) -> dict:
        """What a review needs of an incident: where it is, its state, the root causes the analysis reported and the runbook used; or why it cannot be read."""
        if self.engine is None:
            return _outcome("unavailable", detail="the incident engine is not configured for the analyser")
        try:
            record = self.engine.incident(incident_id)
        except urllib.error.HTTPError as exc:
            return _outcome("not_found" if exc.code == 404 else "unavailable", detail=f"the incident engine answered {exc.code}")
        except Exception as exc:
            return _outcome("unavailable", detail=f"the incident engine is unreachable: {type(exc).__name__}")
        findings, change = record.get("findings") or {}, record.get("code_change") or {}
        causes = [
            " ".join(str((item.get("finding") or item.get("summary") or "") if isinstance(item, dict) else item).split())[:300]
            for item in list(findings.get("root_causes") or [])[:3]
        ]
        return {
            "status": "ok",
            "incident": {
                "id": record.get("id") or incident_id,
                "summary": " ".join(str(record.get("summary") or "").split())[:300],
                "namespace": record.get("namespace") or "",
                "workload": record.get("workload") or "",
                "failure_family": record.get("failure_family") or "",
                "state": str(record.get("state") or ""),
                "confidence": str(findings.get("confidence") or ""),
                "root_causes": [c for c in causes if c],
                "runbook": change.get("recipe") or "",
                "runbook_version": change.get("runbook_version"),
            },
        }

    def request_incident_fix(self, incident_id: str, instruction: str, requested_by: str) -> dict:
        if self.settings.provider == "github":
            return _outcome("unsupported", detail="Unavailable for GitHub. Use the Pull requests page for reviewed fixes.")
        if self.engine is None:
            return _outcome("unavailable", detail="the incident engine is not configured for the analyser")
        try:
            return self.engine.request_fix(incident_id, requested_by or "code-analyser-agent", instruction)
        except urllib.error.HTTPError as exc:
            try:
                detail = json.loads(exc.read() or b"{}").get("detail")
            except ValueError:
                detail = None
            return _outcome("not_requested", detail=f"the incident engine answered {exc.code}: {detail or exc.reason}"[:300])
        except Exception as exc:
            return _outcome("unavailable", detail=f"the incident engine is unreachable: {type(exc).__name__}")

    # ------------------------------------------------------------------ the update
    def _matching(self, pins: list[Pin], request: UpdateRequest) -> list[Pin]:
        name = request.name.strip().lower()
        if request.kind == "terraform":
            return [p for p in pins if p.kind == "terraform"]
        if request.kind == "provider":
            return [p for p in pins if p.kind == "provider" and name in (p.name.lower(), p.source.lower(), p.source.lower().rsplit("/", 1)[-1])]
        return [p for p in pins if p.kind == "module" and (p.name.lower() == name or name in p.source.lower().split("/"))]

    def _scoped(self, target: Target, ecosystem: str) -> Target | dict:
        """Narrow a target to the dependency update runbook: its repository scope, the ecosystem, its paths. Without a runbook the target stays as it is."""
        view = self.scope_view()
        if view.status == "unavailable":
            return _outcome("unavailable", detail=view.detail)
        if view.status == "none":
            return target
        scope = view.of(target.repository)
        if scope is None:
            return _outcome("rejected", repository=target.repository, detail=f"{target.repository} has no scope in the dependency update runbook, so no version is updated there (scoped: {', '.join(view.repositories())}).")
        if ecosystem not in scope.ecosystems:
            return _outcome("rejected", repository=target.repository, detail=f"the dependency update scope {scope.name} of {target.repository} does not cover {ecosystem} (it covers {', '.join(scope.ecosystems)}).")
        return Target(target.repository, scope.branch or target.branch, scope.include or target.config_paths, target.apps, scope.exclude)

    def request_update(self, request: UpdateRequest) -> dict:
        if self.settings.provider == "github":
            return _outcome("unsupported", detail="Unavailable for GitHub. Use the Pull requests page for reviewed fixes.")
        target = self._target(request.repository)
        if isinstance(target, dict):
            return target
        target = self._scoped(target, "terraform")
        if isinstance(target, dict):
            return target
        wanted = parse_target(request.to_version)
        assert wanted is not None  # the schema validated it
        max_bump = "major" if request.allow_major else self.settings.update_max_bump
        subject = "terraform" if request.kind == "terraform" else f"{request.kind} {request.name}"
        branch = f"{self.settings.branch_prefix}update/{_slug(target.repository, 40)}-{_slug(subject, 50)}-{_slug(request.to_version, 20)}"
        repos = self.change._repos(target.repository)
        try:
            existing = repos.find_pr(branch)
            if existing:
                return _outcome(_PR_STATUS.get(existing["status"], existing["status"]), repository=target.repository, branch=branch, pr_id=existing["id"], pr_url=existing["url"])
            if repos.count_active(self.settings.branch_prefix) >= self.settings.max_open_prs:
                raise Capacity(f"{self.settings.max_open_prs} agent pull requests are already open")
            if repos.branch_exists(branch):
                return _outcome("rejected", detail=f"the branch {branch} exists without a pull request; delete it or open the pull request from it.", branch=branch)
            with self.change.deps.workspace(repos) as ws:
                ws.clone(target.branch)
                ws.create_branch(branch)
                pins = self._matching(self._scan(ws, target), request)
                if not pins:
                    return _outcome("no_change", repository=target.repository, detail=f"no {subject} version is pinned in {target.repository} {', '.join(target.config_paths) or '(any .tf file)'}")
                edits, skipped = self._edits(ws, pins, request, wanted)
                if not edits:
                    return _outcome("no_change", repository=target.repository, detail="; ".join(skipped)[:300] or "nothing to change")
                problems = self._write(ws, edits, max_bump)
                changes = ws.changes()
                problems += validate(changes, allow=UPDATE_ALLOW, deny=target.exclude_paths, max_files=MAX_FILES, max_changed_lines=MAX_CHANGED_LINES, rule=EditRule(False), within=target.config_paths)
                checks = ws.run_checks(changes, terraform_bin=self.settings.terraform_bin)
                problems += [f"{c.name}: {c.detail}" for c in checks if c.status == "failed"]
                diff = unified_diff(changes)
                plan = {"summary": self._summary(subject, edits, request.to_version), "changes": [e for e in edits], "skipped": skipped}
                if problems:
                    return _outcome("rejected", repository=target.repository, detail="; ".join(problems)[:300], plan=plan, diff=diff)
                if self.settings.dry_run or request.dry_run:
                    return _outcome("dry_run", repository=target.repository, branch=branch, plan=plan, diff=diff, checks=[c.as_dict() for c in checks])
                ws.commit(f"{plan['summary']}\n\nRequested by: {request.requested_by or 'the Code Analyser Agent'}")
                ws.push(branch)
                publisher = RestPullRequests(repos, target=target.branch, reviewer_ids=self.settings.reviewer_ids, labels=UPDATE_LABELS)
                title = f"[SRE Agent] {plan['summary']}"[:100]
                publisher.create(branch=branch, title=title, description=self._body(request, target, subject, edits, skipped, checks, diff), work_item_id=request.ado_id)
        except (AdoError, GitError, PublishError) as exc:
            raise Unavailable(str(exc), retriable=getattr(exc, "retriable", True)) from exc
        found = repos.find_pr(branch)
        if found is None:
            raise Unavailable(f"the branch {branch} was pushed but no pull request exists for it")
        LOG.info(json.dumps({"type": "update_pull_request_opened", "branch": branch, "pr_id": found["id"], "repository": target.repository, "subject": subject, "to": request.to_version}))
        return _outcome("pr_open", repository=target.repository, branch=branch, pr_id=found["id"], pr_url=found["url"], plan=plan, diff=diff)

    def dependency_vulnerabilities(self, repository: str) -> dict:
        """The known vulnerabilities (OSV) of the NuGet packages the projects of a defined repository reference, inside its dependency update scope.

        Only package names and versions leave the pod. Packages whose version is a property or a range are not checked and are counted as `unchecked`.
        """
        target = self._target(repository)
        if isinstance(target, dict):
            return target
        target = self._scoped(target, "dotnet")
        if isinstance(target, dict):
            return target
        repos = self.change._repos(target.repository)
        try:
            with self.change.deps.workspace(repos) as ws:
                ws.clone(target.branch)
                paths = [p for p in ws.tracked_files() if matches(p, dotnet_upgrade.ALLOW) and not matches(p, ALWAYS_DENY) and not matches(p, target.exclude_paths) and (not target.config_paths or matches(p, target.config_paths))][:MAX_PROJECT_FILES]
                pairs: list[tuple[str, str]] = []
                unchecked = 0
                for path in paths:
                    try:
                        text = read_text(ws.dir / path)
                    except (UnicodeDecodeError, OSError):
                        continue
                    for ref in dotnet_upgrade.references(text):
                        if re.match(r"^\d+(\.\d+){1,3}(-[A-Za-z0-9.]+)?$", ref.version.strip()):
                            pairs.append((ref.name, ref.version.strip()))
                        else:
                            unchecked += 1
        except (AdoError, GitError) as exc:
            raise Unavailable(str(exc), retriable=getattr(exc, "retriable", True)) from exc
        if not pairs:
            return _outcome("no_change", repository=target.repository, detail="no NuGet package reference with a plain version was found in the scope", unchecked=unchecked)
        try:
            result = osv_scan.scan(pairs, self.osv)
        except (OSError, ValueError) as exc:
            return _outcome("unavailable", repository=target.repository, detail=f"OSV could not be read ({type(exc).__name__}), so the packages were not checked")
        return {"status": "ok", "repository": target.repository, "source": "osv.dev", "projects": len(paths), "unchecked": unchecked, **result}

    def codeql_scan(self, repository: str, language: str = "csharp") -> dict:
        """Run CodeQL on a defined repository in the OpenShell sandbox and summarise its findings (counts, rules, the first findings), inside the dependency scope.

        It changes nothing. Without a build (`--build-mode=none`) the packages are not restored, so some data flows are not seen: a clean result is not a proof.
        """
        if language not in codeql_scan.LANGUAGES:
            return _outcome("rejected", detail=f"language must be one of {', '.join(codeql_scan.LANGUAGES)}")
        if self.codeql_workspace is None:
            return _outcome("disabled", detail="CodeQL runs in an OpenShell sandbox with the CodeQL bundle: set code_analyser.openshell.codeql_image (and enable the sandbox).")
        target = self._target(repository)
        if isinstance(target, dict):
            return target
        target = self._scoped(target, "dotnet" if language == "csharp" else {"javascript": "npm", "python": "python"}.get(language, language))
        if isinstance(target, dict):
            return target
        repos = self.change._repos(target.repository)
        try:
            with self.codeql_workspace(repos) as ws:
                ws.clone(target.branch)
                text = ws.run_codeql(language, timeout=self.settings.codeql_timeout_seconds)
        except SandboxUnavailable as exc:
            return _outcome("unavailable", repository=target.repository, detail=str(exc)[:300])
        except GitError as exc:
            return _outcome("failed", repository=target.repository, detail=str(exc)[:400])
        except AdoError as exc:
            raise Unavailable(str(exc), retriable=exc.retriable) from exc
        scope = tuple(p for p in target.config_paths if p)
        return {"status": "ok", "repository": target.repository, "language": language, "build_mode": "none", **codeql_scan.parse(text, within=scope, matches=matches)}

    def request_major_upgrade(self, request: UpgradeRequest) -> dict:
        if self.settings.provider == "github":
            return _outcome("unsupported", detail="Unavailable for GitHub. Use the Pull requests page for reviewed fixes.")
        """Open a draft pull request that moves a repository to a new .NET major: the target framework of its projects and the packages versioned with it.

        The edits are deterministic (see dotnet_upgrade). It needs a dependency update scope that covers dotnet and has `upgrade` enabled; the scope's paths
        and its file and line budget bound the change. The pipeline of the repository builds the draft; what it breaks is for a person (or `get_pr_build_errors`).
        """
        to_major = dotnet_upgrade.framework_major(request.target_framework)
        assert to_major is not None  # the schema validated it
        target = self._target(request.repository)
        if isinstance(target, dict):
            return target
        view = self.scope_view()
        if view.status == "unavailable":
            return _outcome("unavailable", detail=view.detail)
        scope = view.of(target.repository) if view.status == "ok" else None
        if scope is None or request.ecosystem not in scope.ecosystems:
            return _outcome("rejected", repository=target.repository, detail=f"{target.repository} has no dependency update scope that covers {request.ecosystem}, so no major upgrade is made there.")
        if not scope.upgrade.enabled:
            return _outcome("rejected", repository=target.repository, detail=f"major upgrades are not enabled for the dependency update scope {scope.name}: set upgrade.enabled on it (Runbooks page, Dependencies).")
        include, exclude, base = scope.include or target.config_paths, scope.exclude, scope.branch or target.branch
        branch = f"{self.settings.branch_prefix}upgrade/{_slug(target.repository, 40)}-{request.ecosystem}-{_slug(request.target_framework, 20)}"
        repos = self.change._repos(target.repository)
        try:
            existing = repos.find_pr(branch)
            if existing:
                return _outcome(_PR_STATUS.get(existing["status"], existing["status"]), repository=target.repository, branch=branch, pr_id=existing["id"], pr_url=existing["url"])
            if repos.count_active(self.settings.branch_prefix) >= self.settings.max_open_prs:
                raise Capacity(f"{self.settings.max_open_prs} agent pull requests are already open")
            if repos.branch_exists(branch):
                return _outcome("rejected", detail=f"the branch {branch} exists without a pull request; delete it or open the pull request from it.", branch=branch)
            with self.change.deps.workspace(repos) as ws:
                ws.clone(base)
                ws.create_branch(branch)
                tracked = ws.tracked_files()
                paths = [p for p in tracked if matches(p, dotnet_upgrade.ALLOW) and not matches(p, ALWAYS_DENY) and not matches(p, exclude) and (not include or matches(p, include))][:MAX_PROJECT_FILES]
                files: dict[str, str] = {}
                for path in paths:
                    try:
                        files[path] = read_text(ws.dir / path)
                    except (UnicodeDecodeError, OSError):
                        continue
                if not files:
                    return _outcome("no_change", repository=target.repository, detail=f"no project file in {target.repository} {', '.join(include) or '(any path)'} can be upgraded")
                from_major = dotnet_upgrade.framework_major(request.from_framework) if request.from_framework else dotnet_upgrade.detect_framework(files, to_major)
                if from_major is None or from_major >= to_major:
                    return _outcome("no_change", repository=target.repository, detail=f"no project targets a net<N>.0 framework older than {request.target_framework}")
                plan = dotnet_upgrade.plan_upgrade(files, from_major=from_major, to_major=to_major, versions=self.nuget(), extra=tuple(request.packages))
                if not plan.files:
                    return _outcome("no_change", repository=target.repository, detail=f"nothing to change: no project targets net{from_major}.0 or every package is already moved", plan=plan.as_dict())
                for path, text in plan.files.items():
                    write_text(ws.dir / path, text)
                changes = ws.changes()
                problems = validate(changes, allow=dotnet_upgrade.ALLOW, deny=exclude, max_files=scope.upgrade.max_files, max_changed_lines=scope.upgrade.max_changed_lines, rule=EditRule(False), within=include)
                checks = ws.run_checks(changes, terraform_bin=self.settings.terraform_bin)
                problems += [f"{c.name}: {c.detail}" for c in checks if c.status == "failed"]
                diff = unified_diff(changes)
                follow_ups = dotnet_upgrade.manual_follow_ups(tracked, lambda p: read_text(ws.dir / p) if (ws.dir / p).stat().st_size < 200_000 else None, to_major)
                summary = f"Move {target.repository} to {request.target_framework} ({len(plan.retargeted)} projects, {len(plan.bumped)} package references)"
                result = {"plan": plan.as_dict(), "follow_ups": follow_ups}
                if problems:
                    return _outcome("rejected", repository=target.repository, detail="; ".join(problems)[:300], diff=diff, **result)
                if self.settings.dry_run or request.dry_run:
                    return _outcome("dry_run", repository=target.repository, branch=branch, diff=diff, checks=[c.as_dict() for c in checks], summary=summary, **result)
                ws.commit(f"{summary}\n\nRequested by: {request.requested_by or 'the Code Analyser Agent'}")
                ws.push(branch)
                publisher = RestPullRequests(repos, target=base, reviewer_ids=self.settings.reviewer_ids, labels=UPGRADE_LABELS)
                publisher.create(branch=branch, title=f"[SRE Agent] {summary}"[:100], description=self._upgrade_body(request, target, plan, follow_ups, checks, scope.name), work_item_id=request.ado_id, draft=True)
        except (AdoError, GitError, PublishError) as exc:
            raise Unavailable(str(exc), retriable=getattr(exc, "retriable", True)) from exc
        found = repos.find_pr(branch)
        if found is None:
            raise Unavailable(f"the branch {branch} was pushed but no pull request exists for it")
        LOG.info(json.dumps({"type": "major_upgrade_pull_request_opened", "branch": branch, "pr_id": found["id"], "repository": target.repository, "to": request.target_framework}))
        return _outcome("pr_open", repository=target.repository, branch=branch, pr_id=found["id"], pr_url=found["url"], draft=True, summary=summary, **result)

    @staticmethod
    def _upgrade_body(request: UpgradeRequest, target: Target, plan: "dotnet_upgrade.UpgradePlan", follow_ups: list[str], checks: list, scope: str) -> str:
        lines = [
            f"**Draft major upgrade** of `{target.repository}` from `net{plan.from_major}.0` to `net{plan.to_major}.0`, opened by the SRE agent code analyser for the dependency update scope `{scope}`.",
            *([f"**Why** {request.reason}"] if request.reason else []),
            f"**Projects retargeted** {len(plan.retargeted)}: " + ", ".join(f"`{r['file']}`" for r in plan.retargeted[:12]) + (" ..." if len(plan.retargeted) > 12 else ""),
            "",
            "| Package | From | To | File |",
            "|---|---|---|---|",
            *[f"| {b['package']} | {b['from']} | {b['to']} | `{b['file']}` |" for b in plan.bumped[:25]],
            *([f"... and {len(plan.bumped) - 25} more package references."] if len(plan.bumped) > 25 else []),
            *(["", "**Left as they were**"] + [f"- {s}" for s in plan.skipped[:10]] if plan.skipped else []),
            "",
            "**A person still has to**",
            *[f"- {n}" for n in follow_ups[:8]],
            "",
            "**Checks** " + (", ".join(f"{c.name} {c.status}" for c in checks) or "none ran") + ". The repository's pipeline builds this draft: if it fails, the errors tell what the new versions break.",
            "The pull request is a draft: nothing merges until a person reviews it, approves it and marks it ready. Revert it to roll back.",
        ]
        return "\n".join(lines)

    def _edits(self, ws, pins: list[Pin], request: UpdateRequest, wanted: tuple[int, int, int]) -> tuple[list[dict], list[str]]:
        edits: list[dict] = []
        skipped: list[str] = []
        for pin in pins:
            where = f"{pin.path}:{pin.line}"
            old = parse_constraint(pin.constraint)
            if old is None or old.op in _SKIPPED_OPERATORS:
                skipped.append(f"{where} {pin.constraint!r} is not a constraint that is bumped")
                continue
            if old.rest:
                skipped.append(f"{where} {pin.constraint!r} is a pre-release pin")
                continue
            new = new_constraint(old, wanted, request.to_version)
            if new == pin.constraint:
                skipped.append(f"{where} is already {pin.constraint}")
                continue
            edits.append({"file": pin.path, "line": pin.line, "name": pin.name, "from": pin.constraint, "to": new})
        return edits, skipped

    def _write(self, ws, edits: list[dict], max_bump: str) -> list[str]:
        problems: list[str] = []
        by_file: dict[str, list[dict]] = {}
        for edit in edits:
            by_file.setdefault(edit["file"], []).append(edit)
        for path, items in by_file.items():
            text = read_text(ws.dir / path)
            lines = text.splitlines(keepends=True)
            for edit in items:
                index = edit["line"] - 1
                old_line = lines[index]
                quoted = f'"{edit["from"]}"'
                if old_line.count(quoted) != 1:
                    problems.append(f"{path}:{edit['line']}: the constraint is not on the line any more")
                    continue
                new_line = old_line.replace(quoted, f'"{edit["to"]}"', 1)
                reason = check_version_change(old_line, new_line, max_bump=max_bump)
                if reason:
                    problems.append(f"{path}:{edit['line']}: {reason}")
                    continue
                lines[index] = new_line
            write_text(ws.dir / path, "".join(lines))
        return problems

    @staticmethod
    def _summary(subject: str, edits: list[dict], to_version: str) -> str:
        shown = ", ".join(sorted({e["from"] for e in edits}))
        return f"Update terraform {subject.removeprefix('terraform ')} from {shown} to {to_version}" if subject != "terraform" else f"Update Terraform required_version from {shown} to {to_version}"

    def _body(self, request: UpdateRequest, target: Target, subject: str, edits: list[dict], skipped: list[str], checks: list, diff: str) -> str:
        rows = "\n".join(f"| `{e['file']}` | {e['line']} | `{e['from']}` | `{e['to']}` |" for e in edits)
        notes = ["Review the Terraform plan of the pipeline: a new module version can change resources."]
        if request.kind in ("provider", "terraform"):
            notes.append("The lock file (`.terraform.lock.hcl`) is never edited by the agent: run `terraform init -upgrade` and commit it on this branch.")
        lines = [
            f"## What changes\n\nTerraform {subject}: `{request.to_version}` in `{target.repository}` @ `{target.branch}`.\n\n| File | Line | From | To |\n| --- | --- | --- | --- |\n{rows}",
            f"## Why\n\n{request.reason.strip() or 'Requested through the Code Analyser Agent.'}",
            "## Risk and rollback\n\n" + "\n".join(f"- {n}" for n in notes) + "\n- Revert this pull request to roll back.",
        ]
        if skipped:
            lines.append("## Not changed\n\n" + "\n".join(f"- {s}" for s in skipped[:10]))
        lines.append(
            f"---\n**Requested by** {request.requested_by or 'unknown'} · **Checks** "
            + (", ".join(f"{c.name} {c.status}" for c in checks) or "none ran")
            + " · Opened by the SRE agent; nothing was applied anywhere. A person reviews and merges."
        )
        return "\n\n".join(lines)
