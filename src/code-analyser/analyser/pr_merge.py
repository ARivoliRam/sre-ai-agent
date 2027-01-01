"""Completing the pull requests a person approved, and keeping them mergeable.

A pull request is completed only when all of this holds, each time the loop looks at it (every `poll_seconds`, default 10 minutes):
a person other than its author approved it and nobody rejected it, Azure DevOps says it merges cleanly, its policies and builds have settled and none fail,
no one has set auto-complete themselves, and, for a commit the analyser wrote itself while resolving conflicts, a person resolved the thread that asks them
to confirm that commit. The request names the commit it evaluated, so a push in between makes Azure DevOps refuse it, and it never bypasses branch policy.

When the target branch moved and an approved pull request conflicts, the analyser merges the target into the pull request branch (an ordinary push, no
force and no rewritten history), lets a model choose how to resolve each conflict hunk (see conflicts.py: the result is built from lines that exist on
one of the two sides), runs the format checks and pushes. That commit is the analyser's own work, so it opens an active thread and completes nothing
until a person resolves it.

State lives in Azure DevOps (the votes, the merge status and the marker threads); memory only avoids repeating work for the same commit.
"""
from __future__ import annotations

import logging
import re
import threading
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Any, Callable

from .ado_repos import AdoError
from .conflicts import MAX_FILES, MAX_HUNKS, ConflictError, apply, facts as conflict_facts, hunks_of, parse, parse_decisions
from .config import Settings
from .guard import ALWAYS_DENY, FileChange, matches, unsafe_path
from .pr_review import covered_repositories
from .service import Capacity, Unavailable
from .textio import read_text, write_text
from .updates import UpdateService
from .workspace import GitError

LOG = logging.getLogger("code_analyser")

RESOLUTION = re.compile(r"<!--\s*sre-agent-conflict commit=([0-9A-Za-z]{4,64})\s*-->")
NOT_RESOLVED = re.compile(r"<!--\s*sre-agent-conflict-failed base=([0-9A-Za-z]{4,64}) commit=([0-9A-Za-z]{4,64})\s*-->")
APPROVED = 5  # Azure DevOps votes: 10 approved, 5 approved with suggestions, 0 none, -5 waiting for the author, -10 rejected
SAFE_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$")  # never starts with a dash: a branch name must not be read as a git option
SETTLED_THREAD = ("fixed", "closed", "wontFix", "byDesign")
MAX_RESOLUTIONS = 2
RETRY_AFTER_SECONDS = 3600
MAX_DONE = 2000


def _text(value: Any, limit: int = 120) -> str:
    return " ".join(str(value).split()).replace("|", "\\|").replace("`", "'")[:limit]


def approval_state(pr: dict) -> tuple[str, list[str]]:
    """("approved" | "not_approved" | "rejected", names of the approvers): the author's own vote and group entries do not count."""
    author = (pr.get("createdBy") or {}).get("id")
    approvers: list[str] = []
    for reviewer in pr.get("reviewers") or []:
        vote = reviewer.get("vote", 0)
        if reviewer.get("isContainer") or (author and reviewer.get("id") == author):
            continue
        if vote < 0:
            return "rejected", []
        if vote >= APPROVED:
            approvers.append(str(reviewer.get("displayName") or reviewer.get("uniqueName") or "a reviewer"))
    return ("approved" if approvers else "not_approved"), approvers


def confirmation(threads: list[dict], commit: str) -> str:
    """"none" when the analyser wrote no commit at `commit`, otherwise "waiting" or "confirmed" by the status of the thread that asks a person to read it."""
    for thread in threads:
        for comment in thread.get("comments") or []:
            found = RESOLUTION.search(str(comment.get("content", ""))) if not comment.get("isDeleted") else None
            if found and found.group(1) == commit:
                return "confirmed" if str(thread.get("status", "")) in SETTLED_THREAD else "waiting"
    return "none"


def _marked(threads: list[dict], pattern: re.Pattern) -> list[re.Match]:
    return [m for t in threads for c in t.get("comments") or [] if not c.get("isDeleted") for m in [pattern.search(str(c.get("content", "")))] if m]


class PrMerger:
    def __init__(self, updates: UpdateService, settings: Settings, resolver: Callable[[dict], str] | None = None, *, clock: Callable[[], datetime] | None = None) -> None:
        self.updates, self.settings, self.resolver = updates, settings, resolver
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._done: dict[tuple, None] = {}
        self._refused: dict[tuple, datetime] = {}
        self._conflicts: dict[tuple, str] = {}
        self._actions: deque[datetime] = deque()
        self.recent: deque[dict] = deque(maxlen=30)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------------ the loop
    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="pr-merge", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception:
                LOG.exception("pr_merge_cycle_failed")
            self._stop.wait(self.settings.pr_merge_poll_seconds)

    def status(self) -> dict:
        s = self.settings
        return {
            "enabled": True,
            "dry_run": s.pr_merge_dry_run,
            "poll_seconds": s.pr_merge_poll_seconds,
            "max_per_hour": s.pr_merge_max_per_hour,
            "kinds": list(s.pr_merge_kinds),
            "merge_strategy": s.pr_merge_strategy,
            "delete_source_branch": s.pr_merge_delete_source_branch,
            "resolve_conflicts": s.pr_merge_resolve_conflicts and self.resolver is not None,
            "repositories": covered_repositories(self.updates, s, s.pr_merge_kinds),
            "recent": list(self.recent),
        }

    def _room(self, now: datetime) -> bool:
        while self._actions and (now - self._actions[0]).total_seconds() >= 3600:
            self._actions.popleft()
        return len(self._actions) < self.settings.pr_merge_max_per_hour

    def _remember(self, store: dict, key: tuple, value: Any = None) -> None:
        store[key] = value
        while len(store) > MAX_DONE:
            store.pop(next(iter(store)))

    def _record(self, repository: str, row: dict, commit: str, result: str, now: datetime, **extra: Any) -> None:
        self.recent.appendleft({"repository": repository, "pr_id": row["id"], "kind": row["kind"], "commit": commit, "result": result, "at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), **extra})
        LOG.info("pr_merge_%s repository=%s pr=%s commit=%s", result, repository, row["id"], commit[:8])

    # ------------------------------------------------------------------ one pass
    def run_once(self) -> dict:
        """Look at every active, approved pull request of the covered kinds; returns how many ended in each outcome."""
        with self._lock:
            now, counts = self._clock(), Counter()
            try:
                branches = {app["repository"].lower(): app["branch"] for app in self.updates.list_apps()}
            except Unavailable as exc:
                LOG.warning("pr_merge_map_unavailable error=%s", str(exc)[:200])
                return {"retry": 1}
            for repository in covered_repositories(self.updates, self.settings, self.settings.pr_merge_kinds):
                try:
                    listing = self.updates.list_pull_requests(repository, "active", "", 100)
                except (Unavailable, Capacity) as exc:
                    LOG.warning("pr_merge_list_failed repository=%s error=%s", repository, str(exc)[:200])
                    counts["retry"] += 1
                    continue
                if "pull_requests" not in listing:
                    counts["skipped"] += 1
                    continue
                for row in sorted(listing["pull_requests"], key=lambda r: r["id"]):
                    if row["kind"] not in self.settings.pr_merge_kinds:
                        continue
                    if row.get("draft") or not row.get("source_commit") or row.get("target") != branches.get(repository.lower()):
                        counts["skipped"] += 1
                    elif row.get("approved", 0) < 1:
                        counts["not_approved"] += 1
                    else:
                        counts[self._consider(repository, row, now)] += 1
            return dict(counts)

    def _consider(self, repository: str, row: dict, now: datetime) -> str:
        pr_id, commit = row["id"], row["source_commit"]
        key = (repository.lower(), pr_id, commit)
        if key in self._done:
            return "already_requested"
        refused = self._refused.get(key)
        if refused and (now - refused).total_seconds() < RETRY_AFTER_SECONDS:
            return "refused_recently"
        repos = self.updates.repos_of(repository)
        if isinstance(repos, dict):
            return "skipped"
        try:
            pr = repos.get_pr_full(pr_id)
            if pr.get("status") != "active" or (pr.get("lastMergeSourceCommit") or {}).get("commitId") != commit:
                return "stale"
            vote, approvers = approval_state(pr)
            if vote != "approved":
                return vote
            if pr.get("autoCompleteSetBy"):
                return "auto_complete_set"  # Azure DevOps completes it itself once its policies pass
            threads = repos.list_threads(pr_id)
            if pr.get("mergeStatus") == "conflicts":
                return self._conflict(repository, row, pr, repos, threads, now)
            if pr.get("mergeStatus") != "succeeded":
                return "merge_status_pending"
            if confirmation(threads, commit) == "waiting":
                return "awaiting_confirmation"
            checks = self.updates.pull_request_checks(repository, pr_id)
            if checks.get("status") != "ok":
                return "retry"
            if checks.get("source_commit") != commit:
                return "stale"
            if checks["overall"] == "pending":
                return "waiting_for_checks"
            if checks["overall"] == "failing":
                return "checks_failing"
            if any((c.get("build") or {}).get("current") is False for c in checks.get("checks") or []):
                return "checks_outdated"
            if not self._room(now):
                return "capped"
            return self._complete(repository, row, repos, commit, approvers, checks, now, key)
        except (Unavailable, Capacity, AdoError) as exc:
            LOG.warning("pr_merge_retry repository=%s pr=%s error=%s", repository, pr_id, str(exc)[:200])
            return "retry"

    # ------------------------------------------------------------------ completing
    def _complete(self, repository: str, row: dict, repos, commit: str, approvers: list[str], checks: dict, now: datetime, key: tuple) -> str:
        s = self.settings
        detail = {"approvers": approvers, "checks": checks["overall"], "strategy": s.pr_merge_strategy}
        if s.pr_merge_dry_run:
            self._remember(self._done, key)
            self._record(repository, row, commit, "dry_run", now, **detail)
            return "dry_run"
        try:
            response = repos.complete_pr(row["id"], commit, strategy=s.pr_merge_strategy, delete_source_branch=s.pr_merge_delete_source_branch)
        except AdoError as exc:
            self._remember(self._refused, key, now)
            self._record(repository, row, commit, "refused", now, error=str(exc)[:300], **detail)
            return "refused"
        self._actions.append(now)
        self._remember(self._done, key)
        result = "completed" if response.get("status") == "completed" else "completion_requested"  # Azure DevOps may finish the merge a moment later
        self._record(repository, row, commit, result, now, **detail)
        try:
            repos.add_thread(row["id"], self._completion_note(commit, approvers, checks), "closed")
        except AdoError as exc:
            LOG.warning("pr_merge_note_failed pr=%s error=%s", row["id"], str(exc)[:150])
        return result

    def _completion_note(self, commit: str, approvers: list[str], checks: dict) -> str:
        s = self.settings
        return "\n".join(
            [
                "### Completed by the SRE agent",
                "",
                f"A person approved this pull request ({', '.join(_text(a, 60) for a in approvers)}); the agent completed it at commit `{_text(commit)[:8]}`.",
                f"Policies and builds: {_text(checks['overall'])}. Merge strategy: {_text(s.pr_merge_strategy)}. Source branch deleted: {'yes' if s.pr_merge_delete_source_branch else 'no'}.",
                "",
                "_The agent completes a pull request only after a person approved it, never bypasses branch policy, and names the commit it evaluated, so a later push is refused by Azure DevOps._",
            ]
        )

    # ------------------------------------------------------------------ conflicts
    def _conflict(self, repository: str, row: dict, pr: dict, repos, threads: list[dict], now: datetime) -> str:
        if not self.settings.pr_merge_resolve_conflicts or self.resolver is None:
            return "conflict_left_to_person"
        commit = row["source_commit"]
        base = (pr.get("lastMergeTargetCommit") or {}).get("commitId", "")
        state = (repository.lower(), row["id"], base, commit)
        if state in self._conflicts:
            return self._conflicts[state]
        if any(m.group(1) == base and m.group(2) == commit for m in _marked(threads, NOT_RESOLVED)):  # an earlier run already told the reviewers
            self._remember(self._conflicts, state, "conflict_needs_person")
            return "conflict_needs_person"
        if len(_marked(threads, RESOLUTION)) >= MAX_RESOLUTIONS:
            self._remember(self._conflicts, state, "conflict_needs_person")
            return "conflict_needs_person"
        if not self._room(now):
            return "capped"
        try:
            result, detail = self._resolve(repository, row, pr, repos)
        except ConflictError as exc:
            self._remember(self._conflicts, state, "conflict_needs_person")
            self._record(repository, row, commit, "conflict_needs_person", now, reason=str(exc)[:300])
            self._tell_person(repos, row, base, commit, str(exc))
            return "conflict_needs_person"
        except (GitError, AdoError, Unavailable) as exc:
            LOG.warning("pr_merge_conflict_retry repository=%s pr=%s error=%s", repository, row["id"], str(exc)[:200])
            return "retry"
        if result == "conflicts_resolved":
            self._actions.append(now)
        self._remember(self._conflicts, state, result)
        self._record(repository, row, commit, result, now, **detail)
        return result

    def _tell_person(self, repos, row: dict, base: str, commit: str, reason: str) -> None:
        if self.settings.pr_merge_dry_run:
            return
        body = (
            "### The SRE agent could not resolve the merge conflicts\n\n"
            f"This pull request is approved but conflicts with `{_text(row['target'])}`. {_text(reason, 300)}\n\n"
            "A person needs to resolve the conflicts; the agent completes the pull request once it merges cleanly and it is approved.\n"
            f"<!-- sre-agent-conflict-failed base={base} commit={commit} -->"
        )
        try:
            repos.add_thread(row["id"], body, "closed")
        except AdoError as exc:
            LOG.warning("pr_merge_note_failed pr=%s error=%s", row["id"], str(exc)[:150])

    def _resolve(self, repository: str, row: dict, pr: dict, repos) -> tuple[str, dict]:
        """Merge the target into the pull request branch and resolve what conflicts. Raises ConflictError when a person has to do it."""
        s = self.settings
        source, target = row["branch"], row["target"]
        if not (SAFE_BRANCH.match(source) and SAFE_BRANCH.match(target)):
            raise ConflictError("the branch name has characters the agent does not pass to git")
        with self.updates.change.deps.workspace(repos) as ws:
            ws.clone_history(source)
            ws.fetch_branch(target)
            conflicts = ws.merge(f"origin/{target}")
            blocked = [f"{path} ({code})" for code, path in conflicts if code not in ("UU", "AA")]
            if blocked:
                raise ConflictError(f"a file was deleted or renamed on one side: {', '.join(blocked[:3])}")
            if len(conflicts) > MAX_FILES:
                raise ConflictError(f"{len(conflicts)} files conflict (the agent resolves at most {MAX_FILES})")
            parsed, number = [], 1
            for _, path in conflicts:
                if unsafe_path(path) or matches(path, ALWAYS_DENY):
                    raise ConflictError(f"{path} is a file the agent never edits (a lock file, a pipeline, a key or state)")
                try:
                    text = read_text(ws.dir / path)
                except (UnicodeDecodeError, OSError) as exc:
                    raise ConflictError(f"{path} cannot be read as text") from exc
                found = parse(path, text, number)
                number += len(hunks_of(found))
                parsed.append(found)
            hunks = [h for found in parsed for h in hunks_of(found)]
            if len(hunks) > MAX_HUNKS:
                raise ConflictError(f"{len(hunks)} conflicts to resolve (the agent resolves at most {MAX_HUNKS})")
            decisions: dict[int, dict] = {}
            if parsed:
                try:
                    raw = self.resolver(conflict_facts(parsed, {"title": row["title"], "kind": row["kind"], "branch": source, "target": target}))
                except Exception as exc:
                    raise Unavailable(f"the model could not be reached ({type(exc).__name__}: {str(exc)[:150]})") from exc
                decisions = parse_decisions(raw, hunks)
            resolved = {found.path: apply(found, decisions) for found in parsed}
            changes = [FileChange(path, ws.show("HEAD", path), text) for path, text in resolved.items()]
            for path, text in resolved.items():
                write_text(ws.dir / path, text)
            failed = [f"{c.name}: {c.detail}" for c in ws.run_checks(changes, terraform_bin=s.terraform_bin) if c.status == "failed"]
            if failed:
                raise ConflictError("; ".join(failed)[:300])
            rows = [(h.number, found.path, decisions[h.number]) for found in parsed for h in hunks_of(found)]
            detail = {"merged": target, "files": [f.path for f in parsed], "decisions": [{"hunk": n, "file": p, "choice": d["choice"], "reason": _text(d.get("reason", ""), 160)} for n, p, d in rows]}
            if s.pr_merge_dry_run:
                return "conflicts_resolved_dry_run", detail
            commit = ws.commit(f"Merge {target} into {source}\n\nConflicts resolved by the SRE agent in: {', '.join(f.path for f in parsed) or 'none (the merge was clean)'}")
            thread = repos.add_thread(row["id"], self._resolution_note(target, source, commit, rows), "active")
            try:
                ws.push(source)
            except GitError:
                try:
                    repos.set_thread_status(row["id"], thread["id"], "closed")
                except AdoError:
                    pass
                raise
        return "conflicts_resolved", {**detail, "resolution_commit": commit}

    def _resolution_note(self, target: str, source: str, commit: str, rows: list[tuple[int, str, dict]]) -> str:
        lines = [
            "### Merge conflicts resolved by the SRE agent",
            "",
            f"`{_text(target)}` moved after this pull request was approved and the two conflicted. The agent merged `{_text(target)}` into `{_text(source)}` in commit `{_text(commit)[:8]}`"
            + (f" and resolved {len(rows)} conflict(s):" if rows else ": git merged it without conflicts."),
        ]
        if rows:
            lines += ["", "| File | Conflict | Kept | Why |", "| --- | --- | --- | --- |"]
            lines += [f"| `{_text(path, 80)}` | {n} | {_text(d['choice'])} | {_text(d.get('reason', ''), 160)} |" for n, path, d in rows]
        lines += [
            "",
            "A model chose how to resolve each conflict, and code applied it: only lines that already exist on one of the two sides are kept, and the format checks that apply ran.",
            "",
            "**The agent will not complete this pull request until this thread is resolved.** Read the merge commit, resolve this thread, and approve again if your policy reset the approval.",
            f"<!-- sre-agent-conflict commit={commit} -->",
        ]
        return "\n".join(lines)
