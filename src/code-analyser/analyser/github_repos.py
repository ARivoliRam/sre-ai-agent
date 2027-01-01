"""GitHub.com provider. Only the analyser talks to the Git data and PR APIs."""

from __future__ import annotations

import base64
import http.client
import json
import secrets
import threading
import time
from urllib.parse import quote, urlencode

from .ado_repos import AdoError as RepositoryError


def transport(method, path, headers, body):
    # Never forward credentials across a redirect (including renamed repositories).
    client = http.client.HTTPSConnection("api.github.com", timeout=25)
    try:
        client.request(method, path, body=body, headers=headers)
        response = client.getresponse()
        raw = response.read(8_388_609)
        if len(raw) > 8_388_608:
            raise RepositoryError("GitHub response too large", retriable=False)
        return response.status, raw
    finally:
        client.close()


class GitHubRepos:
    def __init__(self, settings, request=transport):
        self.settings = settings
        self.repo = settings.github_repo
        self.slug = f"{settings.github_owner}/{self.repo}"
        self.clone_url = f"https://github.com/{self.slug}.git"
        self._request = request
        self._lock = threading.Lock()
        self._pending = {}

    def web_url(self, pr_id):
        return f"https://github.com/{self.slug}/pull/{int(pr_id)}"

    def _call(self, path, body=None, **query):
        if body is not None and self.settings.dry_run:
            raise RepositoryError("GitHub publication disabled", retriable=False)
        uri = f"/repos/{self.slug}/{path}" + ("?" + urlencode(query) if query else "")
        headers = {
            "User-Agent": "TARS-code-analyser",
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.settings.github_token}",
        }
        try:
            data = None if body is None else json.dumps(body).encode()
            if data:
                headers["Content-Type"] = "application/json"
            status, raw = self._request("GET" if data is None else "POST", uri, headers, data)
            if not 200 <= status < 300:
                raise RepositoryError(
                    f"GitHub returned HTTP {status}", status=status, retriable=status in (403, 408, 409, 429) or status >= 500
                )
            return json.loads(raw)
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise RepositoryError(f"GitHub request failed ({type(exc).__name__})") from None

    def _pages(self, path, **query):
        for page in range(1, 21):
            rows = self._call(path, per_page=100, page=page, **query)
            yield from rows
            if len(rows) < 100:
                return
        raise RepositoryError("GitHub pagination limit reached")

    @staticmethod
    def _status(pr):
        return "active" if pr["state"] == "open" else "completed" if pr.get("merged_at") or pr.get("merged") else "abandoned"

    def _summary(self, pr):
        return dict(id=pr["number"], status=self._status(pr), title=pr["title"], url=self.web_url(pr["number"]))

    def _normalise(self, pr):
        # Match the record already consumed by UpdateService and the PR UI.
        return dict(
            pullRequestId=pr["number"],
            status=self._status(pr),
            title=pr["title"],
            description=pr.get("body") or "",
            isDraft=pr.get("draft", False),
            creationDate=pr["created_at"],
            labels=pr.get("labels", []),
            createdBy={"displayName": (pr.get("user") or {}).get("login", "")},
            sourceRefName="refs/heads/" + pr["head"]["ref"],
            targetRefName="refs/heads/" + pr["base"]["ref"],
            lastMergeSourceCommit={"commitId": pr["head"]["sha"]},
            lastMergeTargetCommit={"commitId": pr["base"]["sha"]},
            mergeStatus=pr.get("mergeable_state") or "unknown",
            comments=pr.get("comments", 0) + pr.get("review_comments", 0),
            stats={"files": pr.get("changed_files"), "added": pr.get("additions"), "removed": pr.get("deletions")},
        )

    def list_prs(self, status="active", top=100):
        rows = []
        state = {"active": "open", "all": "all"}.get(status, "closed")
        for pr in self._pages("pulls", state=state):
            if status == "all" or self._status(pr) == status:
                rows.append(self._normalise(pr))
                if len(rows) >= top:
                    break
        return rows

    def get_pr(self, pr_id):
        return self._summary(self._call(f"pulls/{int(pr_id)}"))

    def get_pr_full(self, pr_id):
        return self._normalise(self._call(f"pulls/{int(pr_id)}"))

    def find_pr(self, branch):
        for pr in self._pages(
            "pulls", head=f"{self.settings.github_owner}:{branch}", base=self.settings.target_branch, state="all"
        ):
            if pr["head"]["ref"] == branch and self._own(pr):
                return self._summary(pr)
        return None

    def _own(self, pr):
        return (pr["head"].get("repo") or {}).get("full_name", "").lower() == self.slug.lower()

    def count_active(self, prefix):
        return sum(1 for pr in self._pages("pulls", state="open") if self._own(pr) and pr["head"]["ref"].startswith(prefix))

    def _head(self, branch):
        return self._call("git/ref/heads/" + quote(branch, safe="/"))["object"]["sha"]

    def branch_exists(self, branch):
        try:
            return bool(self._head(branch))
        except RepositoryError as exc:
            if exc.status != 404:
                raise
            return False

    def commit_diff(self, base, head):
        diff = self._call(f"compare/{quote(base, safe='')}...{quote(head, safe='')}")
        ancestor = diff["merge_base_commit"]["sha"]
        changes = []
        for f in diff["files"]:
            kind = {"added": "add", "removed": "delete", "renamed": "rename"}.get(f["status"], "edit")
            old = f.get("previous_filename", f["filename"])
            changes.append(
                {
                    "changeType": kind,
                    "originalPath": f.get("previous_filename", ""),
                    "item": {
                        "gitObjectType": "blob",
                        "path": f["filename"],
                        "objectId": (head, f["filename"]),
                        "originalObjectId": (ancestor, old),
                    },
                }
            )
        return {"changes": changes, "allChangesIncluded": len(changes) < 300}

    def blob(self, key):
        sha, path = key
        if any(part in ("", ".", "..") for part in path.split("/")):
            raise RepositoryError("Invalid file path", retriable=False)
        obj = self._call("contents/" + quote(path, safe="/"), ref=sha)
        if not isinstance(obj, dict) or obj.get("encoding") != "base64":
            raise RepositoryError("GitHub file is unavailable or too large", retriable=False)
        return base64.b64decode(obj["content"])

    def remember(self, base, branch, changes, summary):
        """Only validated previews can be published. Restart or expiry requires a new preview."""
        if self.settings.dry_run:
            return {}
        with self._lock:
            key = secrets.token_urlsafe(24)
            if len(self._pending) >= 8:
                self._pending.pop(next(iter(self._pending)))
            self._pending[key] = (time.monotonic() + 900, base, branch, tuple(changes), summary)
            return {"preview_id": key}

    def publish(self, key):
        with self._lock:
            candidate = self._pending.get(key)
            if self.settings.dry_run or not candidate or time.monotonic() >= candidate[0]:
                raise RepositoryError("Preview unavailable or expired. Preview again.", retriable=False)
            _, base, branch, changes, summary = candidate
            target = self.settings.target_branch
            if branch == target or not branch.startswith(self.settings.branch_prefix) or branch in ("main", "master"):
                raise RepositoryError("Protected branch", retriable=False)
            existing = self.find_pr(branch)
            if existing:
                return existing
            if self._head(target) != base:
                raise RepositoryError("Target changed. Preview again.", retriable=False)
            if self.count_active(self.settings.branch_prefix) >= self.settings.max_open_prs:
                raise RepositoryError("Open PR limit reached")
            tree = self._call(f"git/commits/{base}")["tree"]["sha"]
            listing = self._call(f"git/trees/{tree}", recursive=1)
            if listing.get("truncated"):
                raise RepositoryError("Cannot verify all file modes", retriable=False)
            modes = {item["path"]: item["mode"] for item in listing["tree"]}
            entries = []
            for change in changes:
                if change.new is None or change.old is None or self.blob((base, change.path)) != change.old.encode():
                    raise RepositoryError("Reviewed file differs from GitHub", retriable=False)
                if modes.get(change.path) not in ("100644", "100755"):
                    raise RepositoryError("Only regular files can be updated", retriable=False)
                entries.append(dict(path=change.path, type="blob", mode=modes[change.path], content=change.new))
            desired = self._call("git/trees", {"base_tree": tree, "tree": entries})["sha"]
            if self.branch_exists(branch):
                previous = self._call("git/commits/" + self._head(branch))
                if previous["tree"]["sha"] != desired or [p["sha"] for p in previous["parents"]] != [base]:
                    raise RepositoryError("Existing branch differs from preview", retriable=False)
            else:
                commit = self._call("git/commits", {"message": summary, "tree": desired, "parents": [base]})
                self._call("git/refs", {"ref": "refs/heads/" + branch, "sha": commit["sha"]})
            pr = self._call(
                "pulls",
                {
                    "head": branch,
                    "base": target,
                    "title": "[TARS] " + summary[:100],
                    "body": "Validated against the configured TARS runbook. Human review required.",
                    "draft": True,
                },
            )
            return self._summary(pr)
