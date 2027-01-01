"""Azure DevOps Git REST client: look up, count, create and read pull requests. Standard library only; `transport` is injectable."""
from __future__ import annotations

import base64
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

API = "7.1"
Transport = Callable[[str, str, dict, "bytes | None", float], "tuple[int, dict, bytes]"]


class AdoError(Exception):
    def __init__(self, message: str, *, status: int = 0, retriable: bool = True) -> None:
        super().__init__(message)
        self.status, self.retriable = status, retriable


def urllib_transport(method: str, url: str, headers: dict, body: bytes | None, timeout: float) -> tuple[int, dict, bytes]:
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


class AdoRepos:
    def __init__(
        self,
        org: str,
        project: str,
        repo: str,
        pat: str,
        *,
        transport: Transport = urllib_transport,
        timeout: float = 20.0,
        base_url: str = "https://dev.azure.com",
    ) -> None:
        self.org, self.project, self.repo = org, project, repo
        self._transport, self._timeout, self._base = transport, timeout, base_url.rstrip("/")
        self._auth = "Basic " + base64.b64encode(f":{pat}".encode()).decode()

    @property
    def clone_url(self) -> str:
        q = urllib.parse.quote
        return f"{self._base}/{q(self.org)}/{q(self.project)}/_git/{q(self.repo)}"

    def web_url(self, pr_id: int | str) -> str:
        return f"{self.clone_url}/pullrequest/{pr_id}"

    def _url(self, path: str, **query: str) -> str:
        q = urllib.parse.quote
        base = f"{self._base}/{q(self.org)}/{q(self.project)}/_apis/git/repositories/{q(self.repo)}/{path}"
        return f"{base}?{urllib.parse.urlencode({**query, 'api-version': API})}"

    def _call(self, method: str, url: str, body: dict | None = None) -> dict:
        headers = {"Authorization": self._auth, "Accept": "application/json", "Content-Type": "application/json"}
        try:
            status, _, raw = self._transport(method, url, headers, json.dumps(body).encode() if body is not None else None, self._timeout)
        except Exception as exc:
            raise AdoError(f"ADO {method} failed: {type(exc).__name__}: {exc}") from exc
        if status >= 400:
            raise AdoError(
                f"ADO {method} returned {status}: {raw[:300].decode('utf-8', 'replace')}",
                status=status,
                retriable=status in (401, 403, 408, 409, 412, 429) or status >= 500,
            )
        try:
            return json.loads(raw) if raw else {}
        except ValueError as exc:  # ADO answers 203 + an HTML sign-in page for a bad or expired PAT
            raise AdoError(f"ADO {method} returned a non-JSON {status} response (check the PAT)", status=status) from exc

    @staticmethod
    def _summary(pr: dict, url: str) -> dict:
        return {"id": pr["pullRequestId"], "status": pr.get("status", ""), "url": url, "title": pr.get("title", "")}

    def _bytes(self, url: str) -> bytes:
        headers = {"Authorization": self._auth, "Accept": "text/plain"}
        try:
            status, _, raw = self._transport("GET", url, headers, None, self._timeout)
        except Exception as exc:
            raise AdoError(f"ADO GET failed: {type(exc).__name__}: {exc}") from exc
        if status >= 400:
            raise AdoError(f"ADO GET returned {status}", status=status, retriable=status in (401, 403, 408, 409, 412, 429) or status >= 500)
        return raw

    # -------------------------------------------------------------- operations
    def branch_exists(self, branch: str) -> bool:
        refs = self._call("GET", self._url("refs", filter=f"heads/{branch}")).get("value") or []
        return any(r.get("name") == f"refs/heads/{branch}" for r in refs)

    def find_pr(self, branch: str) -> dict | None:
        """The newest pull request (any status) opened from `branch`."""
        prs = self._call(
            "GET",
            self._url("pullrequests", **{"searchCriteria.sourceRefName": f"refs/heads/{branch}", "searchCriteria.status": "all"}),
        ).get("value") or []
        if not prs:
            return None
        newest = max(prs, key=lambda p: p["pullRequestId"])
        return self._summary(newest, self.web_url(newest["pullRequestId"]))

    def get_pr(self, pr_id: int) -> dict:
        pr = self._call("GET", self._url(f"pullrequests/{int(pr_id)}"))
        return {**self._summary(pr, self.web_url(pr["pullRequestId"])), "merge_status": pr.get("mergeStatus", "")}

    def count_active(self, branch_prefix: str) -> int:
        prs = self._call("GET", self._url("pullrequests", **{"searchCriteria.status": "active", "$top": "200"})).get("value") or []
        return sum(1 for p in prs if str(p.get("sourceRefName", "")).startswith(f"refs/heads/{branch_prefix}"))

    def list_prs(self, status: str = "active", top: int = 100) -> list[dict]:
        """Pull requests of the repository as Azure DevOps returns them (`status`: active, completed, abandoned or all)."""
        query = {"searchCriteria.status": status, "$top": str(max(1, min(top, 200)))}
        return self._call("GET", self._url("pullrequests", **query)).get("value") or []

    def get_pr_full(self, pr_id: int) -> dict:
        return self._call("GET", self._url(f"pullrequests/{int(pr_id)}"))

    def commit_diff(self, base: str, head: str, top: int = 100) -> dict:
        """What `head` changes since it left `base`: files and folders as Azure DevOps lists them, with the blob ids of both sides."""
        query = {"baseVersion": base, "baseVersionType": "commit", "targetVersion": head, "targetVersionType": "commit", "diffCommonCommit": "true", "$top": str(top)}
        return self._call("GET", self._url("diffs/commits", **query))

    def blob(self, object_id: str) -> bytes:
        return self._bytes(self._url(f"blobs/{urllib.parse.quote(object_id, safe='')}", **{"$format": "text", "download": "true"}))

    def comment_count(self, pr_id: int) -> int:
        """The comments people wrote on a pull request; the system messages of Azure DevOps (votes, pushes) do not count."""
        threads = self._call("GET", self._url(f"pullrequests/{int(pr_id)}/threads")).get("value") or []
        return sum(1 for t in threads for c in t.get("comments") or [] if c.get("commentType") == "text" and not c.get("isDeleted"))

    def list_threads(self, pr_id: int) -> list[dict]:
        return self._call("GET", self._url(f"pullrequests/{int(pr_id)}/threads")).get("value") or []

    def add_thread(self, pr_id: int, content: str, status: str = "closed") -> dict:
        """A new comment thread; `closed` keeps an informational comment from blocking a comment-resolution policy."""
        body = {"comments": [{"parentCommentId": 0, "content": content, "commentType": "text"}], "status": status}
        return self._call("POST", self._url(f"pullrequests/{int(pr_id)}/threads"), body)

    def update_comment(self, pr_id: int, thread_id: int, comment_id: int, content: str) -> dict:
        return self._call("PATCH", self._url(f"pullrequests/{int(pr_id)}/threads/{int(thread_id)}/comments/{int(comment_id)}"), {"content": content})

    def set_thread_status(self, pr_id: int, thread_id: int, status: str) -> dict:
        return self._call("PATCH", self._url(f"pullrequests/{int(pr_id)}/threads/{int(thread_id)}"), {"status": status})

    def complete_pr(self, pr_id: int, source_commit: str, *, strategy: str, delete_source_branch: bool) -> dict:
        """Ask Azure DevOps to complete (merge) a pull request. `lastMergeSourceCommit` makes it refuse when the branch moved since the caller looked; policies are never bypassed."""
        body = {
            "status": "completed",
            "lastMergeSourceCommit": {"commitId": source_commit},
            "completionOptions": {"mergeStrategy": strategy, "deleteSourceBranch": delete_source_branch, "bypassPolicy": False},
        }
        return self._call("PATCH", self._url(f"pullrequests/{int(pr_id)}"), body)

    def policy_evaluations(self, project_id: str, pr_id: int) -> list[dict]:
        """Build validation and review policies of a pull request, with their state (approved, rejected, running, queued ...)."""
        q = urllib.parse.quote
        artifact = f"vstfs:///CodeReview/CodeReviewId/{project_id}/{int(pr_id)}"
        url = f"{self._base}/{q(self.org)}/{q(self.project)}/_apis/policy/evaluations?artifactId={q(artifact, safe='')}&api-version=7.1-preview.1"
        return self._call("GET", url).get("value") or []

    def build(self, build_id: int) -> dict:
        """One pipeline run; needs the Build (read) scope, which the Code scope of the PAT does not include."""
        q = urllib.parse.quote
        return self._call("GET", f"{self._base}/{q(self.org)}/{q(self.project)}/_apis/build/builds/{int(build_id)}?api-version={API}")

    def build_timeline(self, build_id: int) -> dict:
        """The steps of a run with their result and log id; needs the Build (read) scope."""
        q = urllib.parse.quote
        return self._call("GET", f"{self._base}/{q(self.org)}/{q(self.project)}/_apis/build/builds/{int(build_id)}/timeline?api-version={API}")

    def build_log(self, build_id: int, log_id: int) -> bytes:
        """The text of one log of a run."""
        q = urllib.parse.quote
        return self._bytes(f"{self._base}/{q(self.org)}/{q(self.project)}/_apis/build/builds/{int(build_id)}/logs/{int(log_id)}?api-version={API}")

    def build_web_url(self, build_id: int) -> str:
        q = urllib.parse.quote
        return f"{self._base}/{q(self.org)}/{q(self.project)}/_build/results?buildId={int(build_id)}"

    def create_pr(
        self, *, branch: str, target: str, title: str, description: str, reviewer_ids: tuple[str, ...], work_item_ids: list[str], labels: list[str], draft: bool = False
    ) -> dict:
        body = {
            "sourceRefName": f"refs/heads/{branch}",
            "targetRefName": f"refs/heads/{target}",
            "title": title[:400],
            "description": description[:3900],  # ADO rejects longer descriptions
            "reviewers": [{"id": r, "isRequired": True} for r in reviewer_ids],
            "workItemRefs": [{"id": w} for w in work_item_ids],
            "labels": [{"name": name} for name in labels],
        }
        if draft:
            body["isDraft"] = True
        pr = self._call("POST", self._url("pullrequests"), body)
        return self._summary(pr, self.web_url(pr["pullRequestId"]))
