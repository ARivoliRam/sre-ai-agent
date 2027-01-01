"""Stage 2, the Coding/PR Agent: turns the validated change in the isolated checkout into a pull request through the Azure DevOps MCP.

By the time it runs, platform code has applied the plan, checked it and pushed the branch. The agent writes the title and the
description; every other argument of the MCP call is fixed here, so it cannot pick another repository or branch, vote, or complete.
"""
from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

from .ado_repos import AdoError, AdoRepos
from .checks import Check
from .plan import FixPlan
from .schemas import ChangeRequest

LABELS = ("sre-agent", "incident-fix")
_MAX_AGENT_TEXT = 2400

SYSTEM_PROMPT = """You are the Coding/PR Agent of an SRE platform. A fix has already been prepared and pushed to a branch; your job is to open the pull request that a person will review.

How you work:
- Call show_change first. It returns the fix plan, the checks that ran and the diff.
- Call open_pull_request once with a clear title (under 100 characters, saying what changes and for which workload) and a markdown description with three short sections: What changes, Why (the root cause), Risk and rollback. Describe only what show_change shows; never include credentials.
- Call get_pull_request once to confirm the pull request exists.
- You cannot merge, vote or change anything else.

Final reply: end with exactly one line, either
PR_OPENED: <pull request id>
or
PR_FAILED: <one short reason>"""


class PublishError(Exception):
    def __init__(self, message: str, *, retriable: bool = True) -> None:
        super().__init__(message)
        self.retriable = retriable


class PullRequestPublisher(Protocol):
    def create(self, *, branch: str, title: str, description: str, work_item_id: str | None) -> dict: ...

    def get(self, pr_id: int) -> dict: ...


class RestPullRequests:
    """Deterministic publisher, used while the PR-capable MCP server is not configured and to repair an interrupted run."""

    def __init__(self, ado: AdoRepos, *, target: str, reviewer_ids: tuple[str, ...] = (), labels: tuple[str, ...] = LABELS) -> None:
        self._ado, self._target, self._reviewers, self._labels = ado, target, reviewer_ids, labels

    def create(self, *, branch: str, title: str, description: str, work_item_id: str | None, draft: bool = False) -> dict:
        try:
            return self._ado.create_pr(
                branch=branch,
                target=self._target,
                title=title,
                description=description,
                reviewer_ids=self._reviewers,
                work_item_ids=[work_item_id] if work_item_id else [],
                labels=list(self._labels),
                draft=draft,
            )
        except AdoError as exc:
            raise PublishError(str(exc), retriable=exc.retriable) from exc

    def get(self, pr_id: int) -> dict:
        try:
            return self._ado.get_pr(pr_id)
        except AdoError as exc:
            raise PublishError(str(exc), retriable=exc.retriable) from exc


class McpPullRequests:
    """Calls the Azure DevOps MCP with every argument pinned except title and description."""

    # @azure-devops/mcp 2.11 wraps every result: <<nonce>> [UNTRUSTED X CONTENT ...] <<nonce>>, the content, <</nonce>>. Both ends carry the same nonce.
    _SPOTLIGHT = re.compile(r"\A<<(?P<nonce>[0-9a-f]{32})>> \[UNTRUSTED [^\]\n]*\] <<(?P=nonce)>>\n(?P<body>.*)\n<</(?P=nonce)>>\Z", re.S)

    def __init__(self, client: Any, *, project: str, repo: str, target: str, web_url: Callable[[int], str]) -> None:
        self._client, self._project, self._repo, self._target, self._web_url = client, project, repo, target, web_url

    def _call(self, name: str, arguments: dict) -> str:
        result = self._client.call_tool_sync(f"{name}-{uuid.uuid4().hex[:8]}", name, arguments)
        text = " ".join(str(block.get("text", "")) for block in result.get("content") or [])
        if result.get("status") == "error":
            raise PublishError(text[:300] or f"{name} failed")
        wrapped = self._SPOTLIGHT.match(text.strip())
        return wrapped.group("body") if wrapped else text

    def create(self, *, branch: str, title: str, description: str, work_item_id: str | None) -> dict:
        arguments: dict[str, Any] = {
            "action": "create",
            "project": self._project,
            "repositoryId": self._repo,
            "sourceRefName": f"refs/heads/{branch}",
            "targetRefName": f"refs/heads/{self._target}",
            "title": title,
            "description": description,
            "isDraft": False,
            "labels": list(LABELS),
        }
        if work_item_id:
            arguments["workItems"] = work_item_id
        text = self._call("repo_pull_request_write", arguments)
        try:
            pr_id = int(json.loads(text)["pullRequestId"])
        except (ValueError, KeyError, TypeError) as exc:
            raise PublishError(f"unexpected answer from the MCP server: {text[:200]}") from exc
        return {"id": pr_id, "status": "active", "url": self._web_url(pr_id), "title": title}

    def get(self, pr_id: int) -> dict:
        text = self._call(
            "repo_pull_request",
            {"action": "get", "project": self._project, "repositoryId": self._repo, "pullRequestId": int(pr_id)},
        )
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise PublishError(f"unexpected answer from the MCP server: {text[:200]}") from exc
        # 2.9 answered statusName ("Active"); 2.11 answers the enum number of status
        status = data.get("statusName") or data.get("status")
        if isinstance(status, int):
            status = {1: "active", 2: "abandoned", 3: "completed"}.get(status, "")
        return {"id": data.get("pullRequestId", pr_id), "status": str(status or "").lower(), "url": self._web_url(pr_id)}


@dataclass
class PrContext:
    request: ChangeRequest
    plan: FixPlan
    branch: str
    diff: str
    checks: list[Check]
    footer: str
    publisher: PullRequestPublisher
    pr: dict | None = None
    attempts: int = field(default=0)


def clean_title(title: str) -> str:
    text = re.sub(r"\s+", " ", title).strip()[:100] or "Incident fix"
    return text if text.startswith("[SRE Agent]") else f"[SRE Agent] {text}"


def create_pull_request(ctx: PrContext, title: str, description: str) -> str:
    if ctx.pr is not None:
        return f"A pull request is already open: #{ctx.pr['id']}."
    ctx.attempts += 1
    if ctx.attempts > 2:
        return "ERROR: too many attempts. Give your final reply: PR_FAILED."
    body = f"{description.strip()[:_MAX_AGENT_TEXT]}\n\n---\n{ctx.footer}"
    try:
        ctx.pr = ctx.publisher.create(branch=ctx.branch, title=clean_title(title), description=body, work_item_id=ctx.request.ado_id)
    except PublishError as exc:
        return f"ERROR: the pull request was not created: {exc}"
    return f"OK: pull request #{ctx.pr['id']} opened."


def render_change(ctx: PrContext) -> str:
    checks = "\n".join(f"- {c.name}: {c.status}{' (' + c.detail + ')' if c.detail else ''}" for c in ctx.checks) or "- none ran"
    return (
        f"Root cause: {ctx.plan.root_cause}\nSummary: {ctx.plan.summary}\nRisk: {ctx.plan.risk}\n\n"
        f"Checks:\n{checks}\n\nDiff:\n{ctx.diff}"
    )


def describe_pull_request(ctx: PrContext) -> str:
    if ctx.pr is None:
        return "No pull request has been opened yet."
    try:
        data = ctx.publisher.get(int(ctx.pr["id"]))
    except PublishError as exc:
        return f"ERROR: {exc}"
    return f"Pull request #{data['id']} is {data.get('status') or 'open'}: {data.get('url', '')}"


def build_tools(ctx: PrContext) -> list[Any]:
    from strands import tool

    @tool
    def show_change() -> str:
        """Show the fix plan, the checks that ran and the diff that was pushed."""
        return render_change(ctx)

    @tool
    def open_pull_request(title: str, description: str) -> str:
        """Open the pull request for the pushed branch. Only the title and the description are yours to set.

        Args:
            title: Short title saying what changes and for which workload.
            description: Markdown with the sections What changes, Why and Risk and rollback.
        """
        return create_pull_request(ctx, title, description)

    @tool
    def get_pull_request() -> str:
        """Confirm that the pull request you opened exists and show its status."""
        return describe_pull_request(ctx)

    return [show_change, open_pull_request, get_pull_request]


PrRunner = Callable[[PrContext], str]


def make_pr_runner(model_factory: Callable[[], Any]) -> PrRunner:
    def run(ctx: PrContext) -> str:
        from strands import Agent

        agent = Agent(model=model_factory(), system_prompt=SYSTEM_PROMPT, tools=build_tools(ctx), callback_handler=None)
        return str(agent("Open the pull request for the prepared change."))

    return run
