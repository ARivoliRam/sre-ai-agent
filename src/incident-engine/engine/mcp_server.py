"""The tools of the CVE Remediation Agent, served as an MCP server (SSE) from the engine itself.

strands-agent connects to `/mcp/sse` like to any other MCP server. Every tool only reads the register, the fix requests and the registries; asking for a
fix is a person's click on the Vulnerabilities page, never a tool. A tool answers with data, never with an exception.
"""
from __future__ import annotations

import functools
import logging
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

from .vulns import CVE_ID, VulnerabilityService

LOG = logging.getLogger("incident_engine")

INSTRUCTIONS = (
    "Tools of the vulnerability register of one cluster: the Trivy Operator findings of the running images grouped by application (an image "
    "repository), which applications got a ticket (a Product Backlog Item with a Task for each remediation) and the fix pull requests that "
    "were asked for. Every answer is data; read `status` and `ticket.state`."
)
MAX_ROWS = 50


def _safe(call: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(call)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return call(*args, **kwargs)
        except ValueError as exc:
            return {"status": "invalid", "detail": str(exc)[:300]}
        except Exception as exc:  # a tool never raises into the model
            LOG.exception("mcp_tool_failed tool=%s", call.__name__)
            return {"status": "error", "detail": f"{type(exc).__name__}"}

    return wrapper


def _brief(item: dict) -> dict:
    """A CVE row small enough to list twenty of them: counts and the first images, not the whole inventory."""
    return {
        "cve_id": item["cve_id"], "severity": item["severity"], "cvss": item["cvss"], "title": (item["title"] or "")[:120],
        "fixable": item["fixable"], "fixed_versions": item["fixed_versions"][:3], "packages": item["packages"][:3],
        "images_total": item["images_total"], "workloads_total": item["workloads_total"], "exposed": item["exposed"],
        "namespaces": item["namespaces"][:5], "first_seen": item["first_seen"],
        "images": [{"ref": i["ref"], "class": i["class"]} for i in item["images"][:3]],
        "ticket": {k: v for k, v in item["ticket"].items() if k in ("state", "ado_id", "ado_url", "incident_state")},
        "applications": [{"label": t["label"], "state": t["state"], "ado_id": t.get("ado_id")} for t in item["tickets"][:5]],
        "fixes": [{"id": f["id"], "image": f["image"], "status": f["status"], "pr_url": f["pr_url"]} for f in item["fixes"][:3]],
    }


def _app_brief(app: dict) -> dict:
    """An application small enough to list twenty of them: counts, its ticket and its tasks without their CVE lists."""
    return {
        "key": app["key"], "label": app["label"], "class": app["class"], "owner": app["owner"], "severity": app["severity"], "exposed": app["exposed"],
        "namespaces": app["namespaces"][:5], "workloads": app["workloads"], "counts": app["counts"], "cves_total": app["cves_total"], "fixable": app["fixable"],
        "ticket": {k: v for k, v in app["ticket"].items() if k in ("state", "ado_id", "ado_url", "incident_state")},
        "tasks": [
            {"key": t["key"], "title": t["title"], "cves_total": t["cves_total"], "ado_id": t["ado_id"], "state": t["state"],
             "pull_requests": [{"status": f["status"], "pr_url": f["pr_url"]} for f in t["fixes"][:3]]}
            for t in app["tasks"]
        ],
    }


def build_mcp(
    get_service: Callable[[], VulnerabilityService], latest_release: Callable[[str], dict] | None = None, latest_tool: Callable[[str, str], dict] | None = None,
) -> FastMCP:
    """`get_service` is called per tool call: the service is built when the app starts, after this server is mounted.
    `latest_release` looks an image up in its registry through the code analyser and `latest_tool` a downloaded tool in its release list;
    without them the tools say they are unavailable."""
    mcp = FastMCP("vulnerabilities", instructions=INSTRUCTIONS, transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))

    def tool(call: Callable[..., Any]) -> Callable[..., Any]:
        return mcp.tool()(_safe(call))

    @tool
    def vulnerability_summary() -> dict:
        """Status of this cluster: how many CVEs per severity, how many are fixable, how fresh and complete the scan data is (`freshness`:
        `stale`, `coverage` = scanned images out of running images), the images and applications per class, the ticket budget (tickets are per
        application) and how many applications wait for it, and the fix pull request budget."""
        return get_service().summary()

    @tool
    def list_applications(
        severity: str = "", image_class: str = "", namespace: str = "", status: str = "", q: str = "", limit: int = 20, cursor: int = 0,
    ) -> dict:
        """List the applications (image repositories) that have CVEs, most important first. Each has its owner, CVE counts per severity, its ticket
        (`ticket.state`: ticketed, ticketing, reopening, pending, dry_run, deferred_budget, below_threshold, out_of_scope, disabled) and its
        remediation tasks (a title, how many CVEs it resolves, its work item and the pull requests raised for it). Filters: `severity`,
        `image_class` (own, third_party, addon), `namespace`, `status` (the ticket state) and `q` (application, owner, CVE id or package).
        At most 50 rows; `next_cursor` continues the list."""
        found = get_service().apps_listing(
            severity=severity or None, image_class=image_class or None, namespace=namespace or None, status=status or None, q=q or None,
            limit=max(1, min(int(limit), MAX_ROWS)), cursor=max(0, int(cursor)), cves=False,
        )
        return {"total": found["total"], "next_cursor": found["next_cursor"], "applications": [_app_brief(a) for a in found["applications"]]}

    @tool
    def get_application(key: str) -> dict:
        """One application by its `key` (the image repository from `list_applications`) with its ticket, tasks and every CVE (severity, packages,
        fixed versions). `status: not_found` when the register has no such application."""
        found = get_service().app_detail(str(key or "")[:300])
        return found if found is not None else {"status": "not_found", "detail": "no such application in the register"}

    @tool
    def list_vulnerabilities(
        severity: str = "", image_class: str = "", namespace: str = "", fixable: bool | None = None, status: str = "", q: str = "",
        limit: int = 20, cursor: int = 0,
    ) -> dict:
        """List the CVEs of the register, most important first (exposed, fixable, highest score, oldest). Filters: `severity` (critical, high,
        medium, low, unknown), `image_class` (own, third_party, addon), `namespace`, `fixable`, `status` (the ticket state: ticketed,
        ticketing, reopening, pending, dry_run, deferred_budget, below_threshold, out_of_scope, disabled) and `q` (CVE id, package or image
        text). At most 50 rows; `next_cursor` continues the list."""
        found = get_service().listing(
            severity=severity or None, image_class=image_class or None, namespace=namespace or None, fixable=fixable, status=status or None,
            q=q or None, limit=max(1, min(int(limit), MAX_ROWS)), cursor=max(0, int(cursor)),
        )
        return {"total": found["total"], "next_cursor": found["next_cursor"], "vulnerabilities": [_brief(v) for v in found["vulnerabilities"]]}

    @tool
    def get_vulnerability(cve_id: str) -> dict:
        """One CVE with every affected image (its class, packages, fixed versions and the workloads that run it), the tickets of the applications
        that run it and the fix pull requests of their tasks. `status: not_found` when the register has no such CVE."""
        if not CVE_ID.match(cve_id or ""):
            return {"status": "invalid", "detail": "that is not a vulnerability id"}
        found = get_service().detail(cve_id)
        return found if found is not None else {"status": "not_found", "detail": "no such vulnerability in the register"}

    @tool
    def list_fix_requests(app: str = "", task: str = "", status: str = "", limit: int = 20) -> dict:
        """The fix pull requests asked for application tasks, newest first, each with its application, task, image, status (`proposing` while the
        CVE Remediation Agent writes its proposal, `requested`, `pr_open`, `dry_run`, `merged`, `abandoned`, `no_proposal`, `source_remote`, `no_recipe`,
        `repo_unresolved`, ...), the agent's `proposal` text, pull request link and who asked, plus the budget left."""
        return get_service().fix_requests(app_key=app or None, task_key=task or None, status=status or None, limit=max(1, min(int(limit), MAX_ROWS)))

    @tool
    def latest_image_release(image: str) -> dict:
        """The newest release of a container image in its public registry, for choosing the version a fix moves to. `status`: `newer` (`target` is the tag
        to move to, `bump` patch, minor or major, `same_major` the newest tag of the current major, `digest` when the pin uses one), `current` (already the
        newest), or `unknown` (no tag, not a release number, or a registry that is private or cannot be reached: `detail` says why). Give the image
        reference exactly as the register shows it."""
        ref = " ".join(str(image or "").split())[:300]
        if not ref:
            return {"status": "invalid", "detail": "name an image reference"}
        if latest_release is None:
            return {"status": "unavailable", "detail": "the code analyser is not configured, so releases cannot be looked up"}
        try:
            return latest_release(ref)
        except Exception as exc:
            return {"status": "unavailable", "detail": f"the release lookup failed: {exc}"[:300]}

    @tool
    def latest_tool_release(tool_name: str, current: str = "") -> dict:
        """The newest stable releases of a tool that a Dockerfile downloads (today: `terraform`), for choosing the release a fix moves to when the CVEs are in a
        Go program bundled in an image (a Go runtime `stdlib` or `golang.org/x/*` finding). `releases` lists the newest release of each recent minor line,
        newest first, each with `go`, the Go version it is built with (empty when it could not be read): pick the release whose Go version is at least the
        fixed one. `current` is the release pinned now; it adds `status` (`newer` or `current`) and `bump`. `unknown_tool` when the tool is not covered."""
        wanted = " ".join(str(tool_name or "").split())[:60]
        if not wanted:
            return {"status": "invalid", "detail": "name a tool, for example terraform"}
        if latest_tool is None:
            return {"status": "unavailable", "detail": "the code analyser is not configured, so releases cannot be looked up"}
        try:
            return latest_tool(wanted, " ".join(str(current or "").split())[:40])
        except Exception as exc:
            return {"status": "unavailable", "detail": f"the release lookup failed: {exc}"[:300]}

    return mcp
