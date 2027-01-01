"""Azure DevOps REST client for the engine's ticket outbox, and the deterministic ticket/comment templates.

Only the standard library is used. `transport` is injectable so tests (and a future proxy) never touch the network.
"""
from __future__ import annotations

import base64
import html
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

API = "7.1"
_TAG_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
# The Task states of the project's Scrum process.
TASK_STATES = {"open": "To Do", "active": "In Progress", "done": "Done"}

Transport = Callable[[str, str, dict, "bytes | None", float], "tuple[int, dict, bytes]"]


class DeliveryError(Exception):
    """A delivery attempt failed. `uncertain` means the request may have been applied (timeout after send)."""

    def __init__(self, message: str, *, status: int = 0, retriable: bool = True, uncertain: bool = False) -> None:
        super().__init__(message)
        self.status = status
        self.retriable = retriable
        self.uncertain = uncertain


def urllib_transport(method: str, url: str, headers: dict, body: bytes | None, timeout: float) -> tuple[int, dict, bytes]:
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def classify_status(status: int) -> bool:
    """True when a failed HTTP status is worth retrying."""
    return status in (401, 403, 408, 409, 412, 429) or status >= 500


class AdoClient:
    def __init__(
        self,
        org: str,
        project: str,
        pat: str,
        *,
        transport: Transport = urllib_transport,
        timeout: float = 20.0,
        resolved_state: str = "Done",
        reopened_state: str = "Approved",
        resolution: str = "",
        base_url: str = "https://dev.azure.com",
    ) -> None:
        self.org, self.project = org, project
        self.resolved_state, self.reopened_state, self.resolution = resolved_state, reopened_state, resolution
        self._transport, self._timeout, self._base = transport, timeout, base_url.rstrip("/")
        self._auth = "Basic " + base64.b64encode(f":{pat}".encode()).decode()

    # ---------------------------------------------------------------- plumbing
    def _url(self, path: str, *, project: bool = True, query: str = "") -> str:
        scope = f"{self._base}/{urllib.parse.quote(self.org)}"
        if project:
            scope += f"/{urllib.parse.quote(self.project)}"
        return f"{scope}/_apis/{path}?api-version={API}{query}"

    def _call(self, method: str, url: str, body=None, content_type: str = "application/json", read_only: bool = False) -> dict:
        headers = {"Authorization": self._auth, "Accept": "application/json", "Content-Type": content_type}
        data = json.dumps(body).encode() if body is not None else None
        try:
            status, _, raw = self._transport(method, url, headers, data, self._timeout)
        except Exception as exc:  # timeouts and resets: a write may or may not have landed
            raise DeliveryError(f"ADO {method} failed: {type(exc).__name__}: {exc}", uncertain=not read_only) from exc
        if status >= 400:
            raise DeliveryError(
                f"ADO {method} returned {status}: {raw[:300].decode('utf-8', 'replace')}",
                status=status,
                retriable=classify_status(status),
                uncertain=not read_only and status >= 500,
            )
        try:
            return json.loads(raw) if raw else {}
        except ValueError as exc:  # ADO answers 203 + an HTML sign-in page for a bad or expired PAT
            raise DeliveryError(f"ADO {method} returned a non-JSON {status} response (check the PAT)", status=status) from exc

    def web_url(self, ado_id: str | int) -> str:
        return f"{self._base}/{urllib.parse.quote(self.org)}/{urllib.parse.quote(self.project)}/_workitems/edit/{ado_id}"

    # -------------------------------------------------------------- operations
    def find_by_tag(self, tag: str) -> dict | None:
        """Existing ticket carrying `tag` (the incident id): makes creation safe to retry after an uncertain result."""
        if not _TAG_RE.match(tag):
            raise DeliveryError(f"refusing to query ADO with unsafe tag {tag!r}", retriable=False)
        query = f"SELECT [System.Id] FROM WorkItems WHERE [System.TeamProject] = @project AND [System.Tags] CONTAINS '{tag}' ORDER BY [System.Id]"
        found = self._call("POST", self._url("wit/wiql"), {"query": query}, read_only=True).get("workItems") or []
        if not found:
            return None
        ado_id = str(found[0]["id"])
        item = self.get_items([ado_id]).get(ado_id) or {}
        return {"id": ado_id, "url": self.web_url(ado_id), "state": item.get("state")}

    def create_work_item(
        self, work_item_type: str, *, title: str, description: str, tags: list[str], severity: str | None = None, parent_id: str | None = None
    ) -> dict:
        ops = [
            {"op": "add", "path": "/fields/System.Title", "value": title[:255]},
            {"op": "add", "path": "/fields/System.Description", "value": description},
            {"op": "add", "path": "/fields/System.Tags", "value": "; ".join(tags)},
        ]
        if severity:
            ops.append({"op": "add", "path": "/fields/Microsoft.VSTS.Common.Severity", "value": severity})
        if parent_id:
            target = f"{self._base}/{urllib.parse.quote(self.org)}/_apis/wit/workItems/{int(parent_id)}"
            ops.append({"op": "add", "path": "/relations/-", "value": {"rel": "System.LinkTypes.Hierarchy-Reverse", "url": target}})
        created = self._call("POST", self._url(f"wit/workitems/${urllib.parse.quote(work_item_type)}"), ops, "application/json-patch+json")
        ado_id = str(created["id"])
        return {"id": ado_id, "url": self.web_url(ado_id), "state": (created.get("fields") or {}).get("System.State")}

    def create_bug(self, *, title: str, description: str, tags: list[str], severity: str | None) -> dict:
        return self.create_work_item("Bug", title=title, description=description, tags=tags, severity=severity)

    def create_pbi(self, *, title: str, description: str, tags: list[str]) -> dict:
        return self.create_work_item("Product Backlog Item", title=title, description=description, tags=tags)

    def create_task(self, *, parent_id: str, title: str, description: str, tags: list[str]) -> dict:
        return self.create_work_item("Task", title=title, description=description, tags=tags, parent_id=parent_id)

    def set_task_state(self, ado_id: str, state_key: str, comment_html: str) -> str:
        """Move a Task between To Do, In Progress and Done (the Scrum process of this project); returns the state name."""
        state = TASK_STATES[state_key]
        ops = [
            {"op": "add", "path": "/fields/System.State", "value": state},
            {"op": "add", "path": "/fields/System.History", "value": comment_html},
        ]
        self._call("PATCH", self._url(f"wit/workitems/{int(ado_id)}"), ops, "application/json-patch+json")
        return state

    def comment(self, ado_id: str, comment_html: str) -> None:
        ops = [{"op": "add", "path": "/fields/System.History", "value": comment_html}]
        self._call("PATCH", self._url(f"wit/workitems/{int(ado_id)}"), ops, "application/json-patch+json")

    def set_state(self, ado_id: str, state: str, comment_html: str, *, resolution: bool = True) -> None:
        ops = [
            {"op": "add", "path": "/fields/System.State", "value": state},
            {"op": "add", "path": "/fields/System.History", "value": comment_html},
        ]
        if resolution and state == self.resolved_state and self.resolution:  # this project's Bug rules reject Done without a Resolution
            ops.append({"op": "add", "path": "/fields/Microsoft.VSTS.Common.Resolution", "value": self.resolution})
        self._call("PATCH", self._url(f"wit/workitems/{int(ado_id)}"), ops, "application/json-patch+json")

    def add_related(self, ado_id: str, other_id: str) -> None:
        target = f"{self._base}/{urllib.parse.quote(self.org)}/_apis/wit/workItems/{int(other_id)}"
        ops = [{"op": "add", "path": "/relations/-", "value": {"rel": "System.LinkTypes.Related", "url": target}}]
        try:
            self._call("PATCH", self._url(f"wit/workitems/{int(ado_id)}"), ops, "application/json-patch+json")
        except DeliveryError as exc:
            if "already exists" not in str(exc):
                raise

    def get_items(self, ids: list[str]) -> dict[str, dict]:
        """Current state, assignee and title for up to 200 tickets; deleted ones are simply absent."""
        if not ids:
            return {}
        body = {
            "ids": [int(i) for i in ids[:200]],
            "fields": ["System.Id", "System.State", "System.AssignedTo", "System.Title"],
            "errorPolicy": "Omit",
        }
        out: dict[str, dict] = {}
        for item in self._call("POST", self._url("wit/workitemsbatch", project=False), body, read_only=True).get("value") or []:
            fields = item.get("fields") or {}
            assignee = fields.get("System.AssignedTo")
            out[str(item["id"])] = {
                "state": fields.get("System.State"),
                "title": fields.get("System.Title"),
                "assignee": (assignee.get("displayName") if isinstance(assignee, dict) else assignee) or None,
            }
        return out


# ------------------------------------------------------------------ templates
_ADO_SEVERITY = {"SEV1": "1 - Critical", "SEV2": "2 - High", "SEV3": "3 - Medium", "SEV4": "4 - Low"}


def ado_severity(sev: str) -> str | None:
    return _ADO_SEVERITY.get(sev)


def _e(value: object) -> str:
    return html.escape(str(value if value is not None else ""))


def _duration(seconds: int) -> str:
    minutes = max(int(seconds) // 60, 0)
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m" if hours else f"{minutes}m"


def _bullets(items: list) -> str:
    return "<ul>" + "".join(f"<li>{_e(i)}</li>" for i in items) + "</ul>" if items else ""


def render_findings(findings: dict) -> str:
    if not findings or not findings.get("root_causes"):
        return ""
    parts = ["<h3>Analysis (hypotheses, not confirmed facts)</h3>"]
    if findings.get("investigation_status") == "partial":
        why = "the time budget ran out" if findings.get("budget_exhausted") else "some sources failed"
        parts.append(f"<p><b>Investigation incomplete:</b> {why}, so evidence is missing (see Gaps). Treat this as a starting point.</p>")
    parts += ["<p><b>Possible root cause</b></p>", _bullets(findings["root_causes"])]
    recommendations = findings.get("recommendations") or []
    if recommendations:
        parts.append("<p><b>Recommended actions</b></p>" + "".join(f"<pre>{_e(r)}</pre>" for r in recommendations))
    if findings.get("confidence"):
        parts.append(f"<p>Confidence: {_e(findings['confidence'])}</p>")
    evidence = [
        f"{e.get('agent', 'agent')}: {e.get('finding', '')}" if isinstance(e, dict) else str(e) for e in findings.get("evidence") or []
    ]
    if evidence:
        parts.append("<p><b>Evidence</b></p>" + _bullets(evidence))
    if findings.get("gaps"):
        parts.append("<p><b>Gaps</b></p>" + _bullets(findings["gaps"]))
    if findings.get("reused_from"):
        parts.append(f"<p><i>Carried over from the analysis of {_e(findings['reused_from'])}: the same failure recurred.</i></p>")
    return "".join(parts)


def render_description(p: dict) -> str:
    if p.get("failure_family") == "vulnerability":
        return render_vulnerability(p)
    pods = p.get("affected_pods") or []
    where = f"{p.get('namespace')}/{p.get('workload')}" if p.get("namespace") else p.get("workload", "")
    scope = [
        f"Environment: {p.get('environment') or p.get('cluster')}",
        f"Cluster: {p.get('cluster')}",
        f"Workload: {where}",
        f"Failure class: {p.get('failure_family')}",
        f"Severity: {p.get('sev')} (reported as {p.get('severity')})",
        f"First seen (UTC): {p.get('first_seen')}",
        f"Observations so far: {p.get('observation_count')}",
        f"Affected pods: {p.get('affected_pod_count', len(pods))}" + (f" ({', '.join(pods)})" if pods else ""),
    ]
    engine = [
        f"incident_id: {p.get('incident_id')}",
        f"fingerprint: {p.get('fingerprint')}",
        f"episode: {p.get('episode')}",
        f"policy_version: {p.get('policy_version')}",
    ]
    if p.get("related_ado_ids"):
        engine.append("recurrence of: " + ", ".join(f"#{i}" for i in p["related_ado_ids"]))
    return (
        f"<h3>Summary</h3><p>{_e(p.get('summary'))}</p>"
        f"<h3>Scope</h3>{_bullets(scope)}"
        f"{render_findings(p.get('findings') or {})}"
        f"<h3>Incident engine record</h3>{_bullets(engine)}"
        "<p><i>Opened and kept current automatically; this description is not rewritten, updates arrive as comments.</i></p>"
    )


_FIX_BY_CLASS = {
    "own": "Rebuild the image from a patched base image or package version and redeploy it.",
    "third_party": "Update the chart or image version that pins it; the image comes from a third party.",
    "addon": "Update the EKS add-on or node image version that ships it.",
}


def _cve_link(v: dict, fallback: object) -> str:
    cve, url = v.get("cve_id") or fallback, str(v.get("url") or "")
    return f'<a href="{_e(url)}">{_e(cve)}</a>' if url.startswith("https://") else _e(cve)


def _counts_text(counts: dict) -> str:
    return ", ".join(f"{n} {s}" for s, n in counts.items() if n) or "none"


def _cve_table(cves: list, extra: str = "") -> str:
    if not cves:
        return ""
    head = "<tr><th>CVE</th><th>Severity</th><th>Title</th><th>Package</th><th>Fixed in</th>" + (f"<th>{_e(extra)}</th>" if extra else "") + "</tr>"
    rows = []
    for c in cves:
        fixed = ", ".join(c.get("fixed_versions") or []) or "no fix yet"
        cells = [_cve_link(c, ""), _e(c.get("severity")), _e(c.get("title") or ""), _e(", ".join(c.get("packages") or [])), _e(fixed)]
        if extra:
            cells.append(_e(c.get("task") or ""))
        rows.append("<tr>" + "".join(f"<td>{cell}</td>" for cell in cells) + "</tr>")
    return '<table border="1" cellpadding="4">' + head + "".join(rows) + "</table>"


def render_vulnerability(p: dict) -> str:
    """One ticket per application and cluster, written from the register: the scanner's facts, no model guesses."""
    v = p.get("vulnerability") or {}
    owner = v.get("owner") or "not assigned (see tickets.owners)"
    facts = [
        f"Environment: {p.get('environment') or p.get('cluster')}",
        f"Cluster: {p.get('cluster')}",
        f"Application: {v.get('label') or p.get('workload')} ({v.get('class') or 'unknown'} image)",
        f"Application owner: {owner}",
        f"CVEs: {v.get('cves_total', 0)} ({_counts_text(v.get('counts') or {})}); {v.get('unfixable', 0)} without a fixed version yet",
        f"Runs as: {v.get('images_total', 0)} image(s) in {v.get('workloads_total', 0)} workload(s)"
        + ("; at least one is reachable from outside the cluster" if v.get("exposed") else ""),
        f"First seen (UTC): {v.get('first_seen') or p.get('first_seen')}",
    ]
    engine = [f"incident_id: {p.get('incident_id')}", f"fingerprint: {p.get('fingerprint')}", f"policy_version: {p.get('policy_version')}"]
    classes = [v.get("class")] if v.get("class") in _FIX_BY_CLASS else []
    tasks = [f"{t['title']}: resolves {t['cves_total']} CVE(s)" for t in v.get("tasks") or []]
    cves = _cve_table(v.get("cves") or [], "Task") or "<p>The register has no CVE for it any more.</p>"
    hidden = int(v.get("cves_total") or 0) - len(v.get("cves") or [])
    return (
        f"<h3>Summary</h3><p>{_e(p.get('summary'))}</p>"
        f"<h3>Details</h3>{_bullets(facts)}"
        f"<h3>Runs in</h3>{_bullets(v.get('workloads') or [])}"
        f"<h3>Images</h3>{_bullets(v.get('images') or [])}"
        f"<h3>Remediation tasks</h3>{_bullets(tasks) or '<p>No CVE of this application has a fixed version yet, so there is nothing to upgrade.</p>'}"
        f"<h3>CVEs</h3>{cves}" + (f"<p>... and {hidden} more CVE(s).</p>" if hidden > 0 else "")
        + (f"<h3>How to fix</h3>{_bullets([_FIX_BY_CLASS[c] for c in classes])}" if classes else "")
        + f"<h3>Incident engine record</h3>{_bullets(engine)}"
        "<p><i>Opened and kept current automatically. Each remediation task is a child work item that closes when its CVEs are gone; this "
        "item closes when the application has no CVE of the ticket's severity left. The description is not rewritten.</i></p>"
    )


def render_task(p: dict) -> str:
    """A child Task of an application ticket: what to do, which CVEs it clears and where."""
    facts = [
        f"Application: {p.get('label')} ({p.get('class') or 'unknown'} image)",
        f"Application owner: {p.get('owner') or 'not assigned'}",
        f"Environment: {p.get('environment')}",
        f"Resolves {p.get('cves_total', 0)} CVE(s)",
    ]
    upgrades = [f"{u.get('package')} {u.get('installed')} to {u.get('fixed')} in {u.get('image')}" for u in p.get("upgrades") or []]
    kind = p.get("kind")
    how = {
        "os": "Rebuild the image from a base image that already ships the fixed operating-system packages, then redeploy it.",
        "package": "Upgrade the package in the sources that build the image (requirements, lock file or Dockerfile), rebuild and redeploy.",
        "image": "Update the image or the chart version that pins it to a release that contains the fixes.",
    }.get(kind, "")
    cves = p.get("cves") or []
    return (
        f"<h3>Task</h3><p>{_e(p.get('title'))}</p>"
        f"<h3>Details</h3>{_bullets(facts)}"
        f"<h3>What to change</h3>{_bullets(upgrades) or '<p>See the CVEs below.</p>'}"
        f"<h3>Images</h3>{_bullets(p.get('images') or [])}"
        f"<h3>CVEs this task resolves</h3>{_cve_table(cves)}"
        + (f"<h3>How to fix</h3><p>{_e(how)}</p>" if how else "")
        + "<p><i>Created and kept current automatically under the application's work item; it is closed when none of these CVEs is reported any more.</i></p>"
    )


def _pr_link(p: dict) -> str:
    label = f"#{_e(p.get('pr_id'))}"
    url = str(p.get("pr_url") or "")
    return f'<a href="{_e(url)}">{label}</a>' if url.startswith("https://") else label


def render_code_change(p: dict) -> str:
    plan = p.get("plan") or {}
    status = p.get("status")
    runbook = ""
    if p.get("recipe"):
        version = f" v{_e(p.get('runbook_version'))}" if p.get("runbook_version") else ""
        runbook = f"<p>Runbook: {_e(p.get('recipe'))}{version}." + (f" Chosen because: {_e(p.get('selection'))}" if p.get("selection") else "") + "</p>"
    if p.get("repository"):
        runbook += f"<p>Repository: {_e(p.get('repository'))}" + (f" (route {_e(p.get('route'))})" if p.get("route") else "") + "</p>"
    proposal = f"<p>Proposed by the CVE Remediation Agent: {_e(p.get('proposal'))}</p>" if p.get("proposal") else ""
    if proposal and p.get("evidence"):
        first = f"<p>First proposal: {_e(p.get('first_proposal'))}</p>" if p.get("first_proposal") else ""
        proposal = (
            f"{first}<p>The code analyser read the repository and found: {_e(p.get('evidence'))}</p>"
            f"<p>Revised by the CVE Remediation Agent: {_e(p.get('proposal'))}</p>"
        )
    if status == "pr_open":
        return (
            f"<p><b>Fix proposed as a pull request:</b> {_pr_link(p)} (branch {_e(p.get('branch'))}).</p>{proposal}"
            f"<p>Cause in the code: {_e(plan.get('root_cause'))}</p><p>Change: {_e(plan.get('summary'))}</p>{runbook}"
            "<p>A person must review and merge it; nothing changes until then.</p>"
        )
    if status == "dry_run":
        return (
            f"<p><b>Dry run:</b> the code analyser prepared this change but did not push it.</p>{proposal}"
            f"<p>Cause in the code: {_e(plan.get('root_cause'))}</p><p>Change: {_e(plan.get('summary'))}</p>{runbook}<pre>{_e(p.get('diff'))}</pre>"
        )
    if status == "source_remote":
        return (
            f"<p><b>No pull request was opened: the source is remote.</b> {_e(p.get('detail'))}</p>{proposal}{runbook}"
            "<p>The value is not set in a repository the code analyser may change, so the change has to be made where it is declared "
            "(for example by the team that owns the module, chart or registry). Raise it with that team; the application's owner is on this work item.</p>"
        )
    if status == "no_proposal":
        return f"<p><b>No fix was proposed:</b> {_e(p.get('detail'))}</p><p>The CVE Remediation Agent found no version to move to, so the code analyser was not asked.</p>"
    if status in ("repo_unresolved", "repo_ambiguous"):
        return (
            "<p><b>No pull request was opened:</b> "
            + ("no app of the repository map covers this workload." if status == "repo_unresolved" else "more than one repository claims this workload.")
            + f" {_e(p.get('detail'))}</p>"
            "<p>A runbook matched, but a change is only made once exactly one repository and configuration path own the workload. "
            "Add or correct an app in the repository map on the Runbooks page.</p>"
        )
    return f"<p><b>No pull request was opened:</b> the prepared change failed its checks. {_e(p.get('detail'))}</p>"


_CODE_CHANGE_STATES = {
    "merged": "was merged. The incident is expected to recover once it is deployed.",
    "abandoned": "was abandoned: the proposed fix was not taken.",
    "verified": "was merged and the incident recovered afterwards.",
    "not_effective": "was merged, but the condition is still observed. The cause may lie elsewhere.",
}


def render_comment(kind: str, p: dict) -> str:
    if kind == "vulnerability_app":
        tasks = _bullets(p.get("tasks") or [])
        return (
            f"<p><b>{_e(p.get('label'))} changed:</b> it now has {_e(p.get('cves_total'))} CVE(s) ({_e(p.get('critical'))} critical, {_e(p.get('high'))} high) in "
            f"{_e(p.get('images_total'))} image(s) and {_e(p.get('workloads_total'))} workload(s).</p>" + (f"<p>Remediation tasks:</p>{tasks}" if tasks else "")
        )
    if kind == "vulnerability_task":
        ids = ", ".join(c.get("cve_id", "") for c in (p.get("cves") or [])[:15])
        more = int(p.get("cves_total") or 0) - min(len(p.get("cves") or []), 15)
        return f"<p><b>This task changed:</b> it now resolves {_e(p.get('cves_total'))} CVE(s): {_e(ids)}" + (f" and {more} more" if more > 0 else "") + ".</p>"
    if kind == "vulnerability_task_state":
        pr = f" {_pr_link(p)}" if p.get("pr_id") else ""
        return f"<p><b>{_e(p.get('headline') or 'Status changed')}</b>{pr} {_e(p.get('reason') or '')}</p>"
    if kind == "vulnerability_superseded":
        links = [
            (f'<a href="{_e(a.get("ado_url"))}">#{_e(a.get("ado_id"))}</a> ' if a.get("ado_url") else "") + _e(a.get("label"))
            for a in p.get("applications") or []
        ]
        return (
            f"<p><b>Tracking moved to the applications.</b> Vulnerabilities are now tracked in one work item per application, with a task for each "
            f"remediation; {_e(p.get('cve_id'))} is part of the work item of every application that runs it.</p>"
            + ("<ul>" + "".join(f"<li>{link}</li>" for link in links) + "</ul>" if links else "<p>Those work items open within the daily limit.</p>")
            + "<p>This item is no longer kept current and closes by itself.</p>"
        )
    if kind == "code_change":
        return render_code_change(p)
    if kind == "code_change_state":
        return f"<p><b>Pull request {_pr_link(p)}</b> {_CODE_CHANGE_STATES.get(p.get('outcome'), 'changed state.')}</p>"
    if kind == "heartbeat":
        return (
            f"<p><b>Status update:</b> still observed after {_e(_duration(p.get('duration_seconds', 0)))}. "
            f"{_e(p.get('observation_count'))} observations across {_e(p.get('affected_pod_count'))} pod(s).</p>"
            f"<p>{_e(p.get('summary'))}</p>"
        )
    if kind == "severity_changed":
        return f"<p><b>Severity changed to {_e(p.get('sev'))}.</b></p><p>{_e(p.get('summary'))}</p>"
    if kind == "investigation":
        return render_findings(p.get("findings") or {}) or "<p>Analysis completed without actionable findings.</p>"
    if kind == "resolved":
        if p.get("failure_family") == "vulnerability":
            return (
                "<p><b>Closed.</b> The application no longer has a CVE of this ticket's severity in a running, scanned image (fixed, rebuilt "
                f"or no longer running) and it has stayed that way (open for {_e(_duration(p.get('duration_seconds', 0)))}).</p>"
            )
        return (
            f"<p><b>Recovered.</b> The condition stopped being reported and has stayed healthy "
            f"(open for {_e(_duration(p.get('duration_seconds', 0)))}). This does not prove a fix; the cause may still need follow-up.</p>"
        )
    if kind == "reopened":
        return "<p><b>Reopened.</b> The condition was observed again within the reopen window.</p>"
    if kind == "grouped":
        return (
            f"<p><b>Grouped under #{_e(p.get('parent_ado_id'))}: suspected node disruption.</b> Other workloads are failing on node "
            f"{_e(p.get('node'))} too, which suggests a shared cause but does not prove it. This ticket stays open and keeps its own "
            "recovery check; the parent ticket tracks the node.</p>"
        )
    return f"<p>{_e(p.get('summary', kind))}</p>"
