"""Outbox delivery: ticket actions to Azure DevOps and root-cause requests to strands-agent, plus the ADO reconciler.

A row is leased (attempts incremented, next_attempt_at pushed out) in a short transaction, delivered outside any
transaction, then finished in a second one. A crash mid-delivery therefore just lets the lease expire, and every
handler is idempotent (ticket creation looks the incident tag up first), so redelivery never duplicates a ticket.
"""
from __future__ import annotations

import json
import logging
import hashlib
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable

from .ado import AdoClient, DeliveryError, ado_severity, render_comment, render_description, render_task
from .events import utcnow
from .states import State

LOG = logging.getLogger("incident_engine")

ADO_ACTIONS = ("ado_create", "ado_comment", "ado_resolve", "ado_reopen", "ado_group_link", "ado_task_create", "ado_task_update", "ado_task_state")
AI_ACTIONS = ("investigate", "vuln_propose")
CODE_ACTIONS = ("code_change", "vuln_fix")

# An incident is worth a fix only while it is live; the analyser's answer is put on the ticket when it is something to act on.
CODE_CHANGE_STATES = (State.CANDIDATE.value, State.ACTIVE.value, State.MITIGATING.value)
_CODE_COMMENT_STATUSES = frozenset({"pr_open", "dry_run", "rejected", "repo_unresolved", "repo_ambiguous", "source_remote", "no_proposal"})
PROPOSAL_MAX = 340  # the analyser's brief cuts a recommendation at 400 characters and the proposal carries a 38-character lead-in

_UNPARSEABLE = "Unable to parse model output"


def code_change_payload(inc, findings: dict, ado_id: str | None) -> dict:
    """What the code analyser is asked: the incident, where it is and what the analysis found."""
    return {
        "incident_id": inc.id,
        "evidence_hash": findings.get("evidence_hash") or inc.last_evidence_hash or "0000",
        "ado_id": ado_id,
        "environment": inc.environment,
        "cluster": inc.cluster,
        "namespace": inc.namespace,
        "workload": inc.workload,
        "failure_family": inc.failure_family,
        "severity": inc.source_severity,
        "summary": inc.summary,
        "affected_pods": inc.affected_pods[:5],
        "findings": findings,
    }


@dataclass(frozen=True)
class WorkerSettings:
    lease_seconds: int = 120
    ai_lease_seconds: int = 300
    code_lease_seconds: int = 660
    max_attempts: int = 8
    backoff_base_seconds: int = 30
    backoff_max_seconds: int = 1800


class StrandsClient:
    """Asks strands-agent for a root-cause analysis; the engine decides when, strands only explains why."""

    def __init__(self, base_url: str, *, timeout: float = 420.0, opener: Callable | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._open = opener or urllib.request.urlopen

    def investigate(self, payload: dict) -> dict:
        return self._post("/investigate", payload)

    def propose_fix(self, payload: dict) -> dict:
        """The CVE Remediation Agent's proposal for one task: `{"status": "proposed", "proposal"}`, `"none"` or `"remote"`, each with a `detail`."""
        return self._post("/vulnerability-proposals", payload)

    def _post(self, path: str, payload: dict) -> dict:
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._open(request, timeout=self.timeout) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            raise DeliveryError(f"strands {path} returned {exc.code}", status=exc.code, retriable=exc.code >= 500 or exc.code == 429) from exc
        except Exception as exc:
            raise DeliveryError(f"strands {path} failed: {type(exc).__name__}: {exc}") from exc


class CodeAnalyserClient:
    """Asks the code analyser for a pull request that fixes an incident; the engine decides when, the analyser whether and how."""

    def __init__(self, base_url: str, *, timeout: float = 600.0, opener: Callable | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._open = opener or urllib.request.urlopen

    def _call(self, method: str, path: str, payload: dict | None = None) -> dict:
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode() if payload is not None else None,
            headers={"Content-Type": "application/json"},
            method=method,
        )
        try:
            with self._open(request, timeout=self.timeout) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            raise DeliveryError(f"code analyser {path} returned {exc.code}", status=exc.code, retriable=exc.code >= 500 or exc.code == 429) from exc
        except Exception as exc:
            raise DeliveryError(f"code analyser {path} failed: {type(exc).__name__}: {exc}") from exc

    def request_change(self, payload: dict) -> dict:
        return self._call("POST", "/v1/changes", payload)

    def latest_image(self, image: str) -> dict:
        return self._call("GET", f"/v1/latest-image?image={urllib.parse.quote(image, safe='')}")

    def latest_tool_release(self, name: str, current: str = "") -> dict:
        query = urllib.parse.urlencode({"name": name, **({"current": current} if current else {})})
        return self._call("GET", f"/v1/latest-tool-release?{query}")

    def pull_request(self, pr_id: int | str, repository: str | None = None) -> dict:
        query = f"?repository={urllib.parse.quote(repository, safe='')}" if repository else ""
        return self._call("GET", f"/v1/pull-requests/{int(pr_id)}{query}")

    def pull_request_stats(self, pr_id: int | str, repository: str) -> dict:
        """Lines added and removed, files and comments of one pull request."""
        return self._call("GET", f"/v1/pull-requests/{int(pr_id)}/stats?repository={urllib.parse.quote(repository, safe='')}")

    def renovate_pull_requests(self, top: int) -> list[dict]:
        """Renovate's pull requests, any state, in every repository it covers; one repository failing does not hide the others."""
        rows: list[dict] = []
        for repository in self._call("GET", "/v1/renovate").get("repositories") or []:
            query = urllib.parse.urlencode({"repository": repository, "status": "all", "kind": "renovate", "top": top})
            try:
                found = self._call("GET", f"/v1/pull-requests?{query}")
            except DeliveryError:
                continue
            rows += [{**pr, "repository": repository, "app": found.get("app") or repository} for pr in found.get("pull_requests") or []]
        return rows


class OutboxWorker:
    def __init__(
        self,
        store,
        *,
        ado: AdoClient | None = None,
        strands: StrandsClient | None = None,
        code: CodeAnalyserClient | None = None,
        policy=None,
        clock: Callable[[], datetime] = utcnow,
        settings: WorkerSettings = WorkerSettings(),
        vulnerability=None,
    ) -> None:
        self.store, self.ado, self.strands, self.code, self.policy, self.clock, self.settings = store, ado, strands, code, policy, clock, settings
        self.vulnerability = vulnerability

    def run_once(self, group: str, limit: int = 20) -> int:
        """Deliver up to `limit` rows of `group` ('ado', 'ai' or 'code'); returns how many were attempted."""
        if group == "ado":
            actions, lease, enabled = ADO_ACTIONS, self.settings.lease_seconds, self.ado is not None
        elif group == "code":
            actions, lease, enabled = CODE_ACTIONS, self.settings.code_lease_seconds, self.code is not None
        else:
            actions, lease, enabled = AI_ACTIONS, self.settings.ai_lease_seconds, self.strands is not None
        if not enabled:
            return 0
        done = 0
        while done < limit:
            with self.store.transaction() as tx:
                row = tx.claim_outbox(self.clock(), actions, lease)
            if row is None:
                break
            self._deliver(row)
            done += 1
        return done

    # ---------------------------------------------------------------- delivery
    def _deliver(self, row: dict) -> None:
        patch: dict = {}
        follow_ups: list[tuple[str, str, dict]] = []
        state, next_at, error = "sent", None, None
        try:
            patch, follow_ups = self._handle(row)
        except DeliveryError as exc:
            state, next_at, error = self._failure(row, exc)
        except Exception as exc:
            LOG.exception("outbox_handler_crashed id=%s action=%s", row["id"], row["action"])
            state, next_at, error = self._failure(row, DeliveryError(f"{type(exc).__name__}: {exc}"))
        now = self.clock()
        with self.store.transaction() as tx:
            if patch:
                tx.patch_incident(row["incident_id"], patch)
            for action, key, payload in follow_ups:
                if tx.enqueue_outbox(row["incident_id"], action, key, payload, "pending", now):
                    tx.add_event(row["incident_id"], now, "action_enqueued", "worker", {"action": action, "state": "pending", "key": key})
            kind = "action_delivered" if state == "sent" else "action_failed"
            tx.add_event(row["incident_id"], now, kind, "worker", {"action": row["action"], "state": state, "attempts": row["attempts"], "error": error})
            tx.finish_outbox(row["id"], state, next_at, error)
        if state == "dead" and row["action"] in ("vuln_propose", "vuln_fix") and self.vulnerability is not None:
            self._give_up_fix(row, error or "")
        LOG.info(json.dumps({"type": kind, "id": row["id"], "action": row["action"], "state": state, "attempts": row["attempts"], "error": error}))

    def _give_up_fix(self, row: dict, error: str) -> None:
        """A dead delivery must not leave its fix request in flight: it would hold one of the open slots for good."""
        fix_id = (row.get("payload") or {}).get("fix_id")
        if fix_id:
            self.vulnerability.record_fix_result(fix_id, {"status": "error", "detail": f"gave up after {row['attempts']} attempts: {error}"})

    def _failure(self, row: dict, exc: DeliveryError) -> tuple[str, datetime | None, str]:
        s = self.settings
        if not exc.retriable or row["attempts"] >= s.max_attempts:
            return "dead", None, str(exc)[:500]
        delay = min(s.backoff_base_seconds * 2 ** (row["attempts"] - 1), s.backoff_max_seconds)
        if exc.uncertain:  # the write may have landed: wait for ADO's search index before looking the ticket up again
            delay = max(delay, s.lease_seconds)
        return "failed", self.clock() + timedelta(seconds=delay), str(exc)[:500]

    def _handle(self, row: dict) -> tuple[dict, list]:
        inc = self.store.get_incident(row["incident_id"])
        if inc is None:
            raise DeliveryError("incident no longer exists", retriable=False)
        action, payload = row["action"], row["payload"]
        if action == "ado_create":
            patch = self._create(inc, payload)
            return patch, self._code_change_requests(inc, inc.findings, patch.get("ado_id") or inc.ado_id)
        if action == "investigate":
            return self._investigate(inc, payload)
        if action == "code_change":
            return self._code_change(inc, payload)
        if action == "vuln_fix":
            return self._vuln_fix(inc, payload)
        if action == "vuln_propose":
            return self._vuln_propose(inc, payload)
        if not inc.ado_id:
            raise DeliveryError("the incident has no ticket to update", retriable=False)
        if action == "ado_comment":
            self.ado.comment(inc.ado_id, render_comment(payload.get("kind", "comment"), payload))
            return {}, []
        if action == "ado_group_link":
            self.ado.add_related(inc.ado_id, payload["parent_ado_id"])
            self.ado.comment(inc.ado_id, render_comment("grouped", payload))
            return {}, []
        if action == "ado_resolve":
            self.ado.set_state(inc.ado_id, self.ado.resolved_state, render_comment("resolved", payload), resolution=inc.failure_family != "vulnerability")
            return {"ado_state": self.ado.resolved_state}, []
        if action == "ado_reopen":
            self.ado.set_state(inc.ado_id, self.ado.reopened_state, render_comment("reopened", payload))
            return {"ado_state": self.ado.reopened_state}, []
        if action == "ado_task_create":
            return self._task_create(inc, payload)
        if action == "ado_task_update":
            return self._task_update(inc, payload)
        if action == "ado_task_state":
            return self._task_state(inc, payload)
        raise DeliveryError(f"unknown action {action}", retriable=False)

    def _task(self, inc, payload: dict) -> dict:
        row = self.vulnerability.task_row(payload.get("app", ""), payload["task_key"]) if self.vulnerability is not None else None
        if row is None or not row.get("ado_id"):
            raise DeliveryError("the task has no work item yet", retriable=False)
        return row

    def _task_create(self, inc, payload: dict) -> tuple[dict, list]:
        if self.vulnerability is None:
            raise DeliveryError("vulnerability management is not enabled", retriable=False)
        row = self.vulnerability.task_row(payload["app"], payload["task_key"])
        if row and row.get("ado_id"):
            return {}, []
        tag = f"vtask-{inc.id}-{hashlib.sha256(payload['task_key'].encode()).hexdigest()[:8]}"
        task = self.ado.find_by_tag(tag)
        if task is None:
            tags = ["sre-incident", "sre-vulnerability", tag, f"app:{payload.get('label', '')}"] + ([f"owner:{payload['owner']}"] if payload.get("owner") else [])
            task = self.ado.create_task(parent_id=inc.ado_id, title=payload["title"], description=render_task(payload), tags=tags)
        self.vulnerability.record_task(inc.id, payload, ado_id=task["id"], ado_url=task["url"], state="open")
        return {}, []

    def _task_update(self, inc, payload: dict) -> tuple[dict, list]:
        row = self._task(inc, payload)
        self.ado.comment(row["ado_id"], render_comment("vulnerability_task", payload))
        self.vulnerability.record_task(inc.id, payload, ado_id=None, ado_url=None)
        return {}, []

    def _task_state(self, inc, payload: dict) -> tuple[dict, list]:
        row = self._task(inc, payload)
        key = payload["state"]
        headline = payload.get("headline") or {"done": "Done", "open": "Reopened", "active": "In progress"}.get(key, "Status changed")
        self.ado.set_task_state(row["ado_id"], key, render_comment("vulnerability_task_state", {**payload, "headline": headline}))
        self.vulnerability.record_task(inc.id, payload, ado_id=None, ado_url=None, state=key)
        return {}, []

    def _create(self, inc, payload: dict) -> dict:
        if inc.ado_id:
            return {}
        ticket = self.ado.find_by_tag(inc.id)
        if ticket is None:
            body = {**payload, "findings": inc.findings or payload.get("findings") or {}}
            tags = ["sre-incident", inc.id]
            if inc.failure_family == "vulnerability":  # the workload of a vulnerability incident is its application
                tags += ["sre-vulnerability"]
                detail = self.vulnerability.ticket_detail_for(inc) if self.vulnerability is not None else None
                if detail:
                    body["vulnerability"] = detail
                    tags += [f"app:{detail['label']}"] + ([f"owner:{detail['owner']}"] if detail.get("owner") else [])
                ticket = self.ado.create_pbi(title=payload["title"], description=render_description(body), tags=tags)
            else:
                ticket = self.ado.create_bug(
                    title=payload["title"],
                    description=render_description(body),
                    tags=tags,
                    severity=ado_severity(payload.get("sev", "")),
                )
        for related in payload.get("related_ado_ids") or []:
            try:
                self.ado.add_related(ticket["id"], related)
            except DeliveryError as exc:
                LOG.warning("ado_related_link_failed ticket=%s related=%s error=%s", ticket["id"], related, exc)
        return {"ado_id": ticket["id"], "ado_url": ticket["url"], "ado_state": ticket.get("state")}

    def _investigate(self, inc, payload: dict) -> tuple[dict, list]:
        findings = self.strands.investigate(payload)
        causes = findings.get("root_causes")
        if not isinstance(causes, list) or not causes or causes == [_UNPARSEABLE]:
            raise DeliveryError("the analysis returned no usable findings")
        findings = {**findings, "analyzed_at": self.clock().isoformat(), "evidence_hash": payload.get("evidence_hash")}
        inc = self.store.get_incident(inc.id) or inc  # the analysis takes a minute: the ticket may have been requested meanwhile
        follow_ups = []
        if inc.ticket_requested_at and not inc.ado_closed:
            body = {"kind": "investigation", "incident_id": inc.id, "findings": findings}
            follow_ups.append(("ado_comment", f"{inc.id}:rca:{payload.get('evidence_hash')}", body))
        follow_ups += self._code_change_requests(inc, findings, inc.ado_id)
        return {"findings": findings}, follow_ups

    def _code_change_requests(self, inc, findings: dict, ado_id: str | None) -> list[tuple[str, str, dict]]:
        """Ask for a fix once the analysis is in, the policy allows this failure and the incident has a ticket to link the pull request to.

        Called when the analysis lands and when the ticket is created, whichever comes second; the per-incident key makes the second a no-op."""
        if self.code is None or self.policy is None or not ado_id or inc.code_change or inc.state not in CODE_CHANGE_STATES or not findings.get("root_causes"):
            return []
        if findings.get("investigation_status") == "partial":  # evidence is missing: a person decides, not a pull request
            return []
        if not self.policy.resolve(inc.namespace, inc.workload, inc.failure_family).code_change.allows(inc.failure_family, findings.get("confidence")):
            return []
        return [("code_change", f"{inc.id}:code_change", code_change_payload(inc, findings, ado_id))]

    def _fix_comment(self, inc, payload: dict, result: dict) -> list[tuple[str, str, dict]]:
        """The ticket's comment about what became of a fix request, when the answer is something to act on."""
        status = str(result.get("status") or "unknown")
        if not inc.ado_id or status not in _CODE_COMMENT_STATUSES:
            return []
        record = {k: result[k] for k in ("recipe", "runbook_version", "selection", "repository", "route", "branch", "pr_id", "pr_url") if result.get(k) is not None}
        body = {
            "kind": "code_change", "incident_id": inc.id, **record, "status": status, "detail": str(result.get("detail") or "")[:300],
            "plan": result.get("plan"), "diff": result.get("diff"), "proposal": payload.get("proposal") or "",
            "evidence": payload.get("evidence") or "", "first_proposal": payload.get("first_proposal") or "",
        }
        return [("ado_comment", f"{inc.id}:vfix:{payload['fix_id']}:{status}", body)]

    def _vuln_propose(self, inc, payload: dict) -> tuple[dict, list]:
        """The CVE Remediation Agent proposes the change; the analyser is asked only with a proposal. A task it has no fix for, or whose
        image comes from a registry it cannot reach (remote), ends here with that answer."""
        if self.vulnerability is None:
            raise DeliveryError("vulnerability management is not enabled", retriable=False)
        fix_id = payload["fix_id"]
        answer = self.strands.propose_fix(payload)
        status, text = str(answer.get("status") or ""), " ".join(str(answer.get("proposal") or "").split())[:PROPOSAL_MAX]
        if status == "proposed" and text:
            self.vulnerability.record_proposal(fix_id, text)
            second = int(payload.get("round") or 1) > 1
            return {}, [("vuln_fix", f"{inc.id}:vfix:{fix_id}" + (":r2" if second else ""), {**payload, "proposal": text})]
        detail = " ".join(str(answer.get("detail") or "the agent gave no reason").split())[:300]
        result = {"status": "source_remote" if status == "remote" else "no_proposal", "detail": detail}
        self.vulnerability.record_fix_result(fix_id, result)
        return {}, self._fix_comment(inc, payload, result)

    def _vuln_fix(self, inc, payload: dict) -> tuple[dict, list]:
        """One pull request asked for a CVE in an image: the answer goes on the fix request row, not on the incident's single code change."""
        change, proposal = payload["change"], payload.get("proposal") or ""
        second = int(payload.get("round") or 1) > 1
        if proposal:  # after the person's own words, before the task's generic advice
            recommendations = list(change["findings"].get("recommendations") or [])
            lead = "Revised fix" if second else "Proposed fix"
            recommendations.insert(1 if recommendations and recommendations[0].startswith("Requested by") else 0, f"{lead} (CVE Remediation Agent): {proposal}")
            change = {**change, "findings": {**change["findings"], "recommendations": recommendations}}
        result = self.code.request_change(change)
        if result.get("status") == "revise":  # the repository shows something else than the proposal assumed: the agent gets one more go with that evidence
            evidence = " ".join(str(result.get("detail") or "").split())[:300]
            if not second and proposal and self.vulnerability is not None and self.vulnerability.proposals:
                self.vulnerability.record_revision(payload["fix_id"], evidence)
                again = {k: v for k, v in payload.items() if k != "proposal"}
                return {}, [("vuln_propose", f"{inc.id}:vprop:{payload['fix_id']}:r2", {**again, "round": 2, "evidence": evidence, "first_proposal": proposal})]
            result = {**result, "status": "no_change", "detail": f"the code analyser does not agree with the proposal and found: {evidence}"[:300]}
        status = str(result.get("status") or "unknown")
        if self.vulnerability is not None:
            self.vulnerability.record_fix_result(payload["fix_id"], result)
        follow_ups = self._fix_comment(inc, payload, result)
        if status == "pr_open" and self.vulnerability is not None and self.vulnerability.task_for_fix(payload.get("app", ""), payload.get("task_key", "")):
            short = hashlib.sha256(payload["task_key"].encode()).hexdigest()[:8]
            follow_ups.append(
                (
                    "ado_task_state", f"{inc.id}:vtask:{short}:pr:{payload['fix_id']}",
                    {"app": payload["app"], "task_key": payload["task_key"], "state": "active", "headline": "Pull request raised", "pr_id": result.get("pr_id"),
                     "pr_url": result.get("pr_url"), "reason": "A person reviews and merges it; the task closes when the CVEs are gone from the running image."},
                )
            )
        return {}, follow_ups

    def _code_change(self, inc, payload: dict) -> tuple[dict, list]:
        result = self.code.request_change(payload)
        status = str(result.get("status") or "unknown")
        now = self.clock().isoformat()
        record = {k: result[k] for k in ("recipe", "runbook_version", "selection", "repository", "route", "branch", "pr_id", "pr_url") if result.get(k) is not None}
        record.update(status=status, detail=str(result.get("detail") or "")[:300], requested_at=now, evidence_hash=payload.get("evidence_hash"))
        if status == "merged":
            record["merged_at"] = now
        follow_ups = []
        if inc.ado_id and status in _CODE_COMMENT_STATUSES:
            body = {"kind": "code_change", "incident_id": inc.id, **record, "plan": result.get("plan"), "diff": result.get("diff")}
            follow_ups.append(("ado_comment", f"{inc.id}:code_change:{status}", body))
        return {"code_change": record}, follow_ups


# ------------------------------------------------------------------- reconciler
def reconcile_tickets(store, ado: AdoClient, *, completed_states: frozenset[str], clock: Callable[[], datetime] = utcnow, limit: int = 200) -> dict:
    """Notice manual edits in ADO (state, assignee) and stop fighting a human who closed the ticket."""
    tickets = store.list_ticketed(limit)
    items = ado.get_items([t.ado_id for t in tickets])
    changed = 0
    for ticket in tickets:
        item = items.get(str(ticket.ado_id))
        if item is None:
            continue
        with store.transaction() as tx:
            current, now = tx.get_incident(ticket.id), clock()
            patch: dict = {}
            events: list[tuple[str, dict]] = []
            state = item.get("state")
            if state and state != current.ado_state:
                patch["ado_state"] = state
                events.append(("ado_state_changed", {"from": current.ado_state, "to": state}))
                was_done, is_done = current.ado_state in completed_states, state in completed_states
                if is_done and not was_done and not current.ado_closed:
                    patch["ado_closed"] = True
                    events.append(("ado_manually_closed", {"state": state}))
                elif was_done and not is_done and current.ado_closed:
                    patch["ado_closed"] = False
                    events.append(("ado_manually_reopened", {"state": state}))
            if item.get("assignee") != current.owner:
                patch["owner"] = item.get("assignee")
                events.append(("ado_owner_changed", {"from": current.owner, "to": item.get("assignee")}))
            if patch:
                tx.patch_incident(current.id, patch)
                for kind, evidence in events:
                    tx.add_event(current.id, now, kind, "reconciler", evidence)
                changed += 1
    return {"checked": len(tickets), "changed": changed}


def reconcile_code_changes(store, code: CodeAnalyserClient, *, policy, clock: Callable[[], datetime] = utcnow, limit: int = 100) -> dict:
    """Follow each pull request to its end: merged or abandoned, and whether the incident recovered after the merge."""
    followed = changed = 0
    for tracked in store.list_code_changes(limit):
        followed += 1
        record, now = dict(tracked.code_change), clock()
        outcomes: list[str] = []
        if record.get("status") == "pr_open" and record.get("pr_id") is not None:
            try:
                state = code.pull_request(record["pr_id"], record.get("repository")).get("status")
            except DeliveryError as exc:
                LOG.warning("code_change_poll_failed incident=%s pr=%s error=%s", tracked.id, record["pr_id"], exc)
                continue
            if state == "merged":
                record.update(status="merged", merged_at=now.isoformat())
                outcomes.append("merged")
            elif state == "abandoned":
                record["status"] = "abandoned"
                outcomes.append("abandoned")
        if record.get("status") == "merged" and record.get("merged_at"):
            merged_at = datetime.fromisoformat(record["merged_at"])
            window = policy.resolve(tracked.namespace, tracked.workload, tracked.failure_family).code_change.verify_after_seconds
            if tracked.state in (State.RESOLVED.value, State.CLOSED.value) and tracked.recovered_at and tracked.recovered_at >= merged_at:
                record.update(status="verified", verified_at=now.isoformat())
                outcomes.append("verified")
            elif tracked.active_sources and not record.get("not_effective_at") and (now - merged_at).total_seconds() >= window:
                record["not_effective_at"] = now.isoformat()
                outcomes.append("not_effective")
        if not outcomes:
            continue
        with store.transaction() as tx:
            tx.patch_incident(tracked.id, {"code_change": record})
            for outcome in outcomes:
                kind = {"verified": "fix_verified", "not_effective": "fix_not_effective"}.get(outcome, f"code_change_{outcome}")
                tx.add_event(tracked.id, now, kind, "reconciler", {"pr_id": record.get("pr_id"), "pr_url": record.get("pr_url")})
                if tracked.ado_id:
                    body = {"kind": "code_change_state", "incident_id": tracked.id, "outcome": outcome, "pr_id": record.get("pr_id"), "pr_url": record.get("pr_url")}
                    tx.enqueue_outbox(tracked.id, "ado_comment", f"{tracked.id}:code_change_state:{outcome}", body, "pending", now)
        changed += 1
    return {"code_changes_followed": followed, "code_changes_updated": changed}
