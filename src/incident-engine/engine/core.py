"""Deterministic incident lifecycle: correlation, episodes, state machine, timers and the transactional outbox.

Everything here is rule-driven. The LLM never decides whether an incident exists, when a ticket is warranted
or when an incident is resolved; it is only asked (via the outbox) to explain why.
"""
from __future__ import annotations

import hashlib
import json
import logging
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable, Iterable

from .events import SEVERITY_RANK, SYMPTOM_FAMILIES, Event, as_utc, utcnow
from .exceptions import ExceptionBook
from .model import DuplicateEpisode, Incident
from .outbox import CODE_CHANGE_STATES, code_change_payload
from .policy import Policy, ResolvedPolicy, SevPolicy
from .states import UNHEALTHY_STATES, State, check_transition

LOG = logging.getLogger("incident_engine")

MAX_AFFECTED_PODS = 200
MAX_LEGACY_KEYS = 20
MAX_SOURCE_NODES = 20
GROUP_FAMILY = "node_disruption"
VULN_FAMILY = "vulnerability"
GROUP_RELATION = "shared_node"
NODE_PREFIX = "node/"
_UNHEALTHY = frozenset(s.value for s in UNHEALTHY_STATES)

FAMILY_TITLES = {
    "oom": "OOMKilled - memory limit exceeded",
    "crashloop": "CrashLoopBackOff - repeated crashes",
    "image_or_config": "Image pull or container configuration error",
    "scheduling": "Pods stuck Pending / unschedulable",
    "restarts": "Elevated pod restarts",
    "log_error": "Error patterns in application logs",
    "replicas_unavailable": "Replicas unavailable",
    VULN_FAMILY: "vulnerability remediation",
    GROUP_FAMILY: "Suspected node disruption - several workloads failing on one node",
}


@dataclass
class IngestResult:
    incident_id: str | None
    state: str | None
    duplicate: bool = False
    created: bool = False


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _parse(value: str) -> datetime:
    return as_utc(datetime.fromisoformat(value))


def _legacy_time(value: object, default: datetime) -> datetime:
    try:
        return as_utc(datetime.fromisoformat(str(value).replace("Z", "+00:00")))
    except (TypeError, ValueError):
        return default


class Engine:
    def __init__(
        self,
        store,
        policy: Policy,
        *,
        mode: str = "shadow",
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        if mode not in ("shadow", "active"):
            raise ValueError("mode must be 'shadow' or 'active'")
        self.store = store
        self.policy = policy
        self.mode = mode
        self.clock = clock
        self.exceptions = ExceptionBook(store)

    # ------------------------------------------------------------------ ingest
    def ingest(self, event: Event, *, fingerprint: str | None = None) -> IngestResult:
        event = event.normalized()
        fp = fingerprint or self._route(event)
        with self.store.transaction() as tx:
            tx.lock(fp)
            now = self.clock()
            signal_id = tx.insert_signal(event, fp, now)
            if signal_id is None:
                return IngestResult(None, None, duplicate=True)
            inc = tx.latest_incident(fp)
            if event.kind == "healthy":
                result = self._on_healthy(tx, inc, event, now)
            else:
                result = self._on_unhealthy(tx, inc, event, fp, now)
            if result.incident_id:
                tx.set_signal_incident(signal_id, result.incident_id)
            return result

    def _route(self, event: Event) -> str:
        """Fingerprint of the incident this event belongs to: its own, except that a generic symptom joins a live incident of the
        same workload (the lookup is advisory, the fingerprint lock below does the serializing), and a recovery goes to whichever
        incident tracks its source key."""
        own = event.fingerprint()
        healthy = event.kind == "healthy"
        if not event.workload or not (healthy or event.failure_family in SYMPTOM_FAMILIES):
            return own
        candidates = self.store.workload_incidents(event.environment, event.cluster, event.namespace, event.workload)
        if healthy:
            holders = [c for c in candidates if event.source_key and event.source_key in c.active_sources]
            return next((c.fingerprint for c in holders if c.fingerprint == own), holders[0].fingerprint if holders else own)
        pol = self.policy.resolve(event.namespace, event.workload, event.failure_family)
        live = [c for c in candidates if not self._episode_over(c, event.event_time, pol)]
        if not live or any(c.fingerprint == own for c in live):
            return own
        return live[0].fingerprint  # candidates are ordered oldest first

    def _on_unhealthy(self, tx, inc: Incident | None, event: Event, fp: str, now: datetime) -> IngestResult:
        pol = self.policy.resolve(event.namespace, event.workload, event.failure_family)
        t = event.event_time
        prev: Incident | None = None
        if inc is not None and self._episode_over(inc, t, pol):
            if inc.state == State.RESOLVED.value:
                self._transition(tx, inc, State.CLOSED, now, "reopen_window_elapsed")
                inc.closed_at = now
                inc.next_evaluation_at = None
                tx.save_incident(inc)
            prev, inc = inc, None

        created = inc is None
        if created:
            inc = self._build_episode(tx, prev, event, fp, pol, now)
        else:
            self._rejoin(tx, inc, pol, now)
        self._absorb(tx, inc, event, pol, now)
        if created:
            self._reuse_findings(tx, inc, pol, now)

        if created:
            tx.create_incident(inc)
            tx.add_event(inc.id, now, "opened", "engine", {"episode": inc.episode, "promoted": inc.promoted, "sev": inc.sev})
            if inc.findings.get("reused_from"):
                tx.add_event(inc.id, now, "findings_reused", "engine", {"from": inc.findings["reused_from"]})
            if prev is not None:
                tx.add_link(prev.id, inc.id, "recurrence_of")
        else:
            tx.save_incident(inc)
        return IngestResult(inc.id, inc.state, created=created)

    def _on_healthy(self, tx, inc: Incident | None, event: Event, now: datetime) -> IngestResult:
        if inc is None:
            return IngestResult(None, None)
        self._drop_source(tx, inc, event.source_key or inc.fingerprint, event.event_time, now)
        return IngestResult(inc.id, inc.state)

    # --------------------------------------------------------------- reconcile
    def reconcile(self, source: str, cluster: str, active_keys: Iterable[str], at: datetime | None = None) -> dict:
        """Apply a source's full list of currently-unhealthy keys: refresh the ones still listed, recover the rest."""
        at = at or self.clock()
        listed = set(active_keys)
        refreshed = recovered = 0
        for incident_id, fp, key in self.store.unhealthy_source_keys(source, cluster):
            with self.store.transaction() as tx:
                tx.lock(fp)
                now = self.clock()
                inc = tx.latest_incident(fp)
                meta = inc.active_sources.get(key) if inc else None
                if inc is None or inc.id != incident_id or meta is None or meta.get("source") != source:
                    continue
                if key in listed:
                    meta["at"] = max(_parse(meta["at"]), at).isoformat()
                    tx.save_incident(inc)
                    refreshed += 1
                else:
                    self._drop_source(tx, inc, key, at, now)
                    recovered += 1
        return {"refreshed": refreshed, "recovered": recovered}

    # ------------------------------------------------------------------ timers
    def evaluate_due(self, limit: int = 200) -> int:
        done = 0
        while done < limit:
            with self.store.transaction() as tx:
                now = self.clock()
                inc = tx.claim_due(now)
                if inc is None:
                    return done
                self._evaluate(tx, inc, now)
            done += 1
        return done

    def _evaluate(self, tx, inc: Incident, now: datetime) -> None:
        pol = self.policy.resolve(inc.namespace, inc.workload, inc.failure_family)
        sevpol = pol.for_severity(inc.source_severity)
        rec = pol.recurrence

        if inc.state in _UNHEALTHY:
            self._prune_stale(inc, pol, now)
            if not inc.active_sources:
                self._recover(tx, inc, now, "stale")

        state = inc.state
        if state == State.OBSERVED.value:
            elapsed = (now - inc.first_seen).total_seconds()
            if inc.promoted or (elapsed >= sevpol.confirm_seconds and inc.observation_count >= sevpol.min_observations):
                self._transition(tx, inc, State.CANDIDATE, now, "confirmed")
                state = State.CANDIDATE.value

        if state == State.CANDIDATE.value:
            if self._ticket_due(inc, pol, sevpol, now) and not self._held_by_group(tx, inc, now):
                self._transition(tx, inc, State.ACTIVE, now, "ticket_threshold")
                self._request_ticket(tx, inc, now)
        elif state == State.ACTIVE.value:
            self._heartbeat(tx, inc, sevpol, now)
        elif state == State.VERIFYING.value:
            if inc.recovered_at and (now - inc.recovered_at).total_seconds() >= rec.stability_seconds:
                self._transition(tx, inc, State.RESOLVED, now, "stable")
                inc.resolved_at = now
                if inc.ticket_requested_at and not inc.ado_closed:
                    inc.ado_closed = True
                    payload = {
                        "incident_id": inc.id,
                        "failure_family": inc.failure_family,
                        "resolved_at": _iso(now),
                        "duration_seconds": int((now - inc.first_seen).total_seconds()),
                    }
                    self._enqueue(tx, inc, "ado_resolve", f"{inc.id}:resolve:{inc.reopen_count}", payload, now)
        elif state == State.RESOLVED.value:
            if inc.resolved_at and (now - inc.resolved_at).total_seconds() >= rec.reopen_window_seconds:
                self._transition(tx, inc, State.CLOSED, now, "reopen_window_elapsed")
                inc.closed_at = now

        if inc.state in (State.CLOSED.value, State.TRANSIENT_RESOLVED.value):
            inc.next_evaluation_at = None
        else:
            self._maybe_investigate(tx, inc, pol, now)
            inc.next_evaluation_at = now + timedelta(seconds=pol.evaluation_interval_seconds)
        tx.save_incident(inc)

    def _maybe_investigate(self, tx, inc: Incident, pol: ResolvedPolicy, now: datetime) -> None:
        """Ask for a root-cause analysis once an incident is confirmed, then only when its evidence materially changes."""
        if inc.state not in (State.CANDIDATE.value, State.ACTIVE.value, State.MITIGATING.value) or not inc.active_sources:
            return
        rule = pol.investigation
        if inc.investigation_count >= rule.max_per_incident:
            return
        digest = self._evidence_hash(inc)
        if digest == inc.last_evidence_hash:
            return
        if inc.last_investigated_at and (now - inc.last_investigated_at).total_seconds() < rule.min_interval_seconds:
            return
        if self._enqueue(tx, inc, "investigate", f"{inc.id}:investigate:{digest}", self._investigate_payload(inc, digest), now):
            inc.investigation_count += 1
        inc.last_evidence_hash = digest
        inc.last_investigated_at = now

    def _reuse_findings(self, tx, inc: Incident, pol: ResolvedPolicy, now: datetime) -> None:
        """A recurrence of an analysed problem starts from the earlier findings instead of paying for the same analysis again.

        The time and count of the analysis are inherited, so the reuse window is measured from the real analysis and a flapping
        fingerprint cannot refill its budget by opening a new episode."""
        window = pol.investigation.reuse_findings_seconds
        prior = tx.latest_analyzed(inc.fingerprint, now - timedelta(seconds=window)) if window else None
        if prior is None:
            return
        inc.findings = {**prior.findings, "reused_from": prior.findings.get("reused_from") or prior.id}
        inc.investigation_count = prior.investigation_count
        inc.last_investigated_at = prior.last_investigated_at
        inc.last_evidence_hash = self._evidence_hash(inc)

    def _prune_stale(self, inc: Incident, pol: ResolvedPolicy, now: datetime) -> None:
        for key, meta in list(inc.active_sources.items()):
            limit = pol.stale_seconds(meta.get("source", ""))
            if limit and (now - _parse(meta["at"])).total_seconds() > limit:
                del inc.active_sources[key]

    def _ticket_due(self, inc: Incident, pol: ResolvedPolicy, sevpol: SevPolicy, now: datetime) -> bool:
        if not inc.active_sources or inc.observation_count < sevpol.min_observations:
            return False
        promote = pol.recurrence.promote_repeat_count
        if inc.promoted or (promote and inc.flap_count + inc.reopen_count >= promote):
            return True
        if sevpol.ticket_after_seconds is None:
            return False
        return (now - inc.first_seen).total_seconds() >= sevpol.ticket_after_seconds

    def _request_ticket(self, tx, inc: Incident, now: datetime) -> None:
        related: list[str] = []
        for parent_id in tx.parent_ids(inc.id, "recurrence_of"):
            parent = tx.get_incident(parent_id)
            if parent is not None and parent.ado_id:
                related.append(parent.ado_id)
        inc.ticket_requested_at = now
        inc.last_heartbeat_at = now
        self._enqueue(tx, inc, "ado_create", f"{inc.id}:create", self._ticket_payload(inc, related), now)

    def _heartbeat(self, tx, inc: Incident, sevpol: SevPolicy, now: datetime) -> None:
        interval = sevpol.heartbeat_seconds
        if not interval or not inc.ticket_requested_at or inc.ado_closed or not inc.active_sources:
            return
        last = inc.last_heartbeat_at or inc.ticket_requested_at
        if (now - last).total_seconds() < interval:
            return
        payload = {
            "kind": "heartbeat",
            "incident_id": inc.id,
            "summary": inc.summary,
            "observation_count": inc.observation_count,
            "affected_pod_count": len(inc.affected_pods),
            "duration_seconds": int((now - inc.first_seen).total_seconds()),
        }
        self._enqueue(tx, inc, "ado_comment", f"{inc.id}:hb:{int(now.timestamp() // interval)}", payload, now)
        inc.last_heartbeat_at = now

    # ------------------------------------------------------- shared-node groups
    def _held_by_group(self, tx, inc: Incident, now: datetime) -> bool:
        """A child waits for its group's ticket instead of opening its own, unless it is critical on its own or the node recovered long ago."""
        rule = self.policy.resolve("", "").node_grouping
        if not inc.group_id or not rule.enabled:
            return False
        override = rule.ticket_override_severity
        if override and inc.failure_family not in rule.evidence_families and SEVERITY_RANK[inc.source_severity] >= SEVERITY_RANK[override]:
            return False
        parent = tx.get_incident(inc.group_id)
        if parent is None:
            return False
        if parent.state in _UNHEALTHY:
            return True
        return parent.recovered_at is not None and (now - parent.recovered_at).total_seconds() < rule.release_after_seconds

    @staticmethod
    def _nodes_of(inc: Incident) -> set[str]:
        nodes = {n for meta in inc.active_sources.values() for n in meta.get("nodes") or ()}
        if inc.workload.startswith(NODE_PREFIX):
            nodes.add(inc.workload.removeprefix(NODE_PREFIX))
        return nodes

    def evaluate_groups(self) -> int:
        """Link incidents that are unhealthy on the same node under one suspected-node-disruption parent; returns the nodes acted on.

        Shared placement suggests a cause, it does not prove one: the parent is a hypothesis, the children keep their own recovery."""
        rule = self.policy.resolve("", "").node_grouping
        if not rule.enabled:
            return 0
        by_node: dict[tuple[str, str, str], list[Incident]] = {}
        parents: dict[tuple[str, str, str], Incident] = {}
        for inc in self.store.list_incidents(sorted(_UNHEALTHY), 1000):
            if inc.failure_family == GROUP_FAMILY:
                parents[(inc.environment, inc.cluster, inc.workload.removeprefix(NODE_PREFIX))] = inc
            elif inc.active_sources:
                for node in self._nodes_of(inc):
                    by_node.setdefault((inc.environment, inc.cluster, node), []).append(inc)
        acted = 0
        for key in sorted(by_node.keys() | parents.keys()):
            try:
                acted += self._group_node(key, by_node.get(key, []), parents.get(key), rule)
            except Exception:
                LOG.exception("node_group_failed node=%s", key)
        return acted

    @staticmethod
    def _trigger_set(workloads: list[Incident], evidence: list[Incident], rule) -> list[Incident] | None:
        """The incidents that justify a new group, or None. Needs a burst of distinct workloads across namespaces, or node evidence plus a few."""
        window = timedelta(seconds=rule.window_seconds)
        ordered = sorted(workloads, key=lambda i: i.first_seen)

        def fresh(span: list[Incident]) -> list[Incident]:
            return [e for e in evidence if any(abs(e.first_seen - i.first_seen) <= window for i in span)]

        for start in ordered:
            span = [i for i in ordered if start.first_seen <= i.first_seen <= start.first_seen + window]
            if len({(i.namespace, i.workload) for i in span}) >= rule.min_workloads and len({i.namespace for i in span}) >= rule.min_namespaces:
                return span + fresh(span)
        for node_signal in sorted(evidence, key=lambda i: i.first_seen):
            near = [i for i in ordered if abs(i.first_seen - node_signal.first_seen) <= window]
            if len({(i.namespace, i.workload) for i in near}) >= rule.evidence_min_workloads:
                return near + fresh(near)
        return None

    def _group_node(self, key: tuple[str, str, str], members: list[Incident], parent: Incident | None, rule) -> bool:
        environment, cluster, node = key
        now = self.clock()
        scope = f"{NODE_PREFIX}{node}"
        parent_id = parent.id if parent else None
        eligible = [i for i in members if i.group_id in (None, parent_id)]
        evidence = [i for i in eligible if i.workload == scope and i.failure_family in rule.evidence_families]
        evidence_ids = {i.id for i in evidence}
        workloads = [i for i in eligible if i.id not in evidence_ids and i.workload and not i.workload.startswith(NODE_PREFIX)]
        window = timedelta(seconds=rule.window_seconds)

        if parent is None:
            chosen = attach = self._trigger_set(workloads, evidence, rule)
            if not chosen:
                return False
        else:
            attach = [i for i in evidence + workloads if i.group_id is None and i.first_seen >= parent.first_seen - window]
            chosen = [i for i in evidence + workloads if i.group_id == parent.id] + attach
            distinct = {(i.namespace, i.workload) for i in chosen if i.id not in evidence_ids}
            if len(distinct) < rule.keep_min_workloads and not any(i.id in evidence_ids for i in chosen):
                return self._end_group(parent, node, now)

        names = sorted({f"{i.namespace}/{i.workload}" for i in chosen if i.id not in evidence_ids})
        namespaces = {i.namespace for i in chosen if i.id not in evidence_ids}
        shown = ", ".join(names[:8]) + (f" and {len(names) - 8} more" if len(names) > 8 else "")
        summary = f"Suspected node disruption: {len(names)} workload(s) in {len(namespaces)} namespace(s) are failing on node {node} ({shown})."
        signals = sorted({i.failure_family.removeprefix("alert:") for i in chosen if i.id in evidence_ids})
        if signals:
            summary += f" Node signal: {', '.join(signals)}."
        event = Event(
            source="group",
            source_id=f"{environment}/{cluster}/{node}@{int(now.timestamp())}",
            source_key=f"group:{node}",
            event_time=now,
            cluster=cluster,
            environment=environment,
            workload=scope,
            node=node,
            failure_family=GROUP_FAMILY,
            severity=max((i.source_severity for i in chosen), key=SEVERITY_RANK.__getitem__),
            summary=summary,
        ).normalized()
        fp = event.fingerprint()
        with self.store.transaction() as tx:
            tx.lock(fp)
            group_id = self._on_unhealthy(tx, tx.latest_incident(fp), event, fp, now).incident_id
            attached = []
            for child in attach:
                fresh = tx.get_incident(child.id)
                if fresh is None or fresh.group_id is not None:
                    continue
                tx.patch_incident(child.id, {"group_id": group_id})
                tx.add_link(group_id, child.id, GROUP_RELATION)
                tx.add_event(child.id, now, "grouped", "engine", {"parent": group_id, "node": node})
                attached.append(child.id)
            if attached:
                tx.add_event(group_id, now, "children_grouped", "engine", {"node": node, "children": attached})
            self._link_ticketed_children(tx, group_id, [i.id for i in chosen], node, now)
        return True

    def _end_group(self, parent: Incident, node: str, now: datetime) -> bool:
        """The node no longer looks disrupted: the parent starts its normal recovery check (children are not touched)."""
        source_key = f"group:{node}"
        with self.store.transaction() as tx:
            tx.lock(parent.fingerprint)
            fresh = tx.latest_incident(parent.fingerprint)
            if fresh is None or fresh.state not in _UNHEALTHY or source_key not in fresh.active_sources:
                return False
            self._drop_source(tx, fresh, source_key, now, now)
        return True

    def _link_ticketed_children(self, tx, group_id: str, child_ids: list[str], node: str, now: datetime) -> None:
        """Children that already have a ticket get linked to the parent's ticket and a comment, once both tickets exist."""
        parent = tx.get_incident(group_id)
        if parent is None or not parent.ado_id:
            return
        for child_id in child_ids:
            child = tx.get_incident(child_id)
            if child is None or not child.ado_id or child.group_id != group_id:
                continue
            payload = {"incident_id": child.id, "parent_id": group_id, "parent_ado_id": parent.ado_id, "node": node}
            self._enqueue(tx, child, "ado_group_link", f"{child.id}:group:{group_id}", payload, now)

    # ---------------------------------------------------------------- episodes
    def _episode_over(self, inc: Incident, t: datetime, pol: ResolvedPolicy) -> bool:
        rec = pol.recurrence
        if inc.state == State.CLOSED.value:
            return True
        if inc.state == State.TRANSIENT_RESOLVED.value:
            since = inc.recovered_at or inc.last_unhealthy_at or inc.last_seen
            return (t - since).total_seconds() > rec.same_episode_seconds
        if inc.state == State.RESOLVED.value:
            return (t - (inc.resolved_at or inc.last_seen)).total_seconds() > rec.reopen_window_seconds
        return False

    def _build_episode(self, tx, prev: Incident | None, event: Event, fp: str, pol: ResolvedPolicy, now: datetime) -> Incident:
        t = event.event_time
        promote = pol.recurrence.promote_repeat_count
        promoted = False
        if prev is not None and promote:
            since = t - timedelta(seconds=pol.recurrence.repeat_window_seconds)
            promoted = tx.count_recent_episodes(fp, since) + 1 >= promote
        promoted = promoted or event.failure_family == GROUP_FAMILY  # a group exists because of its evidence: no confirmation delay
        return Incident(
            id=f"INC-{now:%Y%m%d}-{secrets.token_hex(4).upper()}",
            fingerprint=fp,
            episode=prev.episode + 1 if prev else 1,
            state=State.OBSERVED.value,
            source_severity=event.severity,
            sev=pol.for_severity(event.severity).name,
            environment=event.environment,
            cluster=event.cluster,
            namespace=event.namespace,
            workload=event.workload,
            failure_family=event.failure_family,
            error_template=event.error_template,
            summary=event.summary,
            first_seen=t,
            last_seen=t,
            last_unhealthy_at=t,
            promoted=promoted,
            policy_version=pol.version,
            next_evaluation_at=now + timedelta(seconds=pol.evaluation_interval_seconds),
        )

    def _rejoin(self, tx, inc: Incident, pol: ResolvedPolicy, now: datetime) -> None:
        """An unhealthy signal for an episode that had recovered (or was recovering): continue it, never fork it."""
        state = inc.state
        ticketed = inc.ticket_requested_at is not None
        if state == State.TRANSIENT_RESOLVED.value:
            self._transition(tx, inc, State.OBSERVED, now, "flap")
            inc.flap_count += 1
            inc.recovered_at = None
        elif state == State.VERIFYING.value:
            self._transition(tx, inc, State.ACTIVE if ticketed else State.CANDIDATE, now, "relapse")
            inc.flap_count += 1
            inc.recovered_at = None
        elif state == State.RESOLVED.value:
            self._transition(tx, inc, State.ACTIVE if ticketed else State.CANDIDATE, now, "reopened")
            inc.reopen_count += 1
            inc.resolved_at = None
            inc.recovered_at = None
            if ticketed and inc.ado_closed:
                inc.ado_closed = False
                payload = {"incident_id": inc.id, "reopen_count": inc.reopen_count}
                self._enqueue(tx, inc, "ado_reopen", f"{inc.id}:reopen:{inc.reopen_count}", payload, now)

    def _absorb(self, tx, inc: Incident, event: Event, pol: ResolvedPolicy, now: datetime) -> None:
        t = event.event_time
        inc.observation_count += 1
        inc.last_seen = max(inc.last_seen, t)
        inc.last_unhealthy_at = max(inc.last_unhealthy_at or t, t)

        key = event.source_key or inc.fingerprint
        known = inc.active_sources.get(key)
        latest = max(_parse(known["at"]), t) if known else t
        meta: dict = {"at": latest.isoformat(), "source": event.source}
        nodes = list((known or {}).get("nodes") or [])
        if event.node and event.node not in nodes and len(nodes) < MAX_SOURCE_NODES:
            nodes.append(event.node)
        if nodes:
            meta["nodes"] = nodes
        inc.active_sources[key] = meta

        if event.pod and event.pod not in inc.affected_pods and len(inc.affected_pods) < MAX_AFFECTED_PODS:
            inc.affected_pods.append(event.pod)
        if event.legacy_key and event.legacy_key not in inc.legacy_keys and len(inc.legacy_keys) < MAX_LEGACY_KEYS:
            inc.legacy_keys.append(event.legacy_key)
        if event.summary:
            inc.summary = event.summary

        if SEVERITY_RANK[event.severity] > SEVERITY_RANK[inc.source_severity]:
            previous = inc.sev
            inc.source_severity = event.severity
            inc.sev = pol.for_severity(event.severity).name
            tx.add_event(inc.id, now, "severity_changed", "engine", {"from": previous, "to": inc.sev})
            if inc.ticket_requested_at and not inc.ado_closed:
                payload = {"kind": "severity_changed", "incident_id": inc.id, "sev": inc.sev, "summary": inc.summary}
                self._enqueue(tx, inc, "ado_comment", f"{inc.id}:sev:{inc.sev}", payload, now)

        soonest = now + timedelta(seconds=pol.evaluation_interval_seconds)
        if inc.next_evaluation_at is None or inc.next_evaluation_at > soonest:
            inc.next_evaluation_at = soonest

    # --------------------------------------------------------------- recovery
    def _drop_source(self, tx, inc: Incident, key: str, at: datetime, now: datetime) -> None:
        meta = inc.active_sources.get(key)
        # A recovery older than the latest unhealthy signal is out-of-order delivery: ignore it.
        if meta is not None and _parse(meta["at"]) <= at:
            del inc.active_sources[key]
        inc.last_seen = max(inc.last_seen, at)
        if not inc.active_sources and inc.state in _UNHEALTHY:
            self._recover(tx, inc, at, "signal")
        tx.save_incident(inc)

    def _recover(self, tx, inc: Incident, at: datetime, by: str) -> None:
        inc.recovered_at = at
        if inc.state == State.OBSERVED.value:
            self._transition(tx, inc, State.TRANSIENT_RESOLVED, at, by)
            inc.next_evaluation_at = None
        else:
            self._transition(tx, inc, State.VERIFYING, at, by)
            pol = self.policy.resolve(inc.namespace, inc.workload, inc.failure_family)
            inc.next_evaluation_at = self.clock() + timedelta(seconds=pol.evaluation_interval_seconds)

    # ------------------------------------------------------------------ helpers
    def _transition(self, tx, inc: Incident, target: State, at: datetime, reason: str) -> None:
        check_transition(inc.state, target)
        tx.add_event(inc.id, at, "state_changed", "engine", {"from": inc.state, "to": target.value, "reason": reason})
        LOG.info(json.dumps({"type": "state_changed", "incident_id": inc.id, "from": inc.state, "to": target.value, "reason": reason}))
        inc.state = target.value

    def _enqueue(self, tx, inc: Incident, action: str, key: str, payload: dict, now: datetime, state: str | None = None) -> bool:
        state = state or ("pending" if self.mode == "active" else "shadow")
        created = tx.enqueue_outbox(inc.id, action, key, payload, state, now)
        if created:
            tx.add_event(inc.id, now, "action_enqueued", "engine", {"action": action, "state": state, "key": key})
        return created

    @staticmethod
    def _title(inc: Incident) -> str:
        text = FAMILY_TITLES.get(inc.failure_family) or inc.failure_family.removeprefix("alert:")
        if inc.failure_family == VULN_FAMILY:  # the workload of a vulnerability incident is its application
            return f"[{inc.sev}][{inc.environment or inc.cluster}] {inc.workload} {text}"[:250]
        where = f"{inc.namespace}/{inc.workload}" if inc.namespace else inc.workload
        return f"[{inc.sev}][{inc.environment or inc.cluster}][{where}] {text}"[:250]

    def _ticket_payload(self, inc: Incident, related: list[str]) -> dict:
        return {
            "incident_id": inc.id,
            "fingerprint": inc.fingerprint,
            "episode": inc.episode,
            "sev": inc.sev,
            "severity": inc.source_severity,
            "title": self._title(inc),
            "summary": inc.summary,
            "environment": inc.environment,
            "cluster": inc.cluster,
            "namespace": inc.namespace,
            "workload": inc.workload,
            "failure_family": inc.failure_family,
            "first_seen": _iso(inc.first_seen),
            "observation_count": inc.observation_count,
            "affected_pods": inc.affected_pods[:20],
            "affected_pod_count": len(inc.affected_pods),
            "related_ado_ids": related,
            "legacy_keys": inc.legacy_keys,
            "policy_version": inc.policy_version,
            "findings": inc.findings or {},
        }

    @staticmethod
    def _evidence_hash(inc: Incident) -> str:
        """Coarse on purpose: pod churn must not re-trigger an LLM call, a new failure shape or a jump in scope should."""
        pods = len(inc.affected_pods)
        bucket = 0 if pods == 0 else 1 if pods == 1 else 2 if pods <= 3 else 3 if pods <= 7 else 4
        raw = json.dumps([inc.failure_family, inc.error_template, inc.source_severity, bucket])
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    @staticmethod
    def _investigate_payload(inc: Incident, digest: str) -> dict:
        return {
            "incident_id": inc.id,
            "legacy_keys": inc.legacy_keys,
            "cluster": inc.cluster,
            "namespace": inc.namespace,
            "workload": inc.workload,
            "severity": inc.source_severity,
            "failure_family": inc.failure_family,
            "summary": inc.summary,
            "affected_pods": inc.affected_pods[:10],
            "evidence_hash": digest,
        }

    # ------------------------------------------------------- tickets and activation
    def adopt_tickets(self, items: list[dict]) -> dict:
        """Attach tickets created by the legacy path to the engine's incidents so they are managed, not duplicated."""
        adopted, existing, unmatched = 0, 0, []
        for item in items:
            key, ado_id = item.get("legacy_key"), str(item.get("ado_id") or "")
            if not key or not ado_id:
                continue
            with self.store.transaction() as tx:
                now = self.clock()
                inc = tx.latest_by_legacy_key(key)
                if inc is None or inc.state in (State.CLOSED.value, State.TRANSIENT_RESOLVED.value):
                    unmatched.append(key)
                elif inc.ado_id:
                    existing += 1
                else:
                    tx.patch_incident(
                        inc.id,
                        {
                            "ado_id": ado_id,
                            "ado_url": item.get("ado_url") or None,
                            "ado_state": item.get("ado_state") or None,
                            "ticket_requested_at": inc.ticket_requested_at or now,
                        },
                    )
                    tx.add_event(inc.id, now, "ticket_adopted", "engine", {"ado_id": ado_id, "legacy_key": key})
                    adopted += 1
        return {"adopted": adopted, "already_ticketed": existing, "unmatched": unmatched}

    def import_legacy(self, items: list[dict]) -> dict:
        """Load closed incidents from the retired strands-agent store as CLOSED history: no timers, no outbox, no ticket traffic."""
        imported = existing = skipped = 0
        for item in items:
            key = str(item.get("key") or "")
            if not key:
                skipped += 1
                continue
            incident_id = f"LEG-{key}"
            with self.store.transaction() as tx:
                now = self.clock()
                if tx.get_incident(incident_id) is not None:
                    existing += 1
                    continue
                severity = item.get("severity") if item.get("severity") in SEVERITY_RANK else "warning"
                namespace, workload = item.get("namespace") or "", item.get("workload") or ""
                last_seen = _legacy_time(item.get("last_seen"), now)
                first_seen = _legacy_time(item.get("first_seen"), last_seen)
                resolved_at = _legacy_time(item.get("resolved_at"), last_seen)
                ado_id = str(item.get("ado_id") or "") or None
                inc = Incident(
                    id=incident_id,
                    fingerprint=hashlib.sha256(f"legacy\x1f{key}".encode()).hexdigest()[:32],
                    episode=1,
                    state=State.CLOSED.value,
                    source_severity=severity,
                    sev=self.policy.resolve(namespace, workload).for_severity(severity).name,
                    environment=item.get("environment") or "",
                    cluster=item.get("cluster") or "",
                    namespace=namespace,
                    workload=workload,
                    failure_family="legacy",
                    error_template="",
                    summary=item.get("summary") or "",
                    first_seen=first_seen,
                    last_seen=last_seen,
                    last_unhealthy_at=last_seen,
                    resolved_at=resolved_at,
                    closed_at=resolved_at,
                    observation_count=int(item.get("occurrence_count") or 0),
                    legacy_keys=[key],
                    ticket_requested_at=first_seen if ado_id else None,
                    ado_id=ado_id,
                    ado_url=item.get("ado_url") or None,
                    ado_closed=bool(ado_id),
                    findings={
                        "root_causes": [str(c) for c in item.get("root_causes") or []],
                        "recommendations": [str(r) for r in item.get("recommendations") or []],
                        "legacy": {
                            "incident_id": item.get("incident_id") or "",
                            "action_taken": item.get("action_taken") or "",
                            "resolution_reason": item.get("resolution_reason") or "",
                            "review_note": item.get("review_note") or "",
                        },
                    },
                    policy_version=self.policy.version,
                )
                try:
                    tx.create_incident(inc)
                except DuplicateEpisode:
                    existing += 1
                    continue
                tx.add_event(inc.id, now, "imported_legacy", "operator", {"source": "incident_memory"})
                imported += 1
        return {"imported": imported, "already_imported": existing, "skipped": skipped}

    def request_ticket(self, *, legacy_key: str = "", incident_id: str = "") -> dict | None:
        """Operator-requested ticket (the Open Issues button): same outbox path, same idempotent creation."""
        with self.store.transaction() as tx:
            now = self.clock()
            inc = tx.latest_by_legacy_key(legacy_key) if legacy_key else tx.get_incident(incident_id)
            if inc is None:
                return None
            if inc.ado_id:
                return {"status": "exists", "incident_id": inc.id, "ado_id": inc.ado_id, "ado_url": inc.ado_url}
            tx.patch_incident(inc.id, {"ticket_requested_at": inc.ticket_requested_at or now})
            self._enqueue(tx, inc, "ado_create", f"{inc.id}:create:manual", self._ticket_payload(inc, []), now)
            tx.add_event(inc.id, now, "ticket_requested_manually", "operator", {})
            return {"status": "requested", "incident_id": inc.id}

    def request_code_change(self, incident_id: str, *, requested_by: str = "", instruction: str = "") -> dict | None:
        """A person asked for a fix: the row the automatic path enqueues, without the policy's family and confidence gate.

        The analyser still decides whether a runbook allows a change and which one, and a person still reviews the pull request.
        """
        with self.store.transaction() as tx:
            now = self.clock()
            inc = tx.get_incident(incident_id)
            if inc is None:
                return None
            record = inc.code_change or {}
            if record.get("pr_id") is not None and record.get("status") in ("pr_open", "merged", "verified"):
                return {"status": "exists", "incident_id": inc.id, "pr_id": record["pr_id"], "pr_url": record.get("pr_url")}
            if inc.state not in CODE_CHANGE_STATES:
                return {"status": "not_live", "incident_id": inc.id, "detail": f"the incident is {inc.state}; a fix is only proposed while it is live"}
            findings = inc.findings or {}
            if not findings.get("root_causes"):
                return {"status": "no_findings", "incident_id": inc.id, "detail": "the analysis of this incident has not finished; ask again once it has"}
            payload = {**code_change_payload(inc, findings, inc.ado_id), "requested_by": requested_by[:120]}
            wish = " ".join(instruction.split())[:300]
            if wish:  # the person's own words go first, as quoted data among the recommendations the analyser reads
                payload["findings"] = {**findings, "recommendations": [f"Requested by {requested_by or 'an operator'}: {wish}", *(findings.get("recommendations") or [])]}
            self._enqueue(tx, inc, "code_change", f"{inc.id}:code_change:manual:{int(now.timestamp()) // 60}", payload, now)
            tx.add_event(inc.id, now, "code_change_requested_manually", "operator", {"requested_by": requested_by[:120]})
            return {"status": "requested", "incident_id": inc.id}

    def sync_mode(self) -> dict:
        """On the first start in active mode: retire shadow decisions, re-investigate, and ticket what is already active."""
        with self.store.transaction() as tx:
            tx.lock("engine-mode")
            now = self.clock()
            previous = tx.get_meta("mode")
            tx.set_meta("mode", self.mode)
            if self.mode != "active" or previous == "active":
                return {"activated": False}
            superseded = tx.supersede_shadow_rows()
            ticket_requests = 0
            for inc in tx.open_incidents():
                reset = {"last_evidence_hash": None, "investigation_count": 0, "last_investigated_at": None}
                tx.patch_incident(inc.id, reset)
                if inc.state in (State.ACTIVE.value, State.MITIGATING.value) and inc.ticket_requested_at and not inc.ado_id:
                    if self._enqueue(tx, inc, "ado_create", f"{inc.id}:create:activated", self._ticket_payload(inc, []), now):
                        ticket_requests += 1
            return {"activated": True, "superseded": superseded, "ticket_requests": ticket_requests}
