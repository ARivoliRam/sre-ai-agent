"""Map each producer's native payload to normalized Events."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .events import Event, as_utc, family_from_alertname, family_from_pod_state, workload_from_pod


class K8sEngineSignals(BaseModel):
    model_config = ConfigDict(extra="ignore")
    name: str = ""
    node: str = ""
    phase: str = ""
    reasons: list[str] = Field(default_factory=list)
    restart_count: int = 0
    log_error_matches: list[str] = Field(default_factory=list)
    observed_at: datetime | None = None


class K8sEngineIncident(BaseModel):
    """The payload k8sengine already POSTs to strands-agent /analyze, plus its own `incident_key` (stable per workload+reason)."""

    model_config = ConfigDict(extra="ignore")
    incident_id: str
    incident_key: str = ""
    cluster: str = ""
    namespace: str = ""
    workload: str = ""
    severity: Literal["info", "warning", "critical"] = "warning"
    summary: str = ""
    signals: K8sEngineSignals = Field(default_factory=K8sEngineSignals)


def k8sengine_event(incident: K8sEngineIncident, *, cluster: str, environment: str, now: datetime) -> Event:
    sig = incident.signals
    family = family_from_pod_state(sig.phase, sig.reasons, sig.restart_count, bool(sig.log_error_matches))
    return Event(
        source="k8sengine",
        source_id=incident.incident_id,
        source_key=incident.incident_key or f"{incident.namespace}/{incident.workload}/{family}",
        kind="unhealthy",
        event_time=as_utc(sig.observed_at) if sig.observed_at else now,
        cluster=cluster,
        environment=environment,
        namespace=incident.namespace,
        workload=incident.workload,
        pod=sig.name,
        node=sig.node,
        failure_family=family,
        severity=incident.severity,
        summary=incident.summary,
        error_template=sig.log_error_matches[0] if family == "log_error" and sig.log_error_matches else "",
        legacy_key=incident.incident_key,
    )


_ALERT_SEVERITY = {"critical": "critical", "error": "critical", "fatal": "critical", "warning": "warning", "info": "info", "none": "info"}


def alertmanager_events(payload: dict, *, cluster: str, environment: str, now: datetime) -> list[Event]:
    """One Event per alert in an Alertmanager webhook (v4) notification.

    event_time is the delivery time, not startsAt/endsAt: repeated firing notifications then act as keep-alives
    and a resolved notification can never look older than the firing one it closes.
    """
    events: list[Event] = []
    for alert in payload.get("alerts") or []:
        labels = alert.get("labels") or {}
        annotations = alert.get("annotations") or {}
        name = labels.get("alertname") or "unknown"
        pod = labels.get("pod", "")
        node = labels.get("node", "")
        workload = (
            labels.get("deployment")
            or labels.get("statefulset")
            or labels.get("daemonset")
            or labels.get("job_name")
            or (workload_from_pod(pod) if pod else "")
            or (f"node/{node}" if node else "")
            or labels.get("service", "")
            or labels.get("job", "")
        )
        status = alert.get("status", "firing")
        fingerprint = alert.get("fingerprint") or hashlib.sha1(json.dumps(labels, sort_keys=True).encode()).hexdigest()[:16]
        events.append(
            Event(
                source="alertmanager",
                source_id=f"{fingerprint}:{status}:{alert.get('startsAt', '')}:{int(now.timestamp() // 60)}",
                source_key=fingerprint,
                kind="healthy" if status == "resolved" else "unhealthy",
                event_time=now,
                cluster=cluster,
                environment=environment,
                namespace=labels.get("namespace", ""),
                workload=workload,
                pod=pod,
                node=node,
                failure_family=family_from_alertname(name),
                severity=_ALERT_SEVERITY.get(str(labels.get("severity", "warning")).lower(), "warning"),
                summary=annotations.get("summary") or annotations.get("description") or name,
                evidence_uri=alert.get("generatorURL", ""),
            )
        )
    return events
