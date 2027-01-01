"""Normalized signal model shared by every source (k8sengine, Alertmanager, manual, change watchers)."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from .redact import clean_summary, normalize_template

Severity = Literal["info", "warning", "critical"]
SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


class Event(BaseModel):
    source: str
    # Idempotency key: the same (source, source_id) is processed once, however often it is delivered.
    source_id: str
    # Identifies the emitter's own notion of "this problem" (alert fingerprint, k8sengine incident_key) so one
    # replica recovering does not close an incident while another still fails.
    source_key: str = ""
    kind: Literal["unhealthy", "healthy"] = "unhealthy"
    event_time: datetime = Field(default_factory=utcnow)
    cluster: str
    environment: str = ""
    namespace: str = ""
    workload: str = ""
    pod: str = ""
    node: str = ""
    failure_family: str
    severity: Severity = "warning"
    summary: str = ""
    error_template: str = ""
    dependency_id: str = ""
    evidence_uri: str = ""
    legacy_key: str = ""
    change_id: str = ""

    @field_validator("event_time")
    @classmethod
    def _utc(cls, value: datetime) -> datetime:
        return as_utc(value)

    def normalized(self) -> "Event":
        return self.model_copy(
            update={
                "summary": clean_summary(self.summary),
                "error_template": normalize_template(self.error_template) if self.error_template else "",
            }
        )

    def fingerprint(self) -> str:
        parts = (
            self.environment,
            self.cluster,
            self.namespace,
            self.workload,
            self.failure_family,
            self.dependency_id,
            self.error_template,
        )
        return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:32]


_IMAGE_REASONS = {"ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError", "CreateContainerError", "InvalidImageName"}
_ALERT_FAMILIES = {
    "podoomkilled": "oom",
    "podcrashlooping": "crashloop",
    "podstuckinpending": "scheduling",
    "highpodrestartrate": "restarts",
}

# Generic symptoms of an unhealthy workload. They name no cause, so when the same workload already has a live incident of
# any family they belong to it: a crash loop seen by k8sengine and by a restart-rate alert is one problem and one ticket.
SYMPTOM_FAMILIES = frozenset(
    {
        "crashloop",
        "restarts",
        "unhealthy",
        "alert:podnotready",
        "alert:deploymentreplicasunavailable",
        "alert:deploymentrolloutstuck",
        "alert:statefulsetreplicasmismatch",
    }
)


def family_from_pod_state(phase: str, reasons: list[str], restart_count: int = 0, log_errors: bool = False) -> str:
    """Coarse failure class. A specific reason (OOMKilled) wins over CrashLoopBackOff, which flickers for the same problem."""
    reason_set = set(reasons)
    if "OOMKilled" in reason_set:
        return "oom"
    if reason_set & _IMAGE_REASONS:
        return "image_or_config"
    if reason_set & {"CrashLoopBackOff", "Error"} or phase == "Failed":
        return "crashloop"
    if phase == "Pending" or reason_set & {"Pending", "ContainerCreating"}:
        return "scheduling"
    if restart_count >= 2:
        return "restarts"
    if log_errors:
        return "log_error"
    return "unhealthy"


def family_from_alertname(alertname: str) -> str:
    key = alertname.lower()
    return _ALERT_FAMILIES.get(key, f"alert:{key}")


def workload_from_pod(pod: str) -> str:
    """Strip the ReplicaSet-hash/ordinal suffix; mirrors k8sengine's infer_workload_name so both sources agree."""
    parts = pod.split("-")
    if len(parts) >= 3:
        return "-".join(parts[:-2])
    if len(parts) >= 2:
        return "-".join(parts[:-1])
    return pod
