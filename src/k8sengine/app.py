import json
import os
import re
import time
import uuid
import hashlib
from datetime import datetime, timezone
from typing import Any

import requests

SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}

# How long a container must have been continuously Running before waiting_reasons()
# stops counting its stale lastState.terminated reason - see waiting_reasons() below.
CRASH_LOOP_GRACE_SECONDS = int(os.getenv("CRASH_LOOP_GRACE_SECONDS", "120"))

# A pod that is still starting (init containers, image pull) is not an incident until it has been Pending this long.
PENDING_GRACE_SECONDS = int(os.getenv("PENDING_GRACE_SECONDS", "180"))
STARTUP_REASONS = {"PodInitializing", "ContainerCreating", "Pending"}

# Touched every main-loop iteration; the k8s liveness/readiness exec probes check
# this file's mtime since this process has no HTTP server to health-check instead.
LIVENESS_HEARTBEAT_FILE = os.getenv("LIVENESS_HEARTBEAT_FILE", "/tmp/k8sengine-liveness-heartbeat")


def as_bool(value: str) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


class KubernetesApi:
    def __init__(self) -> None:
        self.host = os.getenv("KUBERNETES_SERVICE_HOST", "kubernetes.default.svc")
        self.port = os.getenv("KUBERNETES_SERVICE_PORT", "443")
        self.base_url = f"https://{self.host}:{self.port}"
        self.session = requests.Session()
        self.token_path = "/var/run/secrets/kubernetes.io/serviceaccount/token"
        self.session.verify = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"

    def _auth_headers(self) -> dict[str, str]:
        # Re-read on every call: kubelet rotates this projected token file in place,
        # but a token cached once at startup silently expires and 401s forever
        # until the pod restarts if it's never re-read.
        with open(self.token_path, "r", encoding="utf-8") as file:
            token = file.read().strip()
        return {"Authorization": f"Bearer {token}"}

    def get_json(self, path: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        response = self.session.get(
            f"{self.base_url}{path}", params=params, timeout=15, headers=self._auth_headers()
        )
        response.raise_for_status()
        return response.json()

    def get_pod_logs(self, namespace: str, pod_name: str, tail_lines: int = 40) -> str:
        params = {
            "tailLines": str(tail_lines),
            "timestamps": "true",
        }
        response = self.session.get(
            f"{self.base_url}/api/v1/namespaces/{namespace}/pods/{pod_name}/log",
            params=params,
            timeout=15,
            headers=self._auth_headers(),
        )
        if response.status_code != 200:
            return ""
        return response.text


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def severity_at_least(candidate: str, minimum: str) -> bool:
    return SEVERITY_RANK.get(candidate, 0) >= SEVERITY_RANK.get(minimum, 1)


def safe_get(data: dict[str, Any], *keys: str) -> Any:
    current: Any = data
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def compute_pod_restarts(pod: dict[str, Any]) -> int:
    total = 0
    for status in safe_get(pod, "status", "containerStatuses") or []:
        total += int(status.get("restartCount", 0))
    return total


def compile_patterns(csv_patterns: str) -> list[re.Pattern]:
    compiled: list[re.Pattern] = []
    for raw in csv_patterns.split(","):
        pattern = raw.strip()
        if not pattern:
            continue
        try:
            compiled.append(re.compile(pattern, re.IGNORECASE))
        except re.error:
            continue
    return compiled


STRUCTURED_LEVEL_SEVERITY = {
    "fatal": "critical",
    "critical": "critical",
    "panic": "critical",
    "error": "warning",
    "err": "warning",
    "warning": "warning",
    "warn": "warning",
}


def extract_structured_level(line: str) -> str | None:
    # Serilog/CLEF-style .NET logs are emitted as "<rfc3339-ts> {json...}"; parse the
    # JSON payload's level field so keyword text inside a Debug/Info line (e.g. an
    # "exception" filter name) doesn't get mistaken for a real error.
    start = line.find("{")
    if start == -1:
        return None
    try:
        data = json.loads(line[start:])
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    for key in ("@l", "level", "Level", "severity", "levelname"):
        value = data.get(key)
        if isinstance(value, str):
            return value
    return None


def scan_log_for_errors(
    log_text: str,
    critical_patterns: list[re.Pattern],
    warning_patterns: list[re.Pattern],
    exclude_patterns: list[re.Pattern] | None = None,
) -> tuple[str, list[str]]:
    # Scans raw pod log text (app-level console errors) independent of pod
    # phase/restarts, so a Running pod that's silently logging errors (e.g.
    # order-worker hitting an exception) can still trigger a proactive incident.
    severity = ""
    matched_lines: list[str] = []
    for line in log_text.splitlines():
        # Known-benign lines (e.g. an ES client logging a URL that happens to contain
        # "error" as a query-string field name) are skipped entirely before pattern matching.
        if exclude_patterns and any(pattern.search(line) for pattern in exclude_patterns):
            continue
        structured_level = extract_structured_level(line)
        if structured_level is not None:
            mapped = STRUCTURED_LEVEL_SEVERITY.get(structured_level.lower())
            if mapped == "critical":
                severity = "critical"
                matched_lines.append(line.strip())
            elif mapped == "warning" and severity != "critical":
                severity = "warning"
                matched_lines.append(line.strip())
            if len(matched_lines) >= 10:
                break
            continue
        if any(pattern.search(line) for pattern in critical_patterns):
            severity = "critical"
            matched_lines.append(line.strip())
        elif any(pattern.search(line) for pattern in warning_patterns):
            if severity != "critical":
                severity = "warning"
            matched_lines.append(line.strip())
        if len(matched_lines) >= 10:
            break
    return severity, matched_lines


def waiting_reasons(pod: dict[str, Any]) -> list[str]:
    reasons: list[str] = []
    for status in safe_get(pod, "status", "containerStatuses") or []:
        waiting = safe_get(status, "state", "waiting")
        terminated = safe_get(status, "state", "terminated")
        running = safe_get(status, "state", "running")
        last_terminated = safe_get(status, "lastState", "terminated")
        if waiting and waiting.get("reason") and waiting["reason"] not in reasons:
            reasons.append(waiting["reason"])
        if terminated and terminated.get("reason") and terminated["reason"] not in reasons:
            reasons.append(terminated["reason"])
        # lastState.terminated stays populated indefinitely after a crash (Kubernetes
        # only overwrites it on the NEXT termination, never clears it on its own) - a
        # crash-looping container can transiently report neither state.waiting nor
        # state.terminated for one poll (briefly Running again right after a restart,
        # before crashing again), which used to make the reasons signal flap to empty
        # mid-loop. review_open_issues() reads that as "no longer observed" and
        # auto-resolves a still-actively-crashing pod, and it also breaks the
        # incident_key's reason_signature (must match strands-agent's copy - see
        # reason_signature() below). Only surface lastState.terminated while the
        # container hasn't yet proven itself stable again, so a pod that crashed once
        # long ago and has been healthy since doesn't get stuck reporting it forever.
        # The not-already-present check above/below keeps reason_signature() stable
        # regardless of whether a reason came from current state or lastState.
        if last_terminated and last_terminated.get("reason") and last_terminated["reason"] not in reasons:
            if _is_freshly_running(running, threshold_seconds=CRASH_LOOP_GRACE_SECONDS):
                reasons.append(last_terminated["reason"])
    return reasons


def _is_freshly_running(running: dict[str, Any] | None, threshold_seconds: int) -> bool:
    """True if not currently running, or running but started less than
    threshold_seconds ago - i.e. not yet proven stable, so a stale
    lastState.terminated reason should still count."""
    if not running:
        return True
    started_at = running.get("startedAt")
    if not started_at:
        return True
    try:
        started = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
    except ValueError:
        return True
    return (datetime.now(timezone.utc) - started).total_seconds() < threshold_seconds


def pod_age_seconds(pod: dict[str, Any]) -> float | None:
    created = safe_get(pod, "metadata", "creationTimestamp")
    if not created:
        return None
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(created.replace("Z", "+00:00"))).total_seconds()
    except ValueError:
        return None


def object_events(kube: KubernetesApi, namespace: str, pod_name: str) -> list[dict[str, Any]]:
    field_selector = f"involvedObject.kind=Pod,involvedObject.name={pod_name}"
    payload = kube.get_json(
        f"/api/v1/namespaces/{namespace}/events",
        params={"fieldSelector": field_selector},
    )
    items = payload.get("items", [])
    normalized: list[dict[str, Any]] = []
    for item in sorted(items, key=lambda x: safe_get(x, "lastTimestamp") or "")[-8:]:
        normalized.append(
            {
                "type": item.get("type", "Normal"),
                "reason": item.get("reason", ""),
                "message": item.get("message", ""),
                "count": item.get("count", 1),
                "lastTimestamp": item.get("lastTimestamp") or item.get("eventTime"),
            }
        )
    return normalized


def prom_query(prometheus_url: str, query: str) -> float | None:
    if not prometheus_url:
        return None
    try:
        response = requests.get(
            f"{prometheus_url.rstrip('/')}/api/v1/query",
            params={"query": query},
            timeout=12,
        )
        response.raise_for_status()
        payload = response.json()
        if payload.get("status") != "success":
            return None
        result = safe_get(payload, "data", "result") or []
        if not result:
            return None
        value = result[0].get("value", [None, None])[1]
        return float(value) if value is not None else None
    except Exception:
        return None


def prometheus_enrichment(prometheus_url: str, namespace: str, pod_name: str) -> dict[str, float | None]:
    cpu_query = (
        f"sum(rate(container_cpu_usage_seconds_total{{namespace=\"{namespace}\",pod=\"{pod_name}\","
        "container!=\"\",image!=\"\"}[5m]))"
    )
    memory_query = (
        f"sum(container_memory_working_set_bytes{{namespace=\"{namespace}\",pod=\"{pod_name}\","
        "container!=\"\",image!=\"\"})"
    )
    restarts_query = (
        f"sum(kube_pod_container_status_restarts_total{{namespace=\"{namespace}\",pod=\"{pod_name}\"}})"
    )
    return {
        "cpu_cores_5m": prom_query(prometheus_url, cpu_query),
        "memory_working_set_bytes": prom_query(prometheus_url, memory_query),
        "restarts_total": prom_query(prometheus_url, restarts_query),
    }


def infer_workload_name(pod_name: str) -> str:
    # Common workload pod naming: <workload>-<hash>-<suffix>
    parts = pod_name.split("-")
    if len(parts) >= 3:
        return "-".join(parts[:-2])
    if len(parts) >= 2:
        return "-".join(parts[:-1])
    return pod_name


def build_pod_incident(
    kube: KubernetesApi,
    pod: dict[str, Any],
    cluster_name: str,
    prometheus_url: str,
    include_logs: bool,
    log_scan_enabled: bool = False,
    log_scan_tail_lines: int = 200,
    log_scan_namespaces: set[str] | None = None,
    log_scan_workloads: set[str] | None = None,
    log_warning_patterns: list[re.Pattern] | None = None,
    log_critical_patterns: list[re.Pattern] | None = None,
    log_exclude_patterns: list[re.Pattern] | None = None,
) -> dict[str, Any] | None:
    namespace = safe_get(pod, "metadata", "namespace") or "default"
    pod_name = safe_get(pod, "metadata", "name") or "unknown"
    node_name = safe_get(pod, "spec", "nodeName") or ""
    phase = safe_get(pod, "status", "phase") or "Unknown"
    restart_count = compute_pod_restarts(pod)
    reasons = waiting_reasons(pod)
    reason_set = set(reasons)

    # Fail open: a pod with no readable age, or one that outlasts the grace, is reported as before.
    if (phase == "Pending" or (phase == "Running" and reason_set)) and reason_set <= STARTUP_REASONS:
        age = pod_age_seconds(pod)
        if age is not None and age < PENDING_GRACE_SECONDS:
            return None

    severity = ""
    summary = ""

    critical_reasons = {
        "CrashLoopBackOff",
        "ImagePullBackOff",
        "ErrImagePull",
        "CreateContainerConfigError",
        "CreateContainerError",
        "OOMKilled",
    }
    warning_reasons = {
        "ContainerCreating",
        "Pending",
    }

    if phase == "Failed" or reason_set.intersection(critical_reasons):
        severity = "critical"
        summary = f"Pod {namespace}/{pod_name} is failing ({phase}) reasons={sorted(reason_set)}"
    elif phase == "Pending" and reason_set:
        severity = "warning"
        summary = f"Pod {namespace}/{pod_name} is pending reasons={sorted(reason_set)}"
    elif restart_count >= 5:
        severity = "critical"
        summary = f"Pod {namespace}/{pod_name} restart count is high ({restart_count})"
    elif restart_count >= 2:
        severity = "warning"
        summary = f"Pod {namespace}/{pod_name} has elevated restarts ({restart_count})"
    elif phase not in {"Running", "Succeeded"}:
        severity = "warning"
        summary = f"Pod {namespace}/{pod_name} phase is {phase}"
    elif reason_set.intersection(warning_reasons):
        severity = "warning"
        summary = f"Pod {namespace}/{pod_name} has warning state reasons={sorted(reason_set)}"

    # Fetch logs once, sized for whichever purpose needs more lines (plain
    # context vs. error-pattern scanning), and reuse the same fetch for both.
    workload_name = infer_workload_name(pod_name)
    workload_matches = not log_scan_workloads or any(
        candidate in pod_name.lower() for candidate in log_scan_workloads
    ) or workload_name.lower() in log_scan_workloads
    scan_this_pod = (
        log_scan_enabled
        and (not log_scan_namespaces or namespace in log_scan_namespaces)
        and workload_matches
    )
    raw_logs = ""
    if include_logs or scan_this_pod:
        tail_lines = max(log_scan_tail_lines if scan_this_pod else 40, 40)
        raw_logs = kube.get_pod_logs(namespace, pod_name, tail_lines=tail_lines)

    matched_log_lines: list[str] = []
    if scan_this_pod and raw_logs:
        log_severity, matched_log_lines = scan_log_for_errors(
            raw_logs,
            critical_patterns=log_critical_patterns or [],
            warning_patterns=log_warning_patterns or [],
            exclude_patterns=log_exclude_patterns or [],
        )
        if matched_log_lines and log_severity:
            if SEVERITY_RANK.get(log_severity, 0) > SEVERITY_RANK.get(severity, -1):
                severity = log_severity
            log_summary = f"Pod {namespace}/{pod_name} logs contain {log_severity} error patterns: {matched_log_lines[:3]}"
            summary = f"{summary}; {log_summary}" if summary else log_summary

    if not severity:
        return None

    events = object_events(kube, namespace, pod_name)
    logs: list[str] = []
    if raw_logs:
        logs = raw_logs.splitlines()[-40:]

    metrics = prometheus_enrichment(prometheus_url, namespace, pod_name)
    incident_id = f"k8s-{namespace}-{pod_name}-{int(time.time())}-{uuid.uuid4().hex[:6]}"

    fingerprint = f"pod:{namespace}/{pod_name}:{phase}:{','.join(sorted(reason_set))}:{restart_count}"
    if matched_log_lines:
        log_signature = hashlib.md5("|".join(matched_log_lines).encode()).hexdigest()[:8]
        fingerprint = f"{fingerprint}:log:{log_signature}"

    return {
        "incident_id": incident_id,
        "cluster": cluster_name,
        "namespace": namespace,
        "workload": workload_name,
        "severity": severity,
        "summary": summary,
        "signals": {
            "kind": "Pod",
            "name": pod_name,
            "node": node_name,
            "phase": phase,
            "reasons": reasons,
            "restart_count": restart_count,
            "events": events,
            "prometheus": metrics,
            "log_error_matches": matched_log_lines,
            "observed_at": now_iso(),
        },
        "logs": logs,
        "fingerprint": fingerprint,
    }


def list_target_pods(
    kube: KubernetesApi,
    watch_all_namespaces: bool,
    current_namespace: str,
    ignore_label_selector: str = "",
) -> list[dict[str, Any]]:
    # Server-side exclusion (e.g. "sre-agent.io/ignore!=true") keeps ad-hoc/debug
    # pods used for manual troubleshooting out of the incident pipeline entirely.
    params = {"labelSelector": ignore_label_selector} if ignore_label_selector else None
    if watch_all_namespaces:
        payload = kube.get_json("/api/v1/pods", params=params)
    else:
        payload = kube.get_json(f"/api/v1/namespaces/{current_namespace}/pods", params=params)
    return payload.get("items", [])


def emit_to_strands(strands_runtime_url: str, payload: dict[str, Any]) -> int | None:
    outbound = {
        "incident_id": payload["incident_id"],
        "cluster": payload["cluster"],
        "namespace": payload["namespace"],
        "workload": payload["workload"],
        "severity": payload["severity"],
        "summary": payload["summary"],
        "signals": payload["signals"],
        "logs": payload["logs"],
    }
    response = requests.post(strands_runtime_url, json=outbound, timeout=20)
    return response.status_code


def engine_payload(payload: dict[str, Any], incident_key: str) -> dict[str, Any]:
    signals = payload["signals"]
    return {
        "incident_id": payload["incident_id"],
        "incident_key": incident_key,
        "cluster": payload["cluster"],
        "namespace": payload["namespace"],
        "workload": payload["workload"],
        "severity": payload["severity"],
        "summary": payload["summary"],
        "signals": {
            key: signals.get(key)
            for key in ("name", "node", "phase", "reasons", "restart_count", "log_error_matches", "observed_at")
        },
    }


def forward_to_engine(engine_url: str, payload: dict[str, Any], incident_key: str) -> None:
    # Dual-write for the incident engine (shadow mode). Best effort: it must never affect the strands-agent path.
    outbound = engine_payload(payload, incident_key)
    try:
        requests.post(f"{engine_url.rstrip('/')}/v1/k8sengine", json=outbound, timeout=5)
    except Exception as exc:
        print(json.dumps({"type": "engine_forward_failed", "error": str(exc)}))


def sync_engine_active(engine_url: str, cluster_name: str, active_incidents: list[dict[str, Any]]) -> None:
    # Full list of currently-unhealthy keys: lets the engine refresh them and recover the ones that disappeared. Each entry carries
    # the incident itself so the engine can leave out the ones its exception runbooks ignore (an older engine only reads the key).
    body = {
        "cluster": cluster_name,
        "reviewed_at": now_iso(),
        "active_issues": [engine_payload(incident, incident["incident_key"]) for incident in active_incidents],
    }
    try:
        requests.post(f"{engine_url.rstrip('/')}/v1/k8sengine/active", json=body, timeout=10)
    except Exception as exc:
        print(json.dumps({"type": "engine_active_sync_failed", "error": str(exc)}))


def reason_signature(phase: str, reasons: list[str], severity: str) -> str:
    # Must exactly mirror strands-agent's IncidentMemoryManager._reason_signature -
    # both sides hash this same stable string into the incident_key. Deliberately
    # NOT based on summary/restart_count: those change on every poll for a
    # crash-looping pod, which used to make k8sengine's self-reported incident_key
    # never match strands-agent's stored key, so /issues/review always concluded
    # the still-crashing pod was "no longer observed" and reset first_seen.
    #
    # "CrashLoopBackOff" is dropped whenever a more specific reason (e.g.
    # OOMKilled) is also present - it flickers in/out of waiting_reasons() purely
    # based on whether a poll lands inside the backoff window, for the exact same
    # ongoing problem. Without this, k8sengine's own reported key toggles between
    # e.g. "OOMKilled" and "CrashLoopBackOff,OOMKilled" poll-to-poll, which
    # review_open_issues() reads as "reopen one key, resolve the other" every
    # cycle - the literal duplicate-issue symptom this was fixed for.
    sorted_reasons = sorted(reasons)
    if len(sorted_reasons) > 1 and "CrashLoopBackOff" in sorted_reasons:
        sorted_reasons = [r for r in sorted_reasons if r != "CrashLoopBackOff"]
    if phase or sorted_reasons:
        return f"{phase}:{','.join(sorted_reasons)}"
    return severity


def make_incident_key(namespace: str, workload: str, reason_sig: str) -> str:
    key_str = f"{namespace}:{workload}:{reason_sig}"
    return hashlib.md5(key_str.encode()).hexdigest()[:16]


def review_open_issues(
    strands_review_url: str,
    cluster_name: str,
    active_incidents: list[dict[str, Any]],
) -> int | None:
    payload = {
        "cluster": cluster_name,
        "reviewed_at": now_iso(),
        "active_issues": [
            {
                "incident_key": incident["incident_key"],
                "incident_id": incident["incident_id"],
                "cluster": incident["cluster"],
                "namespace": incident["namespace"],
                "workload": incident["workload"],
                "summary": incident["summary"],
                "severity": incident["severity"],
                "occurrence_count": incident["signals"].get("restart_count", 0),
                "fingerprint": incident["fingerprint"],
            }
            for incident in active_incidents
        ],
    }
    response = requests.post(strands_review_url, json=payload, timeout=30)
    return response.status_code


def main() -> None:
    poll_interval = int(os.getenv("POLL_INTERVAL_SECONDS", "30"))
    incident_min_severity = os.getenv("INCIDENT_MIN_SEVERITY", "warning")
    watch_all_namespaces = as_bool(os.getenv("WATCH_ALL_NAMESPACES", "true"))
    ignore_label_selector = os.getenv("IGNORE_LABEL_SELECTOR", "sre-agent.io/ignore!=true")
    strands_enabled = as_bool(os.getenv("STRANDS_INTEGRATION_ENABLED", "true"))
    strands_runtime_url = os.getenv("STRANDS_RUNTIME_URL", "")
    strands_review_url = os.getenv(
        "STRANDS_REVIEW_URL",
        strands_runtime_url.replace("/analyze", "/issues/review") if strands_runtime_url else "",
    )
    # Empty = incident engine not deployed; nothing below changes behaviour in that case.
    incident_engine_url = os.getenv("INCIDENT_ENGINE_URL", "")
    prometheus_url = os.getenv("PROMETHEUS_URL", "")
    include_log_context = as_bool(os.getenv("ENABLE_LOG_CONTEXT_ON_INCIDENT", "true"))
    log_scan_enabled = as_bool(os.getenv("LOG_ERROR_SCAN_ENABLED", "false"))
    log_scan_tail_lines = int(os.getenv("LOG_ERROR_SCAN_TAIL_LINES", "200"))
    log_scan_namespaces = {
        ns.strip() for ns in os.getenv("LOG_ERROR_SCAN_NAMESPACES", "").split(",") if ns.strip()
    }
    log_scan_workloads = {
        wl.strip().lower() for wl in os.getenv("LOG_ERROR_SCAN_WORKLOADS", "").split(",") if wl.strip()
    }
    log_warning_patterns = compile_patterns(
        os.getenv("LOG_ERROR_WARNING_PATTERNS", "ERROR,Exception,Traceback,Unhandled exception,Error:")
    )
    log_critical_patterns = compile_patterns(
        os.getenv("LOG_ERROR_CRITICAL_PATTERNS", "FATAL,panic:,OutOfMemoryError,Segmentation fault")
    )
    log_exclude_patterns = compile_patterns(os.getenv("LOG_ERROR_EXCLUDE_PATTERNS", ""))
    cluster_name = os.getenv("CLUSTER_NAME", "unknown")
    current_namespace = os.getenv("POD_NAMESPACE", "sre-agent")
    dedupe_ttl_seconds = int(os.getenv("INCIDENT_DEDUPE_TTL_SECONDS", "300"))
    heartbeat_interval_seconds = int(os.getenv("HEARTBEAT_INTERVAL_SECONDS", "300"))
    review_interval_seconds = int(os.getenv("REVIEW_INTERVAL_SECONDS", "300"))
    # Per-workload daily cap on incidents emitted to Strands/ADO; 0 disables the cap.
    incident_rate_limit_per_day = int(os.getenv("INCIDENT_RATE_LIMIT_PER_DAY", "0"))

    kube = KubernetesApi()
    last_sent_by_fingerprint: dict[str, float] = {}
    incidents_sent_today: dict[str, int] = {}
    rate_limit_day = ""
    next_heartbeat_at = 0.0
    next_review_at = 0.0
    next_engine_sync_at = 0.0

    print("k8sengine started")
    print(
        json.dumps(
            {
                "watch_all_namespaces": watch_all_namespaces,
                "incident_min_severity": incident_min_severity,
                "strands_enabled": strands_enabled,
                "strands_runtime_url": strands_runtime_url,
                "prometheus_url": prometheus_url,
                "poll_interval_seconds": poll_interval,
                "pending_grace_seconds": PENDING_GRACE_SECONDS,
                "include_log_context": include_log_context,
                "dedupe_ttl_seconds": dedupe_ttl_seconds,
                "heartbeat_interval_seconds": heartbeat_interval_seconds,
                "review_interval_seconds": review_interval_seconds,
                "strands_review_url": strands_review_url,
                "log_scan_enabled": log_scan_enabled,
                "log_scan_tail_lines": log_scan_tail_lines,
                "log_scan_namespaces": sorted(log_scan_namespaces) or "all",
                "log_scan_workloads": sorted(log_scan_workloads) or "all",
                "incident_rate_limit_per_day": incident_rate_limit_per_day or "unlimited",
            }
        )
    )

    while True:
        loop_start = time.time()
        try:
            with open(LIVENESS_HEARTBEAT_FILE, "w") as hb:
                hb.write(str(loop_start))
        except OSError:
            pass
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        if today != rate_limit_day:
            rate_limit_day = today
            incidents_sent_today = {}
        try:
            pods = list_target_pods(kube, watch_all_namespaces, current_namespace, ignore_label_selector)
            emitted = 0
            active_incidents: list[dict[str, Any]] = []

            for pod in pods:
                incident = build_pod_incident(
                    kube=kube,
                    pod=pod,
                    cluster_name=cluster_name,
                    prometheus_url=prometheus_url,
                    include_logs=include_log_context,
                    log_scan_enabled=log_scan_enabled,
                    log_scan_tail_lines=log_scan_tail_lines,
                    log_scan_namespaces=log_scan_namespaces,
                    log_scan_workloads=log_scan_workloads,
                    log_warning_patterns=log_warning_patterns,
                    log_critical_patterns=log_critical_patterns,
                    log_exclude_patterns=log_exclude_patterns,
                )
                if not incident:
                    continue

                if not severity_at_least(incident["severity"], incident_min_severity):
                    continue

                fingerprint = incident["fingerprint"]
                incident_key = make_incident_key(
                    incident["namespace"],
                    incident["workload"],
                    reason_signature(
                        incident["signals"]["phase"],
                        incident["signals"]["reasons"],
                        incident["severity"],
                    ),
                )
                active_incidents.append({**incident, "incident_key": incident_key})
                if incident_engine_url:
                    forward_to_engine(incident_engine_url, incident, incident_key)

                incident = dict(incident)
                incident.pop("fingerprint")
                last_seen = last_sent_by_fingerprint.get(fingerprint, 0)
                if loop_start - last_seen < dedupe_ttl_seconds:
                    continue

                workload = incident["workload"]
                if (
                    incident_rate_limit_per_day
                    and incidents_sent_today.get(workload, 0) >= incident_rate_limit_per_day
                ):
                    print(
                        json.dumps(
                            {
                                "type": "incident_rate_limited",
                                "incident_id": incident["incident_id"],
                                "namespace": incident["namespace"],
                                "workload": workload,
                                "limit_per_day": incident_rate_limit_per_day,
                            }
                        )
                    )
                    last_sent_by_fingerprint[fingerprint] = loop_start
                    continue

                if strands_enabled and strands_runtime_url:
                    status = emit_to_strands(strands_runtime_url, incident)
                    print(
                        json.dumps(
                            {
                                "type": "incident_sent",
                                "incident_id": incident["incident_id"],
                                "severity": incident["severity"],
                                "namespace": incident["namespace"],
                                "workload": incident["workload"],
                                "summary": incident["summary"],
                                "status": status,
                            }
                        )
                    )
                    last_sent_by_fingerprint[fingerprint] = loop_start
                    incidents_sent_today[workload] = incidents_sent_today.get(workload, 0) + 1
                    emitted += 1
                elif not incident_engine_url:
                    print(
                        json.dumps(
                            {
                                "type": "incident_skipped",
                                "reason": "strands integration disabled or URL missing",
                                "incident_id": incident["incident_id"],
                            }
                        )
                    )

            if strands_enabled and strands_runtime_url and loop_start >= next_heartbeat_at:
                heartbeat = {
                    "incident_id": f"hb-{int(loop_start)}",
                    "cluster": cluster_name,
                    "namespace": current_namespace,
                    "workload": "k8sengine",
                    "severity": "info",
                    "summary": "k8sengine heartbeat",
                    "signals": {
                        "watch_all_namespaces": watch_all_namespaces,
                        "prometheus_url": prometheus_url,
                        "pods_scanned": len(pods),
                        "incidents_emitted_this_loop": emitted,
                        "incidents_sent_today_by_workload": incidents_sent_today,
                    },
                    "logs": [],
                }
                try:
                    response = requests.post(strands_runtime_url, json=heartbeat, timeout=10)
                    print(f"heartbeat sent: status={response.status_code}")
                except Exception as exc:
                    print(f"heartbeat send failed: {exc}")
                next_heartbeat_at = loop_start + max(60, heartbeat_interval_seconds)

            if incident_engine_url and loop_start >= next_engine_sync_at:
                sync_engine_active(incident_engine_url, cluster_name, active_incidents)
                next_engine_sync_at = loop_start + max(60, review_interval_seconds)

            if strands_enabled and strands_review_url and loop_start >= next_review_at:
                try:
                    review_status = review_open_issues(
                        strands_review_url=strands_review_url,
                        cluster_name=cluster_name,
                        active_incidents=active_incidents,
                    )
                    print(
                        json.dumps(
                            {
                                "type": "review_sent",
                                "status": review_status,
                                "active_issues": len(active_incidents),
                            }
                        )
                    )
                except Exception as exc:
                    print(f"review send failed: {exc}")
                next_review_at = loop_start + max(60, review_interval_seconds)

            stale_keys = [
                key
                for key, ts in last_sent_by_fingerprint.items()
                if loop_start - ts > max(dedupe_ttl_seconds * 3, 900)
            ]
            for key in stale_keys:
                del last_sent_by_fingerprint[key]

        except Exception as exc:
            print(f"collector loop failed: {exc}")

        time.sleep(max(5, poll_interval))


if __name__ == "__main__":
    main()