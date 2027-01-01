"""The Renovate job as it runs in the cluster: its CronJob, its recent Jobs and the end of the last log, and, only when switched on, a manual run.

Reading needs a namespaced Role (the chart adds it); starting a run needs one more verb (`create` on Jobs) that the chart grants only when
`allowTrigger` is true, and the code refuses without the same flag. Every answer is data, never an exception: a failure is a `status`.
"""
from __future__ import annotations

import copy
import json
import logging
import re
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Callable

from .dependency_scope import DependencyScopes, Scope
from .kube import KubeClient, KubeError, default_namespace

LOG = logging.getLogger("code_analyser")

MAX_RUNS = 5
LOG_LINES = 30
LOG_LINE_CHARS = 240
MANUAL = "cronjob.kubernetes.io/instantiate"  # the annotation `kubectl create job --from=cronjob/x` sets
MODE = "sre-agent/mode"  # scan (forced dry run, debug log) or targeted (one repository, the CronJob's own dry run); absent on the other runs
REPOSITORY = "sre-agent/repository"
RESULT_LOG_LINES = 3000

_REDACTIONS = (
    (re.compile(r"(?i)\b(bearer|basic)\s+\S+"), r"\1 [redacted]"),
    (re.compile(r'(?i)\b(token|password|passwd|secret|authorization|api[-_]?key)("?\s*[:=]\s*"?)[^\s",}]+'), r"\1\2[redacted]"),
    (re.compile(r"(?<=://)[^/\s@]+@"), "[redacted]@"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "[redacted]"),
    (re.compile(r"\b[A-Za-z0-9_\-]{48,}\b"), "[redacted]"),  # an Azure DevOps PAT is 52 characters
)


def redact(line: str) -> str:
    """A log line with anything that looks like a credential masked (Renovate masks its own token; this is the second line of defence)."""
    for pattern, replacement in _REDACTIONS:
        line = pattern.sub(replacement, line)
    return line


# ---------------------------------------------------------------------- cron
def _field(text: str, low: int, high: int) -> set[int]:
    values: set[int] = set()
    for part in text.split(","):
        base, _, step_text = part.partition("/")
        step = int(step_text) if step_text else 1
        if base == "*":
            first, last = low, high
        elif "-" in base:
            a, b = base.split("-", 1)
            first, last = int(a), int(b)
        else:
            first = int(base)
            last = high if step_text else first
        if step < 1 or not low <= first <= last <= high:
            raise ValueError(part)
        values.update(range(first, last + 1, step))
    return values


def next_run(expression: str, after: datetime) -> datetime | None:
    """The first time after `after` (UTC) that a five-field cron expression fires; None for anything this does not read (names, @aliases)."""
    fields = expression.split()
    if len(fields) != 5:
        return None
    try:
        minutes, hours = sorted(_field(fields[0], 0, 59)), sorted(_field(fields[1], 0, 23))
        days, months = _field(fields[2], 1, 31), _field(fields[3], 1, 12)
        weekdays = {d % 7 for d in _field(fields[4], 0, 7)}
    except ValueError:
        return None
    any_day, any_weekday = fields[2].startswith("*"), fields[4].startswith("*")
    for offset in range(1500):  # a schedule for the 29th of February needs up to four years
        day = (after + timedelta(days=offset)).date()
        weekday = (day.weekday() + 1) % 7  # cron counts Sunday as 0
        if day.month not in months:
            continue
        if any_day and any_weekday:
            fits = True
        elif any_weekday:
            fits = day.day in days
        elif any_day:
            fits = weekday in weekdays
        else:
            fits = day.day in days or weekday in weekdays  # cron: with both restricted, either one is enough
        if not fits:
            continue
        for hour in hours:
            for minute in minutes:
                candidate = datetime(day.year, day.month, day.day, hour, minute, tzinfo=timezone.utc)
                if candidate > after:
                    return candidate
    return None


def _parse(text: str) -> datetime | None:
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def _iso(moment: datetime | None) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ") if moment else ""


# ---------------------------------------------------------------------- jobs
def _run(job: dict) -> dict:
    meta, status = job.get("metadata") or {}, job.get("status") or {}
    conditions = {c.get("type"): c for c in status.get("conditions") or [] if c.get("status") == "True"}
    started = status.get("startTime") or meta.get("creationTimestamp", "")
    run = {
        "job": meta.get("name", ""),
        "trigger": "manual" if (meta.get("annotations") or {}).get(MANUAL) == "manual" else "scheduled",
        "mode": (meta.get("annotations") or {}).get(MODE, ""),
        "repository": (meta.get("annotations") or {}).get(REPOSITORY, ""),
        "state": "pending",
        "started": started,
        "finished": "",
        "duration_seconds": None,
    }
    if "Complete" in conditions:
        run["state"], run["finished"] = "succeeded", status.get("completionTime") or conditions["Complete"].get("lastTransitionTime", "")
    elif "Failed" in conditions:
        failed = conditions["Failed"]
        run["state"], run["finished"] = "failed", failed.get("lastTransitionTime", "")
        run["reason"] = " ".join(x for x in (failed.get("reason"), failed.get("message")) if x)[:200]
    elif status.get("active"):
        run["state"] = "running"
    elif status.get("failed"):
        run["state"] = "failed"
    begin, end = _parse(started), _parse(run["finished"])
    if begin and end:
        run["duration_seconds"] = max(0, int((end - begin).total_seconds()))
    return run


class RenovateRuns:
    def __init__(
        self,
        kube: KubeClient,
        *,
        namespace: str = "",
        cronjob: str = "renovate",
        repositories: tuple[str, ...] = (),
        project: str = "",
        dry_run: bool = True,
        trigger_enabled: bool = False,
        min_interval: int = 900,
        scopes: DependencyScopes | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.kube, self.namespace, self.cronjob = kube, namespace, cronjob
        self.repositories, self.project, self.dry_run = repositories, project, dry_run
        self.trigger_enabled, self.min_interval, self.scopes = trigger_enabled, min_interval, scopes
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    # ------------------------------------------------------------------ the cluster
    def _ns(self) -> str:
        return self.namespace or default_namespace()

    def _cron(self, ns: str) -> dict:
        return self.kube.get_json(f"/apis/batch/v1/namespaces/{ns}/cronjobs/{urllib.parse.quote(self.cronjob, safe='')}")

    def _owned_jobs(self, ns: str) -> list[dict]:
        """The Jobs the CronJob owns, newest first: the scheduled ones and the manual ones made with `kubectl create job --from`."""
        jobs = self.kube.get_json(f"/apis/batch/v1/namespaces/{ns}/jobs").get("items") or []
        owned = [j for j in jobs if any(o.get("kind") == "CronJob" and o.get("name") == self.cronjob for o in (j.get("metadata") or {}).get("ownerReferences") or [])]
        return sorted(owned, key=lambda j: (j.get("metadata") or {}).get("creationTimestamp", ""), reverse=True)

    def _failed(self, exc: KubeError, ns: str) -> dict:
        if exc.status == 404:
            return {"status": "not_found", "detail": f"there is no CronJob {self.cronjob} in namespace {ns}: Renovate is not deployed there."}
        if exc.status == 403:
            return {"status": "unavailable", "detail": f"the analyser's service account may not read Renovate's jobs in {ns}; the chart's Role for it is missing or out of date. {exc}"[:400]}
        return {"status": "unavailable", "detail": str(exc)[:300]}

    # ------------------------------------------------------------------ read
    def runs(self, with_log: bool = False) -> dict:
        """The CronJob's schedule and next run, its latest runs with their result, and (for a failed last run or on request) the end of its log."""
        ns = self._ns()
        try:
            cron, jobs = self._cron(ns), self._owned_jobs(ns)
        except KubeError as exc:
            return self._failed(exc, ns)
        now = self._clock()
        spec, status = cron.get("spec") or {}, cron.get("status") or {}
        runs = [_run(job) for job in jobs][:MAX_RUNS]
        suspended = bool(spec.get("suspend"))
        upcoming = None if suspended or spec.get("timeZone") not in (None, "", "Etc/UTC", "UTC") else next_run(str(spec.get("schedule", "")), now)
        flags: list[str] = []
        if suspended:
            flags.append("the CronJob is suspended: no scheduled run starts")
        if not runs:
            flags.append("no run is recorded: the job has not run yet, or its history was removed")
        elif runs[0]["state"] == "failed":
            flags.append(f"the last run ({runs[0]['job']}) failed" + (f": {runs[0]['reason']}" if runs[0].get("reason") else ""))
        out = {
            "status": "ok",
            "cronjob": self.cronjob,
            "namespace": ns,
            "schedule": spec.get("schedule", ""),
            "suspended": suspended,
            "dry_run": self.dry_run,
            "last_scheduled": status.get("lastScheduleTime", ""),
            "last_successful": status.get("lastSuccessfulTime", ""),
            "next_run": _iso(upcoming),
            "running": any(r["state"] == "running" for r in runs),
            "runs": runs,
            "flags": flags,
        }
        if runs and (with_log or runs[0]["state"] == "failed"):
            try:
                tail, pod = self._log(ns, runs[0]["job"])
                out["log_tail"] = tail
                runs[0].update(pod)
            except KubeError as exc:
                out["log_tail"] = []
                flags.append(f"the log of the last run could not be read ({str(exc)[:120]})")
        return out

    def _log(self, ns: str, job_name: str) -> tuple[list[str], dict]:
        selector = urllib.parse.quote(f"job-name={job_name}", safe="")
        pods = self.kube.get_json(f"/api/v1/namespaces/{ns}/pods?labelSelector={selector}").get("items") or []
        if not pods:
            return [], {}
        pod = max(pods, key=lambda p: (p.get("metadata") or {}).get("creationTimestamp", ""))
        name = pod["metadata"]["name"]
        info: dict = {"pod": name}
        for container in (pod.get("status") or {}).get("containerStatuses") or []:
            ended = (container.get("state") or {}).get("terminated")
            if ended:
                info.update(exit_code=ended.get("exitCode"), termination_reason=ended.get("reason", ""))
                break
        containers = (pod.get("spec") or {}).get("containers") or []
        query = {"tailLines": LOG_LINES, **({"container": containers[0]["name"]} if len(containers) > 1 else {})}
        text = self.kube.get_text(f"/api/v1/namespaces/{ns}/pods/{urllib.parse.quote(name, safe='')}/log?{urllib.parse.urlencode(query)}")
        return [redact(line)[:LOG_LINE_CHARS] for line in text.splitlines() if line.strip()][-LOG_LINES:], info

    def job_status(self, job: str) -> dict:
        """One Renovate job by name (a scheduled, manual, scan or targeted run): state, times, and the end of its log when it failed."""
        ns = self._ns()
        try:
            jobs = self._owned_jobs(ns)
        except KubeError as exc:
            return self._failed(exc, ns)
        found = next((j for j in jobs if (j.get("metadata") or {}).get("name") == job), None)
        if found is None:
            return {"status": "not_found", "detail": f"no Renovate job named {job}; renovate_runs lists the latest ones."}
        run = _run(found)
        out = {"status": "ok", "namespace": ns, "run": run}
        if run["state"] == "failed":
            try:
                out["log_tail"], pod = self._log(ns, job)
                run.update(pod)
            except KubeError as exc:
                out["log_tail"] = [f"the log could not be read ({str(exc)[:120]})"]
        return out

    def result_log(self, repository: str, job: str = "") -> dict:
        """The log of a finished scan (or targeted) job of one repository, the one named or the newest, for the results parser."""
        ns = self._ns()
        try:
            jobs = self._owned_jobs(ns)
        except KubeError as exc:
            return self._failed(exc, ns)
        candidates = [
            j for j in jobs
            if (j.get("metadata") or {}).get("name") == job
            or (not job and (j.get("metadata") or {}).get("annotations", {}).get(MODE) and (j["metadata"]["annotations"].get(REPOSITORY) == repository))
        ]
        if not candidates:
            return {"status": "not_found", "detail": (f"no Renovate job named {job}" if job else f"no scan or targeted run of {repository} is recorded") + "; start one with renovate_scan."}
        run = _run(candidates[0])
        if run["state"] in ("pending", "running"):
            return {"status": "running", "run": run, "detail": f"{run['job']} has not finished; read renovate_status(job) and try again."}
        if run["state"] == "failed":
            return {"status": "failed", "run": run, "detail": f"{run['job']} failed; renovate_status(job) has the end of its log."}
        try:
            return {"status": "ok", "run": run, "text": self._log_text(ns, run["job"])}
        except KubeError as exc:
            return self._failed(exc, ns)

    def _log_text(self, ns: str, job_name: str) -> str:
        selector = urllib.parse.quote(f"job-name={job_name}", safe="")
        pods = self.kube.get_json(f"/api/v1/namespaces/{ns}/pods?labelSelector={selector}").get("items") or []
        if not pods:
            return ""
        pod = max(pods, key=lambda p: (p.get("metadata") or {}).get("creationTimestamp", ""))
        containers = (pod.get("spec") or {}).get("containers") or []
        query = {"tailLines": RESULT_LOG_LINES, **({"container": containers[0]["name"]} if len(containers) > 1 else {})}
        return self.kube.get_text(f"/api/v1/namespaces/{ns}/pods/{urllib.parse.quote(pod['metadata']['name'], safe='')}/log?{urllib.parse.urlencode(query)}")

    # ------------------------------------------------------------------ write (off by default)
    def start(self, reason: str, requested_by: str) -> dict:
        """Start one Renovate run now, from the CronJob's own template; refuses unless allowTrigger is set and no run is active or due."""
        return self._launch("", "", reason, requested_by)

    def scan(self, repository: str, reason: str, requested_by: str) -> dict:
        """Discover the updates of one repository: a run in forced dry run with a debug JSON log, which opens no branch and no pull request."""
        return self._launch("scan", repository, reason, requested_by)

    def trigger(self, repository: str, reason: str, requested_by: str) -> dict:
        """Run Renovate for one repository only, with the CronJob's own dry run setting (real pull requests when it is not a dry run)."""
        return self._launch("targeted", repository, reason, requested_by)

    def _launch(self, mode: str, repository: str, reason: str, requested_by: str) -> dict:
        if not self.trigger_enabled:
            return {
                "status": "disabled",
                "detail": "starting a Renovate run from the analyser is switched off (renovate.allow_trigger is false). The schedule runs Renovate; "
                f"a person can start one with `kubectl create job --from=cronjob/{self.cronjob}`.",
            }
        scope: Scope | None = None
        if mode:
            view = self.scopes.view() if self.scopes else None
            if view is not None and view.status == "unavailable":
                return {"status": "unavailable", "detail": view.detail}
            if view is not None and view.status == "ok":
                scope = view.of(repository)
                if scope is None:
                    return {"status": "rejected", "detail": f"{repository or 'an empty repository'} has no scope in the dependency update runbook (scoped: {', '.join(view.repositories())})."}
            elif repository not in self.repositories:
                return {"status": "rejected", "detail": f"{repository or 'an empty repository'} is not one of the repositories Renovate covers ({', '.join(self.repositories)})."}
        if mode and not self.project:
            return {"status": "unavailable", "detail": "the Azure DevOps project is not configured for the analyser, so a single repository cannot be named to Renovate."}
        ns = self._ns()
        try:
            cron, jobs = self._cron(ns), self._owned_jobs(ns)
        except KubeError as exc:
            return self._failed(exc, ns)
        spec, now = cron.get("spec") or {}, self._clock()
        if spec.get("suspend"):
            return {"status": "rejected", "detail": "the CronJob is suspended on purpose; the analyser does not start a run around that."}
        runs = [_run(job) for job in jobs]
        if active := next((r for r in runs if r["state"] == "running"), None):
            return {"status": "rejected", "detail": f"a Renovate run is already active ({active['job']}); wait for it to finish."}
        last = max((t for t in (_parse(r["started"]) for r in runs) if t), default=None)
        if mode != "scan" and last and (now - last).total_seconds() < self.min_interval:
            return {"status": "rejected", "detail": f"a run started {int((now - last).total_seconds() // 60)} minutes ago; at least {self.min_interval // 60} minutes must pass between runs."}
        upcoming = next_run(str(spec.get("schedule", "")), now) if spec.get("timeZone") in (None, "", "Etc/UTC", "UTC") else None
        if mode != "scan" and upcoming and (upcoming - now).total_seconds() < self.min_interval:
            return {"status": "rejected", "detail": f"the next scheduled run starts at {_iso(upcoming)}, within {self.min_interval // 60} minutes; let that one run."}
        template = spec.get("jobTemplate") or {}
        meta = template.get("metadata") or {}
        name = f"{self.cronjob}-{mode or 'manual'}-{int(now.timestamp())}"
        job_spec = copy.deepcopy(template.get("spec") or {})
        overrides = self._overrides(mode, repository, scope)
        if overrides:
            containers = (((job_spec.get("template") or {}).get("spec") or {}).get("containers")) or []
            if not containers:
                return {"status": "unavailable", "detail": "the CronJob's job template has no container to run Renovate in."}
            env = [e for e in containers[0].get("env") or [] if e.get("name") not in overrides]
            containers[0]["env"] = env + [{"name": k, "value": v} for k, v in overrides.items()]
        annotations = {
            **(meta.get("annotations") or {}),
            MANUAL: "manual",
            "sre-agent/requested-by": " ".join(requested_by.split())[:100],
            "sre-agent/reason": " ".join(reason.split())[:200],
            **({MODE: mode, REPOSITORY: repository} if mode else {}),
        }
        job = {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {
                "name": name,
                "namespace": ns,
                "labels": dict(meta.get("labels") or {}),
                "annotations": annotations,
                "ownerReferences": [{"apiVersion": "batch/v1", "kind": "CronJob", "name": self.cronjob, "uid": (cron.get("metadata") or {}).get("uid", "")}],
            },
            "spec": job_spec,
        }
        try:
            self.kube.post_json(f"/apis/batch/v1/namespaces/{ns}/jobs", job)
        except KubeError as exc:
            if exc.status == 409:
                return {"status": "rejected", "detail": f"a job named {name} already exists; try again in a minute."}
            return self._failed(exc, ns)
        dry = self.dry_run or mode == "scan"
        LOG.info("renovate_run_started job=%s mode=%s repository=%s by=%s dry_run=%s", name, mode or "full", repository, requested_by, dry)
        return {
            "status": "started",
            "job": name,
            "mode": mode or "full",
            "namespace": ns,
            "dry_run": dry,
            "repositories": [repository] if mode else list(self.repositories),
            **({"scope": {"name": scope.name, "include": list(scope.include), "exclude": list(scope.exclude), "ecosystems": list(scope.ecosystems)}} if scope else {}),
            "detail": "the run is queued with the CronJob's own settings"
            + ("; it is in dry run, so it only logs what it would propose and opens no pull request" if dry else "; it opens one pull request per update")
            + (". Read renovate_status with this job name for its progress, then renovate_get_results." if mode == "scan" else ". Read renovate_runs for its progress."),
        }

    def _overrides(self, mode: str, repository: str, scope: Scope | None = None) -> dict[str, str]:
        """Environment of the run: Renovate's own variables win over its config file, so one repository and a forced dry run need no new ConfigMap."""
        if not mode:
            return {}
        # With a scope the entry carries the paths, branch and managers of the dependency update runbook (Renovate parses the value as JSON5).
        out = {"RENOVATE_REPOSITORIES": json.dumps([scope.renovate_config(self.project)]) if scope else f"{self.project}/{repository}"}
        if mode == "scan":
            out |= {"RENOVATE_DRY_RUN": "full", "LOG_LEVEL": "debug", "LOG_FORMAT": "json"}
        return out
