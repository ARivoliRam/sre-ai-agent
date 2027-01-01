"""Incident engine HTTP API: signal ingestion (k8sengine, Alertmanager, normalized) and read-only incident views."""
from __future__ import annotations

import hmac
import logging
import re
import sys
import time
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import datetime, timezone

from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from engine.ado import AdoClient
from engine.bus import InlineBus, SqsBus
from engine.config import Settings
from engine.core import Engine
from engine.events import Event, as_utc
from engine.exceptions import record_hits, screen_event, screen_k8sengine
from engine.mcp_server import build_mcp
from engine.model import RunbookConflict
from engine.outbox import CodeAnalyserClient, OutboxWorker, StrandsClient, WorkerSettings, reconcile_code_changes, reconcile_tickets
from engine.policy import Policy
from engine.pr_stats import PullRequestStats
from engine.runbooks import LIMITS, RunbookInvalid, dependency_scopes, normalize_runbook, runbook_view
from engine.runtime import Runtime
from engine.sources import K8sEngineIncident, alertmanager_events, k8sengine_event
from engine.vuln_config import VulnConfig
from engine.vulns import VulnerabilityService

logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
LOG = logging.getLogger("incident_engine")

RENOVATE_LIST_SECONDS = 15.0  # the page polls; Azure DevOps is asked at most this often


def _when(value) -> datetime:
    # Azure DevOps writes "...:06.3093615Z" (7 fraction digits, Z), which older fromisoformat versions reject.
    text = re.sub(r"(\.\d{6})\d+", r"\1", str(value)).replace("Z", "+00:00")
    try:
        return as_utc(datetime.fromisoformat(text))
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)


def _renovate_row(pr: dict) -> dict:
    return {
        "incident_id": "",
        "summary": pr.get("title", ""),
        "namespace": "",
        "workload": "",
        "state": "",
        "ado_id": None,
        "source": "renovate",
        "type": "dependency",
        "app": pr.get("app") or pr.get("repository") or "",
        "status": pr.get("status"),
        "pr_id": pr.get("id"),
        "pr_url": pr.get("url"),
        "repository": pr.get("repository"),
        "branch": pr.get("branch"),
        "recipe": pr.get("update_type") or "",
        "runbook_version": None,
        "requested_at": pr.get("created"),
        "updated_at": pr.get("closed") or pr.get("created"),
        "merged_at": None,
        "verified_at": None,
        "not_effective_at": None,
        "changes": None,
        "comments": None,
    }


def _fix_row(row: dict) -> dict:
    """A fix request that has a pull request, in the shape of the Pull requests page."""
    return {
        "incident_id": row["incident_id"] or "",
        "summary": f"{row['task_key']} in {row['image_ref']}",
        "namespace": row["namespace"],
        "workload": row["workload"],
        "state": "",
        "ado_id": row["ado_id"],
        "source": "vulnerability",
        "type": "fix",
        "app": row["repository"] or row["image_ref"],
        "status": row["status"],
        "pr_id": row["pr_id"],
        "pr_url": row["pr_url"],
        "repository": row["repository"],
        "branch": row["branch"],
        "recipe": row["recipe"],
        "runbook_version": None,
        "requested_at": as_utc(row["requested_at"]).isoformat(),
        "updated_at": as_utc(row["updated_at"]).isoformat(),
        "merged_at": None,
        "verified_at": None,
        "not_effective_at": None,
        "changes": None,
        "comments": None,
    }


def _latest(*values):
    present = [v for v in values if v]
    return max(present, key=_when) if present else None


def _app_of(record: dict, fallback: str) -> str:
    """The application of an incident's pull request: the app of its route in the repository map (`map/app`), else its repository."""
    return str(record.get("route") or "").rsplit("/", 1)[-1] or str(record.get("repository") or "") or fallback


def _build(app: FastAPI) -> None:
    settings = Settings.from_env()
    if settings.db_conninfo:
        from engine.migrate import migrate
        from engine.pg_store import PostgresStore

        migrate(settings.db_conninfo, settings.migrations_path)
        if settings.strands_db_user and settings.strands_db_password:
            from engine.provision import provision_schema_role

            try:
                provision_schema_role(settings.db_conninfo, settings.strands_db_user, settings.strands_db_password, settings.strands_db_schema)
            except Exception:
                LOG.exception("schema_role_provisioning_failed user=%s", settings.strands_db_user)
        store = PostgresStore(settings.db_conninfo, max_size=settings.pool_max)
    else:
        from engine.store import MemoryStore

        LOG.warning("DB_HOST not set: using the in-memory store, incidents are lost on restart")
        store = MemoryStore()
    engine = Engine(store, Policy.load(settings.policy_path), mode=settings.mode)
    LOG.info("mode_synced %s", engine.sync_mode())
    vulns = VulnerabilityService(engine, settings.vulnerability, cluster=settings.cluster, environment=settings.environment)
    if settings.queue_url:
        import boto3

        bus = SqsBus(settings.queue_url, boto3.client("sqs", region_name=settings.aws_region))
    else:
        bus = InlineBus(engine)
    ado = None
    if settings.ado_org and settings.ado_project and settings.ado_pat:
        ado = AdoClient(
            settings.ado_org,
            settings.ado_project,
            settings.ado_pat,
            resolved_state=settings.ado_resolved_state,
            reopened_state=settings.ado_reopened_state,
            resolution=settings.ado_resolution,
        )
    elif settings.mode == "active":
        LOG.warning("active mode without ADO_ORG/ADO_PROJECT/ADO_PAT: ticket actions will not be delivered")
    strands = StrandsClient(settings.strands_url, timeout=settings.investigate_timeout_seconds) if settings.strands_url else None
    vulns.proposals = strands is not None
    code = CodeAnalyserClient(settings.code_analyser_url, timeout=settings.code_timeout_seconds) if settings.code_analyser_url else None
    worker = OutboxWorker(
        store,
        ado=ado,
        strands=strands,
        code=code,
        policy=engine.policy,
        settings=WorkerSettings(
            max_attempts=settings.outbox_max_attempts,
            ai_lease_seconds=settings.investigate_timeout_seconds + 60,
            code_lease_seconds=settings.code_timeout_seconds + 60,
        ),
        vulnerability=vulns,
    )

    def reconcile() -> dict:
        return reconcile_tickets(store, ado, completed_states=settings.ado_completed_states)

    def reconcile_code() -> dict:
        return {**reconcile_code_changes(store, code, policy=engine.policy), **vulns.reconcile_fixes(code)}

    runtime = Runtime(
        engine,
        bus,
        batch=settings.eval_batch,
        retention_days=settings.signal_retention_days,
        wait_seconds=settings.sqs_wait_seconds,
        worker=worker,
        reconcile=reconcile if ado else None,
        reconcile_interval=settings.reconcile_interval_seconds,
        code_reconcile=reconcile_code if code else None,
        code_reconcile_interval=settings.code_change_poll_seconds,
        vulnerability=vulns,
    )
    runtime.start()
    app.state.settings, app.state.engine, app.state.bus, app.state.runtime = settings, engine, bus, runtime
    app.state.vulns = vulns
    LOG.info("incident_engine_started mode=%s policy=%s queue=%s", settings.mode, engine.policy.version, bool(settings.queue_url))


def create_app(engine: Engine | None = None, bus=None, settings: Settings | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if engine is None:
            _build(app)
        yield
        runtime = getattr(app.state, "runtime", None)
        if runtime is not None:
            runtime.stop()
            close = getattr(app.state.engine.store, "close", None)
            if close:
                close()

    app = FastAPI(title="incident-engine", version="1.0.0", lifespan=lifespan)
    if engine is not None:
        app.state.settings = settings
        app.state.engine = engine
        app.state.bus = bus or InlineBus(engine)

    def eng() -> Engine:
        return app.state.engine

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz():
        try:
            eng().store.ping()
        except Exception:
            LOG.exception("readiness_check_failed")
            return JSONResponse({"status": "database unavailable"}, status_code=503)
        return {"status": "ready", "mode": eng().mode, "policy_version": eng().policy.version}

    @app.post("/v1/signals")
    def post_signal(event: Event) -> dict:
        screening = screen_event(eng().exceptions, event)
        if screening.all_ignored:
            record_hits(eng().store, screening, event.namespace, event.workload, eng().clock())
            return {"status": "ignored", "exception": screening.ignored[0][0].key}
        return app.state.bus.publish(event)

    @app.post("/v1/k8sengine")
    def post_k8sengine(incident: K8sEngineIncident) -> dict:
        s = app.state.settings
        event = k8sengine_event(incident, cluster=incident.cluster or s.cluster, environment=s.environment, now=eng().clock())
        event, screening = screen_k8sengine(eng().exceptions, incident, event)
        if screening.ignored:
            record_hits(eng().store, screening, incident.namespace, incident.workload, eng().clock())
        if event is None:
            return {"status": "ignored", "exception": screening.ignored[0][0].key}
        return app.state.bus.publish(event)

    @app.post("/v1/k8sengine/active")
    def post_k8sengine_active(body: dict = Body(...)) -> dict:
        """k8sengine's periodic full list of active issues: refreshes the ones listed and recovers the ones that vanished."""
        s = app.state.settings

        def ignored(issue: dict) -> bool:
            # An issue whose every log line an exception runbook ignores is not active any more: it recovers like one that vanished.
            if not isinstance(issue.get("signals"), dict):
                return False
            try:
                incident = K8sEngineIncident.model_validate(issue)
            except ValueError:
                return False
            event = k8sengine_event(incident, cluster=incident.cluster or s.cluster, environment=s.environment, now=eng().clock())
            return screen_k8sengine(eng().exceptions, incident, event)[0] is None

        keys = {i["incident_key"] for i in body.get("active_issues") or [] if i.get("incident_key") and not ignored(i)}
        at = as_utc(datetime.fromisoformat(body["reviewed_at"].replace("Z", "+00:00"))) if body.get("reviewed_at") else None
        return eng().reconcile("k8sengine", body.get("cluster") or s.cluster, keys, at)

    @app.post("/v1/alertmanager")
    def post_alertmanager(payload: dict = Body(...)) -> dict:
        s = app.state.settings
        events = alertmanager_events(payload, cluster=s.cluster, environment=s.environment, now=eng().clock())
        ignored = 0
        for event in events:
            screening = screen_event(eng().exceptions, event)
            if screening.all_ignored:
                record_hits(eng().store, screening, event.namespace, event.workload, eng().clock())
                ignored += 1
                continue
            app.state.bus.publish(event)
        return {"accepted": len(events) - ignored, **({"ignored": ignored} if ignored else {})}

    @app.get("/v1/incidents")
    def list_incidents(state: list[str] | None = Query(None), limit: int = Query(100, ge=1, le=500)) -> list[dict]:
        return [asdict(i) for i in eng().store.list_incidents(state, limit)]

    def code_reader():
        reader = getattr(app.state, "code_reader", None)
        url = getattr(getattr(app.state, "settings", None), "code_analyser_url", "")
        if reader is None and url:
            reader = app.state.code_reader = CodeAnalyserClient(url, timeout=15.0)
        return reader

    def renovate_rows(limit: int) -> list[dict]:
        """Renovate's pull requests from the analyser; empty (never an error) when the analyser is not configured or unreachable."""
        cache = app.state.renovate_cache
        if cache["limit"] >= limit and time.monotonic() - cache["at"] < RENOVATE_LIST_SECONDS:
            return cache["rows"]
        reader = code_reader()
        if reader is None:
            return []
        try:
            rows = [_renovate_row(pr) for pr in reader.renovate_pull_requests(limit)]
        except Exception as exc:
            LOG.warning("renovate_pull_requests_unavailable %s", type(exc).__name__)
            app.state.renovate_cache = {**cache, "at": time.monotonic(), "limit": max(limit, cache["limit"])}  # keep the last rows and do not retry on every poll
            return cache["rows"]
        app.state.renovate_cache = {"at": time.monotonic(), "limit": limit, "rows": rows}
        return rows

    app.state.renovate_cache = {"at": 0.0, "limit": 0, "rows": []}
    app.state.pr_stats = PullRequestStats(lambda pr_id, repository: code_reader().pull_request_stats(pr_id, repository))

    @app.get("/v1/code-changes")
    def list_code_changes(limit: int = Query(20, ge=1, le=100)) -> list[dict]:
        """The pull requests of the code analyser (for an incident) and of Renovate, newest first, with what became of each."""
        keys = ("status", "pr_id", "pr_url", "repository", "branch", "recipe", "runbook_version", "requested_at", "merged_at", "verified_at", "not_effective_at")
        rows = [
            {
                "incident_id": i.id,
                "summary": i.summary,
                "namespace": i.namespace,
                "workload": i.workload,
                "state": i.state,
                "ado_id": i.ado_id,
                "source": "incident",
                "type": "fix",
                "app": _app_of(i.code_change, i.namespace),
                "updated_at": _latest(*(i.code_change.get(k) for k in ("requested_at", "merged_at", "verified_at", "not_effective_at"))),
                "changes": None,
                "comments": None,
                **{k: i.code_change.get(k) for k in keys},
            }
            for i in eng().store.list_pull_requests(limit)
        ]
        rows += [dict(row) for row in renovate_rows(limit)]
        rows += [_fix_row(r) for r in vuln().store.fix_list(vuln().cluster, limit=limit) if r["pr_id"] is not None]
        rows.sort(key=lambda r: _when(r["requested_at"]), reverse=True)
        page = rows[:limit]
        if hasattr(code_reader(), "pull_request_stats"):
            app.state.pr_stats.fill(page)
        return page

    @app.get("/v1/incidents/{incident_id}")
    def get_incident(incident_id: str) -> dict:
        inc = eng().store.get_incident(incident_id)
        if inc is None:
            raise HTTPException(status_code=404, detail="incident not found")
        return {**asdict(inc), "events": eng().store.incident_events(incident_id)}

    @app.post("/v1/admin/adopt")
    def adopt_tickets(body: dict = Body(...)) -> dict:
        """Attach tickets the legacy path already created, so the engine manages them instead of opening duplicates."""
        return eng().adopt_tickets(body.get("tickets") or [])

    @app.post("/v1/admin/import-legacy")
    def import_legacy(body: dict = Body(...)) -> dict:
        """Load closed incidents from the retired strands-agent SQLite store as CLOSED history (idempotent per legacy key)."""
        return eng().import_legacy(body.get("incidents") or [])

    @app.get("/v1/tickets")
    def tickets(legacy_keys: list[str] = Query(default=[])) -> dict:
        return eng().store.ticket_map(legacy_keys)

    @app.post("/v1/tickets/request")
    def request_ticket(body: dict = Body(...)) -> dict:
        result = eng().request_ticket(legacy_key=body.get("legacy_key", ""), incident_id=body.get("incident_id", ""))
        if result is None:
            raise HTTPException(status_code=404, detail="no incident for that key")
        return result

    @app.post("/v1/incidents/{incident_id}/code-change")
    def request_code_change(incident_id: str, body: dict = Body(default={})) -> dict:
        """A person asks for a pull request for this incident; the analyser still needs a runbook that allows the change."""
        if not getattr(getattr(app.state, "settings", None), "code_analyser_url", ""):
            raise HTTPException(status_code=409, detail="the code analyser is not configured")
        result = eng().request_code_change(
            incident_id, requested_by=str(body.get("requested_by") or ""), instruction=str(body.get("instruction") or "")
        )
        if result is None:
            raise HTTPException(status_code=404, detail="incident not found")
        if result["status"] in ("not_live", "no_findings"):
            raise HTTPException(status_code=409, detail=result["detail"])
        return result

    @app.get("/v1/outbox")
    def list_outbox(state: str | None = None, limit: int = Query(200, ge=1, le=1000)) -> list[dict]:
        return eng().store.list_outbox(state, limit)

    @app.get("/v1/report")
    def report() -> dict:
        return {"mode": eng().mode, "policy_version": eng().policy.version, **eng().store.report()}

    # ---- vulnerability register: the collector reports one scanned image at a time; reads feed the UI and the agent
    def vuln() -> VulnerabilityService:
        service = getattr(app.state, "vulns", None)
        if service is None:
            s = getattr(app.state, "settings", None)
            service = app.state.vulns = VulnerabilityService(
                eng(), getattr(s, "vulnerability", VulnConfig()), cluster=getattr(s, "cluster", "unknown"), environment=getattr(s, "environment", "")
            )
        return service

    def own_cluster(cluster: str | None) -> None:
        if cluster and cluster != vuln().cluster:
            raise HTTPException(status_code=409, detail=f"this engine serves cluster {vuln().cluster}")

    @app.post("/v1/vulnerabilities/images")
    def post_vulnerability_image(body: dict = Body(...)) -> dict:
        own_cluster(body.get("cluster"))
        try:
            return vuln().ingest_image(body)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"the image report is not valid: {exc}") from exc

    @app.post("/v1/vulnerabilities/sweep")
    def post_vulnerability_sweep(body: dict = Body(...)) -> dict:
        own_cluster(body.get("cluster"))
        return vuln().sweep(body)

    @app.get("/v1/vulnerabilities/summary")
    def vulnerability_summary(cluster: str | None = None) -> dict:
        own_cluster(cluster)
        return vuln().summary()

    @app.get("/v1/vulnerabilities/images")
    def vulnerability_images(cluster: str | None = None) -> list[dict]:
        own_cluster(cluster)
        return vuln().images()

    @app.get("/v1/vulnerabilities")
    def list_vulnerabilities(
        cluster: str | None = None,
        severity: str | None = None,
        image_class: str | None = None,
        namespace: str | None = None,
        fixable: bool | None = None,
        status: str | None = None,
        q: str | None = Query(None, max_length=100),
        limit: int = Query(100, ge=1, le=500),
        cursor: int = Query(0, ge=0),
    ) -> dict:
        own_cluster(cluster)
        return vuln().listing(severity=severity, image_class=image_class, namespace=namespace, fixable=fixable, status=status, q=q, limit=limit, cursor=cursor)

    @app.get("/v1/vulnerabilities/apps")
    def list_vulnerability_apps(
        cluster: str | None = None,
        severity: str | None = None,
        image_class: str | None = None,
        namespace: str | None = None,
        status: str | None = None,
        q: str | None = Query(None, max_length=100),
        limit: int = Query(100, ge=1, le=500),
        cursor: int = Query(0, ge=0),
        cves: bool = True,
    ) -> dict:
        """The applications (image repositories) of the register, most important first, each with its ticket, tasks, owner and CVEs."""
        own_cluster(cluster)
        return vuln().apps_listing(severity=severity, image_class=image_class, namespace=namespace, status=status, q=q, limit=limit, cursor=cursor, cves=cves)

    @app.get("/v1/vulnerabilities/apps/detail")
    def get_vulnerability_app(key: str = Query(..., max_length=300), cluster: str | None = None) -> dict:
        own_cluster(cluster)
        found = vuln().app_detail(key)
        if found is None:
            raise HTTPException(status_code=404, detail="no such application in the register")
        return found

    @app.get("/v1/vulnerabilities/fix-requests")
    def list_fix_requests(
        app: str | None = Query(None, max_length=300), task: str | None = Query(None, max_length=300),
        status: str | None = Query(None, max_length=40), limit: int = Query(100, ge=1, le=500),
    ) -> dict:
        return vuln().fix_requests(app_key=app, task_key=task, status=status, limit=limit)

    @app.post("/v1/vulnerabilities/fix-requests")
    def request_vulnerability_fix(body: dict = Body(...)) -> dict:
        """A person asks for the pull request that carries out one task of an application: `{"app", "task"}` plus the optional `{"image",
        "requested_by", "instruction"}`. The code analyser still needs a runbook that allows the change and an app of the repository map that owns
        the workload."""
        app_key, task_key = str(body.get("app") or "")[:300], str(body.get("task") or "")[:300]
        if not app_key or not task_key:
            raise HTTPException(status_code=422, detail="app and task are required")
        result = vuln().request_fix(
            app_key, task_key, image=str(body.get("image") or "")[:300], requested_by=str(body.get("requested_by") or "")[:120],
            instruction=str(body.get("instruction") or "")[:300],
        )
        if result["status"] == "not_found":
            raise HTTPException(status_code=404, detail=result["detail"])
        if result["status"] in ("disabled", "no_ticket", "nothing_to_fix"):
            raise HTTPException(status_code=409, detail=result["detail"])
        return result

    @app.get("/v1/vulnerabilities/{cve_id}")
    def get_vulnerability(cve_id: str, cluster: str | None = None) -> dict:
        own_cluster(cluster)
        found = vuln().detail(cve_id)
        if found is None:
            raise HTTPException(status_code=404, detail="no such vulnerability in the register")
        return found

    # The CVE Remediation Agent of the strands-agent reads the register here (SSE at /mcp/sse); the tools only read.
    def latest_release(image: str) -> dict:
        reader = code_reader()
        if reader is None:
            return {"status": "unavailable", "detail": "the code analyser is not configured, so releases cannot be looked up"}
        return reader.latest_image(image)

    def latest_tool(name: str, current: str) -> dict:
        reader = code_reader()
        if reader is None:
            return {"status": "unavailable", "detail": "the code analyser is not configured, so releases cannot be looked up"}
        return reader.latest_tool_release(name, current)

    app.mount("/mcp", build_mcp(vuln, latest_release, latest_tool).sse_app())

    # ---- runbooks: the rules the code analyser works inside. Reads are open in the cluster; writes need the bearer token.
    def write_token() -> str:
        return getattr(getattr(app.state, "settings", None), "runbook_write_token", "") or ""

    def runbook_actor(request: Request) -> str:
        token = write_token()
        if not token:
            raise HTTPException(status_code=403, detail="runbook changes are disabled: the engine has no RUNBOOK_WRITE_TOKEN")
        if not hmac.compare_digest(request.headers.get("authorization", "").encode(), f"Bearer {token}".encode()):
            raise HTTPException(status_code=401, detail="runbook changes need the runbook write token")
        actor = "".join(c for c in request.headers.get("x-actor", "") if c.isprintable()).strip()[:120]
        if not actor:
            raise HTTPException(status_code=400, detail="X-Actor must name who makes the change")
        return actor

    def invalid(exc: RunbookInvalid) -> HTTPException:
        return HTTPException(status_code=422, detail={"message": "the runbook is not valid", "problems": exc.problems})

    @app.get("/v1/runbooks")
    def list_runbooks(enabled: bool | None = Query(None)) -> dict:
        rows = [runbook_view(r) for r in eng().store.list_runbooks()]
        if enabled is not None:
            rows = [r for r in rows if r["enabled"] is enabled]
        asks = eng().policy.resolve("", "").code_change
        return {
            "runbooks": rows,
            "limits": LIMITS,
            # What each exception rule has ignored so far: the answer to "why was there no incident".
            "exception_hits": [{**h, "first_seen": h["first_seen"].isoformat(), "last_seen": h["last_seen"].isoformat()} for h in eng().store.exception_hits()],
            # The engine only asks the analyser for these failure families (policy code_change); a runbook for another family never runs.
            "engine_policy": {"enabled": asks.enabled, "failure_families": sorted(asks.failure_families), "min_confidence": asks.min_confidence},
            # False when CODE_ANALYSER_URL is unset: the engine then never asks, whatever the policy says.
            "code_analyser_configured": bool(getattr(getattr(app.state, "settings", None), "code_analyser_url", "")),
            "writable": bool(write_token()),
        }

    @app.get("/v1/dependency-scope")
    def dependency_scope() -> dict:
        """What the dependency bot may work on: the enabled scopes of the dependency update runbooks (repository, branch, paths, ecosystems and the managers they switch on). Read by Renovate at the start of a run."""
        scopes = dependency_scopes(eng().store.list_runbooks())
        return {"scopes": scopes, "count": len(scopes)}

    @app.post("/v1/runbooks/validate")
    def validate_runbook(body: dict = Body(...)) -> dict:
        try:
            return {"valid": True, "runbook": normalize_runbook(body)}
        except RunbookInvalid as exc:
            return {"valid": False, "problems": exc.problems}

    @app.get("/v1/runbooks/{name}")
    def get_runbook(name: str) -> dict:
        row = eng().store.get_runbook(name)
        if row is None:
            raise HTTPException(status_code=404, detail="runbook not found")
        return runbook_view(row)

    @app.get("/v1/runbooks/{name}/history")
    def runbook_history(name: str, limit: int = Query(50, ge=1, le=200)) -> list[dict]:
        return eng().store.runbook_history(name, limit)

    @app.put("/v1/runbooks/{name}")
    def put_runbook(name: str, request: Request, body: dict = Body(...)) -> dict:
        """Create or update. A new runbook always starts in dry_run; an update may carry expected_version to refuse a stale edit."""
        actor = runbook_actor(request)
        expected = body.get("expected_version")
        if expected is not None and (isinstance(expected, bool) or not isinstance(expected, int) or expected < 0):
            raise HTTPException(status_code=422, detail={"message": "the runbook is not valid", "problems": ["expected_version must be a whole number"]})
        document = {k: v for k, v in body.items() if k not in ("expected_version", "version", "created_by", "created_at", "updated_by", "updated_at")}
        if document.get("name", name) != name:
            raise HTTPException(status_code=422, detail={"message": "the runbook is not valid", "problems": ["name must match the address"]})
        try:
            spec = normalize_runbook({**document, "name": name})
        except RunbookInvalid as exc:
            raise invalid(exc) from exc
        store = eng().store
        is_route = "route" in spec or "exceptions" in spec or "dependencies" in spec  # a map, an exception or a dependency runbook changes no code: its mode is fixed, not dry_run first
        created = store.get_runbook(name) is None
        forced = created and not is_route and spec["mode"] != "dry_run"
        if created and not is_route:
            spec["mode"] = "dry_run"
        try:
            row = store.save_runbook(spec, actor, expected, eng().clock())
        except RunbookConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        eng().exceptions.refresh()
        LOG.info("runbook_saved name=%s version=%s actor=%s mode=%s enabled=%s", name, row["version"], actor, spec["mode"], spec["enabled"])
        return {**runbook_view(row), "mode_forced": forced}

    @app.delete("/v1/runbooks/{name}")
    def delete_runbook(name: str, request: Request, expected_version: int | None = Query(None, ge=0)) -> dict:
        actor = runbook_actor(request)
        try:
            deleted = eng().store.delete_runbook(name, actor, eng().clock(), expected_version)
        except RunbookConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if not deleted:
            raise HTTPException(status_code=404, detail="runbook not found")
        eng().exceptions.refresh()
        LOG.info("runbook_deleted name=%s actor=%s", name, actor)
        return {"deleted": name}

    return app


app = create_app()
