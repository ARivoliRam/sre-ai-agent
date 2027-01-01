"""Code analyser HTTP API: the incident engine asks for a change, the analyser answers with the pull request (or why none)."""
from __future__ import annotations

import contextlib
import logging
import os
import secrets
import sys
from contextlib import asynccontextmanager

from fastapi import Body, FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse

from analyser.ado_repos import AdoRepos
from analyser.github_repos import GitHubRepos
from analyser.recipes import Route
from analyser.analysis import make_analysis_runner
from analyser.bedrock import get_model
from analyser.config import Settings
from analyser.dependency_scope import DependencyScopes
from analyser.conflicts import make_resolver
from analyser.releases import ImageReleases, OciTags, ToolReleases
from analyser.kube import KubeClient
from analyser.mcp_server import build_mcp
from analyser.pr_agent import McpPullRequests, make_pr_runner
from analyser.pr_merge import PrMerger
from analyser.pr_review import PrReviewer, make_narrator
from analyser.registry import Registry
from analyser.renovate_runs import RenovateRuns
from analyser.schemas import ChangeRequest, UpdateRequest
from analyser.selection import make_selector
from analyser.service import Capacity, ChangeService, Deps, Unavailable, rest_publisher_scope
from analyser.sources import FileRecipes, HttpRunbooks
from analyser.updates import EngineClient, UpdateService
from analyser.openshell_workspace import OpenShellBackend, SandboxedWorkspace
from analyser.workspace import Workspace

logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
LOG = logging.getLogger("code_analyser")


def workspace_factory(settings: Settings):
    def make(target_repos):
        github = settings.provider == "github"
        if (github or settings.openshell_required) and not (settings.openshell_enabled and settings.openshell_endpoint):
            raise Unavailable("OpenShell is required", retriable=False)
        kwargs = dict(root=settings.workspace_root, author_name=settings.git_author_name, author_email=settings.git_author_email)
        if settings.openshell_enabled and settings.openshell_endpoint:
            return SandboxedWorkspace(
                target_repos.clone_url, "" if github else settings.ado_pat, required=settings.openshell_required or github,
                github=github, backend_factory=lambda: OpenShellBackend(settings), **kwargs
            )
        return Workspace(target_repos.clone_url, settings.ado_pat, **kwargs)

    return make


def build_service(settings: Settings) -> ChangeService:
    github = settings.provider == "github"
    if github and not settings.configured:
        raise ValueError("Invalid GitHub or required OpenShell configuration")
    repos = GitHubRepos(settings) if github else AdoRepos(settings.ado_org, settings.ado_project, settings.ado_repo, settings.ado_pat)
    mcp_url = os.getenv("AZURE_DEVOPS_MCP_URL", "").strip()

    def repos_for(name: str) -> AdoRepos:
        return AdoRepos(settings.ado_org, settings.ado_project, name, settings.ado_pat)

    def model():
        if settings.local_llm_url:
            from strands.models.openai import OpenAIModel
            return OpenAIModel(model_id=settings.local_llm_model, client_args={
                "base_url": settings.local_llm_url, "api_key": os.getenv("LOCAL_LLM_API_KEY") or "local", "max_retries": 0,
            })
        return get_model(settings.model_id, settings.region)

    if mcp_url and not github:

        @contextlib.contextmanager
        def publisher_scope(target_repos: AdoRepos, target_branch: str):
            from mcp.client.sse import sse_client
            from strands.tools.mcp import MCPClient

            client = MCPClient(lambda: sse_client(mcp_url), startup_timeout=30)
            with client:
                yield McpPullRequests(
                    client, project=settings.ado_project, repo=target_repos.repo, target=target_branch, web_url=target_repos.web_url
                )
    else:
        if not github:
            LOG.warning("AZURE_DEVOPS_MCP_URL not set: pull requests are opened through the REST API instead of the MCP server")

        def publisher_scope(target_repos: AdoRepos, target_branch: str):
            return rest_publisher_scope(target_repos, settings, target_branch)

    deps = Deps(
        workspace=workspace_factory(settings),
        analysis=make_analysis_runner(model),
        pr_agent=make_pr_runner(model),
        publisher_scope=publisher_scope,
        selector=make_selector(model),
        repos_for=None if github else repos_for,
    )
    if settings.runbooks_url:
        runbooks = HttpRunbooks(settings.runbooks_url, own_repository=settings.repository, ttl_seconds=settings.runbooks_ttl_seconds)
    else:
        LOG.warning("RUNBOOKS_URL not set: runbooks are read from %s, not from the incident engine", settings.recipes_path)
        runbooks = FileRecipes(settings.recipes_path)
        if github:
            runbooks.file_routes = [Route(r.name, r.failure_families, r.namespaces, r.workloads,
                                          settings.repository, settings.target_branch, r.allow)
                                    for r in runbooks.book.recipes if r.enabled]
    service = ChangeService(settings, runbooks, repos, deps)
    registry = Registry(private_host=settings.registry_private_host, private_token=settings.registry_token)
    engine = EngineClient(settings.runbooks_url) if settings.runbooks_url else None
    scopes = DependencyScopes(settings.runbooks_url) if settings.runbooks_url else None
    runs = (
        RenovateRuns(
            KubeClient(),
            namespace=settings.renovate_namespace,
            cronjob=settings.renovate_cronjob,
            repositories=settings.renovate_repositories,
            project=settings.ado_project,
            dry_run=settings.renovate_dry_run,
            trigger_enabled=settings.renovate_trigger_enabled,
            min_interval=settings.renovate_trigger_min_interval,
            scopes=scopes,
        )
        if settings.renovate_repositories
        else None
    )
    service.updates = UpdateService(service, registry, engine, runs=runs, scopes=scopes)
    if not github and settings.openshell_enabled and settings.openshell_endpoint and settings.openshell_codeql_image:
        service.updates.codeql_workspace = lambda target_repos: SandboxedWorkspace(
            target_repos.clone_url, settings.ado_pat, root=settings.workspace_root, author_name=settings.git_author_name, author_email=settings.git_author_email,
            backend_factory=lambda: OpenShellBackend(settings, image=settings.openshell_codeql_image, timeout=settings.codeql_timeout_seconds),
        )
    service.updates.releases = ImageReleases(OciTags())
    service.updates.tool_releases = ToolReleases()
    return service


def create_app(service: ChangeService | None = None, updates: UpdateService | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if service is None:
            settings = Settings.from_env()
            if settings.configured:
                app.state.service = build_service(settings)
                app.state.updates = app.state.service.updates
                LOG.info("code_analyser_started dry_run=%s target=%s runbooks=%s", settings.dry_run, settings.target_branch, app.state.service.recipes.kind)
                if settings.pr_review_enabled:
                    app.state.reviewer = PrReviewer(
                        app.state.updates, settings, make_narrator(lambda: get_model(settings.model_id, settings.region))
                    )
                    app.state.reviewer.start()
                    LOG.info("pr_review_started dry_run=%s kinds=%s", settings.pr_review_dry_run, ",".join(settings.pr_review_kinds))
                if settings.pr_merge_enabled:
                    app.state.merger = PrMerger(
                        app.state.updates, settings, make_resolver(lambda: get_model(settings.model_id, settings.region)) if settings.pr_merge_resolve_conflicts else None
                    )
                    app.state.merger.start()
                    LOG.info(
                        "pr_merge_started dry_run=%s kinds=%s poll_seconds=%s resolve_conflicts=%s",
                        settings.pr_merge_dry_run, ",".join(settings.pr_merge_kinds), settings.pr_merge_poll_seconds, settings.pr_merge_resolve_conflicts,
                    )
            else:
                LOG.error("Invalid repository or isolation configuration for %s", settings.provider)
        yield
        if app.state.reviewer is not None:
            app.state.reviewer.stop()
        if app.state.merger is not None:
            app.state.merger.stop()

    app = FastAPI(title="code-analyser", version="1.0.0", lifespan=lifespan)
    app.state.service = service
    app.state.updates = updates or getattr(service, "updates", None)
    app.state.reviewer = None
    app.state.merger = None

    def svc() -> ChangeService:
        if app.state.service is None:
            raise HTTPException(status_code=503, detail="the code analyser is not configured")
        return app.state.service

    def upd() -> UpdateService:
        if app.state.updates is None:
            raise HTTPException(status_code=503, detail="the code analyser is not configured")
        return app.state.updates

    def answer(call):
        try:
            return call()
        except Capacity as exc:
            raise HTTPException(status_code=429, detail=str(exc), headers={"Retry-After": "900"}) from exc
        except Unavailable as exc:
            raise HTTPException(status_code=502 if exc.retriable else 422, detail=str(exc)) from exc

    # The Code Analyser Agent of the strands-agent connects here (SSE at /mcp/sse); the tools answer with data, never with an exception.
    config = getattr(service, "settings", None) or Settings.from_env()
    app.mount("/mcp", build_mcp(upd, github=config.provider == "github", demo=config.github_demo).sse_app())

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz():
        if app.state.service is None:
            return JSONResponse({"status": "not configured"}, status_code=503)
        return {"status": "ready", "dry_run": app.state.service.settings.dry_run}

    def github_service():
        service = svc()
        if service.settings.provider != "github":
            raise HTTPException(404, "GitHub disabled")
        return service

    @app.get("/v1/github")
    def github_status():
        service = github_service()
        return {"repository": service.repos.slug, "branch": service.settings.target_branch,
                "demo": service.settings.github_demo, "dry_run": service.settings.dry_run,
                "sandbox": "required", "last_clone": service.last_clone}

    @app.post("/v1/github/preview")
    def github_preview():
        return answer(github_service().preview_demo)

    @app.post("/v1/github/publish/{preview_id}")
    def publish(preview_id: str, authorization: str = Header(default="")):
        service = github_service()
        token = service.settings.publish_token
        if not token or service.settings.dry_run or not secrets.compare_digest(authorization, "Bearer " + token):
            raise HTTPException(403, "Publication disabled or invalid approval")
        return answer(lambda: service.publish(preview_id))

    @app.get("/v1/github/diff/{pr_id}")
    def github_diff(pr_id: int):
        return answer(lambda: upd().pull_request_diff(github_service().settings.repository, pr_id))

    @app.post("/v1/changes")
    def post_change(request: ChangeRequest) -> dict:
        try:
            return svc().request_change(request)
        except Capacity as exc:
            raise HTTPException(status_code=429, detail=str(exc), headers={"Retry-After": "900"}) from exc
        except Unavailable as exc:
            raise HTTPException(status_code=502 if exc.retriable else 422, detail=str(exc)) from exc

    @app.get("/v1/pull-requests/{pr_id}")
    def get_pull_request(pr_id: int, repository: str | None = None) -> dict:
        try:
            return svc().pull_request(pr_id, repository)
        except Unavailable as exc:
            raise HTTPException(status_code=502 if exc.retriable else 422, detail=str(exc)) from exc

    @app.get("/v1/apps")
    def get_apps() -> list[dict]:
        return answer(upd().list_apps)

    @app.get("/v1/pull-requests")
    def list_pull_requests(repository: str, status: str = "active", kind: str = "", top: int = 40) -> dict:
        return answer(lambda: upd().list_pull_requests(repository, status, kind, top))

    @app.get("/v1/pull-requests/{pr_id}/stats")
    def get_pull_request_stats(pr_id: int, repository: str) -> dict:
        return answer(lambda: upd().pull_request_stats(repository, pr_id))

    @app.get("/v1/version-pins")
    def get_version_pins(repository: str, with_latest: bool = False) -> dict:
        return answer(lambda: upd().version_pins(repository, with_latest))

    @app.get("/v1/latest-version")
    def get_latest_version(kind: str, name: str = "", source: str = "") -> dict:
        return answer(lambda: upd().latest_version(kind, name, source))

    @app.get("/v1/renovate")
    def get_renovate() -> dict:
        return upd().renovate_status()

    @app.get("/v1/renovate/runs")
    def get_renovate_runs(with_log: bool = False) -> dict:
        return answer(lambda: upd().renovate_runs(with_log))

    @app.post("/v1/renovate/run")
    def post_renovate_run(body: dict = Body(default_factory=dict)) -> dict:
        """One Renovate run now, which also rebases the open Renovate pull requests; the same guards as the agent's request_renovate_run."""
        reason = " ".join(str(body.get("reason") or "").split())[:300] or "requested from the Pull requests page"
        requested_by = " ".join(str(body.get("requested_by") or "").split())[:120] or "unknown"
        return answer(lambda: upd().request_renovate_run(reason, requested_by))

    @app.get("/v1/reviews")
    def get_reviews() -> dict:
        return app.state.reviewer.status() if app.state.reviewer is not None else {"enabled": False}

    @app.get("/v1/merges")
    def get_merges() -> dict:
        return app.state.merger.status() if app.state.merger is not None else {"enabled": False}

    @app.post("/v1/updates")
    def post_update(request: UpdateRequest) -> dict:
        return answer(lambda: upd().request_update(request))

    @app.get("/v1/latest-image")
    def get_latest_image(image: str = Query(..., min_length=3, max_length=300)) -> dict:
        return answer(lambda: upd().latest_image(image))

    @app.get("/v1/latest-tool-release")
    def get_latest_tool_release(name: str = Query(..., min_length=2, max_length=60), current: str = Query("", max_length=40)) -> dict:
        return answer(lambda: upd().latest_tool_release(name, current))

    return app


app = create_app()
