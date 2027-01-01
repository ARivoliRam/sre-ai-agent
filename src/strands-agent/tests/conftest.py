import os
import sys
import threading

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fakes import DispatchModel, FakeMcpClient, RecordingTelemetry, make_tool  # noqa: E402

from sre_agents import mcp_sources, models, prompts, subagent, telemetry as telemetry_module  # noqa: E402
from sre_agents.mcp_sources import SOURCES, SourceUnavailable  # noqa: E402
from sre_agents.scope import RequestScope  # noqa: E402

DEFAULT_SERVERS = {
    "prometheus": ["query", "range_query", "list_alerts", "quit"],
    "grafana": ["search_dashboards", "get_dashboard_by_uid", "query_prometheus", "alerting_manage_rules"],
    "azure_devops": ["core_list_projects", "wit_work_item", "wit_work_item_write"],
    "code_analyser": [
        "list_apps", "resolve_app", "list_version_pins", "latest_version", "list_pull_requests", "get_pull_request", "renovate_status",
        "find_incidents", "get_pr_diff", "get_pr_checks", "get_pr_build_errors", "get_dependency_vulnerabilities", "get_dependency_change", "renovate_runs", "request_version_update", "request_major_upgrade", "codeql_scan", "request_incident_fix",
        "request_renovate_run", "renovate_scan", "renovate_trigger", "renovate_get_results", "brand_new_analyser_tool",
    ],
    "kubernetes": ["pods_list", "pods_get", "resources_get", "resources_scale", "pods_exec"],
    "vulnerability": ["vulnerability_summary", "list_applications", "get_application", "list_vulnerabilities", "get_vulnerability", "list_fix_requests", "latest_image_release", "latest_tool_release", "request_fix"],
    "eks": [
        "list_k8s_resources", "read_k8s_resource", "get_pod_logs", "get_k8s_events", "get_eks_insights",
        "search_eks_troubleshooting_guide", "manage_k8s_resource", "apply_yaml", "get_policies_for_role", "brand_new_tool",
    ],
}


class World:
    def __init__(self) -> None:
        self.scripts: dict[str, list] = {}
        self.log: list[dict] = []
        self.calls: list = []
        self.lock = threading.Lock()
        self.servers: dict[str, list[str]] = {name: list(tools) for name, tools in DEFAULT_SERVERS.items()}
        self.clients: dict[str, FakeMcpClient] = {}
        self.unavailable: set[str] = set()
        self.telemetry = RecordingTelemetry()

    def factory(self, source: str) -> FakeMcpClient:
        if source in self.unavailable:
            raise SourceUnavailable(f"{source} is down")
        client = FakeMcpClient([make_tool(name, self.calls, reply=f"{source}:{name}") for name in self.servers[source]])
        self.clients[source] = client
        return client

    def scope(self, profile: str = "chat", **kwargs) -> RequestScope:
        kwargs.setdefault("deadline_seconds", 30.0)
        return RequestScope(endpoint="test", profile=profile, client_factory=self.factory, **kwargs)

    def prompt_of(self, agent: str) -> dict:
        return next(entry for entry in self.log if entry["agent"] == agent)

    def agents_seen(self) -> list[str]:
        return [entry["agent"] for entry in self.log]

    def called_tools(self) -> list[str]:
        return [name for name, _ in self.calls]


@pytest.fixture
def world(monkeypatch):
    for spec in SOURCES.values():
        if spec.name == "eks":  # the hosted backend replaces in-cluster Kubernetes investigations; tests opt in
            monkeypatch.delenv(spec.url_env, raising=False)
        else:
            monkeypatch.setenv(spec.url_env, "http://fake-mcp")
    monkeypatch.delenv("EKS_CLUSTER_NAME", raising=False)
    monkeypatch.setattr(subagent, "_hosted_failed_at", None)
    for var in ("PRIME_MAX_DELEGATIONS", "INCIDENT_MANAGER_MAX_DELEGATIONS", "SUBAGENT_MAX_TOOL_CALLS"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("PROMPTS_DIR", os.path.join(ROOT, "prompts"))
    monkeypatch.setenv("PRIME_MODEL_ID", "fake-prime")
    monkeypatch.setenv("INCIDENT_MANAGER_MODEL_ID", "fake-im")
    monkeypatch.setenv("SUBAGENT_MODEL_ID", "fake-sub")
    prompts.clear_cache()
    w = World()
    monkeypatch.setattr(models, "get_model", lambda model_id: DispatchModel(w.scripts, w.log, w.lock))
    monkeypatch.setattr(mcp_sources, "build_client", w.factory)
    telemetry_module.set_telemetry(w.telemetry)
    yield w
    telemetry_module.set_telemetry(telemetry_module.Telemetry())
    prompts.clear_cache()


@pytest.fixture
def recorded_spans(monkeypatch):
    """Spans made through sre_agents.span(), captured in memory instead of exported."""
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(telemetry_module, "_tracer", provider.get_tracer("test"))
    return exporter
