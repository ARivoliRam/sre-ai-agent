"""Agent registry: specs, per-mode tool policies and delegation profiles.

This module is the single source of truth for routing (what the LLM may delegate to) and
isolation (which MCP tools each agent may bind); prompts and delegation tools are derived from it.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from .mcp_sources import source_configured

WRITE_MODES = frozenset({"write", "remediate"})


@dataclass(frozen=True)
class ArgRule:
    tool: str
    arg: str
    allowed: frozenset[str]


@dataclass(frozen=True)
class ScopeRule:
    """A bulk tool is rejected unless one of `accepts` (argument name, substring its value must contain) is satisfied."""

    tool: str
    accepts: tuple[tuple[str, str], ...]
    hint: str


@dataclass(frozen=True)
class ToolPolicy:
    read: tuple[str, ...]
    write: tuple[str, ...] = ()
    denied: tuple[str, ...] = ()
    drop_when_configured: tuple[tuple[str, tuple[str, ...]], ...] = ()
    arg_rules: tuple[ArgRule, ...] = ()
    scope_rules: tuple[ScopeRule, ...] = ()


@dataclass(frozen=True)
class AgentSpec:
    name: str
    display: str
    kind: str
    summary: str
    tool_name: str = ""
    prompt: str = ""
    source: str = ""
    modes: tuple[str, ...] = ()
    policy: ToolPolicy | None = None
    deny_secret_reads: bool = False


_PROMETHEUS_TOOLS = (
    "build_info", "config", "flags", "healthy", "ready", "list_alerts", "list_rules", "list_targets",
    "alertmanagers", "label_names", "label_values", "metric_metadata", "targets_metadata", "series",
    "query", "range_query", "exemplar_query", "runtime_info", "tsdb_stats", "wal_replay_status",
    "docs_list", "docs_read", "docs_search",
)

_GRAFANA_TOOLS = (
    "search_dashboards", "search_folders", "get_dashboard_*", "get_datasource*", "list_datasources",
    "list_prometheus_*", "query_prometheus*", "alerting_manage_rules", "alerting_rules_read", "alerting_manage_routing",
    "list_alert_rules", "get_alert_rule_by_uid", "list_contact_points",
)

_ADO_WRITE_TOOLS = (
    "*_write", "*_create", "*_update", "*_delete", "*_upload", "*_link",
    "wit_create_*", "wit_update_*", "wit_add_*", "wit_link_*", "wit_unlink_*",
    "wit_assign_*", "wit_delete_*", "wit_move_*", "wit_remove_*", "wit_close_*",
    "core_create_*", "core_update_*", "core_delete_*",
)

_KUBERNETES_READ_TOOLS = (
    "pods_list", "pods_list_in_namespace", "pods_get", "pods_log", "pods_top", "resources_list",
    "resources_get", "events_list", "namespaces_list", "nodes_top", "nodes_log", "nodes_stats_summary",
    "projects_list",
)

_KUBERNETES_WRITE_TOOLS = ("resources_create_or_update", "resources_patch", "resources_scale", "pods_delete")

_KUBERNETES_SCOPE_RULES = (
    ScopeRule(
        "events_list",
        (("namespace", ""), ("fieldSelector", "involvedObject")),
        "unscoped it returns every event in the cluster (tens of thousands of tokens, resent on every later turn). "
        "Retry with a namespace, or with fieldSelector 'type=Warning,involvedObject.kind=Pod' for pod warnings cluster-wide.",
    ),
)

# Read tools of the AWS-hosted Amazon EKS MCP server (preview). Its write tools (manage_k8s_resource, apply_yaml,
# manage_eks_stacks, add_inline_policy) are never bound; remediation stays on the in-cluster kubernetes-mcp.
_EKS_READ_TOOLS = (
    "list_k8s_resources", "read_k8s_resource", "get_pod_logs", "get_k8s_events", "list_api_versions",
    "get_eks_insights", "describe_eks_resource", "list_eks_resources", "get_eks_vpc_config",
    "search_eks_troubleshooting_guide", "search_eks_documentation",
)

_EKS_DENIED_TOOLS = ("manage_*", "apply_yaml", "add_inline_policy", "get_policies_for_role")

_CODE_ANALYSER_READ_TOOLS = (
    "preview_github_demo", "list_apps", "resolve_app", "list_version_pins", "latest_version", "list_pull_requests", "get_pull_request",
    "renovate_status", "find_incidents", "get_pr_diff", "get_pr_checks", "get_pr_build_errors", "get_dependency_vulnerabilities", "get_dependency_change", "renovate_runs", "renovate_get_results",
)
_CODE_ANALYSER_WRITE_TOOLS = ("request_version_update", "request_major_upgrade", "codeql_scan", "request_incident_fix", "request_renovate_run", "renovate_scan", "renovate_trigger")

# The vulnerability register is served by the incident engine; every tool only reads (the register, the fix requests, the newest release of an image
# or of a tool a Dockerfile downloads). A fix pull request is a person's click on the page.
_CVE_READ_TOOLS = (
    "vulnerability_summary", "list_applications", "get_application", "list_vulnerabilities", "get_vulnerability", "list_fix_requests", "latest_image_release",
    "latest_tool_release",
)

# Tools of the hosted server that take no cluster_name.
EKS_CLUSTERLESS_TOOLS = frozenset({"search_eks_troubleshooting_guide", "search_eks_documentation"})

_EKS_SCOPE_RULES = (
    ScopeRule(
        "list_k8s_resources",
        (("namespace", ""), ("field_selector", ""), ("label_selector", ""), ("kind", "Node"), ("kind", "Namespace")),
        "unscoped it lists the kind in every namespace (a huge result that is resent on every later turn). Retry with a "
        "namespace, a field_selector (for example 'status.phase!=Running,status.phase!=Succeeded') or a label_selector; "
        "only Node and Namespace may be listed without one.",
    ),
)


AGENTS: dict[str, AgentSpec] = {
    "prime": AgentSpec(
        name="prime",
        display="Prime Agent",
        kind="orchestrator",
        prompt="prime",
        summary="Landing point: routes every question and incident to the right specialist and returns the answer.",
    ),
    "incident_manager": AgentSpec(
        name="incident_manager",
        display="Incident Manager",
        kind="orchestrator",
        prompt="incident_manager",
        tool_name="ask_incident_manager",
        summary=(
            "Root-cause analysis and coordination for a Kubernetes incident or failing workload: investigates end to end "
            "across metrics, dashboards, live cluster state and tickets, then returns findings (root causes, evidence, "
            "recommended commands). Use it for any 'why', 'root cause', 'what is wrong' or incident question."
        ),
    ),
    "prometheus": AgentSpec(
        name="prometheus",
        display="Prometheus Agent",
        kind="subagent",
        prompt="prometheus",
        tool_name="ask_prometheus_agent",
        source="prometheus",
        modes=("read",),
        summary=(
            "Metric values and trends (PromQL), history graphs of a metric over time, currently firing alerts, "
            "alerting and recording rule definitions, scrape "
            "target health, Prometheus and Alertmanager status. Use it when the answer is a number, a series, an alert or a rule."
        ),
        policy=ToolPolicy(
            read=_PROMETHEUS_TOOLS,
            denied=("quit", "reload", "snapshot", "delete_series", "clean_tombstones"),
        ),
    ),
    "grafana": AgentSpec(
        name="grafana",
        display="Grafana Agent",
        kind="subagent",
        prompt="grafana",
        tool_name="ask_grafana_agent",
        source="grafana",
        modes=("read",),
        summary=(
            "Dashboards and panels (find, list, read panel queries and metadata), datasources, Grafana alert routing and "
            "contact points. Use it to find which dashboard or panel covers something, not for the metric values themselves."
        ),
        policy=ToolPolicy(
            read=_GRAFANA_TOOLS,
            drop_when_configured=(("prometheus", ("list_prometheus_*", "query_prometheus*")),),
            arg_rules=(
                ArgRule("alerting_manage_rules", "operation", frozenset({"list", "get", "versions"})),
                ArgRule(
                    "alerting_manage_routing",
                    "operation",
                    frozenset({"get_notification_policies", "get_contact_points", "get_time_intervals"}),
                ),
            ),
        ),
    ),
    "azure_devops": AgentSpec(
        name="azure_devops",
        display="Azure DevOps Agent",
        kind="subagent",
        prompt="azure_devops",
        tool_name="ask_azure_devops_agent",
        source="azure_devops",
        modes=("read", "write"),
        summary=(
            "Azure DevOps work items (Bugs/PBIs): look up, list comments, projects and teams. Creating, updating or "
            "commenting is only possible when the user explicitly asked for it in the current message."
        ),
        policy=ToolPolicy(read=("core_*", "wit_*"), write=_ADO_WRITE_TOOLS),
    ),
    "kubernetes": AgentSpec(
        name="kubernetes",
        display="Kubernetes Agent",
        kind="subagent",
        prompt="kubernetes",
        tool_name="ask_kubernetes_agent",
        source="kubernetes",
        modes=("investigate", "remediate"),
        summary=(
            "Live cluster state: pods, events, logs, resource usage, nodes, namespaces and any resource spec. Read-only "
            "from here. Use it when the answer is the current state of a cluster object."
        ),
        policy=ToolPolicy(
            read=_KUBERNETES_READ_TOOLS,
            write=_KUBERNETES_WRITE_TOOLS,
            denied=("pods_exec", "pods_run", "configuration_*", "resources_delete"),
            scope_rules=_KUBERNETES_SCOPE_RULES,
        ),
        deny_secret_reads=True,
    ),
    "code_analyser": AgentSpec(
        name="code_analyser",
        display="Code Analyser Agent",
        kind="subagent",
        prompt="code_analyser",
        tool_name="ask_code_analyser_agent",
        source="code_analyser",
        modes=("read", "write"),
        summary=(
            "Code and dependency management: which repository an app or workload is deployed from, the Terraform versions and "
            "module versions pinned in a defined repository and their newest releases, the pull requests of Renovate and of the "
            "SRE agent (open, stale, conflicting, failing), and how Renovate is set up. Opening a pull request, updating a Terraform "
            "or module version, or asking for a fix of an incident is only possible when the user explicitly asked for it in the "
            "current message."
        ),
        policy=ToolPolicy(read=_CODE_ANALYSER_READ_TOOLS, write=_CODE_ANALYSER_WRITE_TOOLS),
    ),
    "cve_remediation": AgentSpec(
        name="cve_remediation",
        display="CVE Remediation Agent",
        kind="subagent",
        prompt="cve_remediation",
        tool_name="ask_cve_remediation_agent",
        source="vulnerability",
        modes=("read",),
        summary=(
            "Vulnerability status of the cluster from Trivy Operator's reports: which CVEs are open per severity, which applications, images and "
            "workloads they affect, which are fixable and how, how fresh and complete the scan data is, the ticket of each application (one "
            "PBI holding all its CVEs, owner and child tasks per remediation action) or whether it waits for the ticket budget, and which "
            "fix pull requests were asked for and how they stand. Read-only: a fix pull request is asked for on the Vulnerabilities page. "
            "Use it for any question about CVEs, vulnerabilities, image scans or Trivy."
        ),
        policy=ToolPolicy(read=_CVE_READ_TOOLS),
    ),
}

SUBAGENTS: dict[str, AgentSpec] = {name: spec for name, spec in AGENTS.items() if spec.kind == "subagent"}

# Same agent, other backend: when EKS_MCP_URL is set the AWS-hosted Amazon EKS MCP server answers Kubernetes
# investigations. Remediation always uses the in-cluster kubernetes-mcp, whose RBAC is pinned to the approved namespace.
KUBERNETES_EKS = AgentSpec(
    name="kubernetes",
    display="Kubernetes Agent",
    kind="subagent",
    prompt="kubernetes_eks",
    tool_name="ask_kubernetes_agent",
    source="eks",
    modes=("investigate",),
    summary=(
        "Live cluster state: pods, events, logs, nodes, namespaces and any resource spec, plus EKS insights and "
        "troubleshooting guidance. Read-only from here; CPU and memory usage come from Prometheus. Use it when the "
        "answer is the current state of a cluster object."
    ),
    policy=ToolPolicy(read=_EKS_READ_TOOLS, denied=_EKS_DENIED_TOOLS, scope_rules=_EKS_SCOPE_RULES),
    deny_secret_reads=True,
)


def hosted_investigation() -> bool:
    return source_configured("eks")


def spec_for(name: str, mode: str) -> AgentSpec:
    """The spec that serves a mode of a sub-agent (the hosted EKS backend for Kubernetes investigations when configured)."""
    if name == "kubernetes" and mode == "investigate" and hosted_investigation():
        return KUBERNETES_EKS
    return SUBAGENTS[name]

LOOKUP_TOOLS: dict[str, dict[str, tuple[str, ...]]] = {
    "pod_restart_query": {"prometheus": ("query",), "kubernetes": ("pods_list", "pods_list_in_namespace")},
    "cluster_health_query": {"kubernetes": ("resources_list", "pods_list", "events_list")},
}

# Calls a specialist may make in a lookup workflow; defaults to one per allowed tool. The restart lookup
# gives Prometheus three (restart delta, last termination reason, last exit code - issued in one turn).
LOOKUP_MAX_CALLS: dict[str, dict[str, int]] = {
    "pod_restart_query": {"prometheus": 3, "kubernetes": 1},
}


@dataclass(frozen=True)
class Edge:
    callee: str
    mode: str  # a concrete mode, or "gated" = write only on explicit user intent


@dataclass(frozen=True)
class Profile:
    name: str
    parent: str
    edges: tuple[Edge, ...]
    cap_setting: str


PROFILES: dict[str, Profile] = {
    "chat": Profile(
        name="chat",
        parent="prime",
        edges=(
            Edge("incident_manager", "rca"),
            Edge("prometheus", "read"),
            Edge("grafana", "read"),
            Edge("kubernetes", "investigate"),
            Edge("azure_devops", "gated"),
            Edge("code_analyser", "gated_code"),
            Edge("cve_remediation", "read"),
        ),
        cap_setting="prime_max_delegations",
    ),
    "rca": Profile(
        name="rca",
        parent="incident_manager",
        edges=(
            Edge("prometheus", "read"),
            Edge("grafana", "read"),
            Edge("kubernetes", "investigate"),
            Edge("azure_devops", "read"),
        ),
        cap_setting="incident_manager_max_delegations",
    ),
}


def resolve_mode(edge: Edge, write_intent: bool, code_intent: bool = False) -> str:
    if edge.mode == "gated":
        return "write" if write_intent else "read"
    if edge.mode == "gated_code":
        return "write" if code_intent else "read"
    return edge.mode


def agent_enabled(name: str) -> bool:
    """Only the team uses these switches. Helm validates names before deployment."""
    return name not in os.getenv("MULTI_AGENT_DISABLED", "").split(",")


def require_agent(name: str) -> None:
    if not agent_enabled(name):
        raise RuntimeError(f"Agent '{name}' is disabled")


def available_edges(profile_name: str, write_intent: bool, code_intent: bool = False) -> list[tuple[AgentSpec, str]]:
    """Delegation targets of a profile whose MCP server is configured, with their resolved mode."""
    edges: list[tuple[AgentSpec, str]] = []
    profile = PROFILES[profile_name]
    if not agent_enabled(profile.parent):
        return []
    for edge in profile.edges:
        if not agent_enabled(edge.callee):
            continue
        spec = AGENTS[edge.callee]
        mode = resolve_mode(edge, write_intent, code_intent)
        if spec.kind == "subagent":
            spec = spec_for(spec.name, mode)
            if not source_configured(spec.source):
                continue
        edges.append((spec, mode))
    return edges


def delegation_doc(spec: AgentSpec, mode: str) -> str:
    note = ""
    if spec.name == "azure_devops":
        note = (
            "\nMay create, update or comment on work items for this request because the user explicitly asked."
            if mode == "write"
            else "\nRead-only for this request: it cannot create or change work items."
        )
    if spec.name == "code_analyser":
        note = (
            "\nMay open pull requests (a Terraform or module version update, or the fix of an incident) for this request because the user explicitly asked."
            if mode == "write"
            else "\nRead-only for this request: it cannot open pull requests or request fixes."
        )
    return (
        f"{spec.summary}{note}\n\n"
        "Args:\n"
        f"    task: Self-contained instruction for the {spec.display}. Name the entity (namespace, workload, pod, "
        "metric, work item), the time window and exactly what to return; it cannot see this conversation.\n"
        "    context: Optional facts already established (identifiers, earlier findings) so it does not re-derive them.\n"
    )


def delegation_table(edges: list[tuple[AgentSpec, str]]) -> str:
    if not edges:
        return "_No delegation targets are available for this request._"
    rows = ["| Tool | Delegate here when |", "| --- | --- |"]
    for spec, mode in edges:
        suffix = ""
        if spec.name == "azure_devops":
            suffix = " (writes enabled for this request)" if mode == "write" else " (read-only for this request)"
        if spec.name == "code_analyser":
            suffix = " (pull requests enabled for this request)" if mode == "write" else " (read-only for this request)"
        rows.append(f"| `{spec.tool_name}` | {spec.summary}{suffix} |")
    return "\n".join(rows)


def describe_profiles() -> dict[str, Any]:
    return {
        name: {"parent": profile.parent, "delegates": [{"agent": e.callee, "mode": e.mode} for e in profile.edges if agent_enabled(e.callee)]}
        for name, profile in PROFILES.items() if agent_enabled(profile.parent)
    }
