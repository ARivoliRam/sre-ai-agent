"""The AWS-hosted Amazon EKS MCP server as the backend of Kubernetes investigations."""

import asyncio
import contextlib
import time

import httpx
import pytest
from botocore.credentials import Credentials

from sre_agents import RemediationGrant, SourceUnavailable, describe_topology, isolation, mcp_sources, prime_chat, run_directive, subagent
from sre_agents.registry import KUBERNETES_EKS, SUBAGENTS, available_edges, spec_for
from sre_agents.scope import RequestScope
from sre_agents.sigv4 import SigV4Auth
from sre_agents.subagent import run_subagent

EKS_URL = "https://eks-mcp.us-east-1.api.aws/mcp"
CLUSTER = "staging-eks"


class Event:
    def __init__(self, name, args):
        self.tool_use = {"name": name, "input": args}
        self.cancel_tool = False


class Named:
    def __init__(self, name):
        self.tool_name = name


@pytest.fixture
def hosted(world, monkeypatch):
    monkeypatch.setenv("EKS_MCP_URL", EKS_URL)
    monkeypatch.setenv("EKS_CLUSTER_NAME", CLUSTER)
    return world


def test_sigv4_signs_for_the_eks_mcp_service_and_session_credentials():
    auth = SigV4Auth(
        service="eks-mcp", region="us-east-1", credentials=lambda: Credentials("AKIDEXAMPLE", "secret", "session-token")
    )
    request = httpx.Request("POST", EKS_URL, content=b'{"jsonrpc":"2.0"}', headers={"content-type": "application/json"})
    signed = next(auth.auth_flow(request))
    authorization = signed.headers["authorization"]
    assert authorization.startswith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/")
    assert "/us-east-1/eks-mcp/aws4_request" in authorization
    assert "host" in authorization.split("SignedHeaders=")[1].split(",")[0]
    assert signed.headers["x-amz-security-token"] == "session-token"
    assert signed.headers["x-amz-date"]


def test_sigv4_signature_covers_the_body():
    auth = SigV4Auth(service="eks-mcp", region="us-east-1", credentials=lambda: Credentials("AKIDEXAMPLE", "secret"))

    def signature(body: bytes) -> str:
        request = httpx.Request("POST", EKS_URL, content=body)
        request.headers["x-amz-date"] = "20260101T000000Z"
        signed = next(auth.auth_flow(request))
        return signed.headers["authorization"].split("Signature=")[1]

    assert signature(b"a") != signature(b"b")


def test_signing_region_comes_from_the_endpoint_host_else_the_pod_region(monkeypatch):
    assert mcp_sources.eks_signing_region("https://eks-mcp.us-west-2.api.aws/mcp") == "us-west-2"
    monkeypatch.setenv("AWS_REGION", "eu-west-3")
    assert mcp_sources.eks_signing_region("https://proxy.internal/mcp") == "eu-west-3"


def test_build_client_makes_an_mcp_client_and_the_transport_owns_the_signed_http_client(monkeypatch):
    import mcp.client.streamable_http as streamable_http

    monkeypatch.setenv("EKS_MCP_URL", EKS_URL)
    assert type(mcp_sources.build_client("eks")).__name__ == "MCPClient"

    captured = {}

    @contextlib.asynccontextmanager
    async def fake_transport(url, *, http_client=None, **kwargs):
        captured.update(url=url, client=http_client)
        yield ("read", "write", lambda: None)

    monkeypatch.setattr(streamable_http, "streamable_http_client", fake_transport)

    async def go():
        async with mcp_sources._signed_transport(EKS_URL) as streams:
            assert streams[:2] == ("read", "write")
            assert not captured["client"].is_closed
            assert isinstance(captured["client"].auth, SigV4Auth)
        assert captured["client"].is_closed

    asyncio.run(go())
    assert captured["url"] == EKS_URL


def test_kubernetes_investigation_uses_the_hosted_backend_only_when_configured_and_remediation_never(world, monkeypatch):
    assert spec_for("kubernetes", "investigate") is SUBAGENTS["kubernetes"]
    monkeypatch.setenv("EKS_MCP_URL", EKS_URL)
    assert spec_for("kubernetes", "investigate") is KUBERNETES_EKS
    assert spec_for("kubernetes", "remediate") is SUBAGENTS["kubernetes"]
    assert spec_for("prometheus", "read") is SUBAGENTS["prometheus"]


def test_hosted_backend_keeps_the_kubernetes_agent_available_without_the_in_cluster_server(world, monkeypatch):
    def kubernetes_modes():
        return [mode for spec, mode in available_edges("chat", False) if spec.name == "kubernetes"]

    monkeypatch.delenv("KUBERNETES_MCP_URL")
    assert kubernetes_modes() == []
    monkeypatch.setenv("EKS_MCP_URL", EKS_URL)
    assert kubernetes_modes() == ["investigate"]
    assert [spec.source for spec, _ in available_edges("rca", False) if spec.name == "kubernetes"] == ["eks"]


def test_hosted_policy_binds_read_tools_and_never_the_write_ones():
    names = [
        "list_k8s_resources", "read_k8s_resource", "get_pod_logs", "get_k8s_events", "get_eks_insights",
        "manage_k8s_resource", "apply_yaml", "manage_eks_stacks", "add_inline_policy", "get_policies_for_role", "brand_new_tool",
    ]
    selection = isolation.select_tools(KUBERNETES_EKS, "investigate", [Named(name) for name in names])
    assert selection.bound_names == ["get_eks_insights", "get_k8s_events", "get_pod_logs", "list_k8s_resources", "read_k8s_resource"]
    assert sorted(selection.denied) == ["add_inline_policy", "apply_yaml", "get_policies_for_role", "manage_eks_stacks", "manage_k8s_resource"]
    assert selection.unlisted == ["brand_new_tool"]
    assert selection.withheld == []


def test_cluster_guard_pins_calls_to_the_configured_cluster():
    guard = isolation.make_cluster_guard(CLUSTER, frozenset({"search_eks_troubleshooting_guide"}))
    for name, args, allowed in [
        ("list_k8s_resources", {"cluster_name": CLUSTER}, True),
        ("list_k8s_resources", {"cluster_name": "prod-eks"}, False),
        ("list_k8s_resources", {}, False),
        ("get_pod_logs", {"cluster_name": f" {CLUSTER} "}, True),
        ("search_eks_troubleshooting_guide", {"query": "node not ready"}, True),
    ]:
        event = Event(name, args)
        guard(event)
        assert bool(event.cancel_tool) is (not allowed), (name, args)


@pytest.mark.parametrize("args,allowed", [
    ({"kind": "Pod"}, False),
    ({"kind": "Pod", "namespace": "payments"}, True),
    ({"kind": "Pod", "field_selector": "status.phase!=Running"}, True),
    ({"kind": "Pod", "label_selector": "app=api"}, True),
    ({"kind": "Node"}, True),
    ({"kind": "Namespace"}, True),
    ({"kind": "Event", "api_version": "v1"}, False),
])
def test_hosted_list_must_be_scoped_except_nodes_and_namespaces(args, allowed):
    guard = isolation.make_scope_guard(KUBERNETES_EKS.policy)
    event = Event("list_k8s_resources", {"cluster_name": CLUSTER, "api_version": "v1", **args})
    guard(event)
    assert bool(event.cancel_tool) is (not allowed)


def test_hosted_secrets_cannot_be_read():
    event = Event("read_k8s_resource", {"cluster_name": CLUSTER, "kind": "Secret", "name": "db", "namespace": "x"})
    isolation.secret_kind_guard(event)
    assert event.cancel_tool


def test_hosted_investigation_binds_read_tools_pins_the_cluster_and_tells_the_model_its_name(hosted):
    hosted.servers["eks"] = ["list_k8s_resources", "read_k8s_resource", "get_k8s_events", "manage_k8s_resource", "apply_yaml"]
    hosted.scripts = {"Kubernetes Agent": [[
        ("list_k8s_resources", {"cluster_name": "other-cluster", "kind": "Pod", "namespace": "x"}),
        ("list_k8s_resources", {"cluster_name": CLUSTER, "kind": "Pod", "namespace": "x"}),
        ("list_k8s_resources", {"cluster_name": CLUSTER, "kind": "Pod"}),
        ("read_k8s_resource", {"cluster_name": CLUSTER, "kind": "Secret", "name": "db", "namespace": "x"}),
    ], "STATUS: ok"]}
    out = run_directive("kubernetes", "list pods in x", endpoint="t", mode="investigate")
    assert out == "STATUS: ok"
    entry = hosted.prompt_of("Kubernetes Agent")
    assert entry["tools"] == ["get_k8s_events", "list_k8s_resources", "read_k8s_resource"]
    assert f"`{CLUSTER}`" in entry["system_prompt"] and "Amazon EKS MCP" in entry["system_prompt"]
    assert "kubernetes" not in hosted.clients and "eks" in hosted.clients
    assert [(name, args["cluster_name"], args["namespace"]) for name, args in hosted.calls] == [
        ("list_k8s_resources", CLUSTER, "x")
    ]


def test_hosted_investigation_without_the_cluster_name_uses_the_in_cluster_server(hosted, monkeypatch):
    monkeypatch.delenv("EKS_CLUSTER_NAME")
    hosted.scripts = {"Kubernetes Agent": ["STATUS: ok"]}
    run_directive("kubernetes", "list pods", endpoint="t", mode="investigate")
    assert "eks" not in hosted.clients and "kubernetes" in hosted.clients

    monkeypatch.delenv("KUBERNETES_MCP_URL")
    with pytest.raises(SourceUnavailable, match="EKS_CLUSTER_NAME"):
        run_directive("kubernetes", "list pods", endpoint="t", mode="investigate")


def test_unreachable_hosted_server_falls_back_to_the_in_cluster_server(hosted):
    hosted.unavailable = {"eks"}
    hosted.scripts = {"Kubernetes Agent": [[("pods_list", {})], "STATUS: ok"]}
    assert run_directive("kubernetes", "list pods", endpoint="t", mode="investigate") == "STATUS: ok"
    entry = hosted.prompt_of("Kubernetes Agent")
    assert entry["tools"] == ["pods_get", "pods_list", "resources_get"]
    assert "kubernetes-mcp" in entry["system_prompt"] and CLUSTER not in entry["system_prompt"]
    assert hosted.called_tools() == ["pods_list"]


def test_a_failed_hosted_connect_is_not_retried_during_the_cool_down(hosted, monkeypatch):
    hosted.unavailable = {"eks"}
    attempts = []

    def counting(source):
        attempts.append(source)
        return hosted.factory(source)

    def run():
        scope = RequestScope(endpoint="t", profile="chat", client_factory=counting, deadline_seconds=30)
        return run_subagent("kubernetes", "list pods", scope=scope, mode="investigate")

    run()
    run()
    assert attempts == ["eks", "kubernetes", "kubernetes"]
    monkeypatch.setattr(subagent, "_hosted_failed_at", time.monotonic() - subagent.HOSTED_COOLDOWN_SECONDS - 1)
    run()
    assert attempts == ["eks", "kubernetes", "kubernetes", "eks", "kubernetes"]


def test_unreachable_hosted_server_without_the_in_cluster_server_is_unavailable(hosted, monkeypatch):
    monkeypatch.delenv("KUBERNETES_MCP_URL")
    hosted.unavailable = {"eks"}
    with pytest.raises(SourceUnavailable, match="eks is down"):
        run_directive("kubernetes", "list pods", endpoint="t", mode="investigate")


def test_remediation_stays_on_the_in_cluster_server_even_when_hosted_is_configured(hosted):
    hosted.scripts = {"Kubernetes Agent": [[("resources_scale", {"namespace": "oom-test", "kind": "Deployment"})], "APPLIED: scaled"]}
    grant = RemediationGrant.issue(incident_key="k", namespace="oom-test")
    assert run_directive("kubernetes", "scale it", endpoint="apply-remediation", mode="remediate", grant=grant) == "APPLIED: scaled"
    assert "kubernetes" in hosted.clients and "eks" not in hosted.clients
    assert hosted.called_tools() == ["resources_scale"]
    assert "kubernetes-mcp" in hosted.prompt_of("Kubernetes Agent")["system_prompt"]


def test_bounded_kubernetes_mcp_workflows_are_skipped_with_the_hosted_backend(hosted):
    hosted.scripts = {"Prime Agent": ["normal routing"]}
    assert prime_chat("Give me a cluster health summary", scope=hosted.scope("chat")) == "normal routing"
    assert hosted.agents_seen() == ["Prime Agent"]


def test_topology_reports_the_backend_of_each_kubernetes_mode(hosted):
    modes = describe_topology(client_factory=hosted.factory)["subagents"]["kubernetes"]["modes"]
    assert modes["investigate"]["source"] == "eks"
    assert modes["investigate"]["bound"] == ["get_eks_insights", "get_k8s_events", "get_pod_logs", "list_k8s_resources",
                                              "read_k8s_resource", "search_eks_troubleshooting_guide"]
    assert modes["investigate"]["unlisted"] == ["brand_new_tool"]
    assert modes["remediate"]["source"] == "kubernetes"
    assert "resources_scale" in modes["remediate"]["bound"]
