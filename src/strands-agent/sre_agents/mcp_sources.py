"""MCP server registry and client construction; one source per sub-agent."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any

from .config import load_settings

EKS_MCP_SERVICE = "eks-mcp"
_EKS_HOST_REGION = re.compile(r"//eks-mcp\.([a-z0-9-]+)\.api\.aws")


class SourceUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class McpSource:
    name: str
    url_env: str
    transport: str


SOURCES: dict[str, McpSource] = {
    "prometheus": McpSource("prometheus", "PROMETHEUS_MCP_URL", "streamable_http"),
    "grafana": McpSource("grafana", "GRAFANA_MCP_URL", "streamable_http"),
    "azure_devops": McpSource("azure_devops", "AZURE_DEVOPS_MCP_URL", "sse"),
    "kubernetes": McpSource("kubernetes", "KUBERNETES_MCP_URL", "streamable_http"),
    # The code analyser's own MCP server (/mcp/sse): repository map, Terraform pins, pull requests, update and fix requests.
    "code_analyser": McpSource("code_analyser", "CODE_ANALYSER_MCP_URL", "sse"),
    # The incident engine's vulnerability register (/mcp/sse): Trivy findings per CVE and image, tickets and fix pull requests. Read-only.
    "vulnerability": McpSource("vulnerability", "VULNERABILITY_MCP_URL", "sse"),
    # The AWS-managed Amazon EKS MCP server (preview): https://eks-mcp.<region>.api.aws/mcp, SigV4 with the pod's IAM role.
    "eks": McpSource("eks", "EKS_MCP_URL", "streamable_http_sigv4"),
}


def source_url(name: str) -> str:
    return os.getenv(SOURCES[name].url_env, "").strip()


def source_configured(name: str) -> bool:
    return bool(source_url(name))


def eks_signing_region(url: str) -> str:
    match = _EKS_HOST_REGION.search(url)
    return match.group(1) if match else load_settings().region


def _signed_transport(url: str) -> Any:
    import contextlib

    import httpx

    from .sigv4 import SigV4Auth

    auth = SigV4Auth(service=EKS_MCP_SERVICE, region=eks_signing_region(url))
    try:
        from mcp.client.streamable_http import streamable_http_client
    except ImportError:
        from mcp.client.streamable_http import streamablehttp_client

        return streamablehttp_client(url, auth=auth)

    @contextlib.asynccontextmanager
    async def transport():
        async with httpx.AsyncClient(auth=auth, follow_redirects=True, timeout=httpx.Timeout(30.0, read=300.0)) as client:
            async with streamable_http_client(url, http_client=client) as streams:
                yield streams

    return transport()


def build_client(name: str) -> Any:
    source = SOURCES.get(name)
    if source is None:
        raise SourceUnavailable(f"unknown MCP source '{name}'")
    url = source_url(name)
    if not url:
        raise SourceUnavailable(f"{source.url_env} is not configured")
    timeout = load_settings().mcp_startup_timeout_seconds
    try:
        from strands.tools.mcp import MCPClient

        if source.transport == "sse":
            from mcp.client.sse import sse_client

            return MCPClient(lambda: sse_client(url), startup_timeout=timeout)
        if source.transport == "streamable_http_sigv4":
            return MCPClient(lambda: _signed_transport(url), startup_timeout=timeout)
        try:
            from mcp.client.streamable_http import streamable_http_client as http_client
        except ImportError:
            from mcp.client.streamable_http import streamablehttp_client as http_client

        return MCPClient(lambda: http_client(url), startup_timeout=timeout)
    except ImportError as exc:
        raise SourceUnavailable(f"MCP client support is not installed: {exc}") from exc


def list_all_tools(client: Any) -> list[Any]:
    tools: list[Any] = []
    token = None
    for _ in range(20):
        page = client.list_tools_sync(pagination_token=token) if token else client.list_tools_sync()
        tools.extend(page)
        token = getattr(page, "pagination_token", None)
        if not token:
            break
    return tools
