# Bridges the official, stdio-only Azure DevOps MCP server (@azure-devops/mcp,
# Node.js) to an in-cluster HTTP endpoint via mcp-proxy, matching this repo's
# other MCP servers (grafana-mcp, kubernetes-mcp) which strands-agent reaches
# over HTTP. mcp-proxy's "SSE to stdio" server mode exposes the wrapped stdio
# server at /sse (see files/strands-agent/app.py's sse_client usage).
FROM node:26-slim

# apt-get upgrade picks up Debian point-release security patches for packages
# already in the base image (e.g. libgnutls30 CVE-2026-33845/CVE-2026-42010),
# not just newly-installed ones.
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends python3 python3-pip ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && npm config set strict-ssl false \
    && pip3 install --no-cache-dir --break-system-packages \
        --trusted-host pypi.org \
        --trusted-host files.pythonhosted.org \
        "mcp>=1.28,<2" mcp-proxy==0.12.0 \
    && npm install -g @azure-devops/mcp \
    && npm config set strict-ssl true

EXPOSE 8080

ENTRYPOINT ["mcp-proxy"]
