# Work on the repository

How to change the agent with AI assistance and how to preview these docs.

## Agent skills

Skills are guidance files that a coding assistant loads when a task matches. They live in `.github/skills/<name>/SKILL.md` and describe what the repository does today, so an answer starts from the code and not from a guess.

| Skill | Use it for |
| --- | --- |
| `sre-agent` | Build, test, release and debug the product: images, chart, the agent team, the incident engine, governance metrics, tracing |
| `strands-agent-development` | Writing code against the Strands Agents SDK: agents, tools, hooks, MCP clients, upgrades of `strands-agents` and `mcp`, tests with the fakes |
| `sre-incident-management` | Operating the incident flow: why a ticket was or was not created, policy tuning, reviewing a root-cause analysis or a proposed fix |
| `kubernetes-operations` | Read-only triage of pods and rollouts, what the Kubernetes specialist may do, how cluster changes are made |
| `aws-agentcore` | Bedrock calls, models, guardrail and IAM, and how Amazon Bedrock AgentCore compares with what is built here |
| `product-docs` | Looking up Kubernetes, AWS, Terraform, Strands, Prometheus and Azure DevOps documentation for the version this repository runs |

`product-docs` is the one to start from when a change depends on how a product behaves. It checks the installed version first, retrieves only the sections needed and marks every statement as verified, a version gap or unverified.

## Documentation sources for the assistant

`product-docs` uses whichever of these is available and falls back to fetching the official page:

| Source | Covers |
| --- | --- |
| AWS Documentation MCP server | AWS services, Bedrock and AgentCore |
| Context7 | SDK and library APIs |
| Microsoft Learn | Azure DevOps |

The AWS Documentation MCP server needs `uv` and no AWS credentials. Add it to your VS Code MCP configuration (`MCP: Open User Configuration`):

```json
{
  "servers": {
    "aws-documentation": {
      "type": "stdio",
      "command": "uvx",
      "args": ["awslabs.aws-documentation-mcp-server@latest"],
      "env": {
        "FASTMCP_LOG_LEVEL": "ERROR",
        "AWS_DOCUMENTATION_PARTITION": "aws"
      }
    }
  }
}
```

It provides `search_documentation`, `read_documentation`, `read_sections`, `search_table` and `recommend`. Pin a version instead of `@latest` for reproducible results. Behind a proxy that filters by User-Agent, set `MCP_USER_AGENT` to a browser string. If VS Code cannot find `uvx`, use its absolute path as the `command`.

## Preview these docs

The site is MkDocs with the Material theme (`mkdocs.yml`). Without a virtual environment, install into a throwaway folder:

```bash
pip install --target /tmp/mkdocslib "mkdocs<2" mkdocs-material   # PIP_CERT=<ca bundle> behind a TLS-inspecting proxy
PYTHONPATH=/tmp/mkdocslib python3 -m mkdocs serve -a 127.0.0.1:8000
```

Open <http://127.0.0.1:8000>. The site reloads when a file under `docs/` changes. In VS Code Remote the port is forwarded automatically.

Check the build before committing; `--strict` fails on broken links and unknown nav entries:

```bash
PYTHONPATH=/tmp/mkdocslib python3 -m mkdocs build --strict -d /tmp/sre-docs-site
```

The architecture diagrams are standalone HTML next to their `.architecture.json` specs; the site embeds them and `mkdocs.yml` excludes the specs.
