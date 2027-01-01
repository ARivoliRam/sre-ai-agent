# Repository guidance

You are running locally on macOS via OpenCode CLI with full access to the bash, read, write, and edit tools inside this workspace.

## Project map

- `src/k8sengine`: Python Kubernetes health polling and signal collection.
- `src/incident-engine`: Python incident lifecycle, persistence and ticket outbox.
- `src/strands-agent`: Python Bedrock/Strands analyst, tools and Ask AI backend.
- `src/code-analyser`: Python reviewed pull-request automation.
- `src/strands-ui`: UI packaging; the main frontend is `src/strands-agent/frontend/index.html`.
- `src/azure-devops-mcp`, `src/vuln-collector`, and `src/k9s-terminal`: supporting services.
- `terraform/modules/sre-agent/chart`: umbrella Helm chart and component subcharts.
- `terraform/`: AWS infrastructure module and examples.
- `tools/`: release, build, validation and maintenance scripts.
- `.github/skills/`: focused repository and domain guidance. Read the matching `SKILL.md` before substantial work in an area.

## Working rules

- Trace changes across producers, consumers, configuration defaults and packaging; update directly related documentation.
- Keep operational actions safe: tests must not require a live cluster or cloud changes. Do not run release, deployment, image-push or infrastructure-apply commands unless explicitly requested.
- Preserve component boundaries and existing patterns. Avoid introducing dependencies or changing public chart/Terraform contracts without addressing their consumers.
- For behavior changes, add focused tests in the affected component and report exactly what was run.
- Do not assume a cloud API, SDK or Kubernetes behavior; verify version-sensitive details against the project's pinned versions and official documentation.

## Validation

- Strands agent: `cd src/strands-agent && python3 -m pytest tests -q`
- Incident engine: `cd src/incident-engine && python3 -m pytest tests -q`
- Helm chart: `bash tools/test-chart.sh`
- Terraform: `bash tools/test-terraform.sh`
- Release-note tooling: `python3 -m unittest discover -s tools/tests`
- For other Python services, check that component's README and dependencies, then run its local tests.
- Docs site: `PYTHONPATH=/tmp/mkdocslib python3 -m mkdocs build --strict -d /tmp/sre-docs-site` when documentation links or navigation change.

Use the narrowest applicable checks first. Python services use Python 3.10+; chart validation needs Helm 3.x. See `README.md` and `docs/development.md` for setup details.
