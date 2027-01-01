#!/usr/bin/env bash
# Step 3 of the OpenShell rollout: mirror what the cluster would otherwise pull from the public internet, at pinned versions.
#   - the OpenShell Helm chart (Quay)         -> the OCI repository in JFROG_REPO
#   - the gateway, sandbox runtime and supervisor images (Quay) and the Agent Sandbox controller image (registry.k8s.io) -> the account's ECR
# Versions come from the same variables the Terraform uses; keep them equal to openshell_gateway.chart_version in the openshell_gateway input.
#   JFROG_REPO=oci://registry.example.com/charts OPENSHELL_VERSION=0.1.10 AGENT_SANDBOX_VERSION=v1.0.12 ECR_REGISTRY=<account>.dkr.ecr.<region>.amazonaws.com \
#     terraform/modules/sre-agent/files/openshell/mirror.sh [--push]
# Without --push it only pulls and prints what it would push. ECR repositories are created by the platform team and must already exist:
#   openshell-gateway  openshell-sandbox  openshell-supervisor  agent-sandbox-controller
set -euo pipefail

: "${OPENSHELL_VERSION:?set OPENSHELL_VERSION (the chart and image version, e.g. 0.1.10)}"
: "${AGENT_SANDBOX_VERSION:?set AGENT_SANDBOX_VERSION (e.g. v1.0.12)}"
: "${ECR_REGISTRY:?set ECR_REGISTRY (<account>.dkr.ecr.<region>.amazonaws.com)}"
: "${JFROG_REPO:?set JFROG_REPO to the destination OCI chart repository}"
PUSH=false
[[ "${1:-}" == "--push" ]] && PUSH=true

run() { echo "+ $*"; if $PUSH; then "$@"; fi; }

echo "== chart"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
helm pull "oci://quay.io/ai-openshell/charts/openshell" --version "$OPENSHELL_VERSION" --destination "$work"
run helm push "$work/openshell-${OPENSHELL_VERSION}.tgz" "$JFROG_REPO"

echo "== images (multi-arch manifests are copied as they are)"
copy() { # copy <source> <ecr repository>:<tag>
  run docker buildx imagetools create --tag "${ECR_REGISTRY}/$2" "$1"
}
copy "quay.io/ai-openshell/gateway:${OPENSHELL_VERSION}"    "openshell-gateway:${OPENSHELL_VERSION}"
copy "quay.io/ai-openshell/sandbox:${OPENSHELL_VERSION}"    "openshell-sandbox:${OPENSHELL_VERSION}"
copy "quay.io/ai-openshell/supervisor:${OPENSHELL_VERSION}" "openshell-supervisor:${OPENSHELL_VERSION}"
copy "registry.k8s.io/agent-sandbox/agent-sandbox-controller:${AGENT_SANDBOX_VERSION}" "agent-sandbox-controller:${AGENT_SANDBOX_VERSION}"

cat <<EOF

Then in the stack: openshell_image_registry = "${ECR_REGISTRY}" and agent_sandbox_controller_image = "${ECR_REGISTRY}/agent-sandbox-controller:${AGENT_SANDBOX_VERSION}".
The chart takes repositories from values (gateway.image.repository etc.); terraform/modules/sre-agent/openshell.tf sets them to the ECR names above.
EOF
