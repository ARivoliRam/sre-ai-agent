#!/usr/bin/env bash
# Build from the working tree. Pushing and loading nodes are always opt-in.
#
#   tools/build-images.sh --local                    # JFrog tags for the two local workloads
#   tools/build-images.sh --local --push --load-kind # publish and preload Docker Desktop nodes
#   tools/build-images.sh --local -v dev strands-ui  # select a component or tag
#   AWS_PROFILE=<profile> tools/build-images.sh --push
#   AWS_PROFILE=<profile> tools/build-images.sh --release --push
#
# --local defaults to localhost:8082/docker-local/<image>:dev. Use docker login
# against the host before --push. --registry HOST/REPO overrides the prefix.
# --load-kind uses KIND_NODES (space-separated, default desktop-worker desktop-control-plane).
# Without --local, use ECR and VERSION-dev.<sha> by default. Release tags require a clean tree.
# Default cloud components: strands-agent strands-ui k8sengine incident-engine code-analyser vuln-collector.
# Independently versioned: k9s-terminal azure-devops-mcp (name explicitly and use -v).
set -euo pipefail

REGION="${AWS_REGION:-us-east-1}"
DOCKER="${DOCKER:-docker}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="${ROOT}/src"

VERSION=""
REGISTRY=""
RELEASE=false
PUSH=false
LOCAL=false
LOAD_KIND=false
COMPONENTS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    -v|--version) VERSION="$2"; shift 2 ;;
    --registry) REGISTRY="$2"; shift 2 ;;
    --local) LOCAL=true; shift ;;
    --load-kind) LOAD_KIND=true; shift ;;
    --release) RELEASE=true; shift ;;
    --push) PUSH=true; shift ;;
    -h|--help) sed -n '2,/^set -euo/{ /^#/p; }' "${BASH_SOURCE[0]}"; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) COMPONENTS+=("$1"); shift ;;
  esac
done
if [[ "$LOCAL" == true ]]; then
  [[ "$RELEASE" == false ]] || { echo "--local cannot be combined with --release" >&2; exit 2; }
  REGISTRY="${REGISTRY:-localhost:8082/docker-local}"
  REGISTRY="${REGISTRY%/}"
  if [[ ! "$REGISTRY" =~ ^[a-zA-Z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+$ || "$REGISTRY" == *//* ]]; then
    echo "expected a JFrog prefix like localhost:8082/docker-local" >&2
    exit 2
  fi
  VERSION="${VERSION:-dev}"
  [[ ${#COMPONENTS[@]} -gt 0 ]] || COMPONENTS=(k8sengine incident-engine)
  if [[ "$LOAD_KIND" == true ]]; then
    read -r -a NODES <<<"${KIND_NODES:-desktop-worker desktop-control-plane}"
    [[ ${#NODES[@]} -gt 0 ]] || { echo "KIND_NODES is empty" >&2; exit 2; }
  fi
else
  [[ "$LOAD_KIND" == false ]] || { echo "--load-kind requires --local" >&2; exit 2; }
  [[ ${#COMPONENTS[@]} -gt 0 ]] || COMPONENTS=(strands-agent strands-ui k8sengine incident-engine code-analyser vuln-collector)
fi

BASE_VERSION="$(tr -d '[:space:]' < "${ROOT}/VERSION")"
DIRTY=false
if GIT_SHA="$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null)"; then
  status="$(git -C "$ROOT" status --porcelain)"
  if [[ -n "$status" ]]; then
    DIRTY=true
    GIT_SHA="${GIT_SHA}-dirty"
  fi
elif [[ "$LOCAL" == true ]]; then
  GIT_SHA=unknown
else
  echo "Git revision unavailable. Use --local for an exported source tree." >&2
  exit 1
fi

if [[ "$RELEASE" == true ]]; then
  [[ -z "$VERSION" ]] || { echo "--release uses the VERSION file; do not combine it with -v" >&2; exit 2; }
  [[ "$DIRTY" == false ]] || { echo "refusing a release build from a dirty working tree" >&2; exit 1; }
  VERSION="$BASE_VERSION"
elif [[ -z "$VERSION" ]]; then
  VERSION="${BASE_VERSION}-dev.${GIT_SHA%-dirty}"
  [[ "$DIRTY" == false ]] || VERSION="${VERSION}.dirty"
fi
[[ "$DIRTY" == false ]] || echo "warning: uncommitted changes; the image carries the working tree (revision ${GIT_SHA})" >&2

# component -> "repository|build context (relative to src)|dockerfile (relative to context)"
spec() {
  case "$1" in
    strands-agent)   echo "strands-sre-agent|strands-agent|Dockerfile" ;;
    strands-ui)      echo "strands-ui|.|strands-ui/Dockerfile" ;;
    k8sengine)          echo "k8sengine|k8sengine|Dockerfile" ;;
    incident-engine) echo "incident-engine|incident-engine|Dockerfile" ;;
    code-analyser-sandbox) echo "code-analyser-sandbox|code-analyser/sandbox|Dockerfile" ;;
    code-analyser)   echo "code-analyser|code-analyser|Dockerfile" ;;
    vuln-collector)  echo "vuln-collector|vuln-collector|Dockerfile" ;;
    k9s-terminal)    echo "k9s-terminal|k9s-terminal|Dockerfile" ;;
    azure-devops-mcp) echo "azure-devops-mcp|azure-devops-mcp|Dockerfile" ;;
    *) echo "unknown component: $1" >&2; return 1 ;;
  esac
}

# Reject invalid selections before authentication or publishing any component.
for component in "${COMPONENTS[@]}"; do
  spec "$component" >/dev/null
done
if [[ "$LOAD_KIND" == true ]]; then
  for node in "${NODES[@]}"; do
    "$DOCKER" exec "$node" ctr -n k8s.io version >/dev/null
  done
fi

if [[ -z "$REGISTRY" ]]; then
  ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text --no-cli-pager)"
  REGISTRY="${ACCOUNT_ID}.dkr.ecr.${REGION}.amazonaws.com"
fi

if [[ "$PUSH" == true && "$REGISTRY" == *.dkr.ecr.*.amazonaws.com ]]; then
  aws ecr get-login-password --region "$REGION" --no-cli-pager | "$DOCKER" login --username AWS --password-stdin "$REGISTRY" >/dev/null
fi

if [[ "$PUSH" == true && "$RELEASE" == true && "$REGISTRY" == *.dkr.ecr.*.amazonaws.com ]]; then
  for component in "${COMPONENTS[@]}"; do
    IFS='|' read -r repo _ _ <<<"$(spec "$component")"
    if aws ecr describe-images --repository-name "$repo" --image-ids "imageTag=${VERSION}" --region "$REGION" --no-cli-pager >/dev/null 2>&1; then
      echo "refusing to overwrite ${repo}:${VERSION}: release tags are immutable" >&2
      exit 1
    fi
  done
fi

echo "version=${VERSION} revision=${GIT_SHA} registry=${REGISTRY}"

for component in "${COMPONENTS[@]}"; do
  IFS='|' read -r repo context dockerfile <<<"$(spec "$component")"
  image="${REGISTRY}/${repo}:${VERSION}"

  build_args=(--build-arg "VERSION=${VERSION}" --build-arg "GIT_SHA=${GIT_SHA}")
  if [[ "$LOCAL" == true && "$component" == strands-agent ]]; then
    build_args+=(--build-arg "LOCAL_LLM_BASE_URL=http://host.docker.internal:1234/v1")
  fi
  # k9s-terminal and code-analyser download release binaries; behind TLS interception pass the corporate CA bundle.
  if [[ ( "$component" == k9s-terminal || "$component" == code-analyser || "$component" == code-analyser-sandbox ) && -n "${CORPORATE_CA_FILE:-}" ]]; then
    build_args+=(--secret "id=corporate_ca,src=${CORPORATE_CA_FILE}")
  fi

  echo "==> building ${image}"
  "$DOCKER" build "${build_args[@]}" -f "${SRC_DIR}/${context}/${dockerfile}" -t "$image" "${SRC_DIR}/${context}"

  if [[ "$PUSH" == true ]]; then
    if [[ "$LOCAL" == true ]]; then
      "$DOCKER" push "$image"
    else
      "$DOCKER" push "$image" >/dev/null
      digest="$("$DOCKER" inspect --format '{{index .RepoDigests 0}}' "$image")"
      echo "pushed ${digest} (tag ${VERSION})"
    fi
  fi

  if [[ "$LOAD_KIND" == true ]]; then
    for node in "${NODES[@]}"; do
      echo "==> loading $image into $node"
      "$DOCKER" save "$image" | "$DOCKER" exec -i "$node" ctr -n k8s.io images import -
    done
  fi
done
