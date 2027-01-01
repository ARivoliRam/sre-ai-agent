#!/usr/bin/env bash
# Called by Terraform for the local Code Analyser only. Never print Secret data.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cluster() { kubectl --context docker-desktop "$@"; }
case "$1" in
  prepare)
    ns="${2:?analyser namespace required}"
    if [[ "$(cluster -n "$ns" get secret tars-github -o 'go-template={{if index .data "GITHUB_TOKEN"}}present{{end}}')" != present ]]; then
      echo "Create tars-github with a nonempty GITHUB_TOKEN in $ns first" >&2
      exit 1
    fi
    bash "$here/preflight.sh" docker-desktop
    # The controller and CRD are shared cluster prerequisites. Never uninstall
    # them with a single analyser, or take ownership of another installation.
    if [[ -z "$(cluster get crd sandboxes.agents.x-k8s.io --ignore-not-found -o name)" ]]; then
      cluster create -f "$here/agent-sandbox-v1.0.12.yaml"
    fi
    cluster wait --for=condition=Established --timeout=120s crd/sandboxes.agents.x-k8s.io
    cluster -n agent-sandbox-system rollout status deployment/agent-sandbox-controller --timeout=180s
    ;;
  tls)
    ns="${2:?analyser namespace required}"
    cluster -n openshell rollout status statefulset/openshell --timeout=180s
    # Use a dedicated, labelled copy. Do not overwrite another client's Secret.
    current="$(cluster -n "$ns" get secret openshell-client-tls --ignore-not-found -o 'go-template={{if and .metadata.labels (index .metadata.labels "tars-client")}}{{index .metadata.labels "tars-client"}}{{else}}unmanaged{{end}}')"
    if [[ -n "$current" && "$current" != code-analyser ]]; then
      echo "Refusing to overwrite an unmanaged openshell-client-tls Secret" >&2
      exit 1
    fi
    action=(create)
    if [[ "$current" == code-analyser ]]; then
      action=(apply --server-side --field-manager=tars-code-analyser)
    fi
    cluster -n openshell get secret openshell-client-tls -o json |
      python3 -c 'import json,sys
s=json.load(sys.stdin)
data={k:s["data"][k] for k in ("ca.crt","tls.crt","tls.key")}
if not all(data.values()): raise SystemExit("Incomplete OpenShell client bundle")
json.dump(dict(apiVersion="v1",kind="Secret",metadata=dict(name="openshell-client-tls",labels={"tars-client":"code-analyser"}),type=s["type"],data=data),sys.stdout)' |
      cluster -n "$ns" "${action[@]}" -f -
    ;;
  remove-tls)
    ns="${2:?analyser namespace required}"
    if [[ "$(cluster -n "$ns" get secret openshell-client-tls --ignore-not-found -o 'go-template={{if .metadata.labels}}{{index .metadata.labels "tars-client"}}{{end}}')" == code-analyser ]]; then
      cluster -n "$ns" delete secret openshell-client-tls --ignore-not-found
    fi
    ;;
  *) exit 2 ;;
esac
