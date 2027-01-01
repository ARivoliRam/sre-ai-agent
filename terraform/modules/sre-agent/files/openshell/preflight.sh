#!/usr/bin/env bash
# Explicit local preflight. Creates a unique scratch namespace and removes only that namespace.
set -euo pipefail
context="${1:?Pass docker-desktop or kind-tars-openshell}"
case "$context" in docker-desktop|kind-tars-openshell) ;; *) exit 2 ;; esac
here="$(cd "$(dirname "$0")" && pwd)"
ns="tars-probe-$$-$RANDOM"
cluster() { kubectl --context "$context" "$@"; }
probe() { cluster -n "$ns" "$@"; }
cluster get nodes -L kubernetes.io/arch
cluster get storageclass
cluster create namespace "$ns"
trap 'cluster delete namespace "$ns" --wait=false' EXIT
probe create -f "$here/landlock-probe.yaml"
probe wait --for=condition=complete --timeout=150s job --all || { probe logs -l app=landlock-probe --tail=-1; exit 1; }
probe logs -l app=landlock-probe --tail=-1
probe run server --image=python:3.12-slim --restart=Never --command -- python -m http.server 8080
probe run client --image=python:3.12-slim --restart=Never --command -- sleep 300
probe wait --for=condition=Ready --timeout=120s pod/server pod/client
ip="$(probe get pod server -o jsonpath='{.status.podIP}')"
connect() {
  probe exec client -- python -c '
import socket, sys
try:
    socket.create_connection((sys.argv[1],8080), timeout=3).close()
except OSError:
    print("blocked")
else:
    print("connected")' "$ip"
}
sleep 2
[[ "$(connect)" == connected ]] || { echo "Baseline connection failed"; exit 1; }
for direction in Ingress Egress; do
  pod=server
  if [[ $direction == Egress ]]; then pod=client; fi
  probe create -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: probe-deny}
spec:
  podSelector: {matchLabels: {run: $pod}}
  policyTypes: [$direction]
YAML
  sleep 4
  [[ "$(connect)" == blocked ]] || { echo "$direction policy was not enforced"; exit 1; }
  probe delete networkpolicy probe-deny
  sleep 4
  [[ "$(connect)" == connected ]] || { echo "Connectivity failed to recover"; exit 1; }
done
echo "Landlock, seccomp, ingress and egress probes passed on the sampled nodes."
