#!/usr/bin/env bash
# Run after enabling NetworkPolicy enforcement (vpc_cni_network_policy_enabled = true) in STAGING. Checks the three policies of the sre-agent chart
# end to end: the callers they name still get through, a pod that is not named is refused.
#   CONTEXT=<staging kube context> [NAMESPACE=sre-agent] terraform/modules/sre-agent/files/openshell/verify-network-policy.sh
# It starts one short-lived Job (removed on exit) for the "must be refused" checks and changes nothing else. Exit code 1 if any check fails.
set -uo pipefail

: "${CONTEXT:?set CONTEXT to the kube context of the cluster to check (kubectl config get-contexts)}"
NAMESPACE="${NAMESPACE:-sre-agent}"
k() { kubectl --context "$CONTEXT" -n "$NAMESPACE" "$@"; }

failures=0
CONNECT='import socket,sys
s=socket.socket(); s.settimeout(4)
try:
    s.connect((sys.argv[1], int(sys.argv[2]))); print("open")
except Exception as e:
    print("closed", type(e).__name__); sys.exit(1)'

# expect_open <description> <deploy> <host> <port>: a named caller must connect
expect_open() {
  if k exec "deploy/$2" -- python3 -c "$CONNECT" "$3" "$4" >/dev/null 2>&1; then echo "ok    $1"; else echo "FAIL  $1 (refused: a policy is missing this caller)"; failures=$((failures + 1)); fi
}

# expect_closed <description> <host> <port>: a pod no policy names must be refused
expect_closed() {
  if k exec job/netcheck -- python3 -c "$CONNECT" "$2" "$3" >/dev/null 2>&1; then echo "FAIL  $1 (reachable: the policy is not enforced)"; failures=$((failures + 1)); else echo "ok    $1"; fi
}

if k get deploy code-analyser >/dev/null 2>&1; then analyser=code-analyser; else analyser=""; fi

# A Job, not a bare pod: the Kyverno policy workloads-must-run-on-workload-nodegroup fails closed on a pod without ownerReferences.
k apply -f - >/dev/null <<'JOB'
apiVersion: batch/v1
kind: Job
metadata:
  name: netcheck
spec:
  backoffLimit: 0
  ttlSecondsAfterFinished: 900
  template:
    metadata:
      labels:
        app: netcheck
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      containers:
        - name: netcheck
          image: docker.io/library/python:3.12-slim
          command: ["sleep", "600"]
          resources:
            requests: { cpu: 10m, memory: 32Mi }
            limits: { memory: 64Mi }
JOB
trap 'k delete job netcheck --wait=false >/dev/null 2>&1' EXIT
k wait --for=condition=Ready pod -l job-name=netcheck --timeout=120s >/dev/null || { echo "FAIL  the check pod did not start"; exit 1; }

if [[ -n "$analyser" ]]; then
  expect_open   "incident-engine -> code-analyser:8080"      incident-engine code-analyser 8080
  expect_open   "strands-agent -> code-analyser:8080"        strands-agent   code-analyser 8080
  expect_closed "unlisted pod -/-> code-analyser:8080"                       code-analyser 8080
fi
if k get deploy k9s-terminal >/dev/null 2>&1; then
  expect_open   "strands-agent -> k9s-terminal:7680"         strands-agent   k9s-terminal 7680
  expect_closed "unlisted pod -/-> k9s-terminal:7680"                        k9s-terminal 7680
fi
if k get deploy azure-devops-mcp-code >/dev/null 2>&1; then
  expect_open   "code-analyser -> azure-devops-mcp-code:8080" code-analyser  azure-devops-mcp-code 8080
  expect_closed "unlisted pod -/-> azure-devops-mcp-code:8080"               azure-devops-mcp-code 8080
fi

echo
if [[ $failures -eq 0 ]]; then echo "all checks passed"; else echo "$failures check(s) failed"; exit 1; fi
