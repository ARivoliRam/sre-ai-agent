#!/usr/bin/env bash
# Read-only pre-flight for turning on NetworkPolicy enforcement in the VPC CNI (vpc_cni_network_policy_enabled).
# Until it is on, every NetworkPolicy in the cluster is accepted but ignored; afterwards each one starts dropping traffic it does not allow.
# It lists every policy and the pods it selects, flags the ones that restrict egress, select every pod or allow nothing in, and says
# whether the node agent is already running.
#   CONTEXT=<staging kube context> terraform/modules/sre-agent/files/openshell/preflight-network-policy.sh
# Nothing is changed. It refuses to run without an explicit context, so it cannot hit whatever the current one is.
set -euo pipefail

: "${CONTEXT:?set CONTEXT to the kube context of the cluster to inspect (kubectl config get-contexts)}"
k() { kubectl --context "$CONTEXT" "$@"; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "context: $CONTEXT"
echo

echo "== node agent"
# The add-on always ships the aws-eks-nodeagent container; enforcement is on only when it runs with --enable-network-policy=true.
agent_args="$(k -n kube-system get ds aws-node -o jsonpath='{range .spec.template.spec.containers[?(@.name=="aws-eks-nodeagent")]}{.args}{end}')"
if [[ -z "$agent_args" ]]; then
  echo "no aws-eks-nodeagent container: the add-on is too old to enforce NetworkPolicy"
elif grep -q -- '--enable-network-policy=true' <<<"$agent_args"; then
  echo "--enable-network-policy=true: enforcement is ALREADY ON"
else
  echo "--enable-network-policy=false: policies are accepted but not enforced yet"
fi
echo

k get networkpolicy -A -o json >"$tmp/policies.json"
k get pods -A -o json >"$tmp/pods.json"

python3 - "$tmp/policies.json" "$tmp/pods.json" <<'PY'
import json
import sys

policies = json.load(open(sys.argv[1]))["items"]
pods = json.load(open(sys.argv[2]))["items"]


def selected(namespace, match_labels):
    out = []
    for pod in pods:
        meta = pod["metadata"]
        labels = meta.get("labels") or {}
        if meta["namespace"] == namespace and all(labels.get(k) == v for k, v in match_labels.items()):
            out.append(meta["name"])
    return out


if not policies:
    print("== NetworkPolicies: none")
    sys.exit(0)

print("== NetworkPolicies (namespace/name: types, selector, rules, pods selected)")
flagged = []
for policy in policies:
    meta, spec = policy["metadata"], policy["spec"]
    name = meta["namespace"] + "/" + meta["name"]
    types = spec.get("policyTypes") or ["Ingress"]
    match = (spec.get("podSelector") or {}).get("matchLabels") or {}
    exprs = (spec.get("podSelector") or {}).get("matchExpressions")
    ingress, egress = spec.get("ingress", []), spec.get("egress", [])
    chosen = selected(meta["namespace"], match) if not exprs else []
    print("%s: %s, selector=%s, ingress rules=%d, egress rules=%d, pods=%d" % (name, "+".join(types), match or "ALL", len(ingress), len(egress), len(chosen)))
    if "Egress" in types:
        flagged.append(name + ": restricts egress (DNS, API server, registries and every dependency must be allowed explicitly)")
    if not match and not exprs:
        flagged.append(name + ": selects every pod of its namespace")
    if "Ingress" in types and not ingress:
        flagged.append(name + ": ingress with no rule denies all ingress to the selected pods")
    if not chosen and not exprs:
        flagged.append(name + ": selects no running pod today")

print()
print("== needs a look before enabling" if flagged else "== nothing flagged")
for line in flagged:
    print(" -", line)
PY
echo

cat <<'EOF'
Next: for each selected workload confirm every caller (other pods, Prometheus scrapes, the Ask AI UI, ingress controllers, jobs) is in an
ingress rule; kubelet probes are always allowed by the node agent. Then set vpc_cni_network_policy_enabled = true for staging only and run
verify-network-policy.sh.
EOF
