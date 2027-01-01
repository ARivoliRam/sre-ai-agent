#!/bin/sh
set -eu

session_dir=$(mktemp -d /tmp/k9s-session.XXXXXXXX)
session_pid=""
cleanup() {
  if [ -n "$session_pid" ]; then
    kill -TERM "$session_pid" 2>/dev/null || true
    wait "$session_pid" 2>/dev/null || true
  fi
  rm -rf "$session_dir"
}
trap cleanup EXIT
trap 'exit 143' TERM HUP
trap 'exit 130' INT
export HOME="$session_dir"
export XDG_CONFIG_HOME="$session_dir/config"
export XDG_DATA_HOME="$session_dir/data"
export XDG_CACHE_HOME="$session_dir/cache"
export KUBECONFIG="$session_dir/kubeconfig"
export TERM=xterm-256color
umask 077
mkdir -p "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_CACHE_HOME"

kubectl config set-cluster in-cluster \
  --server="https://${KUBERNETES_SERVICE_HOST}:${KUBERNETES_SERVICE_PORT_HTTPS:-443}" \
  --certificate-authority=/var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null
kubectl config set users.terminal.tokenFile \
  /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null
kubectl config set-context terminal --cluster=in-cluster --user=terminal >/dev/null
kubectl config use-context terminal >/dev/null

session_exit=0
# --readonly removes edit, delete, kill, shell, attach and transfer from k9s; RBAC (the chart's read-only ClusterRole) is the real limit.
timeout --foreground --signal=TERM --kill-after=5 "${TERMINAL_SESSION_SECONDS:-3600}" \
  k9s --readonly --context terminal --all-namespaces <&0 &
session_pid=$!
wait "$session_pid" || session_exit=$?
session_pid=""
exit "$session_exit"