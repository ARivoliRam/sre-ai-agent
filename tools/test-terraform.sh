#!/usr/bin/env bash
# Offline checks for the Terraform module: format, validate (module and example), and the bundled chart matching VERSION.
#   tools/test-terraform.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODULE="$ROOT/terraform/modules/sre-agent"
EXAMPLE="$ROOT/terraform/examples/staging"
failures=0

check() { # check <description> <command...>: passes when the command succeeds
  local description="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "ok    $description"; else echo "FAIL  $description"; failures=$((failures + 1)); fi
}

validate() { # validate <dir>
  (cd "$1" && terraform init -backend=false -input=false >/dev/null && terraform validate >/dev/null)
}

check "terraform fmt is clean" terraform fmt -check -recursive "$ROOT/terraform"
check "bundled chart version matches VERSION" grep -qxF "version: $(cat "$ROOT/VERSION")" "$MODULE/chart/Chart.yaml"
check "module validates" validate "$MODULE"
check "example validates" validate "$EXAMPLE"
check "local example validates" validate "$ROOT/terraform/examples/local"

check "Code Analyser owns local OpenShell" terraform -chdir="$ROOT/terraform/examples/local" test -filter=analyser.tftest.hcl
check "local OpenShell example validates" validate "$ROOT/terraform/examples/openshell"
check "Moto example validates" validate "$ROOT/terraform/examples/local-moto"
check "mocked local and AWS plans" terraform -chdir="$MODULE" test -filter=tests/local.tftest.hcl

if command -v tflint >/dev/null 2>&1; then
  check "tflint passes" bash -c "cd '$MODULE' && tflint"
else
  echo "skip  tflint (not installed)"
fi

echo
if [[ $failures -eq 0 ]]; then echo "all checks passed"; else echo "$failures check(s) failed"; exit 1; fi
