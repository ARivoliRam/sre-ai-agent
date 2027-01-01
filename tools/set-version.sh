#!/usr/bin/env bash
# Sets the product version in one place: the VERSION file and every Chart.yaml (chart version, appVersion and the subchart
# dependency versions all carry the same X.Y.Z). The chart lives inside the Terraform module, so the module release carries
# it. Images are tagged X.Y.Z by `build-images.sh --release`.
#
#   tools/set-version.sh 1.1.0
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NEW="${1:-}"
if [[ ! "$NEW" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "usage: tools/set-version.sh X.Y.Z" >&2
  exit 2
fi

echo "$NEW" > "${ROOT}/VERSION"
while IFS= read -r chart_file; do
  sed -E -i \
    -e "s/^( *)version: .*/\1version: ${NEW}/" \
    -e "s/^appVersion: .*/appVersion: \"${NEW}\"/" \
    "$chart_file"
done < <(find "${ROOT}/terraform/modules/sre-agent/chart" -name Chart.yaml)

echo "version set to ${NEW}"
git -C "$ROOT" status --short -- VERSION terraform
