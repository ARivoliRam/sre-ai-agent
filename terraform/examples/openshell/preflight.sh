#!/usr/bin/env bash
set -euo pipefail
exec bash "$(dirname "$0")/../../modules/sre-agent/files/openshell/preflight.sh" "$@"
