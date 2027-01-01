#!/usr/bin/env bash
# Semantic release of the SRE agent product: next version from the commits, release notes, tag, images, module zip, push.
#
#   tools/release.sh --dry-run                  # show the version and the notes, change nothing
#   AWS_PROFILE=<profile> tools/release.sh      # auto bump, asks before it changes anything
#   tools/release.sh minor --yes                # explicit level (major|minor|patch) or version (X.Y.Z), no question
#   tools/release.sh --no-images --no-publish   # only version, notes, tag and push
#
# The bump comes from Conventional Commits since the last vX.Y.Z tag (tools/release_notes.py): `!` or a `BREAKING CHANGE:`
# footer = major, feat = minor, fix/perf = patch. Put what the platform stack must change in the BREAKING CHANGE footer; it
# becomes the "Breaking changes" text of CHANGELOG.md.
#
# Stages, in order (a stage that fails can be re-run: when HEAD already carries a vX.Y.Z tag the script resumes with it):
#   1 checks and tests   2 VERSION, charts, CHANGELOG.md, release commit, annotated tag   3 images (build-images.sh --release --push)
#   4 module zip to the JFrog Terraform repository   5 git push of the branch and the tag
# k9s-terminal and azure-devops-mcp are versioned independently: build them with `tools/build-images.sh -v <tag> <name>`.
# JFrog write access: JFROG_ACCESS_TOKEN, or the Terraform login token for JFROG_HOST (~/.terraform.d/credentials.tfrc.json).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BRANCH="${RELEASE_BRANCH:-main}"
JFROG_REPO="${JFROG_REPO:-demo}"
MODULE_PATH="${MODULE_PATH:-demo/sre-agent/aws}"

BUMP="auto"; DRY_RUN=false; ASSUME_YES=false; DO_IMAGES=true; DO_PUBLISH=true; DO_PUSH=true

while [[ $# -gt 0 ]]; do
  case "$1" in
    auto|major|minor|patch) BUMP="$1"; shift ;;
    [0-9]*.[0-9]*.[0-9]*) BUMP="$1"; shift ;;
    --dry-run) DRY_RUN=true; shift ;;
    --yes|-y) ASSUME_YES=true; shift ;;
    --no-images) DO_IMAGES=false; shift ;;
    --no-publish) DO_PUBLISH=false; shift ;;
    --no-push) DO_PUSH=false; shift ;;
    -h|--help) sed -n '2,18p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

cd "$ROOT"
log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

if $DO_PUBLISH && ! $DRY_RUN; then
  : "${JFROG_HOST:?set JFROG_HOST to the registry hostname for publishing}"
fi

# Runs curl against JFrog with the token passed on stdin, never on the command line.
jfrog_token() {
  if [[ -n "${JFROG_ACCESS_TOKEN:-}" ]]; then printf '%s' "$JFROG_ACCESS_TOKEN"; return; fi
  python3 - "$JFROG_HOST" <<'EOF'
import json, os, sys
path = os.path.expanduser("~/.terraform.d/credentials.tfrc.json")
try:
    print(json.load(open(path))["credentials"][sys.argv[1]]["token"], end="")
except (OSError, KeyError, ValueError):
    sys.exit(1)
EOF
}
jfrog_curl() { curl -sS -K <(printf 'header = "Authorization: Bearer %s"\n' "$TOKEN") "$@"; }

[[ -z "$(git status --porcelain)" ]] || die "the working tree is not clean; commit or stash first"
[[ "$(git branch --show-current)" == "$BRANCH" ]] || die "releases are cut from ${BRANCH}"
git fetch --quiet origin "$BRANCH" --tags
git merge-base --is-ancestor "origin/${BRANCH}" HEAD || die "HEAD is behind origin/${BRANCH}; pull first"

HEAD_TAG="$(git describe --tags --exact-match --match 'v[0-9]*.[0-9]*.[0-9]*' HEAD 2>/dev/null || true)"
if [[ -n "$HEAD_TAG" ]]; then
  RESUME=true; VERSION="${HEAD_TAG#v}"
  log "HEAD is already tagged ${HEAD_TAG}: resuming that release"
else
  RESUME=false
  PREVIOUS="$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*')"
  VERSION="$(python3 tools/release_notes.py next-version --bump "$BUMP")"
  git rev-parse -q --verify "refs/tags/v${VERSION}" >/dev/null && die "tag v${VERSION} already exists"
  log "release ${VERSION} (previous ${PREVIOUS}, bump ${BUMP})"
  python3 tools/release_notes.py notes --version "$VERSION"
fi

echo "stages: tests, $([[ $RESUME == true ]] && echo 'tag exists' || echo 'version + notes + tag')," \
  "images=$DO_IMAGES, publish=$DO_PUBLISH, push=$DO_PUSH"
$DRY_RUN && { log "dry run: nothing changed"; exit 0; }

if [[ "$ASSUME_YES" != true ]]; then
  [[ -t 0 ]] || die "no terminal to ask on; pass --yes"
  read -r -p "Release ${VERSION}? [y/N] " answer
  [[ "$answer" == y || "$answer" == Y ]] || die "aborted"
fi

log "tests"
python3 -m unittest discover -s tools/tests
tools/test-chart.sh
tools/test-terraform.sh

if [[ "$RESUME" == false ]]; then
  log "version, release notes, commit and tag"
  tools/set-version.sh "$VERSION"
  python3 tools/release_notes.py changelog --version "$VERSION"
  git add VERSION terraform/modules/sre-agent/chart CHANGELOG.md
  git commit --quiet -m "chore(release): ${VERSION}"
  git tag -a "v${VERSION}" -m "Release ${VERSION}" -m "$(python3 tools/release_notes.py notes --version "$VERSION" --since "$PREVIOUS")"
fi

if [[ "$DO_IMAGES" == true ]]; then
  log "images ${VERSION} (AWS_PROFILE=${AWS_PROFILE:-<default>})"
  tools/build-images.sh --release --push
fi

if [[ "$DO_PUBLISH" == true ]]; then
  TOKEN="$(jfrog_token)" || die "no JFrog token: set JFROG_ACCESS_TOKEN or run terraform login ${JFROG_HOST}"
  URL="https://${JFROG_HOST}/artifactory/${JFROG_REPO}/${MODULE_PATH}/${VERSION}.zip"
  [[ "$(jfrog_curl -o /dev/null -I -w '%{http_code}' "$URL")" == 404 ]] || die "${URL} already exists (or is not readable): published versions are immutable"
  ZIP="$(mktemp -d)/${VERSION}.zip"
  git archive --format=zip -o "$ZIP" "v${VERSION}:terraform/modules/sre-agent"
  log "publishing module ${VERSION} to ${URL}"
  jfrog_curl -f -T "$ZIP" "$URL" -o /dev/null
  local_sum="$(sha256sum "$ZIP" | cut -d' ' -f1)"
  remote_sum="$(jfrog_curl -I "$URL" | tr -d '\r' | awk -F': ' 'tolower($1)=="x-checksum-sha256"{print $2}')"
  [[ "$local_sum" == "$remote_sum" ]] || die "checksum mismatch after upload (local ${local_sum}, remote ${remote_sum:-none})"
  log "module checksum verified (${local_sum})"
fi

if [[ "$DO_PUSH" == true ]]; then
  log "pushing ${BRANCH} and v${VERSION}"
  # Not --atomic: Azure DevOps does not support it. The tag goes with the branch so a failure leaves a re-runnable local release.
  git push origin "$BRANCH" "v${VERSION}"
fi

cat <<EOF

Released ${VERSION}. Next, in the platform stack (demo, eks/):
  1. read the Breaking changes of CHANGELOG.md and make the changes it lists
  2. set version = "${VERSION}" in module.sre_agent (eks/sre_agent_module.tf)
  3. AWS_PROFILE=<profile> terraform init && terraform plan -var-file=env/staging/vars.tfvars -target=module.sre_agent -out=/tmp/sre.tfplan
  4. review the plan, then terraform apply /tmp/sre.tfplan (staging first, test and prod after)
EOF
