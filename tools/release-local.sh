#!/usr/bin/env bash
# Usage: tools/release-local.sh 4.21.0-local.1 [--publish]
# Package the local Helm distribution from seven existing JFrog image manifests.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
base="$(tr -d '[:space:]' < "$root/VERSION")"
version="${1:-}"
[[ "$version" == "$base-local."* && "${version##*.}" =~ ^[1-9][0-9]*$ && "$version" == "$base-local.${version##*.}" ]] || {
  echo "Expected $base-local.N" >&2; exit 2;
}
[[ $# -eq 1 || ( $# -eq 2 && $2 == --publish ) ]] || exit 2
registry=localhost:8082/docker-local
dest="oci://$registry/sre-ops-agent"
module="$root/terraform/modules/sre-agent"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
chart="$tmp/sre-agent"
mkdir "$chart"
cp -R "$module/chart/." "$chart/"
chmod -R u+w "$chart"
find "$chart" -name .DS_Store -delete
# For chart-only releases reuse a previously verified set of local image tags.
source_tag="${LOCAL_IMAGE_TAG:-dev}"
images=(k8sengine incident-engine strands-sre-agent strands-ui code-analyser code-analyser-sandbox k9s-terminal)
for image in "${images[@]}"; do
  digest="$(regctl image digest "$registry/$image:$source_tag")"
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
  echo "$image $digest" >> "$tmp/images"
done
python3 - "$module" "$tmp" "$version" "$registry" <<'PY'
import json, sys, zipfile
from pathlib import Path
module, tmp = map(Path, sys.argv[1:3])
version, registry = sys.argv[3:]
chart = tmp / 'sre-agent'
# Only distributable module sources. Never include state, provider caches or plans.
with zipfile.ZipFile(chart/'files/terraform.zip', 'w', zipfile.ZIP_DEFLATED) as archive:
    paths = [*module.glob('*.tf'), module/'README.md', *module.glob('files/**/*'), *module.glob('chart/**/*')]
    for p in sorted(paths):
        if p.is_file() and not p.is_symlink() and not any(x.startswith('.') for x in p.relative_to(module).parts):
            archive.write(p, p.relative_to(module))
images = dict(line.split() for line in (tmp/'images').read_text().splitlines())
(chart/'files/release.json').write_text(json.dumps(dict(version=version, registry=registry, images=images, agent_switches=True, native_mcp=True, github_analyser=True, managed_openshell=True), indent=2))
PY
mkdir -p "$chart/files/openshell"
for asset in local-analyser.sh preflight.sh landlock-probe.yaml agent-sandbox-v1.0.12.yaml openshell_values.yaml.tmpl; do
  cp "$module/files/openshell/$asset" "$chart/files/openshell/"
done
sed "s|code-analyser-sandbox:dev|code-analyser-sandbox:$version|" "$root/examples/github-demo/values.yaml" > "$chart/files/github.yaml"
cp "$root/terraform/examples/local/values.yaml" "$chart/files/local.yaml"
cat >> "$chart/files/local.yaml" <<'YAML'

strands-agent:
  image:
    pullPolicy: Never
  ui:
    image:
      pullPolicy: Never
YAML
# Override only the local example's Strands switch, cluster name and image tag.
sed -i.bak -e 's/clusterName: docker-desktop/clusterName: sre-ops-agent/' \
  -e "s/tag: dev/tag: $version/" -e '/^  strands:$/a\
    localGemma: true
' -e '/^  strands:$/,+1s/enabled: false/enabled: true/' "$chart/files/local.yaml"
rm "$chart/files/local.yaml.bak"
helm lint "$chart" -f "$chart/files/local.yaml"
helm template sre-ops-agent "$chart" -n sre-ops-agent -f "$chart/files/local.yaml" -f "$chart/files/github.yaml" > "$tmp/github-rendered"
grep -Fq "value: \"$registry/code-analyser-sandbox:$version\"" "$tmp/github-rendered"
helm package "$chart" --version "$version" --app-version "$version" --destination "$tmp"
pkg="$tmp/sre-agent-$version.tgz"
helm template sre-ops-agent "$pkg" -n sre-ops-agent -f "$chart/files/local.yaml" > "$tmp/rendered"
for image in k8sengine incident-engine strands-sre-agent strands-ui; do
  grep -Fq "image: \"$registry/$image:$version\"" "$tmp/rendered"
done
if [[ $# -eq 1 ]]; then cp "$pkg" .; exit 0; fi
if output="$(helm show chart "$dest/sre-agent" --version "$version" --plain-http 2>&1)" || [[ "$output" != *"not found"* ]]; then
  echo "Release exists or registry unavailable. Refusing to overwrite." >&2; exit 1
fi
while read -r image digest; do
  repo="$registry/$image"
  if ! regctl tag ls "$repo" > "$tmp/tags"; then exit 1; fi
  if ! grep -Fxq "$version" "$tmp/tags"; then
    regctl image copy "$repo@$digest" "$repo:$version"
  fi
  [[ "$(regctl image digest "$repo:$version")" == "$digest" ]] || exit 1
done < "$tmp/images"
helm push "$pkg" "$dest" --plain-http
shasum -a 256 "$pkg"
