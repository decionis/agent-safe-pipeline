#!/usr/bin/env bash
# `publish` may add the version. `verify` is read-only and is also used by the tap.
set -euo pipefail
mode=$1
archive=$2
[[ "$mode" == publish || "$mode" == verify ]]
[[ "$NPM_TAG" =~ ^[a-z][a-z0-9-]{0,63}$ ]]
url="https://registry.npmjs.org/decionis/-/decionis-$VERSION.tgz"
temporary=$(mktemp -d)
trap 'rm -rf "$temporary"' EXIT
status=$(curl --silent --show-error --location --retry 3 --output "$temporary/registry.tgz" --write-out '%{http_code}' "$url")
if [[ "$status" == 404 && "$mode" == publish ]]; then
  npm publish "$archive" --access public --provenance --tag "$NPM_TAG" --ignore-scripts --registry https://registry.npmjs.org/
elif [[ "$status" == 200 ]]; then
  cmp "$archive" "$temporary/registry.tgz"
else
  echo "::error::Cannot verify decionis@$VERSION (registry HTTP $status)."
  exit 1
fi
# npm can take minutes to serve a version it accepted (decionis 0.4.0 took three and a half).
for _ in {1..60}; do
  if curl -fsSL --retry 2 "$url" -o "$temporary/registry.tgz" &&
    cmp "$archive" "$temporary/registry.tgz" &&
    curl -fsS "https://registry.npmjs.org/decionis/$VERSION" |
      jq -e '.dist.attestations.provenance.predicateType | startswith("https://slsa.dev/provenance/")' >/dev/null &&
    curl -fsS https://registry.npmjs.org/-/package/decionis/dist-tags |
      jq -e --arg tag "$NPM_TAG" --arg version "$VERSION" '.[$tag] == $version' >/dev/null; then
    exit 0
  fi
  sleep 10
done
echo "::error::Registry bytes, npm provenance and dist-tag must all match within ten minutes."
exit 1
