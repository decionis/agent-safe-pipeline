#!/usr/bin/env bash
set -euo pipefail
tag="decionis-cli-v$VERSION"
if ! gh release view "$tag" --json id >/dev/null 2>&1; then
  gh release create "$tag" --verify-tag --draft --title "Decionis CLI $VERSION" \
    --notes "Standalone Windows x64 executable and WinGet manifests for Decionis CLI $VERSION."
fi
for file in windows-output/*.zip windows-output/manifests/*.yaml windows-output/windows-smoke-results.json; do
  name=$(basename "$file")
  digest=$(gh release view "$tag" --json assets | jq -r --arg name "$name" '.assets[] | select(.name == $name) | .digest')
  if [[ -n "$digest" ]]; then
    [[ "$digest" == "sha256:$(sha256sum "$file" | cut -d' ' -f1)" ]]
  else
    gh release upload "$tag" "$file"
  fi
done
if [[ $(gh release view "$tag" --json isDraft --jq .isDraft) == true ]]; then
  gh release edit "$tag" --draft=false --latest=false
fi
