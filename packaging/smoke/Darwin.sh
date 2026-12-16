#!/usr/bin/env bash
# Checks a macOS release directory built on Linux, where its binaries cannot
# run. What can be checked here is checked:
#
#   - every Mach-O file in it is a 64-bit executable for the target's
#     architecture;
#   - for the runtime's launcher layout, the `node` beside the launcher is
#     byte for byte the pinned Node release (Node's own build, signed by the
#     Node project, which is why nothing has to be signed again), and the
#     launcher and bundle pass the whole smoke test on the pinned Linux Node
#     put in its place;
#   - for govern, the binary's build information names the target.
#
#   packaging/smoke/Darwin.sh runtime <dir> <version> <darwin-arm64|darwin-x64> <pinned-darwin-node> <pinned-host-node>
#   packaging/smoke/Darwin.sh govern  <dir> <version> <darwin-arm64|darwin-x64>
set -euo pipefail

product="$1" dir="$2" version="$3" target="$4"
case "$target" in
  # The Mach-O 64-bit magic, then the CPU type, both little-endian.
  darwin-arm64) header="cffaedfe0c000001" goarch=arm64 ;;
  darwin-x64) header="cffaedfe07000001" goarch=amd64 ;;
  *) echo "not a macOS target: $target" >&2; exit 1 ;;
esac

macho() {
  local actual
  actual="$(od -An -tx1 -N8 "$1" | tr -d ' \n')"
  [ "$actual" = "$header" ] || { echo "$1: header $actual is not a $target executable ($header)" >&2; exit 1; }
  [ -x "$1" ] || { echo "$1 is not executable" >&2; exit 1; }
}

case "$product" in
  runtime)
    pinned="$5" host="$6"
    for file in agentsafe node agentsafe.cjs; do
      [ -e "$dir/$file" ] || { echo "$dir has no $file: not the launcher layout" >&2; exit 1; }
    done
    macho "$dir/node"
    cmp "$dir/node" "$pinned" || { echo "$dir/node is not the pinned Node release" >&2; exit 1; }
    # The same directory with the Linux Node in place of the macOS one: the
    # launcher and the bundle are what this build made, and they run here.
    check="$(mktemp -d)"
    cp -R "$dir/." "$check/"
    cp "$host" "$check/node"
    packaging/smoke/Smoke.sh "$check/agentsafe" "$version"
    rm -rf "$check"
    ;;
  govern)
    macho "$dir/govern"
    info="$(go version -m "$dir/govern")"
    grep -q $'\tbuild\tGOOS=darwin$' <<<"$info" || { echo "$dir/govern was not built for darwin" >&2; exit 1; }
    grep -q $'\tbuild\tGOARCH='"$goarch"'$' <<<"$info" || { echo "$dir/govern was not built for $goarch" >&2; exit 1; }
    ;;
  *) echo "unknown product $product" >&2; exit 1 ;;
esac
echo "$product $version $target: checked on $(uname -s)"
