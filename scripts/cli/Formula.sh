#!/usr/bin/env bash
set -euo pipefail
archive="$PWD/packaging/cli/decionis.tgz"
bash scripts/cli/Npm.sh verify "$archive"
cd tap
branch="release/cli-formula-$VERSION"
url="https://registry.npmjs.org/decionis/-/decionis-$VERSION.tgz"
digest=$(sha256sum "$archive" | cut -d' ' -f1)
ruby - "$url" "$digest" "$VERSION" <<'RUBY'
path = "Formula/decionis.rb"
formula = File.read(path)
url, sha, version = ARGV
current = formula[/decionis-([^\/"]+)\.tgz"/, 1]
abort "Refusing to downgrade the tap" if !current || Gem::Version.new(current) > Gem::Version.new(version)
abort "Expected one formula URL and checksum" unless formula.scan(/^  url "/).one? && formula.scan(/^  sha256 "/).one?
File.write(path, formula.sub(/^  url ".*"$/, "  url \"#{url}\"").sub(/^  sha256 ".*"$/, "  sha256 \"#{sha}\""))
RUBY
ruby -c Formula/decionis.rb
if git diff --quiet -- Formula/decionis.rb; then exit 0; fi
if git ls-remote --exit-code --heads origin "$branch" >/dev/null; then
  git fetch --quiet origin "refs/heads/$branch"
  git show FETCH_HEAD:Formula/decionis.rb | cmp - Formula/decionis.rb
else
  git switch -c "$branch"
  git add -- Formula/decionis.rb
  git -c user.name='Decionis release bot' -c user.email='release@decionis.com' commit -s -m "Update Decionis CLI formula to $VERSION"
  git push origin "HEAD:refs/heads/$branch"
fi
if [[ -z $(gh pr list --state open --base master --head "$branch" --json number --jq '.[].number') ]]; then
  gh pr create --base master --head "$branch" --title "Update Decionis CLI formula to $VERSION" \
    --body "Installs the verified npm tarball for Decionis CLI $VERSION. SHA-256: $digest."
fi
