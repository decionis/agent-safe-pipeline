# Decionis CLI distribution

A tagged release contains the npm distribution in `decionis.tgz` and its Core commit, SHA-256
and runtime dependency versions in `source.json`. The tag is `decionis-cli-vX.Y.Z`.
The release workflow verifies the package identity and publishes that tarball using GitHub OIDC.
The npm trusted publisher for `decionis` uses this repository, `cli-publish.yml` and the
`package-publish` environment. The environment must permit the protected CLI release tags.

Windows uses Bun 1.4.2 and the runtime dependencies under `runtime/` pinned in `pnpm-lock.yaml`.
Update the workspace lock when the CLI changes runtime versions. Each release builds a portable executable and tests version, help and
offline setup on Windows with system Node removed from the command search path. Pull requests
exercise this path with a checksum-pinned, already-public CLI fixture.

Once npm serves the exact bytes with provenance, the release bot opens a Homebrew formula PR.
The WinGet job verifies the public ZIP and submits a version, installer and locale manifest using
`WINGET_GITHUB_TOKEN`. The formula requires tap review. WinGet publication requires Microsoft's
acceptance.

To retry a single channel, dispatch `cli-publish.yml` against the existing CLI tag with target
`npm`, `homebrew` or `winget`. Each job checks published assets before taking a release action.
