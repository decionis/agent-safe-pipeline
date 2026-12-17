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
`WINGET_GITHUB_TOKEN`. The formula requires tap review. Microsoft reviews the WinGet submission.

The WinGet submission passes its Microsoft PR number to **Check WinGet contributor agreement**.
If Microsoft applies `Needs-CLA` or its `license/cla` check asks for action, the job stops and
links to the PR and the signing instructions. The GitHub user who submitted the PR follows
the bot’s instructions to sign in an individual capacity or, if authorized, on behalf of their
company. [Microsoft contributor license agreements](https://opensource.microsoft.com/cla/).

After signing, rerun the failed CLA job. For an existing submission, including one from an older
release tag, run **Check WinGet contributor agreement** from `master` with the Microsoft PR
number. This read-only job checks the same PR. It clears when the `Needs-CLA` label is absent
and Microsoft’s current-head check passes. Microsoft then continues its catalog review.

To retry a single channel, dispatch `cli-publish.yml` against the existing CLI tag with target
`npm`, `homebrew` or `winget`. Each job checks published assets before taking a release action.
