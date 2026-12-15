# Contributing

Use Node.js 22.14 or later and pnpm 9. Create focused changes with production code under `src/` and tests under `test/`.

```bash
pnpm install --frozen-lockfile
pnpm verify
pnpm mutation
```

Installation activates the repository's `simple-git-hooks` pre-commit hook. It checks staged files with Prettier, checks staged Markdown with markdownlint, and runs the lint, security-audit, and performance guardrails. Run `pnpm format:fix` before committing if it reports formatting drift; use `pnpm hooks:install` to reinstall the hook manually. The hook needs network access for the dependency audit; for an offline or work-in-progress commit on a branch, `SKIP_SIMPLE_GIT_HOOKS=1 git commit` skips it, and `pnpm verify` must still pass before the pull request is opened. An `.nvmrc` pins the supported Node.js line for `nvm use` and `fnm use`.

`pnpm verify` includes the deterministic performance suite, the wire-contract harness in
`tests/integration/contract` (also runnable alone with `pnpm test:contract`), and audits of the
complete development toolchain at moderate severity. `pnpm mutation` remains a separate, required
assurance check for trust-boundary changes. On a pull request, CI runs it only for a package whose
gate the change touches: the files Stryker mutates and everything they import, the tests that
reach them and what those tests import, the workspace packages they use, the parts of the lockfile
they resolve through, and the gate's own configuration (`scripts/MutationScope.mjs` says which and
prints why). A push to master always runs the whole gate. The macOS legs of the Runtime and Govern packaging
jobs are scoped the same way, by path: on a pull request that changes nothing a build reads, they
skip the build instead of waiting for one of the few macOS runners (`scripts/PlatformScope.mjs`
lists the inputs). Linux and Windows legs, pushes and releases always build.

Security-boundary changes must include negative tests and document their fail-open/fail-closed behavior. Cross-repository contract changes must update the Decionis OpenAPI, SDK types, contract tests, and discovery inventory in the same release train.

Do not add secrets, production policy data, customer fixtures, generated dependency directories, or claims that an endpoint/package is live without verifying it. Use synthetic identifiers and values in examples.

Contributions to the active AgentSafe workspace are licensed under Apache-2.0. By submitting a
contribution, you represent that you have the right to license it on those terms. The released
Commerce Gate runtime retains its Apache-2.0 license and its historical Claude Desktop wrapper
retains its MIT license; their [public source indexes](./packages/mcp/README.md) preserve
that history. Ongoing Commerce MCP contributions belong to Commerce.

## DCO sign-off and review

Human contributions use the [Developer Certificate of Origin](https://developercertificate.org/).
Sign every commit with the same name and email as its Git author:

```bash
git commit -s -m "Describe the change"
```

The pull-request `DCO` workflow checks every commit between the exact base and head SHAs and rejects
a missing or mismatched `Signed-off-by` trailer. Exact GitHub-authenticated Dependabot commits on a
Dependabot-authored pull request are the only bot exemption; human-authored commits are never
exempt. A clean merge commit, one whose combined diff is empty such as GitHub's **Update branch**
makes, adds nothing of its own and is not checked; a merge that resolved a conflict or carries any
other change is checked like any commit. Rebase and sign an unsigned commit instead of adding a
separate sign-off-only commit.

Every change also requires the protected checks and code-owner review configured for `master`.
Review covers scope, correctness, tests, fail-closed behavior, dependency and license impact,
documentation claims, and the trust-boundary rules. See [GOVERNANCE.md](./GOVERNANCE.md) for roles,
decisions, access continuity, and maintainer changes. Participation is governed by the
[Code of Conduct](./CODE_OF_CONDUCT.md).

## Releases

After verification succeeds on a merge to `master`, CI reads the matching workspace and package versions, builds the npm tarball, generates a CycloneDX SBOM from the lockfile's pinned dependency tree (every registry component carrying the lockfile's SHA-512) and dependency-license inventories, asserts the SBOM component floor, creates signed GitHub artifact and SBOM attestations, verifies the provenance in-run, assembles a consumer of the tarball from its own files and the pinned tree without a package manager and imports the package from it, and creates the corresponding `v<version>` GitHub release. It also builds the trusted executor image from `packages/agentsafe/Dockerfile`, checks that it refuses to start unconfigured, and on a push release pushes it to `ghcr.io/decionis/agentsafe:<version>` (and `latest` for a stable release), attests the image digest, verifies the attestation in-run, and records the reference in the release assets; when Docker Hub publication is enabled (`DOCKERHUB_PUBLISH_ENABLED`), a following job copies that manifest by digest to `docker.io/decionis/agentsafe:<version>`, refuses a differing digest, attests the Docker Hub name, and publishes the repository's overview from `packaging/dockerhub/README.md`; a dry run builds the image and never pushes. The tarball, inventories, SBOM, SHA-256 manifest, Sigstore bundles, raw in-toto statements, trusted root, and image record are release assets. Existing releases are skipped safely, prerelease versions are marked as prereleases, and a tag without a matching GitHub release fails closed for manual review. Increment both versions in the release PR when a new release is intended.

Release tags are annotated and keylessly signed by the protected deploy workflow. Maintainer verification, trust-root rotation, and legacy-tag behavior are documented in [Release tag signing](docs/release-tag-signing.md).

Before merging a release change, exercise the same build and attestation path without publishing:

```sh
gh workflow run deploy.yml --ref <branch> -f release_dry_run=true
```

The package was bootstrapped from the signed v0.1.2 GitHub release tarball; its temporary npm token
and GitHub environment secret were revoked and deleted. The one-time bootstrap workflow is no
longer part of the repository. npm trusted publishing is bound to repository
`decionis/agent-safe-pipeline` and workflow filename `deploy.yml` with publish permission.

`NPM_PUBLISH_ENABLED` is the repository-level release gate. When it is `true`, `deploy.yml`
publishes the exact release tarball without a long-lived token, assigns prereleases to the `next`
tag, and waits for bounded public-registry propagation before creating the GitHub release. Confirm
the trusted-publisher binding and the gate before merging a release version. After publication,
verify npm provenance and compare the registry tarball digest with the GitHub release asset.

To verify a release as an outsider, download all assets into an empty directory, run `shasum -a 256 -c SHA256SUMS`, then verify the tarball offline with the matching provenance bundle and `trusted_root.jsonl`:

```sh
gh attestation verify decionis-agent-safe-pipeline-<version>.tgz \
  --repo decionis/agent-safe-pipeline \
  --bundle agent-safe-pipeline-<version>.provenance.sigstore.json \
  --custom-trusted-root trusted_root.jsonl
```

Beside each Sigstore bundle, `agent-safe-pipeline-<version>.provenance.intoto.jsonl` (and
`.sbom.intoto.jsonl`) is the same signed DSSE envelope on its own line, the form SLSA provenance
travels in, for a verifier that reads envelopes rather than bundles; `.intoto.json` is the
statement inside it, unsigned, for reading.
