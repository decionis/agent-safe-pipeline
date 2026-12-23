# Contributing

Use Node.js 22.14 or later and pnpm 9. Create focused changes with production code under `src/` and tests under `test/`.

```bash
pnpm install --frozen-lockfile
pnpm verify
pnpm mutation
```

Installation activates the repository's `simple-git-hooks` pre-commit hook. It checks staged files with Prettier, checks staged Markdown with markdownlint, and runs the lint, security-audit, and performance guardrails. Run `pnpm format:fix` before committing if it reports formatting drift; use `pnpm hooks:install` to reinstall the hook manually. The hook needs network access for the dependency audit; for an offline or work-in-progress commit on a branch, `SKIP_SIMPLE_GIT_HOOKS=1 git commit` skips it, and `pnpm verify` must still pass before the pull request is opened. An `.nvmrc` pins the supported Node.js line for `nvm use` and `fnm use`.

`pnpm verify` runs formatting, Markdown lint, fixture conventions, licensing, audits, performance
tests, types, tests and coverage (90% lines, functions and statements; 85% branches).
`pnpm mutation` checks that trust-boundary tests kill deliberate mutations, and `pnpm fuzz` runs
property tests on canonical intent handling.

`pnpm verify` includes the deterministic performance suite, the wire-contract harness in
`test/integration/contract` (also runnable alone with `pnpm test:contract`), and audits of the
complete development toolchain at moderate severity. `pnpm mutation` remains a separate, required
assurance check for trust-boundary changes. On a pull request, CI runs it only for a package whose
gate the change touches: the files Stryker mutates and everything they import, the tests that
reach them and what those tests import, the workspace packages they use, the parts of the lockfile
they resolve through, and the gate's own configuration (`scripts/MutationScope.mjs` says which and
prints why). A push to master always runs the whole gate. The macOS release builds run on Linux, so no job
waits for a macOS runner: Govern cross-compiles, and the runtime ships Node's own signed binary
beside its bundle. `packaging/smoke/Darwin.sh` checks what Linux can (architecture, the pinned
Node byte for byte, and the launcher and bundle under the smoke test); after a release, run
`packaging/smoke/Smoke.sh "$(brew --prefix)/bin/agentsafe" <version>` on a Mac.

Security-boundary changes must include negative tests and document their fail-open/fail-closed behavior. Cross-repository contract changes must update the Decionis OpenAPI, SDK types, contract tests, and discovery inventory in the same release train.

Do not add secrets, production policy data, customer fixtures, generated dependency directories, or claims that an endpoint/package is live without verifying it. Use synthetic identifiers and values in examples.

Fixtures use synthetic identities and loopback or reserved domains only, and every
fixture-bearing file needs an entry in [`fixtures/manifest.json`](./fixtures/manifest.json) in the
same change. Build loopback URLs from `const LOOPBACK_ORIGIN = "http://127.0.0.1"` plus the port,
not a template literal. [`docs/project/fixtures.md`](./docs/project/fixtures.md) has the rules. Test
escalations locally with `LocalPresence` and `LocalAuthority` from
`@decionis/agent-safe-pipeline/testing` ([docs/local-testing.md](./docs/local-testing.md)).

Contributions to the active AgentSafe workspace are licensed under Apache-2.0. By submitting a
contribution, you represent that you have the right to license it on those terms. The released
Commerce Gate runtime retains its Apache-2.0 license and its historical Claude Desktop wrapper
retains its MIT license; their [public source indexes](./packages/mcp/README.md) preserve
that history. Ongoing Commerce MCP contributions belong to Commerce.

## Public-repository policy

This is the public, canonical reference implementation at
<https://github.com/decionis/agent-safe-pipeline>. Do not mirror it: mirrors drift from the
contract and lag security fixes. Verify any copy against the
[signed release tags](./docs/release-tag-signing.md). Architecture, package source, synthetic
policies and runnable examples belong here; production policy bundles, customer data, credentials,
internal infrastructure and private incident material do not. Decionis and Presence evolve their
server internals independently behind versioned contracts.

## Questions

Ask questions in [Discussions Q&A](https://github.com/decionis/agent-safe-pipeline/discussions/categories/q-a):
how to adopt AgentSafe, whether it fits a workflow, what a term or a verdict means. Propose a feature
in [Ideas](https://github.com/decionis/agent-safe-pipeline/discussions/categories/ideas), and show
what you built in
[Show and tell](https://github.com/decionis/agent-safe-pipeline/discussions/categories/show-and-tell);
each category opens a short form. Open an issue
for a defect, a reproducible problem or a documentation gap; a question that turns out to be a
defect moves to an issue. Report a suspected vulnerability privately, as [SECURITY.md](./SECURITY.md)
describes, never in a discussion or an issue. [support](./.github/SUPPORT.md) lists where everything else
goes.

## Acknowledgement within 48 hours

Every issue, discussion and pull request opened by someone outside the maintainers is acknowledged
within 48 hours: a maintainer thanks the author and either reviews it or gives a date by which it
will be reviewed, and keeps that date or says why it moved. The 48 hours is a commitment to answer,
not to accept; a contribution may still be declined, with the reason. Vulnerability reports follow
the targets in [SECURITY.md](./SECURITY.md) instead.

## Documentation-only changes

A change that touches only Markdown, and no code, test, fixture, specification or workflow, takes a
lighter path. Before opening the pull request, run the three checks that can fail on prose:

```bash
pnpm exec prettier --check <the files you changed>
pnpm lint:markdown
pnpm discovery --check-links
```

The pre-commit hook still runs on commit. The test suites, type checks, the build and the mutation
gate can be left to CI, which runs them on every pull request; a documentation change does not
need `pnpm verify` or `pnpm mutation` locally. Two things still apply to prose: a claim that an
endpoint, a package or a release is live must be verified before it is written, and an example
uses synthetic identifiers and reserved domains only. Commits are signed off like any other.

## Good first issues

The [`good first issue`](https://github.com/decionis/agent-safe-pipeline/labels/good%20first%20issue)
label marks an issue a maintainer has scoped for someone new to the repository: it names the files
to change and what a finished change looks like, it needs no access to the hosted Decionis service,
and it does not change the trust boundary (intent capture, the gate, grant verification or the
claim). Comment on the issue to take it, so two people do not do the same work; a maintainer
assigns it and answers questions in the issue. An issue that turns out to be larger than scoped
loses the label and says why.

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
documentation claims, and the trust-boundary rules. See [governance](./.github/GOVERNANCE.md) for roles,
decisions, access continuity, and maintainer changes. Participation is governed by the
[Code of Conduct](./.github/CODE_OF_CONDUCT.md).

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
