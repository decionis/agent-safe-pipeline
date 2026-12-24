# Renaming the repository

The repository is `decionis/agent-safe-pipeline`. The product is AgentSafe, the runtime is
`@decionis/agentsafe` and the CLI is `agentsafe`. Moving the repository to `decionis/agentsafe`
makes all four match. This page is the checklist for that move. It is not scheduled: the project
lead decides when, and it runs as its own change, after a release, never mixed with other work.

## What GitHub does, and what it does not

- GitHub redirects the old name's web pages, `git clone` and `git fetch`, release downloads and the
  REST API to the new name. Existing clones, Homebrew taps and links keep working.
- The redirect lasts only while nobody creates a repository at the old name. **Never create
  `decionis/agent-safe-pipeline` again**, and never fork into it.
- Nothing already published changes. npm package metadata, signatures, attestations, the Zenodo
  record and the Go module path keep naming the old repository.

## Blocking: settle before the rename

| Item                   | Why it blocks                                                                                                                                                                                                                                                                                                                                                                                    | What to do                                                                                                                                                                       |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| npm trusted publishing | Each package's trusted publisher on npmjs.com names this repository and a workflow file. After the rename the OIDC token names the new repository, so a publish fails until each one is updated. This covers `@decionis/agentsafe`, `@decionis/agent-safe-pipeline`, the `decionis` CLI (`cli-publish.yml`) and every package `verifiers-publish.yml` and `commerce-mcp-npm-publish.yml` publish | Update each trusted publisher on npmjs.com right after the rename, before the next release                                                                                       |
| npm provenance         | npm refuses provenance whose source repository differs from `repository.url` in `package.json`                                                                                                                                                                                                                                                                                                   | Change `repository.url` in every published `package.json`, `packages/agentsafe/server.json` and the verifiers' manifests in the rename's change                                  |
| Release signing        | `deploy.yml` verifies the tag signature against `EXPECTED_IDENTITY`, which names the repository; [release tag signing](../release-tag-signing.md) gives readers the same identity                                                                                                                                                                                                                | Change `EXPECTED_IDENTITY`. Document both identities: tags signed before the rename carry the old one                                                                            |
| Go module path         | `govern` is `github.com/decionis/agent-safe-pipeline/govern/v2`. `go install` of that path keeps working through the redirect. A module at the new path is a new import path, which Go treats as a different module                                                                                                                                                                              | Keep the module path for v2. Move it only with govern's next major version, and keep `go install …/agent-safe-pipeline/govern/v2/…@v2.x` working for every v2 release            |
| Attestations           | `gh attestation verify --repo decionis/agent-safe-pipeline` in the install pages matches attestations by repository                                                                                                                                                                                                                                                                              | Before the rename, check that `--repo` resolves the old name through the redirect. Then document `--owner decionis`, which matches attestations made before and after the rename |

## Listings and badges

- **OpenSSF Scorecard:** the badge and viewer URLs name the repository. The project's history
  starts again at the new name. Update the README badge and `scorecard.yml` if it names the
  repository.
- **OpenSSF Best Practices** (project 14098): edit the repository URL on bestpractices.dev. The
  badge's project number does not change.
- **Zenodo:** the GitHub integration follows the repository's id, so the concept DOI continues.
  Update `repository-code` and `url` in `CITATION.cff`, and check the next release's record names
  the new repository.
- **MCP Registry:** `com.decionis/agentsafe` keeps its name. Update `repository.url` in
  `packages/agentsafe/server.json` and publish once with `mcp-registry.yml`.
- **Glama, Docker Hub and the Docker Desktop extension:** update `glama.json`,
  `packaging/dockerhub/README.md` and the extension's links in `decionis/docker`.
- **Homebrew:** `brew tap decionis/agent-safe https://github.com/decionis/agent-safe-pipeline`
  keeps working through the redirect. Change the URL in the install pages; existing taps need
  nothing.
- **GHCR:** the images are `ghcr.io/decionis/agentsafe` already, and the packages follow the
  repository, so nothing changes.

## Links and automation

- `llms.txt`, `llms-full.txt`, both package READMEs and every page that links an absolute GitHub
  URL: replace `decionis/agent-safe-pipeline` with `decionis/agentsafe` in one change. Leave
  `CHANGELOG.md` and the decision records as written.
- The Decionis site, `decionis.com/gh/agentsafe`, and the `.github` hub's announcement and
  release contracts.
- The Decionis bot (`PullRequestBot.yml`, `PullRequestReview.yml`) and
  `test/automation/OpenPullRequest.test.mjs`, which name the repository.
- `govern`: the release download URLs in `govern/internal` and `Formula/govern.rb`.
- The local checkout: `git remote set-url origin git@github.com:decionis/agentsafe.git`.

## Order on the day

1. Merge everything open. The bot's open pull requests survive the rename, but a stacked branch is
   easier to land first.
2. Rename in the repository's settings.
3. Update the npm trusted publishers, then Best Practices.
4. Merge the change that updates the manifests, `EXPECTED_IDENTITY`, the links and the bot.
5. Cut a release, and check its npm provenance, its attestations and its Zenodo record.
