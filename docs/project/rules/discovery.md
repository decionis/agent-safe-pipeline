# AgentSafe Discovery Rules

These rules keep the AgentSafe repository and its `@decionis/agent-safe-pipeline` package
discoverable by developers, search systems, and AI agents without overstating what the package
ships. They apply alongside `docs/project/rules/coding.md` and `docs/project/rules/security.md`.

## 1. Verify before claiming

- Describe the package as an execution architecture in which agents may propose actions but cannot
  authorize their own execution. Do not claim that the package alone secures an entire agent,
  deployment, or downstream system.
- Capability claims must match shipped code and tests. Distinguish reference adapters and examples
  from production services operated by Decionis.
- Never publish registry, marketplace, documentation, or repository links before verifying that the
  destination resolves publicly.
- Do not publish latency, throughput, accuracy, or security-effectiveness numbers without a checked-
  in benchmark or governed measurement that pins the claim.
- Use absolute public links in npm-facing documentation and machine-readable discovery files.

## 2. Canonical discovery surfaces

- `README.md` is the human entry point and must explain the trust boundary, install path, minimal
  usage, ALLOW/ESCALATE/BLOCK behavior, support, and license.
- `packages/pipeline/README.md` and `packages/agentsafe/README.md` are the package-facing sources
  that ship to npm. They must not link to repository-relative files that are absent from the
  published tarball.
- `llms.txt` is the concise package and documentation map. `llms-full.txt` is its detailed superset;
  both must use the same frozen product vocabulary.
- `package.json` metadata, exports, files, engine requirements, and repository links must match the
  actual published artifact.
- Do not add OpenAPI, MCP, security.txt, sitemap, or registry manifests unless the corresponding
  callable surface actually exists in this repository.

## 3. Drift prevention

- `scripts/CheckDiscovery.mjs` must validate the discovery files and their public links. Extend this
  check whenever a new hand-maintained inventory or discovery surface is added.
- Automated link checks may contact only explicitly reviewed public HTTPS hosts and must validate
  every redirect before following it. Pull-request content must not select arbitrary probe targets.
- Every exported API named in discovery copy must exist in the owning package's `src/Index.ts`
  (`packages/pipeline` or `packages/agentsafe`) and be covered by build/type checks.
- Examples may demonstrate only public exports and documented environment variables. An example is
  not evidence that a hosted integration exists.
- Remove stale claims and links in the same pull request that removes or renames the underlying
  capability.

## 4. Package release rules

- The npm README must contain a one-line description, install command, minimal end-to-end example,
  fail-closed/outcome semantics, support information, and license.
- Verify the npm package page and any other distribution URL on the release date before adding it to
  `sameAs`, package inventories, or discovery copy.
- Regenerate and inspect the package tarball before release. Only `dist`, `README.md`, `LICENSE`,
  and `NOTICE` should ship unless the manifest intentionally says otherwise.
- Documentation improvements do not reach npm until a new package version is published; include
  them in the release plan.

## 5. Pull-request checklist

- [ ] Claims match shipped public exports and tested behavior
- [ ] `README.md`, package README, `llms.txt`, and `llms-full.txt` remain consistent
- [ ] All external URLs resolve and all off-repo links are absolute
- [ ] No unsupported performance, security, or availability figures were introduced
- [ ] `pnpm discovery` and `pnpm verify` pass
- [ ] Public API or package changes include an inspected package build/tarball

## 6. Current validation entry points

| Concern                  | AgentSafe source                                                    |
| ------------------------ | ------------------------------------------------------------------- |
| Public exports           | `packages/pipeline/src/Index.ts`, `packages/agentsafe/src/Index.ts` |
| Human documentation      | `README.md`                                                         |
| npm documentation        | `packages/pipeline/README.md`, `packages/agentsafe/README.md`       |
| Machine-readable summary | `llms.txt`                                                          |
| Detailed agent context   | `llms-full.txt`                                                     |
| Discovery drift gate     | `scripts/CheckDiscovery.mjs`                                        |
| Package metadata         | `packages/pipeline/package.json`, `packages/agentsafe/package.json` |
