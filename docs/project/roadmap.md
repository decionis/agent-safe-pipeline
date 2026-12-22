# Roadmap

This roadmap is current as of 2026-12-15. It distinguishes work maintainers intend to deliver from
ideas that still require design or resourcing. It is not a promise of dates or hosted-service
availability; priorities can change when security or compatibility work intervenes.

## Released

- `v0.1.0` established immutable intent capture, independent ALLOW/ESCALATE/BLOCK decisions,
  Presence evidence, single-use execution grants, and a sealed trusted action registry.
- `v0.1.2` added a verifiable release path with SBOM, license inventory, provenance, checksums, and
  clean-consumer installation.
- `v0.1.3` added signed release tags, reproducible package builds, citable release metadata, and a
  synthetic Decision Dossier conformance corpus.
- `v0.1.4` conformed the pipeline to the Decionis execution contract with a wire-contract harness
  and packed-package public API comparison, isolated test-only authorization helpers behind the
  `@decionis/agent-safe-pipeline/testing` subpath, made shadow evaluation failure-isolated, bounded,
  and observational, modelled auditable provider outcomes, added local and managed Presence
  escalation demos, and housed the CommerceGate MCP (`@decionis/commerce`) in
  `packages/commerce-mcp` ([tag v0.1.4](https://github.com/decionis/agent-safe-pipeline/releases/tag/v0.1.4)).
- `v0.2.0` made the runtime installable (`@decionis/agentsafe`: `agentsafe proxy`, the boundary
  test, Homebrew, Linux packages, an installer, the image, the Helm chart) and put the hosted gate
  in every example's run path: one variable, a key issued in the run, and each run ending with the
  signed Decision Dossier Decionis left.
- `v0.3.0` stated the provider's half as the Verifying Provider Profile, with implementations for
  Envoy, Kong, Spring, .NET and Rust, made its effect receipt normative (`v0.2`, the Kong plugin
  signing it in the response phase and the executor comparing a receipt with its own observation),
  and added the Compromised Principal Test as a canonical example, a conformance vector and a
  stated threat ([tag v0.3.0](https://github.com/decionis/agent-safe-pipeline/releases/tag/v0.3.0)).
- `v0.3.1` added transparent interception beside a workload in its observe phase (`agentsafe
intercept`, the redirect as the `<version>-init` image, a Kubernetes Component and a Docker
  recipe), published the image to Docker Hub at one digest with GHCR, and recorded the three
  publication sign-offs ([tag v0.3.1](https://github.com/decionis/agent-safe-pipeline/releases/tag/v0.3.1)).
- `v0.3.2` governs from the transparent interceptor what it first observed (TLS terminated under
  an operator's authority for the destinations named, the gateway's lifecycle over each request,
  ADR 0005), prints the shadow report on its own cadence with the Compromised Principal Test
  observed in it, mints a provisional Decionis workspace from the command line
  (`agentsafe login --provision`), and runs the boundary test with Decionis deciding
  (`agentsafe test --hosted`), the first governed action for a workspace in one command
  ([tag v0.3.2](https://github.com/decionis/agent-safe-pipeline/releases/tag/v0.3.2)).
- `v0.3.3` ships Govern, the workflow gate: one static binary for GitHub Actions, GitLab CI,
  Jenkins and any other runner that captures a CI step as an execution intent, asks Decionis
  through `enforce-and-bind`, runs the command only on a claimed grant, holds an escalated step
  for a person, and finalizes the outcome into the Decision Dossier, with no local policy engine;
  built twice per platform and shipped only when identical, listed in `SHA256SUMS`, attested, with
  a Homebrew formula, a verifying installer, a signed `govern/v2.0.0` module tag, an action that
  downloads the archive its commit pins, `govern init` for a repository's starter files, and
  `decionis/govern@v2` as the Marketplace address
  ([tag v0.3.3](https://github.com/decionis/agent-safe-pipeline/releases/tag/v0.3.3)).
- `v0.3.4` ships Govern 2.1.0: a Windows archive (`govern-<version>-windows-x64.zip`, built twice
  on a Windows runner and shipped only when identical, installed by the action there), PowerShell
  and `cmd` as shells the gate runs a step's command through with the arguments after `--` quoted
  for the shell in use, and govern's CycloneDX SBOM, read from the shipped executables' own build
  information and attested beside the archives. The library (0.3.4) and the runtime (0.2.4) carry
  no change of their own
  ([tag v0.3.4](https://github.com/decionis/agent-safe-pipeline/releases/tag/v0.3.4)).
- `v0.3.5` gives the enforcement boundary an identity of its own — stable across a restart, a
  rescheduling and a scale-out, derived from configuration and never from the machine — and binds
  it inside the intent hash, so a Decision Dossier establishes which boundary admitted an effect
  (`agentsafe identity`, ADR 0006). It carries what a runtime reported about the software that
  proposed the action, with the trust source always attached and never raised: environment-declared
  provenance is `supplied`, never `verified`, and Docker and OCI tooling remain the authority for
  the artifact (ADR 0007). It makes an MCP tool invocation a first-class execution surface, where
  arguments that change after the authority is issued invalidate it. And it holds all of it to a
  cross-runtime conformance suite in which the same intent, policy and signals decide identically
  on a host, in a container, in a pod and through the hosted runtime, while each binds its own
  runtime metadata; `agentsafe test` now runs six attacks that need an authority before they can be
  attempted, rather than describing them
  ([tag v0.3.5](https://github.com/decionis/agent-safe-pipeline/releases/tag/v0.3.5)).
- `v0.3.6` (runtime 0.3.0) added the hosted gateway mode, shadow only with operator-only status,
  and an authenticated relay for hosted connectors; the open host for the Decionis edge evaluator,
  with shared single use and signed usage reports; and a card purchase's grant held for the
  issuer's authorization and resumed with a Presence attestation
  ([tag v0.3.6](https://github.com/decionis/agent-safe-pipeline/releases/tag/v0.3.6)).
- `v0.3.7` (runtime 0.4.0) routes a card hold to the cardholder's tap, keys holds by card and
  merchant and shares them across replicas, and evaluates an authorization with no hold at the
  commit boundary ([tag v0.3.7](https://github.com/decionis/agent-safe-pipeline/releases/tag/v0.3.7)).
- `v0.3.8` (runtime 0.5.0) carries a producer's signed standing signal with a proposal
  ([tag v0.3.8](https://github.com/decionis/agent-safe-pipeline/releases/tag/v0.3.8)).
- `v0.4.0` (runtime 0.6.0) makes one execution contract: every native executor implements
  `NativeExecutor` (`agent-safe.executors.native/1`) and runs through one runner with one
  single-use permit, and the library calls the authority's REST resources for grants, claims,
  receipts and reconciliations
  ([tag v0.4.0](https://github.com/decionis/agent-safe-pipeline/releases/tag/v0.4.0)).
- `v0.4.1` puts the policy projection, the policy path Decionis decides an intent under, inside the
  intent hash ([tag v0.4.1](https://github.com/decionis/agent-safe-pipeline/releases/tag/v0.4.1)).
- `v0.5.0` (runtime 0.7.0) lets an HTTP route select a published Decionis policy (`policyId`,
  `policyVersion`), adds dedicated hosted enforcement, writes the action space as a document, and
  adds the [Changed Conditions Test](../changed-conditions-test.md), governed plans and
  subject-bound sessions ([tag v0.5.0](https://github.com/decionis/agent-safe-pipeline/releases/tag/v0.5.0)).
- `v0.6.0` (runtime 0.8.0, Govern 2.1.1) puts cumulative limits on the payments a gateway
  forwards, previewed read-only in shadow and counted once on a retry; durable holds any replica
  can resume; an acceptance run signed by the gateway it tested; the deployment fingerprint and
  action-space drift; and the gateway's read of the target a profiled write names
  ([tag v0.6.0](https://github.com/decionis/agent-safe-pipeline/releases/tag/v0.6.0)).
- `v0.6.1` (runtime 0.9.0) adds a route that changes a vendor's bank details
  (`actionType: VENDOR_BANK_CHANGE`), which moves no money but holds later payments to that vendor
  under a Decionis cooling-off
  ([tag v0.6.1](https://github.com/decionis/agent-safe-pipeline/releases/tag/v0.6.1)).
- `v0.7.0` (runtime 0.10.0, Govern 2.2.0) adds `governTool()` for the Vercel AI SDK, the OpenAI
  Agents SDK and LangChain; the vendor-neutral Compromised Principal Test v1; `npx` as the first
  command; content guardrail verdicts bound into the intent; Stripe Issuing real-time
  authorization; confirmation and batches in the executor contract; the policy kernel as the
  default edge engine; and Govern's change record for a GitHub Actions job attempt
  ([tag v0.7.0](https://github.com/decionis/agent-safe-pipeline/releases/tag/v0.7.0)).
- `v1.0.0` (library 1.0.0, runtime 1.0.0) is the first stable release, under the
  [1.0 compatibility promise](../../COMPATIBILITY.md#the-10-compatibility-promise): what every `1.x`
  release keeps, and how anything is deprecated before it changes. It adds XML and SOAP bodies a
  route can show policy ([XML bodies](../gateway/xml.md)) and the
  [legacy system example](../../examples/legacy)
  ([tag v1.0.0](https://github.com/decionis/agent-safe-pipeline/releases/tag/v1.0.0)).
- `v1.1.0` (library 1.1.0, runtime 1.1.0) adds `agentsafe dossier`, which saves a signed Decision
  Dossier and prints the command that checks it; `agentsafe mcp --demo`; approvals a person gives
  on their own device for MCP tool calls; an evidence file that outlives an MCP client's log; and
  the library's `/testing` entry point
  ([tag v1.1.0](https://github.com/decionis/agent-safe-pipeline/releases/tag/v1.1.0)).
- `v1.2.0` adds an explicit workspace-default option when a runtime-key holder creates a
  fresh self-run gateway config. [CLI reference](../reference/cli.md#agentsafe-init)

See [GitHub Releases](https://github.com/decionis/agent-safe-pipeline/releases) and the
[release-verification guide](../../CONTRIBUTING.md#releases) for immutable artifacts and verification
instructions.

## Committed next work

Committed means accepted maintenance or security work that maintainers intend to complete. It does
not imply a release date.

- Continue closing documented OpenSSF Silver evidence gaps without overstating controls that are
  not yet independently exercised.
- Keep the trusted executor image at one digest under its two names, `ghcr.io/decionis/agentsafe`
  (pushed and attested by every release since `v0.2.0`) and `docker.io/decionis/agentsafe` (copied
  by digest and attested by the `Docker Hub image` workflow from the first release after its
  credential is set), so the kit under `deploy/` can be verified before it is mirrored; the executor
  itself is `@decionis/agentsafe` in `packages/agentsafe`.
- Turn the trusted executor into a bank security boundary in eight pull requests
  ([#136](https://github.com/decionis/agent-safe-pipeline/issues/136)): the package promotion,
  verified host posture and secret handling, sealed egress with chained evidence, caller principals,
  a durable attempt journal with a halt switch and host ceilings, an adapter tree whose first family
  speaks the BEAP v0.1 vocabulary, a conformance-tested deployment kit, and incident-response
  capabilities with offline drills. Each phase says "verified" or "shipped" where that is what it
  is, and never claims a control the host still owns.

- Bring Govern, the gate for workflows, home. The `decionis/govern` action's source lives under
  [`govern/`](../../govern/README.md) from 2026-09-21: first as it shipped at v1.9.0, then rewritten in
  Go as one binary for GitHub Actions, GitLab CI, Jenkins and other runners, speaking the execution
  contract the runtime speaks (intent, decision, grant, execution, Decision Dossier) rather than the
  evaluate-decision API, with the repository policy file still a bound input and no local policy
  engine; distributed with the runtime's releases (one static binary per platform, built twice and
  shipped only when identical, listed in `SHA256SUMS`, attested, a Homebrew formula from the same
  tap, an installer that verifies before it installs, and a signed `govern/v<version>` module tag
  for `go install`); the action downloads the archive its commit pins and verifies it before
  running, building the same bytes from the commit when no archive exists yet; `govern init`
  writes a repository's starter files; [`docs/govern.md`](../govern.md) is the page;
  `decionis/govern@v2` is the Marketplace address, a thin action over this one. Since then: a
  Windows archive (`govern-<version>-windows-x64.zip`, built and smoke-tested on a Windows runner,
  installed by the action there, with PowerShell and `cmd` as shells the gate runs through) and a
  govern SBOM (CycloneDX, read from the shipped executables' own build information, attested
  beside the archives). Still to come, on the Decionis side: the public verify link on decisions
  govern makes.
- Make native verification a deployment location rather than a product: the
  [Verifying Provider Profile](../authority/verifying-provider.md) states the provider's half
  of the boundary normatively, with [vectors](../../conformance/provider/README.md) any implementation
  runs and independent verifiers that run them, for [Envoy `ext_authz`](../../verifiers/envoy/README.md)
  and [Kong](../../verifiers/kong/README.md) in Go, for
  [Spring and an Apigee callout](../../verifiers/spring/README.md) in Java, for
  [Rust services](../../verifiers/rust/README.md) with a tower layer, and for
  [ASP.NET Core](../../verifiers/dotnet/README.md); and, now that the Decionis OpenAPI carries it,
  the effect receipt (VP-3): each verifier builds one, the executor forwards it at finalization,
  and the authority verifies and records it, so the effect plane is provider-attested rather than
  executor-reconciled; the Kong plugin signs one in its response phase for a system of record that
  reports its effect to the hop, and the executor's effect plane compares what a receipt states
  with what it observed itself, so two witnesses' disagreement is an exception rather than a
  silence.

The open issue tracker is the source of truth for scope, acceptance criteria, and progress. An item
leaves this section when it is released, rejected with rationale, or explicitly moved back to
exploration.

## Adoption gate

New provider verifiers, new profiles and new install channels wait for an outside request. Until
one arrives they stay in **Exploratory**, however small the work looks, because each one is a
surface the maintainers then keep working for every release.

- **What counts as a request.** An issue or a
  [Discussion](https://github.com/decionis/agent-safe-pipeline/discussions) opened by someone
  outside the maintainers ([governance](../../.github/GOVERNANCE.md)), or their comment on an existing one,
  that names the verifier, profile or channel and the deployment they would use it in. One such
  request is enough to move the item to **Committed next work**, linked to it.
- **What does not count.** A maintainer's own idea, a reaction with no comment, download or traffic
  numbers, or another project supporting the same thing.
- **What is not gated.** Security and compatibility work on what already exists: fixing a
  verifier, profile or channel, keeping one working when its platform changes (a runtime version,
  a deprecated API, a registry's policy), and any channel a security fix has to ship through.

## Exploratory

Exploratory items have no delivery commitment. They require protocol, threat-model, or ecosystem
validation before maintainers accept an implementation plan.

- Cross-language implementations of the canonical intent and execution-evidence contracts.
- Additional provider adapters and deployment reference architectures, under the
  [adoption gate](#adoption-gate).
- Decision-chain visualization and offline audit tooling beyond the current dossier verifier.

## Updating this roadmap

Roadmap changes use reviewed pull requests. Each change must preserve the distinction between
released, committed, and exploratory work; link a tracking issue for newly committed scope; and
avoid dates unless an accountable maintainer has accepted them. Release pull requests move shipped
items to **Released** and link the resulting tag or release evidence.
