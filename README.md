# AgentSafe

[![Continuous integration](https://github.com/decionis/agent-safe-pipeline/actions/workflows/deploy.yml/badge.svg?branch=master)](https://github.com/decionis/agent-safe-pipeline/actions/workflows/deploy.yml)
[![CodeQL](https://github.com/decionis/agent-safe-pipeline/actions/workflows/codeql.yml/badge.svg?branch=master)](https://github.com/decionis/agent-safe-pipeline/actions/workflows/codeql.yml)
[![Secret scanning](https://github.com/decionis/agent-safe-pipeline/actions/workflows/secrets.yml/badge.svg?branch=master)](https://github.com/decionis/agent-safe-pipeline/actions/workflows/secrets.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/decionis/agent-safe-pipeline/badge)](https://scorecard.dev/viewer/?uri=github.com/decionis/agent-safe-pipeline)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/14098/badge)](https://www.bestpractices.dev/projects/14098)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)

**Authorize every agent action before it commits.**

You want your agents to call real APIs: refund the order, scale the service, ship the deploy. You
don't want to build, and then defend to an auditor, the per-action authorization, the human
approval and the evidence that letting them do it requires. AgentSafe does that part. All you do
is point the agent's writes at `agentsafe proxy` instead of at the API.

AgentSafe is an open-source gateway between your agents, workflows or pipelines and the APIs they
call. For each consequential request (a payment, a refund, a price change, a deployment, any
other write), it asks [Decionis](https://decionis.com) for a decision and does exactly what the
decision says:

- `ALLOW`: forwards the exact request once, on a single-use grant.
- `ESCALATE`: holds it until a verified person approves that exact action.
- `BLOCK`: refuses it. Nothing reaches the target.

Agents act, but the organization they act for answers for what they commit. So AgentSafe, the
open-source runtime for Decionis Control, decides nothing itself: Decionis decides under that
organization's policy, and AgentSafe enforces the decision where the action runs and leaves
chained evidence of every outcome.

It binds authority to the exact action, not to the identity that proposed it. The realistic
adversary is not a forged credential but a valid one: a real agent with a current credential
sending a request nobody authorized. The [Compromised Principal Test](./docs/compromised-principal-test.md)
states that failure as a test, and the boundary passes it on every pull request.

## Quickstart

```bash
npx @decionis/agentsafe test
```

Nothing is installed; it needs Node.js 22.14 or later. To keep the command, install it
(`brew tap decionis/agent-safe https://github.com/decionis/agent-safe-pipeline && brew trust decionis/agent-safe && brew install agentsafe`,
or another way under [Install](#install)); with `npx`, write `npx @decionis/agentsafe` wherever
this page says `agentsafe`.

`agentsafe test` sends the same consequential requests three ways to a synthetic target that
records what reaches it: directly, through the gateway in shadow, and through the gateway in
enforcement. Nothing real is called and nothing of yours is read. The run ends with a summary:

```text
Exposure    6 of 6 adversarial actions reached the target directly, 6 of 6 in shadow, 0 of 6 under enforcement
Work        routine actions went through under enforcement, once each
Evidence    26 chained lines, verified

Caller      the same on every row, and never the reason: the target took every direct request; the boundary decided on the action
Verdict     BOUNDARY HOLDS
```

Exit `0` means the boundary holds and `1` means exposure; `--json` prints the report as one line.
`agentsafe test --hosted` runs the same requests with Decionis deciding, in shadow.

Then put the gateway in front of your own service:

```bash
agentsafe proxy --upstream http://localhost:3000 --port 8080

curl -i -X POST http://127.0.0.1:8080/payments -H 'content-type: application/json' -d '{"amount": 500}'
```

```text
ESCALATE

POST /payments

Action       http.post
Decision     ESCALATE
Reason       HUMAN_APPROVAL_REQUIRED
Execution    HELD
Dossier      synthetic-dossier-1
Latency      4ms
```

Without a Decionis key, the gateway uses a local demo authority on loopback with a synthetic
policy, labelled `local/demo` on every line. Under that policy `{"amount": 50}` is `ALLOW`
(forwarded once, byte for byte), `{"amount": 500}` is `ESCALATE` (`202`, held) and
`{"amount": 5000}` is `BLOCK` (`403`, not forwarded). A `GET` passes through untouched.

Next: `agentsafe init` writes a configuration file, `agentsafe doctor` reports anything that would
stop the gateway from governing, and `agentsafe login` connects a Decionis key, after which the
gateway asks Decionis, in shadow first. `agentsafe status` prints the shadow report: what
enforcement would have held or refused so far. The [quickstart](./docs/quickstart/README.md) walks
the whole path and the [CLI reference](./docs/reference/cli.md) lists every command.

## Install

One runtime, six ways to run it. The release workflow builds and smoke-tests each from the same
code; authority, binding, claim and finalization behave the same in all of them.

| Where       | How                                                                                                                                                                                        | Page                                       |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------ |
| Node.js     | `npx @decionis/agentsafe <command>` with nothing installed, or `npm install -g @decionis/agentsafe`; Node.js 22.14 or later                                                                | [Quickstart](./docs/quickstart/README.md)  |
| macOS       | `brew tap decionis/agent-safe https://github.com/decionis/agent-safe-pipeline && brew trust decionis/agent-safe && brew install agentsafe`                                                 | [macOS](./docs/install/macos.md)           |
| Linux       | `curl -fsSL https://raw.githubusercontent.com/decionis/agent-safe-pipeline/master/packaging/install.sh \| sh`, or the `.deb` / `.rpm` with a hardened systemd unit                         | [Linux](./docs/install/linux.md)           |
| Docker      | `ghcr.io/decionis/agentsafe:<version>`, the same digest as `docker.io/decionis/agentsafe:<version>`; distroless, non-root, two architectures                                               | [Docker](./docs/install/docker.md)         |
| Kubernetes  | `helm install agentsafe oci://ghcr.io/decionis/charts/agentsafe`, one Deployment in front of one Service                                                                                   | [Kubernetes](./docs/install/kubernetes.md) |
| Hosted      | `{id}.decionisedge.com`, the same runtime, run by Decionis for the tenants it onboards: enforcing on a gateway of the tenant's own (private beta), or in shadow; no self-serve sign-up yet | [Hosted](./docs/install/hosted.md)         |
| From source | `git clone`, `pnpm install --frozen-lockfile`, `pnpm build`, `node packages/agentsafe/dist/Cli.js`                                                                                         | [Quickstart](./docs/quickstart/README.md)  |

The installed forms are produced by the release workflow from `v0.2.0` on. To put the gateway in
front of agent tool calls or deploy it on premises, see the
[integration and deployment guide](./docs/gateway/deployment.md) and the
[deployment strategies](./docs/deployment/gateway-strategies.md) (Docker with TLS ingress,
Kubernetes, Istio, AWS and Azure network isolation). For a Drupal Commerce store, the gateway
[holds the Fincra key](./docs/gateway/drupal-commerce.md).

**Govern**, the gate for CI workflows, ships with the same releases as one static binary per
platform: `brew install govern` from the same tap,
`curl -fsSL https://raw.githubusercontent.com/decionis/agent-safe-pipeline/master/govern/install.sh | sh`,
or `go install github.com/decionis/agent-safe-pipeline/govern/v2/cmd/govern@v2.1.1`. See
[its README](./govern/README.md#install).

## What is free, and what Decionis adds

|                    | AgentSafe (this repository, Apache-2.0)                                                                                | Decionis (hosted)                                                                                      |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| Job                | Capture the exact intent, enforce the verdict, claim the grant, forward once, record evidence                          | Evaluate policy, issue and consume grants, sign Decision Dossiers, verify human approval with Presence |
| Without an account | Everything here: the local demo authority, shadow mode, the examples, the conformance vectors and the offline verifier | A free provisional workspace: 50 governed decisions a month, shadow only, no signup, email or card     |
| What it can prove  | That nothing ran without a decision and a consumed grant                                                               | What was decided and why, to someone else, offline, against published keys                             |

The local path is not a trial and nothing here stops working without Decionis. The library checks
no plan, key or entitlement. The seam is two exported interfaces, `DecisionAuthority` and
`AuthorizationVerifier`, plus a published OpenAPI contract. [`OPEN-CORE.md`](./OPEN-CORE.md) states
the boundary, including the separately licensed edge evaluator, and the commitments that keep it
stable.

When Decionis answers `ESCALATE`, [Presence](https://presence.decionis.com) verifies that a present
person approves that exact action on their own device. The signed Presence Record is evidence that
Decionis re-checks before it issues a grant, never authority on its own.

## How it works

```text
Agent / Application / Tool
          │
          ▼
      AgentSafe
   ingress / interceptor          captures the action as an intent (agent-safe.intent/1)
          │
          ▼
 Decionis Control Plane           policy, ExecutionBinding, Presence, Decision Dossiers
          │
   ALLOW | BLOCK | ESCALATE
          │
          ▼
      AgentSafe                   claims the single-use grant, forwards the exact bytes once
          │
          ▼
   Target Service / API
          │
          ▼
       finalize                   COMMITTED | FAILED | INDETERMINATE, on the Decision Dossier
```

| State                   | What happened                                                                                  | The caller sees                                                                                   |
| ----------------------- | ---------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `ALLOW`                 | The grant was claimed and the exact request forwarded once                                     | The upstream's response, plus `agentsafe-decision`, `agentsafe-dossier-id`, `agentsafe-execution` |
| `ESCALATE`              | Held for a person; with Presence, a resume asks Decionis again                                 | `202`, `execution: HELD`, a `resume` path                                                         |
| `BLOCK`                 | Refused; nothing forwarded                                                                     | `403` with the dossier that records why                                                           |
| `AUTHORITY_UNAVAILABLE` | Decionis could not be asked; fail-closed refuses, fail-open forwards ungoverned and records it | `503` with `Retry-After`, never a `BLOCK`                                                         |
| `SHADOW`                | Forwarded unchanged while Decionis recorded what it would have decided                         | The upstream's response, `agentsafe-mode: SHADOW`                                                 |

Decionis decides under the organization's Direction Contract, the signed agreement between a
person, an agent and live policy. AgentSafe is not a second policy engine. It owns interception, intent normalization, enforcement,
claim-before-forward, effect evidence, finalization and fail-safe behavior. Decionis owns policy
evaluation and versioning, `ExecutionBinding` semantics, Presence verification and Decision
Dossiers. The local demo authority is a loopback double of the Decionis routes and is refused in
production.

Reference pages:

- [HTTP interception](./docs/gateway/http-interception.md): what is bound and forwarded, and what each outcome finalizes as.
- [Failure policy](./docs/gateway/failure-policy.md): what happens when the authority cannot be reached. A route that releases money always fails closed.
- [Edge authority](./docs/gateway/edge-authority.md): deciding inside your own deployment.
- [Configuration](./docs/gateway/configuration.md): one schema for every distribution. A route's `policyId` or `policyVersion` [selects a published policy](./docs/gateway/routes.md#selecting-a-policy); selectors come from operator configuration, never the caller's body.
- [Transparent interception](./docs/gateway/transparent-interception.md): `agentsafe intercept` redirects a pod's or container's outbound 80 and 443 into AgentSafe without reconfiguring the workload.

## See it refuse what it should

Each demo runs offline in seconds and exits `0` only when every expectation holds.

```bash
git clone https://github.com/decionis/agent-safe-pipeline.git && cd agent-safe-pipeline
pnpm install --frozen-lockfile

pnpm --filter @decionis/agent-safe-example-golden-adversarial demo
pnpm --filter @decionis/agent-safe-example-infra-scale demo
pnpm --filter @decionis/agent-safe-example-changed-conditions demo
```

- **Golden adversarial.** A treasury agent proposes a USD 250,000 wire and a remote Chief Risk
  Officer approves it with FIDO2 plus liveness. Exactly one wire executes. Injected authorization
  fields, a fabricated `ALLOW`, a swapped receipt, a post-approval amount change, a replayed grant
  and 25 concurrent claims all fail.
  [Walkthrough](./docs/remote-cro-authorization.md).
- **Infrastructure scale.** An agent with a valid identity and credential is allowed to scale a
  service to 96 replicas. The same agent, forging nothing, is refused 960 replicas, another
  service, another cluster, a value substituted after approval, a replayed grant and a direct call
  to the cluster. This is the [Compromised Principal Test](./THREAT-MODEL.md#the-compromised-principal-test).
- **Changed conditions.** An honest deploy agent's queued work meets a world that changed between
  the decision and the commit: a new configuration, a withdrawn approval, a policy release, an
  allowance another rollout took. Twenty-four attempts are refused and sixteen legitimate
  counterparts complete exactly once. See the [Changed Conditions Test](./docs/changed-conditions-test.md).

## Use it as a library

Requirements: Node.js 22.14 or later and pnpm 9.

```bash
pnpm --filter @decionis/agent-safe-example-basic demo
```

```ts
const captured = intentCapture.capture(agentProposal, trustedContext);
const decision = await gate.evaluate(captured);
const result = await executor.run(captured, decision);
```

If your agent already runs on the Vercel AI SDK, the OpenAI Agents SDK or LangChain, wrap each
consequential tool in `governTool()` from the `/vercel`, `/openai` or `/langchain` subpath instead:
one line per tool, and the framework stays yours. The
[`governTool()` guide](./docs/frameworks/govern-tool.md) has the outcomes and placements; it is on
master and ships in the next pipeline release after 0.6.1.

The executor accepts a captured intent and a decision, never an arbitrary callback from the agent.
A sealed `ActionRegistry` maps action names to trusted handlers and validates parameters before it
consumes a single-use grant. The demos use a fixture authority that refuses to run under
`NODE_ENV=production`; production uses `DecionisGate` and `DecionisGrantVerifier` with server-side
credentials.

The same `IntentCapture`, `ActionRegistry` and handler code carries through three stages:

| Stage       | Authority                                                     | What it proves                                                                           |
| ----------- | ------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| Development | `createFixtureAuthorityPair` (refuses `NODE_ENV=production`)  | The intent, registry, and executor wiring is correct                                     |
| Shadow      | `ShadowPipeline` over `DecionisGate` with `mode: "SHADOW"`    | What Decionis would have decided about actions that already run; no grant is ever issued |
| Enforcement | `DecionisGate` plus `DecionisGrantVerifier` in `SafeExecutor` | Nothing runs without an independent decision and a consumed single-use grant             |

Decionis credentials belong only in the trusted executor process, never in the agent runtime. The
[package README](./packages/pipeline/README.md) has the complete enforcement example and
[`docs/shadow-mode.md`](./docs/shadow-mode.md) the rollout path.

To run the boundary as its own service, [`packages/agentsafe`](./packages/agentsafe)
(`@decionis/agentsafe`) is the executor as a process, with a seam for your handlers.
[`examples/trusted-executor`](./examples/trusted-executor) is the template to start from, and
[`deploy/`](./deploy) holds its image, Kubernetes manifests and the runbook from shadow to
enforcement.

### Get a signed Decision Dossier

The local path can't prove a decision to anyone else. One variable makes any example ask Decionis
to evaluate the same intent beside the fixture:

```bash
DECIONIS_HOSTED=1 pnpm --filter @decionis/agent-safe-example-basic demo
```

With no key, the run mints a free provisional workspace (50 governed decisions a month, no signup,
email or card) and stores the key in `~/.config/agentsafe/credentials.json` for the next run. It
ends by naming the dossier and the command that verifies it:

```text
dossier: 6b2e5c1e-4b3a-4f0e-9c6d-2a1f7e8d9b0c
verify it yourself, no account needed: pnpm decionis:verify 6b2e5c1e-4b3a-4f0e-9c6d-2a1f7e8d9b0c
```

A provisional key runs in `SHADOW` only: the fixture's verdict still governs, and every dossier it
mints carries a signed `provisional_anonymous` issuer tier. An owned organization's key can run in
`ENFORCEMENT`. Hosted mode fails closed: a timeout, a network error or a malformed response is
recorded as `BLOCK` with no grant, so it is never less restrictive than the fixture alone.

Only the captured intent leaves your process, and credentials are never part of it. Hosted calls
carry a `User-Agent` with the package name and version (and, from the examples, the example name);
it is not decision input. To go back, delete the key. The environment variables are in the
[pipeline README](./packages/pipeline/README.md#one-variable-a-key-issued-in-the-run).

## Evidence

Five records are easy to blur: the captured intent, the verified human approval, the execution
grant, the Decision Dossier and the outcome. Only the grant authorizes anything, and only once. A
dossier identifier is an audit reference, never an execution credential; see
[`docs/decision-dossiers.md`](./docs/decision-dossiers.md).

### What each record establishes

| Record or state                                           | What it establishes                                                                                                                                                                                                                                                                                                                                                                                                                             | What it does not establish                                                                                                                                                                                                                              |
| --------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Captured intent (`IntentCapture`, `intentHash`)           | The exact action, target, and parameters the agent proposed, bound to trusted tenant, actor, and downstream context, hashed and expiring                                                                                                                                                                                                                                                                                                        | That the agent's facts, identities, or amounts are true; that anything may execute                                                                                                                                                                      |
| Verified human approval (Presence `receiptDossierId`)     | A named person approved that exact intent hash under the assurance the receipt records                                                                                                                                                                                                                                                                                                                                                          | Permission to execute: Decionis re-evaluates policy with the receipt, and only that evaluation can issue a grant                                                                                                                                        |
| Execution grant (`authorization` on an `ALLOW`)           | Permission for one attempt at one intent, claimed once through the `AuthorizationVerifier` immediately before the handler runs                                                                                                                                                                                                                                                                                                                  | Anything after expiry, for another intent hash, or on a second presentation; a dossier identifier, an invitation link, or an earlier `ALLOW` is not a substitute                                                                                        |
| Decision Dossier (`decisionId`, `dossierId`)              | The record of why Decionis allowed, escalated, or blocked: policy snapshot, inputs, evidence, and grant metadata                                                                                                                                                                                                                                                                                                                                | An execution credential; proof that the underlying business judgement was right                                                                                                                                                                         |
| Single claim, `COMPLETED`                                 | The grant was consumed once and the trusted handler returned a provider result                                                                                                                                                                                                                                                                                                                                                                  | An exactly-once downstream business effect or independent confirmation of settlement; whether an observation counts as `CONFIRMED` is the authority's judgement, not this package's                                                                     |
| `UNKNOWN_AFTER_DISPATCH`, finalized `INDETERMINATE`       | Dispatch began and completion could not be proved                                                                                                                                                                                                                                                                                                                                                                                               | Permission to repeat the side effect: reconcile through provider idempotency and read-only lookup, never by a second dispatch                                                                                                                           |
| `DEFINITELY_NOT_EXECUTED`, finalized `FAILED`             | Dispatch began, the provider refused it deterministically, and nothing was effected                                                                                                                                                                                                                                                                                                                                                             | Permission to try again: the refusal was about this attempt, and another needs a fresh decision and a fresh grant                                                                                                                                       |
| Gateway read-back (`EFFECT_OBSERVED`, report `effect`)    | For a write whose API profile names its `effect`: what the target's own read stated after the upstream's `2xx`, against what the grant committed to; `CONFIRMED`, or `EFFECT_MISMATCH`, which the authority turns into a breach                                                                                                                                                                                                                 | That the platform's other records, or the business, agree; `CONFIRMED` at the authority needs an observer on its allowlist; any write the profile names no effect for holds only the upstream's acknowledgement (`PENDING`)                             |
| Refusal observation (`REFUSAL_OBSERVATION`)               | The target's version read before the decision and again after the refusal: `UNCHANGED` means no write landed on that one resource in that window, by any route                                                                                                                                                                                                                                                                                  | Anything about another resource, another time, or a route a later write might take; a write the profile names no read for is not observed                                                                                                               |
| Shadow observation (`ShadowPipeline`, `mode: "SHADOW"`)   | What Decionis would have decided about an action that already ran: a verdict and a dossier, no grant                                                                                                                                                                                                                                                                                                                                            | Enforcement, a grant, or a no-write test environment; the production write happened as before                                                                                                                                                           |
| Library boundary (this package)                           | Intent capture, the gate, verification, and claim-before-handler dispatch inside the trusted integration                                                                                                                                                                                                                                                                                                                                        | Host isolation, IAM, network egress, credential storage, or incident response                                                                                                                                                                           |
| Trusted executor (`createTrustedExecutor`)                | What one process verifies about itself and enforces at its own door: the host posture `HostPosture` can observe, caller principals with roles and their own credentials, egress sealed to the origins `EgressPolicy` was configured with, a durable attempt journal reconciled by `StartupReconciler`, the ceilings in `HardLimits`, BEAP-vocabulary effect evidence, `HaltSwitch`, and hash-chained evidence with an offline-verifiable export | Node or kernel isolation, a CNI actually enforcing the NetworkPolicies the kit declares, an HSM or KMS, the authority's policy, or a bank's core correctness                                                                                            |
| Executor evidence bundle (`agent-safe.evidence-bundle/1`) | What one executor process can say about an incident: both hash-chained streams as it still held them, the open attempts, the posture by check, the chain heads, a configuration digest, and every file's own digest                                                                                                                                                                                                                             | Origin, unless a signature over the manifest verifies against a key the reader brought; completeness, since it carries a bounded window and says how many lines it dropped; and it holds no parameter, no provider body, no secret and no digest of one |

### Verify Decision Dossiers

A dossier is checked against published keys, with no Decionis account, so the counterparty, an
auditor or an insurer can confirm a decision without trusting the party that made it.

The [`dossiers/`](./dossiers/) corpus holds synthetic `ALLOW`, `BLOCK` and `ESCALATE` proof
bundles. Its signing key is published on purpose so anyone can regenerate the corpus; it is not a
production credential.

```bash
pnpm exec decionis-verify \
  --file dossiers/vectors/allow.json \
  --jwks dossiers/corpus-jwks.json
```

To verify a live dossier, fetch it through an authorized route and check it against the live JWKS:

```bash
npx -y @decionis/verify@0.8.0 \
  --file /absolute/path/to/live-decision-dossier.json \
  --jwks https://api.decionis.com/v1/.well-known/decision-dossier-jwks.json
```

The intent side of the same check runs offline against the [`conformance/`](./conformance)
vectors:

```bash
agentsafe verify intent conformance/vectors conformance/agent-safe-intent-v1.json
```

[`decionis/php-client`](https://packagist.org/packages/decionis/php-client) (PHP 8.1 or later,
Apache-2.0) reproduces the canonical bytes and hash of every vector; Decionis for Drupal uses it.

## Production invariants

```text
request → normalize intent → enforce-and-bind → ALLOW | BLOCK | ESCALATE

ALLOW    → claim-token → forward the exact authorized action, once → capture effect → finalize-token
           COMMITTED | FAILED | INDETERMINATE
BLOCK    → nothing is forwarded
ESCALATE → nothing is forwarded → Presence, or a managed ceremony Decionis runs → signed approval
           evidence → Decionis reauthorization → a new grant → claim → execute once → finalize
```

1. Agent input contains only the proposed action, target, and parameters. Tenant, actor, downstream target, and credentials come from trusted runtime configuration.
2. The exact canonical intent is hashed and expires quickly.
3. Decionis independently decides. Network errors, malformed responses, missing grants, or binding mismatches fail closed.
4. Presence proves a human approved that exact intent; Presence never directly authorizes execution. Decionis verifies the receipt and re-evaluates policy.
5. The grant is bound to the intent, decision, audience, and expiry and is claimed atomically before the handler runs; the attempt outcome is finalized with the authority afterwards as evidence, never as authority.
6. Downstream credentials exist only behind the trusted executor.
7. Every decision is evidence-bearing. An ALLOW whose response lacks a dossier identifier or grant is refused as non-executable, and an executed result retains its consumed `{decisionId, dossierId, grantId}` binding. A dossier identifier is never an execution credential.

An `ESCALATE` is never turned into an `ALLOW` locally. The protocol pages under
[`docs/authority`](./docs/authority/execution-binding.md) cover
[ExecutionBinding](./docs/authority/execution-binding.md),
[claim and finalize](./docs/authority/claim-finalize.md), [Presence](./docs/authority/presence.md),
[evidence](./docs/authority/evidence.md) and [SCITT statement profiles](./docs/authority/scitt.md).
The [Verifying Provider Profile](./docs/authority/verifying-provider.md) lets a system of record
refuse what the authority never claimed, with [vectors](./conformance/provider/README.md) and
verifiers for [Envoy `ext_authz`](./verifiers/envoy/README.md), [Kong](./verifiers/kong/README.md),
[Spring and Apigee](./verifiers/spring/README.md), [Rust tower](./verifiers/rust/README.md) and
[ASP.NET Core](./verifiers/dotnet/README.md). Read [`docs/trust-boundary.md`](./docs/trust-boundary.md)
before integrating a real downstream API.

## Examples

- [`examples/basic-agent`](./examples/basic-agent): the smallest `BLOCK` flow.
- [`examples/shopify-refund-agent`](./examples/shopify-refund-agent): amount-based `ALLOW`, `ESCALATE` and `BLOCK`.
- [`examples/github-deploy-agent`](./examples/github-deploy-agent): environment and force-push controls.
- [`examples/procurement-agent`](./examples/procurement-agent): an in-budget software request held while existing tools still have capacity.
- [`examples/mcp-tool-gate`](./examples/mcp-tool-gate): a real stdio MCP server with a governed tool.
- [`examples/govern-tool-demo`](./examples/govern-tool-demo): one refund tool wrapped with `governTool()` in the Vercel AI SDK, OpenAI Agents SDK and LangChain shapes; `ALLOW` once, `ESCALATE` held, `BLOCK` refused and a changed argument refused, with no framework package.
- [`examples/python`](./examples/python): a Python agent's tools, standard library only, sending their writes through `agentsafe proxy` and reading `ALLOW`, `ESCALATE`, `BLOCK` and an unreachable authority as tool results ([Python agents](./docs/frameworks/python.md)).
- [`examples/golden-adversarial-demo`](./examples/golden-adversarial-demo): one golden path, eight attacks, zero unauthorized executions.
- [`examples/whisper-boundary-demo`](./examples/whisper-boundary-demo): a shopping agent steered by merchant text, a cart changed after signing, a lost delegation principal; six attacks, zero unauthorized effects.
- [`examples/crm-outreach-demo`](./examples/crm-outreach-demo): a sales-development agent's CRM updates and outbound messages; six attacks, zero unauthorized effects.
- [`examples/infra-scale-demo`](./examples/infra-scale-demo): the Compromised Principal Test; seven attacks with a valid identity and credential, zero unauthorized effects.
- [`examples/changed-conditions-demo`](./examples/changed-conditions-demo): the Changed Conditions Test; twenty-four attempts refused, sixteen legitimate counterparts completed exactly once.
- [`examples/staged-change-demo`](./examples/staged-change-demo): one production change as a governed plan of drain, deploy and re-enable, each step granted on its own.
- [`examples/acceptance-demo`](./examples/acceptance-demo): `agentsafe accept` and `verify acceptance` against a gateway on loopback ([accept a deployment](./docs/deployment/acceptance.md)).
- [`examples/local-escalation`](./examples/local-escalation): both Presence modes against loopback doubles, no credentials.
- [`examples/presence-live-approval`](./examples/presence-live-approval): a Presence-bound enforcement with a real FIDO2 ceremony; needs real credentials.
- [`examples/presence-managed-approval`](./examples/presence-managed-approval): Decionis-managed Presence with no Presence credential in the executor.
- [`examples/trusted-executor`](./examples/trusted-executor): `@decionis/agentsafe` over real HTTP, and the template an adopter starts from.

## Specifications and research

- [Agent-Safe Intent v1](./spec/intent/v1/README.md) (`agent-safe.intent/1`): the binding, its canonical form and hash, a generated JSON Schema, and [framework coverage](./spec/intent/v1/frameworks.md) for OpenAI, the Vercel AI SDK and LangChain.
- [The Compromised Principal Test v1](./spec/compromised-principal/v1/README.md) (`compromised-principal-test/1`): a valid principal with a valid credential to a permitted API proposes what nobody authorized; eight cases any boundary can run, read at the target, and what a result must state. Vendor-neutral; AgentSafe is one implementation that passes it.
- [Decision Dossier v1](./spec/dossier/v1): the signed dossier format, written so anyone can build their own checker, with vectors in [`conformance/dossier/`](./conformance/dossier/).
- [Banking Execution Authority Profile (BEAP)](https://banking.decionis.com) v1.0, mirrored under [`profiles/beap`](./profiles/beap/v1.0). It names `@decionis/agentsafe` as the reference Trusted Executor; [docs/beap-conformance.md](./docs/beap-conformance.md) lists the executor-side subset implemented here. The authority-side half (policy, grants, dossiers) is not in this repository.
- Jejelowo, Festus. "The Execution Verifiability Gap: Why Model Governance Cannot Authorize Consequential Actions." Decionis Research, version 1.0, 21 August 2026. [Article](https://decionis.com/research/execution-verifiability-gap) · [PDF](https://decionis.com/research/execution-verifiability-gap-v1.0.pdf).

Agent-Safe Intent, the Compromised Principal Test and BEAP are published by Decionis, not
standards approved by any body.

## Repository map

- [`packages/pipeline`](./packages/pipeline): the library, `@decionis/agent-safe-pipeline`.
- [`packages/agentsafe`](./packages/agentsafe): the runtime, `@decionis/agentsafe`, with `agentsafe proxy` (the gateway) and `agentsafe serve` (the trusted executor).
- [`packages/mcp`](./packages/mcp) and [`packages/mcp/extension/claude`](./packages/mcp/extension/claude): released-source indexes for the Commerce Gate MCP client and its Claude Desktop wrapper.
- [`govern/`](./govern): Govern, the workflow gate for GitHub Actions, GitLab CI, Jenkins and other runners ([docs/govern.md](./docs/govern.md)).
- [`deploy/`](./deploy): the executor image, Kubernetes manifests and runbook.
- [`spec/`](./spec), [`conformance/`](./conformance), [`dossiers/`](./dossiers/), [`verifiers/`](./verifiers): specifications, vectors, the dossier corpus and provider-side verifiers.
- [`docs/`](./docs): concepts, protocol pages, [incident response](./docs/incident-response.md) and [bypass resistance](./docs/bypass-resistance.md).
- [`ARCHITECTURE.md`](./ARCHITECTURE.md), [`THREAT-MODEL.md`](./THREAT-MODEL.md), [`SECURITY-EVIDENCE.md`](./SECURITY-EVIDENCE.md): trust boundary, abuse analysis and the control-to-evidence map with published gaps.
- [`FIXTURE-PROVENANCE.md`](./FIXTURE-PROVENANCE.md), [`DEPENDENCY-LICENSES.md`](./DEPENDENCY-LICENSES.md), [`PUBLICATION-SIGNOFFS.md`](./PUBLICATION-SIGNOFFS.md): fixtures, licenses and the human decisions automation cannot make.

New here? [ONBOARDING.md](./ONBOARDING.md) walks the adopter's path for six families (AI agent,
commerce, banking, proof of human, autonomous workflows, infrastructure), and the
[glossary](./docs/glossary.md) explains each term in a sentence or two and links the page that
defines it. Reviewing? [EVALUATION-PATH.md](./EVALUATION-PATH.md) says what to run in what order
and what each piece of evidence establishes.

## The Decionis CLI

This repository is also the public distribution home of the `decionis` command-line tool. The CLI
is not part of this repository's Apache-2.0 source; `Formula/` and `apps/` hold metadata only.

- **npm**: `npm install -g decionis`
- **Homebrew**: `brew tap decionis/agent-safe https://github.com/decionis/agent-safe-pipeline`, then `brew install decionis`
- **Decionis app install**: `app install decionis` reads [`apps/decionis.json`](./apps/decionis.json)
- **Windows**: download `decionis-windows-x64-<version>.zip` from a [release](https://github.com/decionis/agent-safe-pipeline/releases) and add `decionis\bin` to `PATH` until the `Decionis.CLI` WinGet manifest is accepted

## Status

Published as [`@decionis/agent-safe-pipeline`](https://www.npmjs.com/package/@decionis/agent-safe-pipeline):
`npm install @decionis/agent-safe-pipeline`, or `@next` for prereleases. Archived releases are
citable under Zenodo concept DOI [`10.5281/zenodo.22312955`](https://doi.org/10.5281/zenodo.22312955);
see the [release-metadata contract](./docs/zenodo-release-metadata.md).

## Development

```bash
pnpm install --frozen-lockfile
pnpm verify
```

`pnpm verify` runs formatting, Markdown lint, fixture conventions, licensing, audits, performance
tests, types, tests and coverage (90% lines, functions and statements; 85% branches).
`pnpm mutation` checks that trust-boundary tests kill deliberate mutations, and `pnpm fuzz` runs
property tests on canonical intent handling.

- Test escalations locally with `LocalPresence` and `LocalAuthority` from
  `@decionis/agent-safe-pipeline/testing` ([docs/local-testing.md](./docs/local-testing.md)).
- Fixtures use synthetic identities and loopback or reserved domains only, and every
  fixture-bearing file needs an entry in [`fixtures/manifest.json`](./fixtures/manifest.json) in the
  same change. Build loopback URLs from `const LOOPBACK_ORIGIN = "http://127.0.0.1"` plus the port,
  not a template literal. [`FIXTURE-PROVENANCE.md`](./FIXTURE-PROVENANCE.md) has the rules.

## Public-repository policy

This is the public, canonical reference implementation at
<https://github.com/decionis/agent-safe-pipeline>. Do not mirror it: mirrors drift from the
contract and lag security fixes. Verify any copy against the [signed release tags](./docs/release-tag-signing.md).
Architecture, package source, synthetic policies and runnable examples belong here; production
policy bundles, customer data, credentials, internal infrastructure and private incident material
do not. Decionis and Presence evolve their server internals independently behind versioned
contracts.

## Contributing, support and license

[`CONTRIBUTING.md`](./CONTRIBUTING.md) is how a change lands: `pnpm verify` before a pull request,
the coding, security and discovery rules, and signed-off commits. Questions and bug reports go to
[GitHub issues](https://github.com/decionis/agent-safe-pipeline/issues). Report suspected
vulnerabilities through [GitHub's private advisory form](https://github.com/decionis/agent-safe-pipeline/security/advisories/new),
not a public issue. [docs/reference/telemetry.md](./docs/reference/telemetry.md) says exactly what
the runtime records and what it never sends.

The AgentSafe workspace is Apache-2.0 licensed. Historical Commerce Gate releases keep the licenses
linked from their [runtime](./packages/mcp/README.md) and [wrapper](./packages/mcp/extension/claude/README.md)
indexes. See [`LICENSE`](./LICENSE), [`OPEN-CORE.md`](./OPEN-CORE.md), [`TRADEMARKS.md`](./TRADEMARKS.md)
and [`SECURITY.md`](./SECURITY.md).
