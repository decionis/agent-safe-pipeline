# Open-core boundary

This document states, in one place, what is open source in this repository, what Decionis operates
as a service, where the seam between them is, and what the project commits to about that seam. It
exists so that an engineer, a contributor, or a diligence reviewer does not have to infer the
business model from the code.

## The short version

- **Open (Apache-2.0, with one scoped MIT wrapper):** the Execution Authority architecture, the portable
  `agent-safe.intent/1` binding, the trusted execution boundary, the client adapters, the audit
  contract, shadow mode, the conformance vectors, and the runnable examples.
- **Operated (Decionis, not in this repository):** Decionis Control (the Control
  module of Decionis), the policy control plane that evaluates
  intents, issues and atomically consumes execution grants, signs and retains Decision Dossiers,
  and verifies human approval through Presence.
- **The engine, Apache-2.0 and installed with the runtime:** `@decionis/policy-kernel`, the
  WebAssembly build of the Decionis policy core, the engine the hosted service decides with. It is
  a dependency of `@decionis/agentsafe`, so the npm package and the image carry it, and it decides
  in your process on a signed policy bundle. It is published compiled, with its Node loader; the
  engine's Rust source is in the Decionis repository, which is not public. This repository ships
  its open host, as it ships `DecionisGate` as an open client of the hosted service.
- **Licensed separately (Decionis, not in this repository):** the older edge evaluator module
  (the deprecated `agentsafe` engine), placed by hand under the edge licence.
- **The seam:** two TypeScript interfaces, five versioned HTTP operations, and the edge module's
  versioned ABI. Anyone can implement the interfaces. The library does not check a plan, key, or
  entitlement.

## Free and with Decionis, by feature

The line follows who needs the feature, not how often it runs. Free in this repository is what one
team needs to put its agents' writes under a policy and keep the evidence. Decionis is what an
organisation needs to govern many agents and the people who approve them: policy written and
reviewed in one place, verified approvers, identity, and evidence an auditor collects. Nothing here
counts actions or checks a plan.

| Capability          | Free, in this repository                                                                                                                                                                                                                                                                                 | Decionis, on every plan (Free included)                                                                                    | Decionis, on paid plans                                                                       |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| Decide              | The policy kernel decides `ALLOW` and `BLOCK` in your process on a signed bundle ([edge evaluator](./docs/edge-evaluator.md)); your own policy, written and signed with `agentsafe policy init` and `policy sign` ([your own policy](./docs/quickstart/localpolicy.md)); shadow mode; the demo authority | The hosted decision service, enforcing; PolicyWriter turns a rule in plain English into policy; kill switches              | Approval routing and maker-checker on a policy change                                         |
| Approve             | Under your own policy an `ESCALATE` is held; under a Decionis bundle it goes to Decionis. In development, `LocalPresence` tests the flow                                                                                                                                                                 | Passkey approvals through Presence; approvals in Slack, Microsoft Teams (beta) and Webex; nobody approves their own change | Approval routing                                                                              |
| Record and verify   | The chained evidence record where the action runs, the attempt journal, the [incident evidence bundle](./docs/incident-response.md), the offline verifiers and the conformance vectors                                                                                                                   | Signed Decision Dossiers and Verify; Shadow Mode exposure reports; searchable console history                              | Compliance evidence packs; telemetry export to your SIEM; the decision log in your own bucket |
| Identity and access | The handler holds the provider credential and the agent never does ([trust boundary](./docs/trust-boundary.md)); `AgentSafe-Gateway-Token` shows your API a request came through the gateway                                                                                                             | Workspace members; auditor seats, free and unlimited                                                                       | Single sign-on (OIDC and SAML); custom roles; more members                                    |
| Deploy              | npm, a single executable, Homebrew, Linux packages, the container image and the Helm chart ([install](./README.md#install)); you run it                                                                                                                                                                  | Decionis runs the decision service                                                                                         | Managed tenants; dedicated or private infrastructure; the hosted gateway, by invitation       |

Which paid plan carries which feature, and what each costs, is on
[decionis.com/pricing](https://decionis.com/pricing); this repository names no price.

## What is Apache-2.0 here

| Component                                                                 | Where                                                                        | Why it is open                                                                                                             |
| ------------------------------------------------------------------------- | ---------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `IntentCapture`, `CanonicalIntentHasher`, `agent-safe.intent/1`           | `packages/pipeline/src/intent`                                               | The intent contract must be independently implementable or the hash binding proves nothing                                 |
| `SafeExecutor`, `ActionRegistry`, `AuthorizationVerifier`, `ReplayStore`  | `packages/pipeline/src/execution`                                            | The execution boundary runs inside the customer's trust domain and must be inspectable                                     |
| `DecionisGate`, `DecionisGrantVerifier`                                   | `packages/pipeline/src/decision`, `execution`                                | Client adapters for the published Decionis contract; they hold no policy logic                                             |
| `EdgeDecisionAuthority`, `LocalAuthorizationVerifier`                     | `packages/pipeline/src/decision/edge`, `execution`                           | The open host of the policy kernel and of the licensed edge module; it holds no policy logic                               |
| `PresenceApprovalCoordinator`                                             | `packages/pipeline/src/approval`                                             | The evidence-not-authority rule for human approval is part of the architecture, not the product                            |
| `AuditRecorder`, `AuditPolicyRevisionVerifier`, `agent-safe.audit/1`      | `packages/pipeline/src/audit`                                                | Customers own their evidence stream; the redaction and immutability rules are public                                       |
| `ShadowPipeline`                                                          | `packages/pipeline/src/shadow`                                               | The adoption path has to be trustworthy before enforcement is; see [shadow mode](./docs/shadow-mode.md)                    |
| Trusted executor process (`@decionis/agentsafe`), its proof, and the kit  | `packages/agentsafe`, `examples/trusted-executor`, `deploy/`                 | The boundary has to be deployable inside the customer's trust domain with its handler seam, image and manifest inspectable |
| The adapter contract and the banking family                               | `packages/agentsafe/src/adapters`                                            | How a domain reaches a provider, and how an effect is compared with what was authorised, has to be inspectable per family  |
| The attempt journal and startup reconciliation                            | `packages/agentsafe/src/journal`                                             | Whether a lost outcome can be recovered is a property of the customer's own process, not of a service                      |
| Incident tooling: the evidence bundle, its verifier, the playbooks        | `packages/agentsafe/src/incident`, `src/verify`, `docs/incident-response.md` | Evidence that needs the producer's cooperation to read is not evidence; the bundle verifies offline with no key at all     |
| `FixtureDecisionAuthority` and fixture verifier                           | `packages/pipeline/src/decision`                                             | Development test doubles; refuse to construct under `NODE_ENV=production`                                                  |
| `LocalPresence`, `LocalAuthority` (`./testing` entry)                     | `packages/pipeline/src/testing`                                              | Loopback doubles so anyone can test escalations locally; refuse to construct under `NODE_ENV=production`                   |
| Conformance vectors and synthetic Decision Dossier corpus                 | `conformance/`, `dossiers/`                                                  | Cross-implementation proof that canonicalization and offline verification are stable                                       |
| Examples, synthetic policies, threat model, architecture, release tooling | `examples/`, `policies/`, root docs                                          | Reference material and reproducible supply-chain evidence                                                                  |

The three runtime dependencies published by Decionis, `@decionis/policy-kernel`,
`@decionis/presence-node` and `@decionis/verify`, are also Apache-2.0.

## Released Commerce Gate source

Commerce owns ongoing development of the Commerce Gate MCP and Claude Desktop wrapper. The
public indexes at [`packages/mcp`](./packages/mcp/README.md) and
[`packages/mcp/extension/claude`](./packages/mcp/extension/claude/README.md)
pin their published `v0.1.6` source. The released runtime remains Apache-2.0 and the released
wrapper remains MIT, including its separate runtime license and notice. Their source history,
published tags, packages, and release artifacts are preserved. These directories contain no
active workspace implementation; the moved unpublished candidate is distinct from that release.

## What Decionis operates

The **policy control plane** is the hosted authority behind `DecionisGate`. It owns:

- policy authoring, revisions, and evaluation of the exact canonical intent in `SHADOW` or
  `ENFORCEMENT` mode;
- issuance of short-lived Ed25519 execution grants for an enforceable `ALLOW`, and the atomic
  single-use consume endpoint that `DecionisGrantVerifier` calls;
- Decision Dossier creation, signing, JWKS publication, retention, and the decision chain that
  links evaluation, approval, and execution evidence;
- Presence, the human-verification service, and the receipt verification that turns an approval
  into evidence for re-evaluation;
- tenant identity, server-side API credentials, and hosted shadow reporting.

The **policy kernel** decides at the edge: the policy core compiled to WebAssembly, published
under Apache-2.0 as `@decionis/policy-kernel` and installed with `@decionis/agentsafe`. It
evaluates a signed policy bundle inside the deployment and gives the verdict the hosted service
would give ([the edge evaluator](./docs/edge-evaluator.md)). The hosted service decides with the
same core: the two are builds of one Rust crate, held to one conformance corpus. By default the
kernel trusts only the bundle keys Decionis pins; an operator may trust its own keys instead
([the kernel's trust model](./docs/gateway/edge-authority.md#the-kernels-trust-model)). Governed
policy and commerce-preflight requests are decided only by the hosted service, and an `ESCALATE`
is resolved through it ([limits](./docs/edge-evaluator.md#limits)). Decionis licenses separately
the older edge module, the deprecated `agentsafe` engine. What stays Decionis's is the engine's
Rust source, policy authoring and review, the bundles it signs and their pinned keys; the host that
loads the kernel, keeps a bundle current, records each local decision and sends escalations to the
hosted service is here.

None of the hosted service's code is in this repository, and this repository does not proxy it. Production policy
bundles, customer data, and credentials are explicitly excluded by the
[public-repository policy](./CONTRIBUTING.md#public-repository-policy).

## The seam

**Code interfaces** (all exported from the package root):

```ts
interface DecisionAuthority {
  readonly evaluationMode?: "ENFORCEMENT" | "SHADOW";
  evaluate(intent: CapturedIntent, evidence?: DecisionEvidence): Promise<DecisionGate>;
}

interface AuthorizationVerifier {
  verifyAndConsume(
    captured: CapturedIntent,
    decision: DecisionGate,
  ): Promise<VerifiedAuthorization | null>;
  finalize?(input: AuthorizationFinalizationInput): Promise<"RECORDED" | "PENDING">;
}
```

`SafeExecutor` depends only on these interfaces plus `ReplayStore` and `AuditSink`. It contains no
Decionis-specific code path. A third-party or self-built authority that returns a bound
`DecisionGate` and consumes its own grants atomically is a first-class citizen of the executor.

**Module ABI** (edge evaluator, ABIs 3 to 12): `load_bundle`, `decide`, `unload_bundle` over JSON
in linear memory, documented with the module. Later ABIs only add operators, bundle formats and
exports the host does not call. `EdgeModule` refuses an ABI outside `EDGE_MODULE_ABI`.

**Wire operations** (schemas in the Decionis OpenAPI specification):

| Operation                                                                             | Used by                  | Purpose                                                                 |
| ------------------------------------------------------------------------------------- | ------------------------ | ----------------------------------------------------------------------- |
| `POST /v1/authority/enforce-and-bind`                                                 | `DecionisGate`           | Evaluate the exact binding; grant only for an enforceable `ALLOW`       |
| `POST /v1/execution/claim-token`                                                      | `DecionisGrantVerifier`  | Revalidate and atomically claim the single-use grant before dispatch    |
| `POST /v1/execution/finalize-token`                                                   | `DecionisGrantVerifier`  | Record the commit outcome so execution evidence joins the dossier chain |
| `POST /v1/execution/verify-token`                                                     | diagnostics only         | Verify a grant binding without consuming it                             |
| `GET /v1/edge/policy-bundles/current`                                                 | `UrlBundleSource`        | Fetch the organisation's signed policy bundle for the edge evaluator    |
| `GET /v1/edge/entitlement`                                                            | `UrlEntitlementSource`   | Read the organisation's signed entitlement, to warn and never to gate   |
| `POST /v1/edge/usage-reports`                                                         | `UrlUsageDelivery`       | Deliver an installation's signed monthly edge usage report              |
| `GET /v1/commerce/exposure`                                                           | `DecionisExposureLedger` | Read the cumulative limits in the organisation's active policy          |
| `POST /v1/commerce/exposure/{key}/reservations` (and `/{id}/settle`, `/{id}/release`) | `DecionisExposureLedger` | Reserve a payment before it is sent; settle or release it after         |
| Policy bundle JWKS                                                                    | `UrlEntitlementSource`   | Verify the entitlement's signature                                      |
| Decision Dossier JWKS                                                                 | `@decionis/verify`       | Verify production dossier signatures offline                            |

## Questions a reviewer will ask

**Can I run this without Decionis?** You can run the architecture, the tests, every example, and
shadow comparisons in development with the fixture authority. The fixture authority refuses to
construct under `NODE_ENV=production` by design: it is a test double, not a crippled community
edition. For production, the policy kernel (`@decionis/policy-kernel`, Apache-2.0, installed
with the runtime) decides `ALLOW` and `BLOCK` in your process on a signed policy bundle, with
single-use grants held locally. Bundles come from Decionis, or you write and sign your own with
`agentsafe policy init` and `agentsafe policy sign` and run with no Decionis account
([your own policy](./docs/quickstart/localpolicy.md)). Under a Decionis bundle an `ESCALATE` goes
to the hosted service, which resolves it through a person; under your own it is held. Otherwise a production deployment uses the Decionis
service, or your own implementation of the interfaces above.

**Is the library feature-gated?** No. Nothing in the pipeline package checks a license key, plan,
seat count, or entitlement, and there are no hidden network calls. The edge host loads the policy
kernel, or a licensed module when the deployment names one, and checks only that it speaks an ABI
from 3 to 12. In edge mode the executor
(`@decionis/agentsafe`) reads the organisation's signed entitlement and reports its edge usage
monthly, both documented operations above; a licence condition is a warning (a security event and
a metric) and never stops, delays or changes a decision. Every export is fully functional
against any conforming authority, and the packed tarball is tested from a clean consumer directory
with no registry access.

**Will the boundary move?** The project commits to the following, and changes to any of them go
through the [governance process](./.github/GOVERNANCE.md) as trust-boundary changes with project-lead
approval in a public pull request:

1. The pipeline and Commerce Gate runtime packages stay Apache-2.0. The dedicated Claude Desktop wrapper stays MIT, and its bundle preserves the runtime's Apache license and notice. There is no source-available or delayed-open license in the plan.
2. The `agent-safe.intent/1` binding, its conformance vectors, and the audit event contract stay
   public and versioned.
3. The Decionis wire contract used by the adapters stays published as OpenAPI.
4. `SafeExecutor` never gains a Decionis-only code path or a capability that only the hosted
   authority can unlock.
5. Contributions are accepted under the [Developer Certificate of Origin](https://developercertificate.org/),
   not a contributor license agreement. Decionis does not collect copyright assignments or
   relicensing rights from contributors.

**What does Decionis sell?** Operating the authority: the policy control plane, grant issuance and
consumption, Decision Dossier retention and verification, Presence, and reporting. Commercial terms
are not part of this repository.

**Can I fork it?** Yes, under each package's applicable license: Apache-2.0 for the repository and
runtime packages, and MIT for the dedicated Claude Desktop wrapper. The
[trademark policy](./TRADEMARKS.md) asks that a modified distribution not present itself as the
official project or imply Decionis endorsement. The [request not to mirror](./CONTRIBUTING.md#public-repository-policy) the canonical
repository is about avoiding security-fix drift, not about restricting forks.

## What the executor package commits to

Five commitments hold across every phase of this boundary's development, and they are checkable
rather than promised:

1. **`SafeExecutor` is untouched.** The executor package composes over it and never edits it. Its
   own mutation gate is at 100%, so a change would have to survive that.
2. **The seam does not move.** Everything the executor adds enters through public interfaces:
   `DecisionAuthority`, `AuthorizationVerifier`, `ActionHandler`, `AuditSink`, the gate's and the
   verifier's `fetch`, and the intent's trusted `context`.
3. **`agent-safe.audit/1` is unchanged.** The executor's own streams are separate envelopes
   (`agent-safe.executor-evidence/1`, `agent-safe.security/1`, `agent-safe.evidence-bundle/1`), so
   an adopter reading the audit contract sees the same fields they always did.
4. **No invented wire field.** Where the authority's contract does not expose something, the
   executor says it is not exposed rather than adding a field of its own. `docs/beap-conformance.md`
   lists two such cases by name.
5. **No Decionis-only path.** An adopter who implements the two interfaces gets every executor
   feature: the posture checks, the principals, the journal, the halt, the adapters and the
   evidence bundle all work against any conforming authority.

## Why this shape

Position on the execution path creates control; the evidence record creates accountability that
compounds. The part that must be inspectable and independently implementable, the execution
boundary and the intent contract, is open. The part that must be operated with continuity,
retention, and independent identity, the authority and its evidence store, is a service. The
repository's contribution is that execution cannot bypass the authority; the authority's
contribution is that its decisions are worth trusting. Keeping those two contributions in separate
trust domains is the architecture, not only the business model.
