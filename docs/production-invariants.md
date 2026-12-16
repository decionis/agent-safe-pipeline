# Production invariants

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
[`docs/authority`](./authority/execution-binding.md) cover
[ExecutionBinding](./authority/execution-binding.md),
[claim and finalize](./authority/claim-finalize.md), [Presence](./authority/presence.md),
[evidence](./authority/evidence.md) and [SCITT statement profiles](./authority/scitt.md).
The [Verifying Provider Profile](./authority/verifying-provider.md) lets a system of record
refuse what the authority never claimed, with [vectors](../conformance/provider/README.md) and
verifiers for [Envoy `ext_authz`](../verifiers/envoy/README.md), [Kong](../verifiers/kong/README.md),
[Spring and Apigee](../verifiers/spring/README.md), [Rust tower](../verifiers/rust/README.md) and
[ASP.NET Core](../verifiers/dotnet/README.md). Read [`docs/trust-boundary.md`](./trust-boundary.md)
before integrating a real downstream API.
