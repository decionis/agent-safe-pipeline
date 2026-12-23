# Execution outcomes and reconciliation

Grant consumption and provider execution are separate boundaries. A single-use grant is consumed
before a handler runs, but a provider may accept a side effect and lose the response. Treating that
case as an ordinary failure invites a duplicate retry.

Every governed execution runs through one runner, `GovernedExecutionRunner`, whatever executor
performs the write ([Native Executor v1](../spec/executors/native/v1/README.md)). `SafeExecutor` is
its registry-shaped face and keeps its signatures. Every run ends in one of six outcomes:

| Outcome                   | Meaning                                                                          | May the caller retry the side effect? |
| ------------------------- | -------------------------------------------------------------------------------- | ------------------------------------- |
| `BLOCKED`                 | No valid execution authority reached the handler                                 | Obtain or correct authority first     |
| `HELD`                    | Admitted; the grant waits, unclaimed, for the native boundary to present it      | No; the boundary presents the permit  |
| `FAILED_BEFORE_DISPATCH`  | A grant was consumed, but the trusted provider-dispatch boundary was not crossed | Only with a fresh decision and grant  |
| `COMPLETED`               | The trusted handler returned a provider result                                   | No; return or persist that result     |
| `DEFINITELY_NOT_EXECUTED` | Dispatch began and the provider refused it; nothing was effected                 | Only with a fresh decision and grant  |
| `UNKNOWN_AFTER_DISPATCH`  | Dispatch began, but completion could not be proved                               | No; reconcile first                   |

`executed` is `true` only for `COMPLETED`, `null` for `UNKNOWN_AFTER_DISPATCH`, and `false`
otherwise, so an unknown outcome cannot be mistaken for a definite failure, and a definite failure
cannot be mistaken for an unknown one.

## Held executions and permits

`HELD` is the permit style's first outcome: the platform performs the write (a Business Central
posting, a card issuer's authorization) at a moment this process does not choose. The runner admits
the decision exactly as a run would, holds the grant without consuming it, and returns the permit
the boundary presents: `{permitId, intentHash, expiresAt}`, never the token. Presentation claims the
grant once (`present`, or `SafeExecutor.claimHeld`); a second presentation, or one after the grant
expired, is `BLOCKED`. The boundary's receipt settles it (`settle`, or `SafeExecutor.settleHeld`)
into `COMPLETED`, `DEFINITELY_NOT_EXECUTED` or `UNKNOWN_AFTER_DISPATCH`, once: a second receipt is
refused with `RECEIPT_DUPLICATE`, and a receipt for a permit nobody presented with
`PERMIT_NOT_PRESENTED`. An unclaimed hold expires with its grant and effects nothing.

## Admission

Before anything is consumed the runner requires an authoritative `ALLOW` (or Commerce's `PROCEED`)
that did not fail closed, a dossier (`DOSSIER_MISSING` otherwise), the decided intent, a grant, the
boundary and workload that captured the intent, an executor whose description of the action is the
decided intent, and, when a connection scope is given, a capability that is connected,
scope-granted and enabled (`CAPABILITY_UNAVAILABLE`, with the missing piece as `code`). With a
journal, a key already claimed is refused as `IDEMPOTENCY_KEY_DISPATCHED`, and the claim is written
durably before dispatch; a journal that cannot take it fails the attempt before dispatch
(`JOURNAL_UNAVAILABLE`).

When the authority cannot be reached the decision fails closed and the run is `BLOCKED` under every
posture. `STRICT` reports the action not forwarded; `BOUNDED_CONTINUITY` and `CUSTOM` add an
`unavailable` block saying what the surface may do (`FORWARDED_UNGOVERNED`, `HELD`), which the
evidence line reports as a coverage gap. The runner itself never writes without a grant.

## Telling a refusal from an unknown

A handler reports a definitive refusal by throwing `ProviderRefusal` from inside `dispatch.run`.
Without it a handler has two ways to report a refusal and neither is true: returning normally says
the side effect happened, and throwing anything else says the outcome is unknown, which invites a
reconciliation of something that never needed one.

Only the provider's own deterministic refusal belongs in it — a 4xx with a body naming the rule
that refused. A timeout, a 5xx, a dropped connection, or an answer that cannot be read is not a
refusal, and throwing `ProviderRefusal` for one of those would turn "nobody knows" into
"definitely not", which is the one direction this boundary must never move in.

Thrown before the dispatch it is a handler failure like any other, because nothing was sent for
anyone to refuse.

Every HTTP write runs through one executor, `HttpForwardExecutor`, the HTTP family of
[`agent-safe.executors.native/1`](../spec/executors/native/v1/README.md). The reference
`forward_request` handler and the gateway's exact forward are both built on it, and its `observe`
reads HTTP statuses this way (`httpOutcomeOf`):

- a 2xx completes and is finalized `COMMITTED`;
- a 4xx is the provider's refusal (`UPSTREAM_STATUS_<n>`) and is finalized `FAILED`;
- a 408, a 5xx or any other status is an unknown outcome and is finalized `INDETERMINATE`, because
  a timeout, or an error after the provider applied the effect, proves nothing either way.

The gateway relays a 3xx to its caller, so for the gateway a 3xx commits; `forward_request` expects
a final answer, so a redirect is unknown. A provider's receipt rides on the attempt whichever way it
ended. The family's staging (the payload check, the gateway's last check, the credential) runs after
the claim and before the dispatch, so a failure there is a failure before dispatch that keeps its
code.

The families on the contract, and the two proposed next (AWS and commerce platforms), are in
[adapter families](authority/adapter-families.md).

## A refusal before dispatch

Any error a handler throws before `dispatch.run` is a failure before dispatch: the grant was spent
and nothing was sent. When the handler knows why, it throws `PreDispatchRefusal` with a code, and
the code survives:

```ts
if (heldDigest !== boundDigest) throw new PreDispatchRefusal("PAYLOAD_BINDING_MISMATCH");
```

The result keeps `reason: "HANDLER_FAILED_BEFORE_DISPATCH"` as the category and adds
`code: "PAYLOAD_BINDING_MISMATCH"`. The audit record carries both. The gateway, the trusted
executor and the MCP guard answer with the code as well as the category. The gateway refuses with
`PAYLOAD_BINDING_MISMATCH` when the held request no longer matches the bound digest, and the MCP
guard refuses with `MCP_ARGUMENTS_MISMATCH` when the arguments drifted after authorization.

A code must be upper snake case. Anything else becomes `HANDLER_FAILED_BEFORE_DISPATCH`, so a
handler cannot write free text into the audit trail. Thrown inside `dispatch.run`, a
`PreDispatchRefusal` means what any other error there means: the request left, and the outcome is
unknown.

## Finalization

Every outcome that consumed a grant also reports `finalization`. After the attempt, the runner
asks the verifier to record the commit outcome with the authority: `COMMITTED` for `COMPLETED`,
`FAILED` for `FAILED_BEFORE_DISPATCH` and for `DEFINITELY_NOT_EXECUTED`, and `INDETERMINATE` for
`UNKNOWN_AFTER_DISPATCH`.
`DecionisGrantVerifier` claims the grant through `POST /v1/authority/grants/{grantId}/claims` and
records the attempt through `POST /v1/authority/grants/{grantId}/receipts`, so commit evidence joins
the Decision Dossier chain. `grantId` is the grant's `jti`, read from the execution token; a token
that names none falls back to the deprecated `/v1/execution/claim-token` and
`/v1/execution/finalize-token`, which the authority keeps as aliases on the same handlers.

| `finalization` | Meaning                                                                                                                                   |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `RECORDED`     | The authority accepted the commit evidence                                                                                                |
| `PENDING`      | Delivery failed or was rejected; the authority's claim-lease recovery owns the evidence                                                   |
| `UNSUPPORTED`  | The verifier has no finalization contract at all; the development fixture does have one and records each outcome in an inspectable ledger |

Finalization is evidence, never authority. It runs after the dispatch boundary, never retries a side
effect, never throws, and never changes `outcome` or `executed`. The terminal audit event carries
`COMMIT_FINALIZATION_<status>` in its reason codes.

### The claim lease

A claim response may name `claim_lease_expires_at`: the moment the authority stops accepting a
commit for that claim. `DecionisGrantVerifier` reports it as `leaseExpiresAt` on the
`VerifiedAuthorization`, and it is the window a side effect actually has to finish inside. It is
shorter than the grant's own expiry, and it is the one that matters more: a commit the authority
will no longer record leaves an outcome nobody can reconcile from the record, however successful
the dispatch was.

The verifier reports the lease and does not enforce it, because what to do with a window is the
caller's decision. `@decionis/agentsafe` bounds every dispatch by the smallest of the configured
timeout, what is left of the grant, and what is left of the lease, so a window that has already
closed is a budget of zero and the provider is never called at all. An authority that returns no
lease behaves exactly as it did before the field existed, and a consumer that never reads it is
exactly as correct.

`agent-safe.recovery/1` deliberately does not carry the lease. It is the window one attempt had,
and it has certainly closed by the time anyone presents a recovery reference back.

## Effect evidence

`AuthorizationFinalizationInput` takes an optional `effectEvidence`: a Protocol 1.1
`AuthorityEffectEvidence` record, an observation of what actually happened downstream. The pipeline is
domain-free, so it never constructs, interprets, upgrades, or downgrades an observation; only the
trusted runtime that watched the provider knows what the effect was. `DecionisGrantVerifier` forwards
the record verbatim as `effect_evidence` on the finalize request. The runner forwards the one a
native executor's `observe` returned; `SafeExecutor` never supplies one, because a registry handler
returns none, so the runtime registers its handlers' observations with its verifier instead.

### The effect record

The runtime's effect adapters (banking, cards) keep a fuller record of the same observation, built
to the BEAP v1.0 `effect-evidence.schema.json`
([profiles/beap/v1.0](../profiles/beap/v1.0/schemas/effect-evidence.schema.json)) and held to that
file in the runtime's tests. It names the claim the attempt was made under: the dossier and the
decision, the grant id as both `execution_binding.binding_id` and `authority_claim.claim_id` (it is
the only identifier the executor holds of either), and the authority's own statements about the
claim when the verifier received them. `DecionisGrantVerifier` reports them on the
`VerifiedAuthorization`, as evidence only, each absent when the authority did not state it:

| `VerifiedAuthorization` | From the authority                           | Effect record                      |
| ----------------------- | -------------------------------------------- | ---------------------------------- |
| `bindingDigest`         | the grant's `execution_binding_digest`       | `execution_binding.binding_digest` |
| `nonceDigest`           | `sha256:` over the grant's `execution_nonce` | `authority_claim.nonce_digest`     |
| `claimedAt`             | the claim's `claim_validated_at`             | `authority_claim.claimed_at`       |

The nonce itself never leaves the verifier. One the authority did not state is written as the all-zero digest, or the start of the attempt for the claim
time, and the record says `evidence_status: INCOMPLETE`, because it cannot be represented as fully
evidenced (BEAP-L3-EFF-42). A provider's signed receipt is not part of the profile's object: its
comparison rides beside the record, and the record names the receipt it was weighed against by its
SHA-256 in `confirmation.evidence_digest`.

### The drop rule

Evidence is sent only when the executor can prove the authority will bind it:

- the record conforms to the contract's own bounded shape (ten keys, identifiers of at most 500
  characters after trimming, digests in `sha256:` form),
- the **grant the authority returned** committed to an expected-effect digest (not merely the intent —
  a deployment whose enforce route accepts the field but whose grant issuer is older would otherwise
  be refused),
- the evidence names that exact digest, and
- its `execution_correlation_id` equals the commit correlation id this grant was claimed with.

The shape check is not interpretation: whether an observation qualifies as `CONFIRMED` stays the
authority's judgement. It bounds what a caller-controlled object can put on an authenticated request,
and it takes the snapshot the three checks then run against, so the values that are verified are
exactly the values that are sent.

Otherwise the evidence is dropped and the finalization is sent without it. Dropping is the safe
direction: the authority answers evidence it cannot bind with a 409 that refuses the **entire**
finalization, so sending unbindable evidence would trade an observation for the commit record.

### The evidence-free retry

Two authority-side rejections cannot be predicted locally: an unset trusted-observer allowlist, and
an observation timestamp the authority's own clock reads as outside the finalization window. Either
refuses the whole finalization. So when a finalization that carried evidence is answered with **409**
— the one status a finalization refusal uses — `DecionisGrantVerifier` posts exactly once more
**without** the observation. The retry body is byte-identical to the body this package sent before
effect evidence existed: it retries no side effect and sends nothing it has not already sent.

Nothing else triggers a second post. A finalization that carried no evidence is never retried; a
rate-limited, unauthenticated, or unavailable authority (429, 401, 5xx) is never re-posted to; and a
transport failure — a throw, a timeout, an oversized body — is not an answer, so it is reported as
`PENDING` with no second attempt. On the one path that does retry, `finalize` can occupy up to twice
the configured `timeoutMs` before it returns, because each post carries its own timeout.

### Reading the authority's answer

`DecionisGrantVerifier.effectReport(authorization)` returns what the **authority** said, or `null`
until a finalization was recorded:

| Field                    | Meaning                                                                      |
| ------------------------ | ---------------------------------------------------------------------------- |
| `effectEvidenceSent`     | This verifier forwarded an observation on the recorded finalization          |
| `effectEvidenceRefused`  | An earlier attempt carried the observation and the authority refused it      |
| `effectEvidenceRecorded` | The authority's `effect_evidence_recorded`, for a finalization that sent one |
| `effectConfirmation`     | The authority's `effect_confirmation`, defaulting to `UNCONFIRMED`           |

The last two are the authority's statement, narrowed by what this executor knows it sent: a response
claiming a recorded or confirmed observation for a finalization that carried none is reported closed,
because an authority cannot have recorded what it was not given. `effectEvidenceRefused` is the one
signal that separates a refused observation from one that was dropped or never supplied — without it
the evidence-free retry would erase the fact that an observation existed at all.

`CONFIRMED` is not reachable from this package alone. The hosted authority accepts a confirmed
observation only from an API-key identity listed in its own trusted-effect-observer allowlist, and the
pipeline holds an API key string with no way to learn its own key id. A deployer who sets that
allowlist server-side and configures the matching observer id in the evidence the trusted runtime
builds can reach `CONFIRMED`; nothing here makes it automatic.

## Confirmation states

An adapter family reports what it observed separately from what the pipeline calls the outcome, and
the two answer different questions. The pipeline's outcome says whether the handler returned; the
confirmation says what is known about the effect.

| Confirmation   | What it means                                                              |
| -------------- | -------------------------------------------------------------------------- |
| `PENDING`      | Committed, and nothing has read the effect back yet                        |
| `CONFIRMED`    | Read back through a method the profile marks sufficient, and it matched    |
| `NOT_EFFECTED` | The provider refused deterministically; nothing happened                   |
| `REVERSED`     | The effect existed and was reversed                                        |
| `UNKNOWN`      | Nobody can say: an indeterminate dispatch, or an observation that differed |

Two rules decide every row. An acknowledgement is never a confirmation: a provider saying
"accepted" has told you it took the request, not that the effect exists. And the absence of an
error is never success: only a read-back whose projection matches what was authorised confirms
anything, which is also why a reconciliation completes only on a matching read-back.

## Acknowledged, effected, consequential

Three different things can follow an authorised request, and no record here takes one for another.

|               | What establishes it                                                    | Where it is recorded                                                                                                                                                                                                |
| ------------- | ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Acknowledged  | The provider answered that it took the request: a `2xx`, an "accepted" | The outcome: the handler returned (`COMPLETED`) or, on the gateway, the status it relayed                                                                                                                           |
| Effected      | A read-back of the target whose projection matches what was authorised | The confirmation (`CONFIRMED`), and the effect evidence the authority binds to the grant                                                                                                                            |
| Consequential | Nothing in this repository or in the authority                         | Nowhere. With every dossier, the Decionis verifier [`@decionis/verify`](https://www.npmjs.com/package/@decionis/verify) lists `downstream_consequences` as never established, because no authorization governs them |

An adapter family with an effect plane keeps the first two apart: banking, cards, or an
`EffectAdapter` of your own. So does the gateway for a write whose API profile declares its effect:
it reads the target back after a `2xx` ([below](#the-gateway-reads-back-a-profiled-write)). For
every other call the gateway forwards, a `2xx` is the upstream's acknowledgement and nothing more,
unless a verifying provider's receipt rides on it.

What a confirmed effect leads to downstream is not a question an authorization answers: a
settlement, a service's health after a deploy, a customer's next step. A deployment that needs it
observed observes it with its own monitoring. It may publish what it sees as a material signal, and
the next decision that reads the signal decides on it.

## Effect mismatch

When the observed projection differs from the authorised one, the pipeline's outcome stays
`COMPLETED` — the handler returned a provider result, and that is what the word means. The effect
plane says the rest:

- the record's comparison is `MISMATCH` with the differing field names, and its confirmation is
  `UNKNOWN`, not `NOT_EFFECTED`: something happened, and what it was is exactly what nobody can say;
- both digests are kept, so a later reader can see what was expected and what was seen;
- the authority receives `UNCONFIRMED` carrying the observed digest;
- the response's `effect` block carries the comparison and the fields, and `EFFECT_MISMATCH` joins
  the response's reason codes;
- the security stream emits `EFFECT_OBSERVED` and then `EFFECT_MISMATCH` with the field names only;
- `EXECUTOR_ON_EFFECT_MISMATCH` decides what the institution does about it. The default, `HALT`,
  stops the executor, because the next proposal would otherwise be made against a state nobody has
  reconciled. `ALERT` records and counts it and keeps taking work.

`agent-safe.audit/1` lines are unchanged by any of this.

### What the authority does with it

The hosted authority reads the same finalization and opens an **assumption breach** when it
contradicts the grant: the executor's own observation names an effect other than the expected one
(`EFFECT_MISMATCH`), or the provider's receipt verifies and says it effected something else,
effected what the executor reports `FAILED`, or refused what it reports `COMMITTED`
(`EFFECT_RECEIPT_CONTRADICTION`). The finalization's answer carries it as `assumption_breach`
(`breach_id`, `trigger`, `created`) and is otherwise unchanged; nothing in this package needs to read
it.

The breach holds one scope: that action type at that target (the downstream system, its environment
and the action's resource). While it is open, policy sees it as `history.assumption_breach` and the
starter policy escalates: the next proposal in the scope becomes `ESCALATE`, and a grant issued in the
scope before the contradiction fails its claim with `POLICY_STATE_CHANGED`. Other actions and other
targets go on as before. It clears only through a governed policy release or an independent recovery
review that cites the breach and every piece of its evidence. The breach is a fact policy reads, never
a material signal, so it adds no claim concurrency scope.

So two holds stand beside each other. The local halt (`EXECUTOR_ON_EFFECT_MISMATCH=HALT`, the
default) stops this one executor, whatever it would do next; the authority's breach sends that action
at that target to a person, for every executor of the organisation. The halt stays the default
backstop: it needs no policy and no network, and it still holds when the authority cannot be reached.
`ALERT`, with a hosted policy that reads the breach, narrows the stop to the scope that failed.

### The gateway reads back a profiled write

The gateway path (`agentsafe gateway`) forwards a call and relays the answer. For a write whose
[API profile](../spec/profiles/api/v1/README.md#9-effects) operation names its effect (a 1.1
profile: pointers into the operation's precondition read that must state values of the call), it
has an effect plane of its own. The intent binds the digest of what the call asks for, so the grant
commits to it; after an `ALLOW` the upstream answered `2xx`, the gateway reads the target again,
compares, and finalizes with that observation as effect evidence (`READ_AFTER_WRITE`) under the
drop rule above:

- a match is `CONFIRMED`, which the authority records only from an observer on its trusted-observer
  allowlist (the gateway's `evidence.observer`, the boundary id by default);
- a difference is `UNCONFIRMED` with the observed digest, `EFFECT_MISMATCH` in the gateway's report,
  and the authority opens an assumption breach from it, which holds the scope as above;
- a read after the write that does not answer is `UNCONFIRMED` with no observed digest, and opens
  nothing.

Everything else the gateway forwards still holds only the upstream's acknowledgement, and says so:
the report's `effect` is `PENDING`, with `EFFECT_UNDECLARED` (no effect, or no read, in the profile),
`EFFECT_UNSTATED` (the call states none of what the effect names), `EFFECT_NOT_BOUND` (facts-only
privacy, where no digest of the call's values may leave the gateway) or `EFFECT_NOT_READ` (a
redirect). For those, the one breach a gateway attempt can open comes from the upstream: a verifying
provider's receipt rides on the attempt, and when it verifies and contradicts the outcome the gateway
reports (a 2xx whose receipt says `REFUSED`, or a refusal whose receipt says `EFFECTED`), the
authority opens one. The gateway never halts itself on a mismatch: the authority's breach is the
hold. An action whose outcome a single read cannot state, or whose platform normalises what it
stores, belongs on an adapter family with an effect plane of its own: banking, cards, or an
`EffectAdapter` of your own. The [HTTP interception](./gateway/http-interception.md#the-target-a-write-names)
page has the whole of what the gateway reads.

## A refusal after dispatch

When the provider was reached and refused deterministically, the adapter registers what it
observed and then throws `ProviderRefusal`. The response reads:

```json
{ "outcome": "DEFINITELY_NOT_EXECUTED", "executed": false, "result": null, "effect": null }
```

Until the pipeline had a signal for this, an adapter could only return a result, so the same case
read `outcome: COMPLETED, executed: true` with an effect block saying nothing was effected — two
true statements about different things, and the second was the one an operator acted on. That
divergence is gone.

The `effect` block is `null`, because a handler that throws returns no result to read one from.
What the caller learns instead is the provider's own reason, in `reason_codes`. The full
observation is not lost: the adapter registers it before throwing, so the authority receives the
effect evidence with the finalization exactly as it would for a commit, and the executor's own
security stream carries `PROVIDER_REFUSED` with the code.

## Confirmation after the commit

Some platforms take a write at once and say whether it took effect later: a control-plane event
minutes after the call, a feed accepted with an id and processed afterwards. A native executor that
can read that later evidence declares `confirmation` (a deadline of up to seven days and an
interval between checks) and implements a read-only `confirm`
([Native Executor v1 §3.3](../spec/executors/native/v1/README.md#33-confirmation-after-the-commit)).
An `EffectAdapter` does the same with `confirmation` and `confirm`, and its `EffectAdapterExecutor`
declares the window only when the adapter can answer.

The write is a commit, so the run is `COMPLETED` and the authority is told `COMMITTED`. What is left
open is the confirmation, and it is held in the journal:

| Confirmation    | What it means                                                                     |
| --------------- | --------------------------------------------------------------------------------- |
| `PENDING`       | Committed, and the platform's evidence has not settled it yet                     |
| `CONFIRMED`     | The evidence bears the commit out (an effect adapter: a matching read-back)       |
| `PARTIAL`       | A batch: some items confirmed, the rest refused or never sent ([below](#batches)) |
| `FAILED`        | The evidence refutes the commit: the platform did not carry it out                |
| `INDETERMINATE` | The deadline passed before anything settled it                                    |

`GovernedExecutionRunner.confirm(executor, {captured, action})` asks once. The journal supplies the
binding, the claim and the provider's reference; the caller supplies only the intent, which has to
re-hash to itself and match the journal's record. Each check is journaled before it is reported. An
answer the runner cannot read, or a `confirm` that throws, settles nothing (`PENDING`, with
`CONFIRMATION_UNREADABLE`). Past the deadline the executor is not asked. A settled confirmation is
never asked about again.

A settled `CONFIRMED` or `PARTIAL` is reported to the authority as `COMMITTED`, and a `FAILED` as
`FAILED`, through the same reconciliations resource as a [recovery](#recovery), with the effect
evidence when there is one; `INDETERMINATE` proves nothing and is not reported. The report never
changes a result. `DecionisGrantVerifier` keeps the claim of a commit that awaits confirmation, as it
does for an `INDETERMINATE` one, so the report can name it.

After a restart, `GovernedExecutionRunner.pendingConfirmations()` lists what is still pending,
oldest first, with the captured intent re-hashed from the journal and whether its next check is due.
Nothing calls `confirm` on a schedule: the deployment that holds the executor decides when to ask.

A confirmation never changes the run's outcome. A caller that must know the effect happened, rather
than that the platform took the write, waits for `CONFIRMED`. The registry bridge
(`RegistryExecutor`, which `SafeExecutor` and the runtime's action registry run through) declares no
confirmation, so a write through it is a commit as it always was. The hosted Decionis authority currently accepts a reconciliation report
only for a claim it recorded `INDETERMINATE`, so until it accepts a settled confirmation the report
of one comes back `PENDING`; the journal holds the confirmation either way.

## Batches

An action may make several platform calls. An executor that declares `batch` (up to 1,000 items)
reports one outcome per item, and the items decide the action
([Native Executor v1 §3.4](../spec/executors/native/v1/README.md#34-batches)):

| Items                                            | Batch           | Outcome                   | The authority is told |
| ------------------------------------------------ | --------------- | ------------------------- | --------------------- |
| Any `INDETERMINATE`                              | `INDETERMINATE` | `UNKNOWN_AFTER_DISPATCH`  | `INDETERMINATE`       |
| Every one `COMMITTED`                            | `COMMITTED`     | `COMPLETED`               | `COMMITTED`           |
| None `COMMITTED`                                 | `FAILED`        | `DEFINITELY_NOT_EXECUTED` | `FAILED`              |
| Some `COMMITTED`, the rest `FAILED` or `SKIPPED` | `PARTIAL`       | `COMPLETED`               | `COMMITTED`           |

`SKIPPED` is an item that was never sent, because the executor stopped first; nothing about it is
unknown. A partial batch is `COMPLETED` because something was effected, and running the action
again would repeat what went through. The result carries `batch: {status, items}` with each item's
key, status, provider reference and reason, and the evidence line counts them. A list the runner
cannot read is `UNKNOWN_AFTER_DISPATCH`, never a guess. Reconciliation of an unknown batch stays
whole-action.

## Trusted handler contract

Put the provider side effect inside `dispatch.run`. The callback receives the idempotency key that
was supplied by trusted intent capture and bound into the canonical intent. The dispatch wrapper
permits one invocation and records the point after which an exception is ambiguous.

```ts
registry.register("refund_order", {
  parametersSchema: RefundSchema,
  execute: async ({ parameters, dispatch }) =>
    await dispatch.run(async (idempotencyKey) => {
      const refund = await provider.refund(parameters, { idempotencyKey });
      dispatch.reference?.(refund.id);
      return refund;
    }),
  reconcile: async ({ idempotencyKey, providerReference }) => {
    const existing = await provider.findRefund(providerReference ?? idempotencyKey);
    if (existing) return { status: "COMPLETED", result: existing };
    if (await provider.provesNoRefund(idempotencyKey)) return { status: "NOT_EXECUTED" };
    return { status: "UNKNOWN" };
  },
});
```

When the provider's answer names its own reference for the attempt (a transaction id, a feed id),
hand it to `dispatch.reference` inside `dispatch.run`, whatever the answer said. A native executor
returns it as `providerReference` on its observation instead. The runner records it on the
attempt's closing journal record (`provider_reference`, written only when there is one) and hands
it back to `reconcile` as `providerReference`, because a lookup by the provider's own reference is
the authoritative one (BEAP-L3-EFF-24). It is `null` when the provider gave none, or when the runner
has no journal to remember it in.

The handler is trusted code. Calling the provider outside `dispatch.run`, using a different
idempotency key, or initiating a side effect from `reconcile` violates the trust boundary. Neither
the dispatch nor reconciliation context contains the Decionis execution token or provider
credentials.

## Provider lookup deadlines and cancellation

Set `reconciliationTimeoutMs` when constructing an `ActionRegistry` or native
`GovernedExecutionRunner`. The default is 5 seconds and the supported range is 1–60,000 ms.
Pass an `AbortSignal` as the third argument to `SafeExecutor.reconcile`, or as `signal` on a
runner reconciliation request. A timed-out, cancelled or failed lookup leaves the outcome unknown.
Concurrent registry callers share the lookup. Cancelling one waiter preserves the others.
The provider receives a signal when the final waiter cancels or the deadline expires.

## Recovery

Set the [retention and incident-response window](./recovery-retention.md) before relying on provider lookups.

An unknown result includes an immutable `agent-safe.recovery/1` reference containing only the bound
intent, decision, dossier, grant, expiry, and idempotency identifiers. Pass that reference and the
original captured intent to `GovernedExecutionRunner.reconcile` (or `SafeExecutor.reconcile`). A
permit-style settlement whose receipt left the outcome unknown carries the same reference.

The reference comes back from the caller, so its decision, dossier, grant and expiry are a claim.
Give `SafeExecutor` the attempts it dispatched as `attempts` (a `DispatchedAttempts`) and it holds
the reference against them before the provider is asked: a binding it did not record is
`BLOCKED` with `RECOVERY_BINDING_MISMATCH`, and an intent it never dispatched is `BLOCKED` with
`RECOVERY_ATTEMPT_UNKNOWN`. Without `attempts`, the lookup still runs, and the reconciliation
events are recorded `NON_AUTHORITATIVE`, because nothing vouches for the binding. The trusted
executor passes its attempt journal, and a runner given a journal holds the reference against it.

A proven answer (`COMPLETED`, or proof that nothing happened) is reported to the authority through
`POST /v1/authority/grants/{grantId}/reconciliations`, as evidence: the report never changes the
result, and one that cannot be delivered is `PENDING`. `DecionisGrantVerifier` keeps the claim of
an attempt it finalized `INDETERMINATE` (bounded, oldest first) so the report can name it;
`SafeExecutor` makes no report, exactly as before the runner.

`reconcile` is also told the grant the runner's record confirms the attempt was dispatched under, as
`authorization`, so an effect record of the answer names the claim it belongs to. An effect
adapter's reconciliation completes only when it is told: evidence that names no claim is evidence
of none (BEAP-L3-EFF-03), so without the grant a matching read-back stays `UNKNOWN`.

Reconciliation is a provider lookup, not authorization. It may return the original completed
result, prove that no action occurred, or remain unknown. Concurrent reconciliation calls for the
same intent and idempotency key share one in-flight lookup. A rejected, malformed, or unavailable
lookup remains `UNKNOWN_AFTER_DISPATCH`; raw provider errors are not exposed.

No path automatically invokes the handler a second time. Even when reconciliation proves that no
action occurred, the prior grant remains consumed. A new side effect requires a fresh authority
decision and fresh grant. If reconciliation returns the original provider result, return it without
new authorization or execution.

Caller cancellation after provider dispatch cannot prove that the action stopped. Preserve the
unknown result or its recovery reference and reconcile it. Production handlers should also use the
same bound key with the provider's native idempotency facility and retain provider records long
enough for the application's recovery window.

## Restoring a recovery reference

Use `serializeRecoveryReference(recovery, captured)` before storage and
`parseRecoveryReference(json, captured)` on restart. Keep the original captured intent and the
trusted dispatch journal in the same tenant's access boundary. The parser checks the seven
fields, the intent hash and the idempotency key. Reconciliation checks the journaled grant
when a dispatch journal is configured. An expired grant may still identify a historical lookup.

Encrypt stored references, authenticate their integrity and restrict access to the tenant's
reconciliation worker. Retain the provider record and journal through the investigation window.
Keep provider credentials, execution tokens, request parameters and results outside this format.
