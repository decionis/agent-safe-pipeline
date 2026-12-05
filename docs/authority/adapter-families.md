# Adapter families: AWS and commerce platforms

Status: **proposed** (3 December 2026); two contract changes **decided** on 4 December (below).
Nothing here is implemented. It says what two more families need from the executor contract, and
where the contract falls short for them. Porting the existing AWS executor waits until after 10
December.

The goal is one dispatch path. Every consequential write runs through one runner and one executor
contract, whatever it writes to. An AWS action and a commerce platform's write become families under
that contract, not separate executors with their own lifecycles.

## Decided

On 4 December 2026, two of the gaps below were decided:

- **A post-commit `confirm()` step.** The contract gains an optional, read-only `confirm(context)`
  operation, run after a COMMITTED observation whose evidence is `PENDING` (AWS gap 1, commerce gap
  1).
- **Per-item batch outcomes.** The contract gains batch items, each with its own outcome, rather
  than one intent per call in a governed plan (AWS gap 3, commerce gap 2).

Both are changes to [`agent-safe.executors.native/1`](../../spec/executors/native/v1/README.md),
made through the spec change process that §10 of the
[intent specification](../../spec/intent/v1/README.md#10-changes-to-this-profile) sets out: the
text, the schema, the vectors and the reference runner together. Both are implemented within `/1`
(#459): §3.3 and §3.4 of the contract, nine vectors, the runner's `confirm` and
`pendingConfirmations`, and the journal's `CONFIRMATION_PENDING` and `CONFIRMATION_CHECKED` records.
[ADR 0011](../architecture/decisions/0011-confirmation-and-batches.md) is the accepted proposal (5 December 2026). How a run
reads them is in [execution outcomes](../execution-outcomes.md#confirmation-after-the-commit).

## Where the contract stands

The adapter contract approved on 26 September (`agent-safe.adapter/1`) named six steps. They landed
as [`agent-safe.executors.native/1`](../../spec/executors/native/v1/README.md) (`NativeExecutor`,
run by `GovernedExecutionRunner`), in these terms:

| `agent-safe.adapter/1` | `agent-safe.executors.native/1`                         | Rule                                                                |
| ---------------------- | ------------------------------------------------------- | ------------------------------------------------------------------- |
| `bind`                 | `prepare` (and the optional `readState`)                | Before the authority; `prepare` reaches nothing                     |
| `prepare`              | `prepare`                                               | Pure                                                                |
| `stage`                | `execute`, before `dispatch.run`                        | After the claim; credentials live here; `PreDispatchRefusal(code)`  |
| `dispatch`             | `execute`, inside `dispatch.run`                        | The only side effect, once; anything after it is unknown until read |
| `observe`              | `observe`                                               | Pure: COMMITTED, FAILED or INDETERMINATE                            |
| `reconcile`            | `reconcile`, given `ReconcileContext.providerReference` | Read-only; COMPLETED, NOT_EXECUTED or UNKNOWN                       |
| (none)                 | `confirm`, after a commit marked `PENDING`              | Read-only; CONFIRMED, FAILED or PENDING                             |

The families on the contract today:

| Family           | Style    | Where                                                                                |
| ---------------- | -------- | ------------------------------------------------------------------------------------ |
| Core banking     | dispatch | `BankingExecutor`, over `BankingAdapter` through `EffectAdapterExecutor`             |
| Card issuer      | permit   | `CardAuthorizationExecutor`                                                          |
| HTTP forward     | dispatch | `HttpForwardExecutor`: `forward_request` and the gateway (`gatewayForwardExecutor`)  |
| MCP tool         | dispatch | `McpToolExecutor`, under `McpGuard`                                                  |
| Walmart          | dispatch | The Commerce repository: order acknowledgement, cancellation, oversell cancel, price |
| Business Central | permit   | The Commerce repository: payment release, sales release and posting                  |

`dispatchActionHandler` registers any dispatch-style family in an `ActionRegistry`, so the runtime's
registry, the gateway and `McpGuard` all reach the same runner.

## The AWS family

### What the existing executor does

The model is an AWS executor already in use. It changes a few kinds of AWS resource: an event source
mapping's concurrency, an ECS service's desired count, an SQS lane move, a DLQ replay and a Step
Functions redrive. Its useful properties:

- **One session per action.** It calls `AssumeRole` for each attempt, with `DurationSeconds: 900`
  and an inline session policy. That policy allows only the action's own IAM actions, on exact ARNs
  with no wildcards, within the 2,048-character limit. The session is never cached.
- **A session name derived from the idempotency key.** Every retry of one attempt writes under the
  same `RoleSessionName`.
- **No SDK retries on a write.** The write client has `maxAttempts: 1`, and each call has a timeout.
- **Receipts joined to CloudTrail by session name.** A trail delivers to CloudWatch Logs. A
  window-level query counts writes made under an action role's sessions that no receipt accounts
  for. It answers only for windows that closed at least 15 minutes ago, because delivery lags.
- **A revision check before the write.** It reads the current value, compares a revision token and
  advances its own change ledger by compare-and-set before writing.

### On the contract

| Step        | AWS family                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `prepare`   | Resolves the action into its operation, its exact resource ARNs and the session policy, deterministically. The policy's digest, the role ARN, the account, the region and the session name go into the intent's `facts`. The policy the authority decided is therefore the policy the session gets.                                                                                                                          |
| `readState` | Reads the target once, before the decision (the current bound, or the service's desired count). The revision token becomes the intent's `agent_safe.precondition`. This replaces the ledger compare-and-set, which is a write before dispatch and has no place in `stage`.                                                                                                                                                   |
| `stage`     | Calls `AssumeRole` with the bound policy, the bound session name, `DurationSeconds: 900`, and a `SourceIdentity` set to the grant id. Refuses with `PreDispatchRefusal("AWS_ROLE_UNAVAILABLE")` when STS refuses, and with `AWS_SCOPE_MISMATCH` when the policy no longer hashes to the bound digest. Builds the client with `maxAttempts: 1`. Reads the target again and refuses with `TARGET_STATE_CHANGED` when it moved. |
| `dispatch`  | One AWS API call, inside `dispatch.run`. It carries a `ClientToken` derived from the idempotency key where the API takes one (Step Functions, EC2). The deadline is the smallest of the upstream timeout, the grant and the session's expiry less a margin.                                                                                                                                                                  |
| `observe`   | Success is COMMITTED, with the request id (`$metadata.requestId`) as the provider reference. An error with `$fault: "client"` (access denied, validation, not found, conditional check) is FAILED. Throttling is FAILED with `AWS_THROTTLED`: AWS refused before acting, and the runner never retries. A `$fault: "server"` error, a timeout or a lost connection is INDETERMINATE.                                          |
| `reconcile` | Read-only, under a read-only role, never the write session. It reads the target back and compares it with the expected effect, giving COMPLETED, NOT_EXECUTED (the bound revision is unchanged) or UNKNOWN.                                                                                                                                                                                                                  |

**The CloudTrail join.** The receipt names three keys, and an event matches only when all three
agree:

- the session's `RoleSessionName`;
- `SourceIdentity`, which CloudTrail records in `userIdentity` and which follows role chaining;
- the request id, which CloudTrail records as `requestID` for most services.

That is a join per attempt. The window count that exists today stays as the coverage check: a write
under an action role with no attempt is a write outside the boundary. A matched event is
`EVENT_CONFIRMATION` evidence from a named observer (`aws-cloudtrail`), and it arrives about 5 to 15
minutes after the write.

**Compensation.** A timed revert is a second action with its own intent and grant. It never runs
inside the first action's dispatch.

### What the AWS family needs that the contract lacks

1. **Evidence that arrives after the outcome.** `observe` is pure and synchronous, and `reconcile`
   runs only after INDETERMINATE. CloudTrail confirms a COMMITTED write minutes later, and nothing in
   the contract carries that confirmation. Implemented (#459): an optional, read-only
   `confirm(context)` operation, run after a COMMITTED observation marked `confirmation: "PENDING"`.
   The journal holds the confirmation until a check settles it or its deadline passes, and a settled
   answer goes to the authority through the reconciliations route, with its effect evidence. That
   route takes only a trusted effect observer, and today accepts a report only for a claim recorded
   `INDETERMINATE`, so a settled confirmation is reported `PENDING` until it accepts one.
2. **The provider reference is dropped.** `ReconcileContext.providerReference` exists, but
   `EffectObservation` has no field for it. The runner always passes `null`
   (`GovernedExecutionRunner`), and so do the registry bridges. The journal never stores the AWS
   request id that `observe` saw. Step A7 has to add `providerReference` to `EffectObservation` and
   to the journal's dispatched record, and pass it to `reconcile`.
3. **More than one call per action.** `ProviderDispatch.run` runs once. Some actions need several
   calls: an SQS move is receive, send-batch and delete-batch, and a redrive covers several
   executions. Decided: the contract gains batch items with a per-item outcome (BEAP's
   `batch-item-outcome` schema already describes one), rather than making each call its own intent
   in a governed plan (`GovernedPlan`). Implemented (#459): an executor that declares `batch` reports
   `COMMITTED`, `FAILED`, `INDETERMINATE` or `SKIPPED` per item, and a batch with some items
   committed is `COMPLETED` with batch status `PARTIAL`, not unknown.
4. **Who performed the write.** The executor evidence line names the executor, but not the principal
   the write ran as. Proposed: a `performed_as` field in the executor evidence (here the session ARN
   and `SourceIdentity`), so that an auditor can join the line to CloudTrail without the receipt.
5. **A race window that is only declared.** Most of these AWS APIs take no conditional write. Reading
   the target again in `stage` narrows the window, but it can't close it. The contract can carry a
   precondition, but only a verifying provider enforces one. The family should declare its window, as
   the existing executor does, rather than claim the precondition holds.

The session's own expiry needs no contract change. The family bounds its dispatch by the smaller of
the deadline it was handed and the session's expiry.

## The commerce-platform family

### Where it stands

Commerce already runs its platform writes on the contract: four Walmart executors in dispatch style
and two Business Central executors in permit style, through `GovernedExecutionRunner`. Agent API
calls into the same platforms go through the gateway, governed by the API profiles in `profiles/`.
That is the HTTP forward family above, with the same mapping the executors' `prepare` reads. AgentSafe
holds the contract and the HTTP family. The platform executors stay in Commerce.

Still outside the contract:

- the Walmart promotions feed, on the older `CommerceExecutor` seam;
- the inline eBay price enforcement;
- the Shopify app's own writes;
- the ungoverned write path, which builds its own `ProviderDispatch` for organizations outside the
  rollout.

Under the integration freeze, these move when demand asks for them, not before.

### What the family uses

- **`capabilities(scope)`.** Field for field, this is Commerce's own capability report: connected,
  scope granted and switched on.
- **Permit style for Business Central.** The platform posts, and the receipt arrives by callback.
- **`policyProjection` on `PreparedAction`.** Pipeline 0.5.0 binds it into the hash. Commerce's
  `ProjectedExecutionRunner` workaround is now redundant and can be removed.
- **`readState` and a precondition for a price change.**
- **Credentials resolved in `stage`.** OAuth refresh failures are `PreDispatchRefusal` codes
  (`WALMART_NOT_CONNECTED`, `WALMART_TOKEN_REFRESH_FAILED`), and nothing refreshes a token inside the
  dispatch.

### What the commerce family needs that the contract lacks

1. **Accepted, not yet applied.** A Walmart feed is accepted with a feed id and processed later, and
   a price can take minutes to show. `ObservedStatus` has no state between COMMITTED and
   INDETERMINATE that says "accepted". The contract now answers it (#459): such a write is COMMITTED
   with `PENDING` confirmation and the feed id as its provider reference, and the executor's
   `confirm`, the same operation the AWS family uses, reads the feed status. One addition serves
   both families; the Walmart executors still have to implement it.
2. **One write, many items.** One feed covers many items, and a multi-line cancellation can partly
   succeed. This is the same gap as the AWS family's several calls per action, and the batch items
   with per-item outcomes answer both (#459): a partial result is `PARTIAL`, no longer UNKNOWN.
3. **The provider reference.** The Walmart executors pass `providerReference: null`. A Business
   Central ledger entry number arrives only on the receipt. This is the same gap as above, and so is
   the same fix (step A7).
4. **Rate limits.** Commerce reads a 429 as FAILED, and so does the HTTP family's outcome table: the
   platform refused before acting. The contract has no "retryable" mark, and the runner never
   retries. That is consistent. The only question is whether a 429 with `Retry-After` should be told
   apart for the caller.
5. **A second dispatch path.** The ungoverned write path builds its own dispatch outside the runner.
   For one dispatch path, it would run through the runner under `BOUNDED_CONTINUITY` posture, which
   records the coverage gap instead of skipping the runner.

Not contract gaps, found while reading:

- Business Central's stored line statements never return a posted state, so a payment
  reconciliation can't reach COMPLETED.
- The promotions feed's status is never polled.

## What remains of the ladder

| Step | What                                                                         | Status                                                                                                                           |
| ---- | ---------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| A7   | Evidence validated against BEAP v1.0, observer identity, `providerReference` | Observer identity exists. Validating the record against `effect-evidence.schema.json`, and passing the reference through, do not |
| A8   | `@decionis/agentsafe/testing`, family conformance vectors and a matrix       | Runner vectors exist in `spec/executors/native/v1/vectors`. No per-family vectors or harness                                     |
| A9   | Documentation, and the BEAP drift                                            | BEAP v1.0 is mirrored and emitted. Adapter documentation is still to come                                                        |
