# ADR 0011: confirmation after the commit, and per-item batch outcomes

Status: accepted, 2026-12-05. Both changes were decided on 4 December 2026
([adapter families](../../authority/adapter-families.md#decided)). This ADR is the proposal that
§10 of the [intent specification](../../../spec/intent/v1/README.md#10-changes-to-this-profile)
asks for, and the text, schema, vectors and reference runner landed with it in #459. The Decionis
maintainers accepted it on 5 December 2026 on this ADR, without a separate `spec` issue or a
fourteen-day comment window. That decision is recorded in the
[Native Executor changelog](../../../spec/executors/native/v1/CHANGELOG.md).

## Problem

[`agent-safe.executors.native/1`](../../../spec/executors/native/v1/README.md) ends a dispatch
with one `observe`: `COMMITTED`, `FAILED` or `INDETERMINATE`. Two adapter families, AWS and the
commerce platforms, cannot say what they know in those terms:

1. **Evidence that arrives after the outcome.** CloudTrail confirms an AWS write minutes after the
   call. A Walmart feed is accepted with an id and processed later. The write is a commit, but the
   evidence that it took effect comes afterwards. `reconcile` runs only after `INDETERMINATE`, so
   nothing in the contract reads that evidence or reports it to the authority.
2. **More than one call per action.** An SQS move is receive, send and delete. A feed covers many
   lines, and a multi-line cancellation can partly succeed. With one status per action, a partial
   result can only be called unknown. That is false (some of it is known to have happened) and it
   strands the grant.

Three wrong answers are close at hand:

- **Make "accepted" a fourth observation.** A new run outcome breaks every reader of the six
  outcomes, and the write was a commit.
- **Make each call its own intent in a governed plan.** The authority then decides calls nobody
  asked it about, and a feed of 500 lines becomes 500 decisions.
- **Retry or re-dispatch from the confirmation path.** That is a second side effect without a
  second decision.

## Decision

1. **The wire version stays `/1`.** Everything is additive (§6 of the contract): optional executor
   members, optional observation fields, optional evidence-line fields, optional vector fields and
   two new vector steps. No outcome, stage or obligation changes, and an executor that declares
   neither capability behaves as before.
2. **Confirmation is a read-only `confirm(context)` after a commit marked `PENDING`.** An executor
   declares `confirmation` (`deadlineMs` up to seven days, `intervalMs`). The run is `COMPLETED`
   and the authority is told `COMMITTED`. The journal holds the confirmation (`CONFIRMATION_PENDING`
   and one `CONFIRMATION_CHECKED` per check) until a check settles it as `CONFIRMED` or `FAILED`, or
   the deadline passes (`INDETERMINATE`). The journal supplies the binding, the claim and the
   provider's reference to `confirm`, and the caller supplies only the intent. An unreadable answer
   or a thrown error settles nothing. A confirmation never changes the run's outcome.
3. **Confirmation evidence uses the `RECONCILIATION` stage.** A check's evidence line, audit event
   (`RECONCILIATION_COMPLETED`, `_NOT_EXECUTED`, `_UNKNOWN`) and report to the authority (the
   grant's reconciliations resource) reuse what reconciliation already has. It adds no stage, no
   event type and no route. The line gains an optional `confirmation` field that tells the two
   apart.
4. **Batches report one outcome per item, and the items decide the action.** An executor declares
   `batch` (`maxItems`, 1 to 1,000). Items are `COMMITTED`, `FAILED`, `INDETERMINATE` or `SKIPPED`
   (never sent; the only new item word). Any unknown item makes the action
   `UNKNOWN_AFTER_DISPATCH`. Every item committed is `COMPLETED`. None committed is
   `DEFINITELY_NOT_EXECUTED`.
5. **`PARTIAL` is the batch status when some items committed.** It reuses the word
   [ADR 0008](./0008-governed-plans.md) gave a governed plan for the same fact one level up. The
   run is `COMPLETED` and the authority is told `COMMITTED`: something was effected, and repeating
   the action would repeat it. A confirmation over a batch settles item by item, and settles as
   `PARTIAL` when the items' evidence leaves it partial.
6. **The registry bridges declare neither capability.** `RegistryExecutor` (behind `SafeExecutor`
   and the runtime's action registry) keeps one status per action and no confirmation. A family
   that needs either runs as a native executor under `GovernedExecutionRunner`.

## Consequences

- The AWS and commerce families can port actions whose evidence comes later or that span several
  calls, without calling a known partial result unknown.
- Nothing schedules `confirm`. The deployment that holds the executor asks, and
  `pendingConfirmations()` tells it what is waiting after a restart.
- The hosted Decionis authority accepts a settled confirmation of a `COMMITTED` claim on the
  reconciliations resource since 4 December 2026. It records the confirmation next to the claim
  and on the dossier, and never rewrites the claim's outcome. A `FAILED` confirmation is recorded
  as contradicting the commit. An authority that does not accept it answers `PENDING`, and the
  confirmation is still journaled, audited and on the evidence line.
- Reconciliation of an unknown batch stays whole-action. A per-item reconciliation would be a
  further proposal.
