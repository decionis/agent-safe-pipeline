# Native Executor v1: changes

Every entry names the pull request that made it and the vectors that pin it.

## 2026-12-05: confirmation and batches accepted

- The Decionis maintainers accepted [ADR 0011](../../../../docs/architecture/decisions/0011-confirmation-and-batches.md)
  (§3.3 confirmation after the commit, §3.4 batches, #459). The ADR stood as the proposal; there
  was no separate `spec` issue and no fourteen-day comment window (§10 of the intent
  specification). The change is additive within `/1`, and no text, schema or vector changes with
  this entry.

## 2026-12-04: confirmation after the commit, and batches

- §3.3: an executor may declare `confirmation` (`deadlineMs` up to seven days, `intervalMs`) and
  implement a read-only `confirm(context)`. A commit its `observe` marks `confirmation: "PENDING"`
  is `COMPLETED` and finalized `COMMITTED`, and the journal holds the confirmation
  (`CONFIRMATION_PENDING`). `GovernedExecutionRunner.confirm` asks, journals each check
  (`CONFIRMATION_CHECKED`), settles at `CONFIRMED`, `FAILED` or, past the deadline, `INDETERMINATE`,
  and reports a settled answer through the reconciliations resource;
  `GovernedExecutionRunner.pendingConfirmations` lists what a restart resumes (#459).
- §3.4: an executor may declare `batch` (`maxItems`, 1 to 1,000) and report one outcome per item
  (`COMMITTED`, `FAILED`, `INDETERMINATE` or `SKIPPED`). The items decide the action: any unknown item
  is `UNKNOWN_AFTER_DISPATCH`, none committed is `DEFINITELY_NOT_EXECUTED`, and every or some committed
  is `COMPLETED`, with the batch `COMMITTED` or `PARTIAL`.
- Additive within `/1` (§6): the evidence line's optional `confirmation` and `batch`, the vector's
  optional `confirmation` window, the run step's optional `confirmation` and `items`, and the `confirm`
  and `restart` steps. No outcome, stage or obligation changes, and an executor that declares neither
  is unchanged. Vectors: `dispatch-confirmation-confirmed`, `dispatch-confirmation-restart`,
  `dispatch-confirmation-deadline`, `dispatch-confirmation-unreadable`,
  `dispatch-confirmation-undeclared`, `dispatch-batch-partial`, `dispatch-batch-failed`,
  `dispatch-batch-indeterminate`, `dispatch-batch-confirmation`. The proposal is
  [ADR 0011](../../../../docs/architecture/decisions/0011-confirmation-and-batches.md).

## 2026-12-04: the provider's reference

- `observe` may return the platform's own reference for the attempt (`EffectObservation`'s optional
  `providerReference`: a non-empty string of at most 500 characters, whatever the status), and a
  dispatch-style executor may hand it over inside the dispatch through the optional
  `dispatch.reference`. The runner writes it on the attempt's closing journal record as
  `provider_reference`, only when there is one, and hands it back to `reconcile` as
  `ReconcileContext.providerReference`, with the grant its record confirms as the optional
  `authorization` (#456). An executor that reports none is unchanged, and so are the wire profile
  and its vectors.

## 2026-10-23: the target's state version

- An optional sixth operation, `readState(action, prepared, scope)`: the executor reads its target
  once, read-only, after `prepare` and before the authority is asked. `GovernedExecutionRunner.submit`
  binds what it returns into the intent as `context.agent_safe.precondition`
  ([Agent-Safe Intent v1](../../../intent/v1/CHANGELOG.md)), and refuses a read that fails, or
  answers anything but a precondition or null, with `TARGET_STATE_UNREADABLE` before anything is
  decided. An executor that does not implement it is unchanged, and so are the wire profile and its
  vectors.

## 2026-10-20: the policy projection

- `prepare` may state the policy path the authority decides the action under (`PreparedAction`'s
  optional `policyProjection`). The runner binds it into the intent as `policy_projection`
  ([Agent-Safe Intent v1](../../../intent/v1/CHANGELOG.md)) and, at admission, refuses as
  `INTENT_BINDING_MISMATCH` an executor whose `prepare` names another path than the decided one
  (§4.1, step 6). An executor that states none is unchanged. The wire profile and its vectors are
  unchanged: the projection is the executor host's, never the platform's request.

## 2026-10-18: the contract, the runner, the permit wire profile

- The profile is written down: the executor interface in two styles (dispatch and permit), the
  runner's obligations (admission, the authority calls on the grant's REST resources, the journal and
  single-use idempotency keys, deadlines, failure posture, evidence and the six outcomes) and the
  permit wire profile for platforms that do not run the reference implementation
  ([README.md](./README.md)).
- [`schema.json`](./schema.json), JSON Schema 2020-12 of the wire objects (`ExecutionCapability`,
  `ExecutionRequest`, `ExecutionResponse`, `NativeReceipt`, `ReceiptResponse`,
  `ReconciliationRequest`, `ReconciliationResponse`, `ExecutorEvidenceLine`, `ExecutorVector`),
  generated from the reference implementation's validators; a test holds the file to the generator.
- [`vectors/`](./vectors): eighteen vectors over both styles, a refusal before and after dispatch,
  an `INDETERMINATE` dispatch and its reconciliation, a duplicate receipt, an expired and a replayed
  permit, an unreadable receipt, an escalation and every failure posture.
