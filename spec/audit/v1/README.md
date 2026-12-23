# agent-safe.audit/1

**Identifier:** `agent-safe.audit/1` · **Status:** draft, describing the events `AuditRecorder` emits · **Publisher:** Decionis · **Schema:** [`schema.json`](./schema.json) · **Vectors:** [`conformance/audit/`](../../../conformance/audit) · **Changes:** [`CHANGELOG.md`](./CHANGELOG.md)

An audit event is the record one step of an agent action leaves behind: the intent was captured, the authority decided, Presence was asked, a grant was held or consumed, execution started, completed, was blocked, or its outcome is unknown, and reconciliation followed. Each event is immutable, carries no raw action parameters and no credentials, and correlates to its intent by the intent's id and hash.

The emitter is `AuditRecorder` in [`packages/pipeline/src/audit/AuditRecorder.ts`](../../../packages/pipeline/src/audit/AuditRecorder.ts), whose `AuditEventV1` type is the source of the contract.

## Members

| Member          | Meaning                                                                                                                                                                                        |
| --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `schemaVersion` | Always `agent-safe.audit/1`.                                                                                                                                                                   |
| `eventId`       | The event's own id, from the recorder's `createId`.                                                                                                                                            |
| `occurredAt`    | The recorder's clock at the time of the event, ISO 8601.                                                                                                                                       |
| `eventType`     | One of the seventeen lifecycle events, listed in the schema.                                                                                                                                   |
| `authority`     | `AUTHORITATIVE`, `OBSERVATIONAL` or `NON_AUTHORITATIVE`: whether the event records a decision that governs execution, an observation that never does, or a step that informs without deciding. |
| `correlation`   | The intent's `intentId` and `intentHash`, and when they exist the `correlationId`, `decisionId`, `dossierId` and `grantId`.                                                                    |
| `evaluation`    | `null`, or the decision's evidence: `evaluationId`, `materialInputDigest`, the pinned `policy` revision (or `null`) and `evidenceReference` (or `null`).                                       |
| `verdict`       | `ALLOW`, `ESCALATE`, `BLOCK` or `null` when the event carries none.                                                                                                                            |
| `reasonCodes`   | At most 50 bounded reason codes.                                                                                                                                                               |
| `durationMs`    | A non-negative duration, or `null`.                                                                                                                                                            |
| `metadata`      | Allowlisted, redacted JSON: see below.                                                                                                                                                         |

Two constraints the emitter enforces cannot be written in JSON Schema, and this document governs them:

1. **Restricted metadata keys are matched case-insensitively.** A metadata key matching `authorization`, `credential`, `password`, `secret`, `token`, `parameters`, `context` or `provider_result`/`provider-result` (any case) is dropped by the emitter; `schema.json` refuses the lower-case spellings it can state.
2. **Metadata is bounded in bytes.** The serialized metadata may not exceed 4 KiB; the schema states the per-string, per-array, per-object and depth bounds the emitter also applies, but not the byte total.

`metadata` is not part of the contract's meaning: a consumer may not require any key of it, and the emitter only writes keys its caller allowlisted.

## Compatibility

- **Additive changes stay in /1.** A new optional member, a new `eventType` value or a new `reasonCode` may be added in a minor revision. The schema in this directory is updated in the same change, and a consumer that validates against a pinned copy must tolerate what it does not know: ignore unknown members when reading, and treat an unknown `eventType` as an event it does not recognise rather than as an invalid one.
- **Anything else is /2.** Removing or renaming a member, making an optional member required, changing a member's type or meaning, or narrowing an enum is a breaking change and gets a new identifier (`agent-safe.audit/2`) published beside `/1`; `/1` is not edited to say otherwise.
- **Metadata is where free-form detail goes**, so that new detail does not need a schema change; but restricted keys stay forbidden, as above.
- Every change is recorded in [`CHANGELOG.md`](./CHANGELOG.md), with the vector that pins it.
