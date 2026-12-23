# agent-safe.audit/1: conformance vectors

Vectors for the audit event contract ([spec/audit/v1](../../../spec/audit/v1/README.md)): one JSON file per case under [`vectors/`](./vectors/), each self-contained. The repository test `AuditConformance.test.ts` (`packages/pipeline/test/audit/`) runs every one.

## A vector

```json
{
  "vector": "negative-metadata-token",
  "group": "negative",
  "description": "A token in metadata: the schema refuses the key, and the emitter never writes it.",
  "event": { "schemaVersion": "agent-safe.audit/1", "metadata": { "token": "synthetic-token" } },
  "schemaValid": false,
  "input": { "eventType": "EXECUTION_STARTED", "metadata": { "token": "synthetic-token" } },
  "emitter": { "accepted": true, "emitted": {} }
}
```

- `event`: an event as a hand-written or buggy producer might send it; the test validates it against `schema.json` and expects `schemaValid`.
- `input`: optional. The fields handed to `AuditRecorder.record` (on a fixed synthetic intent, clock and id), so the vector also pins the emitter.
- `emitter.accepted`: whether `record` returned `true`; `emitter.emitted` is the event the sink received.

The event ids, dates and hashes are synthetic and fixed, so a run is deterministic.

## Regenerating

After an intentional change to the emitter, run from the repository root:

```bash
UPDATE_AUDIT_VECTORS=1 pnpm --filter @decionis/agent-safe-pipeline exec vitest run test/audit/AuditConformance.test.ts
```

This rewrites each vector's `emitter` result (and the `event` of the positive ones), which the diff of the pull request shows for review. Without the variable, the test only checks.
