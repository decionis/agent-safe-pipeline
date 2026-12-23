# agent-safe.audit/1: changes

Every entry names the change that made it and the vector that pins it.

## 2026-12-21: the first draft

- The contract is written down: the members of an event, the authority classes, the metadata bounds and the two constraints the schema cannot state ([README.md](./README.md)), and [`schema.json`](./schema.json), JSON Schema 2020-12 of the complete event, closed to unknown members, with the emitter's bounds (bounded identifiers, digests, reason-code and metadata limits) and its two cross-member rules (a shadow observation is observational, and observational evidence carries no grant).
- [`conformance/audit/v1/vectors/`](../../../conformance/audit/v1/vectors): 12 vectors, 6 accepted and 6 refused or limited, each validated against the schema and, where it gives an input, through the package emitter. The positive ones cover an allowed execution, a blocked action, a Presence escalation, an ambiguous provider outcome, a reconciliation and a shadow observation; the negative ones cover a token and raw parameters in metadata, an unknown member, oversized metadata, a mutable policy alias and a malformed digest.
