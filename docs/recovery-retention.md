# Retaining evidence for an unknown provider outcome

Operators set a recovery window for each provider before enabling writes. Record the provider's
idempotency-key lifetime, how long it can authoritatively look up a completed or refused operation,
its maximum posting delay, and the team's incident-response time. These clocks start at dispatch.
A negative lookup during the posting delay does not establish that nothing happened.

Keep the bound recovery reference and dispatch journal for at least the promised investigation
window, including outage and on-call handoff time. Verify that the provider can supply authoritative
records throughout that window. If its records expire sooner, shorten the advertised window or
arrange an authenticated receipt archive before offering a longer one. An idempotency window only
describes how long the provider deduplicates a key. Its expiry does not make repeating a write safe.
Grant expiry ends authorization to execute and does not end the need for evidence.

Set a deletion deadline for each store from the applicable data agreement, incident and legal
requirements. Delete references, provider lookup indexes, cached results and backups on their
documented schedules. Record any case-specific hold, its owner and release date. Retain a deletion
receipt without copying the deleted data into it.

## Storage and access

Encrypt records in transit, at rest and in backups. Authenticate the stored reference with a MAC,
signature or access-controlled integrity journal. Bind it to the tenant and original intent. Use
tenant-scoped keys or partitions with enforced access checks, including on restore. Give the
reconciliation worker read-only provider credentials, audit support access, and test cross-tenant
denial and restore before relying on backups.

The reference holds only version, decision ID, dossier ID, grant ID, intent hash, grant expiry and
bound idempotency key. Routine logs may include the version, outcome and a tenant-scoped correlation
digest. Restrict decision and dossier identifiers to the tenant's audit trail. Keep raw grant IDs,
idempotency keys, provider references, receipts, request parameters, results, credentials and
execution tokens out of routine logs and support tickets. Provider records belong in the provider
or its restricted evidence store.

## On-call handoff

1. Preserve the original dispatch time, bound reference and journal entry under the tenant's
   access controls. Open a private incident with the correlation digest and an accountable owner.
2. Use the provider's read-only lookup or its support channel for authoritative evidence. Record
   the source, observation time and whether the lookup covers the original dispatch window.
3. A timeout, an expired record or an inconclusive lookup leaves the outcome
   `UNKNOWN_AFTER_DISPATCH`. Keep the grant consumed, suspend automatic retries and record the
   unresolved outcome and the next owner. Escalate a disputed financial or irreversible effect
   to the provider and the tenant's incident owner.
4. Return an authenticated completed outcome if available. If authoritative evidence proves
   non-execution, a separate business decision to try again needs a fresh decision and grant.
   Close the incident with the evidence or a documented unresolved disposition, then apply the
   deletion schedule.
