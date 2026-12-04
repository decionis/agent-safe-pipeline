import { z } from "zod";
import { PROVIDER_REFERENCE_MAX_LENGTH } from "./NativeExecutor.js";

export const JOURNAL_VERSION = "agent-safe.attempts/1";

const identifier = z.string().trim().min(1).max(200);
const hash = z.string().regex(/^sha256:[0-9a-f]{64}$/);
/** The platform's own reference, verbatim: the bound BEAP v1.0 gives `provider_reference`. */
const providerReference = z.string().min(1).max(PROVIDER_REFERENCE_MAX_LENGTH);

/**
 * What the journal records about one attempt, in the order it happens:
 * opened before the executor runs, claimed after the grant is consumed and
 * before the provider is touched, closed once the outcome is known, and
 * reconciled when a lost outcome is resolved later. The intent is stored
 * whole on `ATTEMPT_OPENED`, because reconciliation needs the exact intent
 * it was and nothing less will re-hash to the same value.
 *
 * `ATTEMPT_CLOSED` carries the platform's own reference for the attempt in
 * `provider_reference` when its answer gave one. The field is additive: it
 * is written only when there is a reference, so a record without one is
 * byte for byte what it was before the field existed, and a record written
 * before it existed reads as an attempt whose platform gave no reference.
 */
export const JournalRecordSchema = z.discriminatedUnion("record", [
  z.strictObject({
    record: z.literal("ATTEMPT_OPENED"),
    at: z.string().datetime(),
    intent_id: identifier,
    intent_hash: hash,
    idempotency_key: z.string().trim().min(1).max(180),
    decision_id: identifier,
    dossier_id: identifier,
    caller_principal: identifier.nullable(),
    /** The captured intent, verbatim, so a restart can present it again. */
    intent: z.record(z.string(), z.unknown()),
  }),
  z.strictObject({
    record: z.literal("GRANT_CLAIMED"),
    at: z.string().datetime(),
    intent_id: identifier,
    intent_hash: hash,
    idempotency_key: z.string().trim().min(1).max(180),
    grant_id: identifier,
    expires_at: z.string().datetime(),
    /** SHA-256 over the canonical parameters the handler is about to send. */
    request_digest: hash,
  }),
  z.strictObject({
    record: z.literal("ATTEMPT_CLOSED"),
    at: z.string().datetime(),
    intent_id: identifier,
    intent_hash: hash,
    outcome: z.string().trim().min(1).max(64),
    executed: z.boolean().nullable(),
    finalization: z.enum(["RECORDED", "PENDING", "UNSUPPORTED"]).nullable(),
    /** The platform's reference for the attempt, when its answer carried one. */
    provider_reference: providerReference.optional(),
  }),
  z.strictObject({
    record: z.literal("RECONCILED"),
    at: z.string().datetime(),
    intent_id: identifier,
    intent_hash: hash,
    status: z.enum(["COMPLETED", "DEFINITELY_NOT_EXECUTED", "UNKNOWN_AFTER_DISPATCH", "BLOCKED"]),
    source: z.enum(["STARTUP", "CALLER"]),
  }),
]);

export type JournalRecord = z.infer<typeof JournalRecordSchema>;
export type JournalRecordKind = JournalRecord["record"];

/** An attempt whose outcome the journal does not know, as the reconciler finds it. */
export interface OpenAttempt {
  readonly intentId: string;
  readonly intentHash: string;
  readonly idempotencyKey: string;
  readonly openedAt: string;
  readonly decisionId: string;
  readonly dossierId: string;
  readonly grantId: string | null;
  readonly expiresAt: string | null;
  readonly callerPrincipal: string | null;
  /** `CLAIMED`: a grant was consumed, so the provider may have acted. `OPENED`: it never was. */
  readonly state: "OPENED" | "CLAIMED";
  readonly intent: Readonly<Record<string, unknown>>;
}

/**
 * What one attempt was dispatched under: the decision it was opened for and
 * the grant it claimed before the provider was touched. The shape is the
 * pipeline's `VerifiedAuthorization`, so a reconciliation can be held
 * against it field for field.
 */
export interface DispatchedAuthorization {
  readonly decisionId: string;
  readonly dossierId: string;
  readonly grantId: string;
  readonly intentHash: string;
  readonly expiresAt: string;
  /**
   * The platform's reference for the attempt, from the record that closed
   * it, when its answer carried one. Absent when it gave none, when the
   * attempt is still open, or when the record predates the field.
   */
  readonly providerReference?: string;
}

/** A refusal by the journal: the code, never a path or a value. */
export class JournalError extends Error {
  public constructor(public readonly code: string) {
    super(code);
    this.name = "JournalError";
  }
}

/**
 * Where the executor writes what it is about to do, before it does it: the
 * port `GovernedExecutionRunner` journals through. The contract is
 * deliberately small: append a record, and read back the attempts whose
 * outcome is not yet known. Nothing here reaches the audit stream or an
 * evidence export; the journal holds the request's own parameters, which the
 * evidence planes never carry.
 *
 * Two properties make a claim durable and a key single-use, and the runner
 * relies on both: `append` throws rather than lose a `GRANT_CLAIMED` record,
 * so nothing is dispatched without one; and a journal that answers
 * `dispatchedUnder` lets the runner refuse a second dispatch under an
 * idempotency key that was already claimed, before a grant is spent on it.
 * A journal shared by replicas (`PostgresExecutionJournal`) also refuses the
 * second `GRANT_CLAIMED` for a key itself, so two replicas racing on one key
 * dispatch once.
 */
export interface ExecutionJournal {
  /** Appends one record durably. It must throw rather than lose a record. */
  append(record: JournalRecord): Promise<void>;
  /** Attempts opened and not closed or reconciled, oldest first. */
  openAttempts(): Promise<readonly OpenAttempt[]>;
  /**
   * Every authorization one intent was dispatched under, however the attempt
   * ended, oldest first: what a caller's reconciliation is held against.
   */
  authorizationsOf(intentId: string): Promise<readonly DispatchedAuthorization[]>;
  /**
   * Every authorization a grant was claimed under for this idempotency key,
   * across intents, oldest first. Optional: a journal without it leaves the
   * key's single use to the provider's own idempotency facility.
   */
  dispatchedUnder?(idempotencyKey: string): Promise<readonly DispatchedAuthorization[]>;
  close(): void;
}

/** The journal's refusal of a second claim under one idempotency key. */
export const IDEMPOTENCY_KEY_DISPATCHED = "IDEMPOTENCY_KEY_DISPATCHED";

/** Folds a stream of records into the attempts still open, oldest first. */
export function openAttemptsFrom(records: Iterable<JournalRecord>): readonly OpenAttempt[] {
  const open = new Map<string, OpenAttempt>();
  for (const record of records) {
    if (record.record === "ATTEMPT_OPENED") {
      open.set(record.intent_id, {
        intentId: record.intent_id,
        intentHash: record.intent_hash,
        idempotencyKey: record.idempotency_key,
        openedAt: record.at,
        decisionId: record.decision_id,
        dossierId: record.dossier_id,
        grantId: null,
        expiresAt: null,
        callerPrincipal: record.caller_principal,
        state: "OPENED",
        intent: record.intent,
      });
      continue;
    }
    if (record.record === "GRANT_CLAIMED") {
      const attempt = open.get(record.intent_id);
      if (attempt !== undefined) {
        open.set(record.intent_id, {
          ...attempt,
          grantId: record.grant_id,
          expiresAt: record.expires_at,
          state: "CLAIMED",
        });
      }
      continue;
    }
    open.delete(record.intent_id);
  }
  return [...open.values()];
}

/**
 * Folds a stream of records into the authorizations one intent was
 * dispatched under, oldest first. Only a claimed attempt was dispatched: one
 * opened and never claimed consumed no grant, and a claim with no opening
 * record names no decision, so neither is anything to reconcile. Closing and
 * reconciling records do not change what an attempt was dispatched under;
 * a closing record that names the platform's reference adds it to the claim
 * it closes, the latest one, so a reconciliation can look the attempt up by
 * it.
 */
export function authorizationsFrom(
  records: Iterable<JournalRecord>,
  intentId: string,
): readonly DispatchedAuthorization[] {
  const dispatched: DispatchedAuthorization[] = [];
  let opened: Extract<JournalRecord, { record: "ATTEMPT_OPENED" }> | null = null;
  for (const record of records) {
    if (record.intent_id !== intentId) continue;
    if (record.record === "ATTEMPT_OPENED") opened = record;
    if (record.record === "GRANT_CLAIMED" && opened !== null) {
      dispatched.push({
        decisionId: opened.decision_id,
        dossierId: opened.dossier_id,
        grantId: record.grant_id,
        intentHash: record.intent_hash,
        expiresAt: record.expires_at,
      });
    }
    const latest = dispatched.at(-1);
    if (
      record.record === "ATTEMPT_CLOSED" &&
      record.provider_reference !== undefined &&
      latest !== undefined &&
      latest.intentHash === record.intent_hash
    ) {
      dispatched[dispatched.length - 1] = {
        ...latest,
        providerReference: record.provider_reference,
      };
    }
  }
  return dispatched;
}

/**
 * Folds a stream of records into the authorizations claimed under one
 * idempotency key, oldest first, whichever intent each was opened for. The
 * claim record names the key it was claimed under; the decision comes from
 * the opening record of the same intent, as in `authorizationsFrom`.
 */
export function dispatchedUnderFrom(
  records: Iterable<JournalRecord>,
  idempotencyKey: string,
): readonly DispatchedAuthorization[] {
  const dispatched: DispatchedAuthorization[] = [];
  const opened = new Map<string, Extract<JournalRecord, { record: "ATTEMPT_OPENED" }>>();
  for (const record of records) {
    if (record.record === "ATTEMPT_OPENED") opened.set(record.intent_id, record);
    if (record.record !== "GRANT_CLAIMED" || record.idempotency_key !== idempotencyKey) continue;
    const opening = opened.get(record.intent_id);
    if (opening === undefined) continue;
    dispatched.push({
      decisionId: opening.decision_id,
      dossierId: opening.dossier_id,
      grantId: record.grant_id,
      intentHash: record.intent_hash,
      expiresAt: record.expires_at,
    });
  }
  return dispatched;
}
