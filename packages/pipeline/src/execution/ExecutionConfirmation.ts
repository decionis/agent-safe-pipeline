import { z } from "zod";
import type { CapturedIntent } from "../intent/ExecutionIntent.js";
import { batchStatusOf, isItemKey, type BatchStatus } from "./BatchOutcome.js";
import type {
  AuthorityEffectEvidence,
  ExecutionFinalization,
  VerifiedAuthorization,
} from "./AuthorizationVerifier.js";
import type {
  ConfirmationItem,
  EffectConfirmationStatus,
  JournaledConfirmation,
} from "./ExecutionJournal.js";
import type { ExecutionRecoveryReference } from "./ExecutionOutcome.js";
import {
  providerReferenceOf,
  type BatchItemStatus,
  type ConfirmationCapability,
  type NativeExecutor,
} from "./NativeExecutor.js";

/** The longest a commit's evidence may be waited for: seven days. */
export const CONFIRMATION_DEADLINE_MAX_MS = 7 * 24 * 60 * 60 * 1_000;

/** Why the runner did not ask: nothing about the attempt changed. */
export type ConfirmationRefusal =
  | "CONFIRMATION_UNSUPPORTED"
  | "CONFIRMATION_NOT_PENDING"
  | "CONFIRMATION_BINDING_MISMATCH"
  | "JOURNAL_UNAVAILABLE";

/**
 * What one check of a commit's evidence came to. `PENDING` carries when to
 * ask again; the others settled it, and a settled confirmation is never
 * asked about again. `items` is every item of a batch, as it now stands, and
 * empty for one call.
 */
export type ExecutionConfirmationResult<TResult = unknown> =
  | { readonly status: "REFUSED"; readonly reason: ConfirmationRefusal }
  | {
      readonly status: EffectConfirmationStatus;
      /** Which check this was, from 1. */
      readonly attempt: number;
      /** Why it settled as it did, when it did not settle as `CONFIRMED`; null otherwise. */
      readonly reason: string | null;
      /** When to ask again; null once settled. */
      readonly nextCheckAt: string | null;
      readonly deadlineAt: string;
      readonly items: readonly ConfirmationItem[];
      /** The executor's own record of what it read, when it kept one. */
      readonly result: TResult | null;
      readonly authorization: VerifiedAuthorization;
      /** Whether the authority recorded a settled confirmation; null when there was nothing to report. */
      readonly finalization: ExecutionFinalization | null;
    };

/** A pending confirmation, as a restart finds it. */
export interface PendingConfirmation {
  readonly intentId: string;
  readonly intentHash: string;
  /**
   * The intent the attempt was opened for, read back from the journal and
   * re-hashed: what `confirm` is called with. Null when the journal no longer
   * holds it, or it no longer hashes to `intentHash`.
   */
  readonly captured: CapturedIntent | null;
  readonly nextCheckAt: string;
  readonly deadlineAt: string;
  readonly attempts: number;
  /** Whether the next check is due now. */
  readonly due: boolean;
}

/** What one check decided, before it is journaled, reported or returned. */
export interface ConfirmationStep {
  readonly status: EffectConfirmationStatus;
  readonly reason: string | null;
  readonly nextCheckAt: string | null;
  /** Every item, as it now stands. */
  readonly items: readonly ConfirmationItem[];
  /** The items this check settled, for the journal. */
  readonly settled: readonly ConfirmationItem[];
  readonly evidence: AuthorityEffectEvidence | undefined;
  readonly result: unknown;
}

const CODE = /^[A-Z][A-Z0-9_]{1,63}$/;
const SHA256 = /^sha256:[0-9a-f]{64}$/;
const INSTANT = z.string().datetime();

/**
 * What the authority stated about a claim, as a pending confirmation's
 * journal record carries it: each field only when it is one the record can
 * hold, because a record the journal refuses would lose the confirmation for
 * the sake of evidence that decides nothing.
 */
export function claimEvidenceOf(authorization: VerifiedAuthorization): {
  readonly claimed_at?: string;
  readonly binding_digest?: string;
  readonly nonce_digest?: string;
} {
  const { claimedAt, bindingDigest, nonceDigest } = authorization;
  return {
    ...(INSTANT.safeParse(claimedAt).success ? { claimed_at: claimedAt } : {}),
    ...(SHA256.test(String(bindingDigest)) ? { binding_digest: bindingDigest } : {}),
    ...(SHA256.test(String(nonceDigest)) ? { nonce_digest: nonceDigest } : {}),
  };
}

/**
 * The grant a pending commit was made under, rebuilt from the journal's
 * record of it, with the claim the authority stated when it stated it.
 */
export function confirmationAuthorization(state: JournaledConfirmation): VerifiedAuthorization {
  return Object.freeze({
    decisionId: state.decisionId,
    dossierId: state.dossierId,
    grantId: state.grantId,
    intentHash: state.intentHash,
    expiresAt: state.expiresAt,
    ...(state.claimedAt === null ? {} : { claimedAt: state.claimedAt }),
    ...(state.bindingDigest === null ? {} : { bindingDigest: state.bindingDigest }),
    ...(state.nonceDigest === null ? {} : { nonceDigest: state.nonceDigest }),
  });
}

/** The attempt a pending commit was dispatched as, as its `agent-safe.recovery/1` binding. */
export function confirmationDispatch(state: JournaledConfirmation): ExecutionRecoveryReference {
  return Object.freeze({
    version: "agent-safe.recovery/1",
    decisionId: state.decisionId,
    dossierId: state.dossierId,
    grantId: state.grantId,
    intentHash: state.intentHash,
    expiresAt: state.expiresAt,
    idempotencyKey: state.idempotencyKey,
  });
}

/**
 * The window an executor declared, or null when it declared none it can be
 * held to: a deadline of a whole number of milliseconds up to seven days, and
 * an interval of at least one millisecond and no longer than the deadline.
 * An executor that implements no `confirm` declares nothing either.
 */
export function confirmationWindowOf(
  executor: Pick<NativeExecutor, "confirmation" | "confirm">,
): ConfirmationCapability | null {
  const window = executor.confirmation;
  if (window === undefined || executor.confirm === undefined) return null;
  const { deadlineMs, intervalMs } = window;
  if (!Number.isInteger(deadlineMs) || !Number.isInteger(intervalMs)) return null;
  // An interval of at least one millisecond, no longer than the deadline,
  // holds the deadline to at least one millisecond too.
  if (deadlineMs > CONFIRMATION_DEADLINE_MAX_MS) return null;
  if (intervalMs < 1 || intervalMs > deadlineMs) return null;
  return { deadlineMs, intervalMs };
}

/**
 * When to ask next: when the executor asked to be asked, if it named a time
 * it could be held to, else one interval from now; never before now and
 * never after the deadline, where the next check settles the confirmation
 * without asking.
 */
export function nextCheckOf(
  requested: unknown,
  now: number,
  intervalMs: number,
  deadline: number,
): string {
  const at = typeof requested === "string" ? Date.parse(requested) : Number.NaN;
  const next = Number.isNaN(at) ? now + intervalMs : Math.max(at, now);
  return new Date(Math.min(next, deadline)).toISOString();
}

/**
 * The deadline passed with evidence still missing: every item still waiting
 * is `INDETERMINATE`, and so is the confirmation. The executor is not asked:
 * a check after the deadline could only be read as one nobody may act on.
 */
export function confirmationAtDeadline(state: JournaledConfirmation): ConfirmationStep {
  const settled = state.items
    .filter((item) => item.confirmation === "PENDING")
    .map((item) => ({ ...item, confirmation: "INDETERMINATE" as const }));
  return {
    status: "INDETERMINATE",
    reason: "CONFIRMATION_DEADLINE_PASSED",
    nextCheckAt: null,
    items: merge(state.items, settled),
    settled,
    evidence: undefined,
    result: null,
  };
}

/**
 * What an executor's answer settles. An answer that is not one (not an
 * object, an unknown status, an item the confirmation is not waiting for, an
 * item named twice) is an answer nobody can read: it settles nothing, and
 * the confirmation stays pending until the next check or the deadline,
 * because silence is never evidence (BEAP-L3-EFF-47: an observation is
 * admitted whole or not at all).
 */
export function confirmationAnswer(
  state: JournaledConfirmation,
  answer: unknown,
  now: number,
  window: ConfirmationCapability,
): ConfirmationStep {
  const deadline = Date.parse(state.deadlineAt);
  const unreadable: ConfirmationStep = {
    status: "PENDING",
    reason: "CONFIRMATION_UNREADABLE",
    nextCheckAt: nextCheckOf(null, now, window.intervalMs, deadline),
    items: state.items,
    settled: [],
    evidence: undefined,
    result: null,
  };
  if (typeof answer !== "object" || answer === null) return unreadable;
  const read = answer as Record<string, unknown>;
  const status = read["status"];
  if (status !== "CONFIRMED" && status !== "FAILED" && status !== "PENDING") return unreadable;
  const evidence = read["evidence"] as AuthorityEffectEvidence | undefined;
  const result = read["result"] ?? null;
  const reason = read["reason"];
  const refusal = typeof reason === "string" && CODE.test(reason) ? reason : "PROVIDER_REFUSED";
  // One call has no items, so an answer's items say nothing about it.
  if (state.items.length === 0) {
    if (status === "PENDING") return pending(state, read, now, window, deadline, []);
    return {
      status,
      reason: status === "FAILED" ? refusal : null,
      nextCheckAt: null,
      items: [],
      settled: [],
      evidence,
      result,
    };
  }
  const settled = settledItems(state, read);
  if (settled === null) return unreadable;
  const items = merge(state.items, settled);
  if (items.some((item) => item.confirmation === "PENDING")) {
    return pending(state, read, now, window, deadline, settled);
  }
  const outcome = confirmationOfBatch(items);
  return {
    status: outcome,
    reason: outcome === "PARTIAL" ? "BATCH_PARTIAL" : outcome === "FAILED" ? refusal : null,
    nextCheckAt: null,
    items,
    settled,
    evidence,
    result,
  };
}

/**
 * A settled batch, read through the same rule as its commit: each item's
 * commit status as its evidence left it (a commit the evidence refuted is a
 * failure, one it never settled is unknown), and the action's status derived
 * from those. A batch whose every item committed and was confirmed is
 * `CONFIRMED`.
 */
export function confirmationOfBatch(items: readonly ConfirmationItem[]): EffectConfirmationStatus {
  const status: BatchStatus = batchStatusOf(items.map(effectiveStatus));
  return status === "COMMITTED" ? "CONFIRMED" : status;
}

/** An item's commit status as its evidence left it. */
export function effectiveStatus(item: ConfirmationItem): BatchItemStatus {
  if (item.confirmation === "FAILED") return "FAILED";
  if (item.confirmation === "INDETERMINATE") return "INDETERMINATE";
  return item.status;
}

function pending(
  state: JournaledConfirmation,
  read: Record<string, unknown>,
  now: number,
  window: ConfirmationCapability,
  deadline: number,
  settled: readonly ConfirmationItem[],
): ConfirmationStep {
  return {
    status: "PENDING",
    reason: null,
    nextCheckAt: nextCheckOf(read["nextCheckAt"], now, window.intervalMs, deadline),
    items: merge(state.items, settled),
    settled,
    evidence: undefined,
    result: null,
  };
}

/**
 * The items an answer settles. Without `items`, a `CONFIRMED` or `FAILED`
 * answer settles every item still waiting, and a `PENDING` one none; with
 * them, each names an item still waiting, once, and says how it settled. Null
 * when any of them cannot be read.
 */
function settledItems(
  state: JournaledConfirmation,
  read: Record<string, unknown>,
): readonly ConfirmationItem[] | null {
  const waiting = new Map(
    state.items.filter((item) => item.confirmation === "PENDING").map((item) => [item.key, item]),
  );
  const answers = read["items"];
  if (answers === undefined) {
    const status = read["status"];
    if (status === "PENDING") return [];
    return [...waiting.values()].map((item) => ({
      ...item,
      confirmation: status as "CONFIRMED" | "FAILED",
    }));
  }
  if (!Array.isArray(answers)) return null;
  const settled: ConfirmationItem[] = [];
  const seen = new Set<string>();
  for (const candidate of answers as readonly unknown[]) {
    if (typeof candidate !== "object" || candidate === null) return null;
    const answer = candidate as Record<string, unknown>;
    const key = answer["key"];
    const status = answer["status"];
    if (!isItemKey(key) || seen.has(key)) return null;
    const item = waiting.get(key);
    if (item === undefined) return null;
    if (status !== "CONFIRMED" && status !== "FAILED" && status !== "PENDING") return null;
    seen.add(key);
    if (status === "PENDING") continue;
    settled.push({
      ...item,
      confirmation: status,
      providerReference: providerReferenceOf(answer["providerReference"]) ?? item.providerReference,
    });
  }
  return settled;
}

function merge(
  items: readonly ConfirmationItem[],
  settled: readonly ConfirmationItem[],
): readonly ConfirmationItem[] {
  const byKey = new Map(settled.map((item) => [item.key, item]));
  return items.map((item) => byKey.get(item.key) ?? item);
}
