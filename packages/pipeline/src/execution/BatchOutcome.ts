import {
  providerReferenceOf,
  type BatchItemEvidence,
  type BatchItemOutcome,
  type BatchItemStatus,
} from "./NativeExecutor.js";

/**
 * What a governed action that made several platform calls did, as a whole:
 *
 * - `COMMITTED`: every item committed;
 * - `INDETERMINATE`: at least one item's outcome is unknown, whatever the rest
 *   did, because the action cannot be described without it;
 * - `FAILED`: no item committed: each was refused or never sent;
 * - `PARTIAL`: some items committed and the others were refused or never
 *   sent. The word is the governed plan's (a plan is `PARTIAL` once a step
 *   failed after others committed), for the same fact one level down.
 */
export type BatchStatus = "COMMITTED" | "FAILED" | "INDETERMINATE" | "PARTIAL";

/** The most items one action may report, whatever an executor declares. */
export const BATCH_ITEMS_MAX = 1_000;

/** The longest item key. */
export const BATCH_ITEM_KEY_MAX_LENGTH = 200;

const STATUSES: ReadonlySet<string> = new Set(["COMMITTED", "FAILED", "INDETERMINATE", "SKIPPED"]);
const METHODS: ReadonlySet<string> = new Set([
  "DOWNSTREAM_ACK",
  "READ_AFTER_WRITE",
  "EVENT_CONFIRMATION",
  "STATE_RECONCILIATION",
  "SIGNED_RECEIPT",
  "EXTERNAL_ATTESTATION",
  "HUMAN_VALIDATION",
]);
const CODE = /^[A-Z][A-Z0-9_]{1,63}$/;
const SHA256 = /^sha256:[0-9a-f]{64}$/;

/** A batch the runner could read: its derived status and its items, copied field by field. */
export interface BatchSummary {
  readonly status: BatchStatus;
  readonly items: readonly BatchItemOutcome[];
}

/** How many items ended each way, as an evidence line carries them. */
export interface BatchCounts {
  readonly items: number;
  readonly committed: number;
  readonly failed: number;
  readonly indeterminate: number;
  readonly skipped: number;
}

/**
 * The action's status, derived from its items' and from nothing else, in
 * this order: any unknown item makes the action unknown; every item committed
 * is a commit; none committed is a failure; anything else is partial. No
 * items at all describes nothing, so nothing is known.
 */
export function batchStatusOf(statuses: readonly BatchItemStatus[]): BatchStatus {
  if (statuses.length === 0 || statuses.includes("INDETERMINATE")) return "INDETERMINATE";
  const committed = statuses.filter((status) => status === "COMMITTED").length;
  if (committed === statuses.length) return "COMMITTED";
  if (committed === 0) return "FAILED";
  return "PARTIAL";
}

/**
 * The items an executor reported, read the way the runner reads any answer:
 * a list that is not one, is empty or longer than the executor declared (or
 * than 1,000), repeats a key, or names a status the contract does not have
 * cannot be read, and is null, which the runner treats as an answer nobody
 * can read. What an item may carry beyond its key and status is evidence:
 * a reference, a code or an evidence block that is not well formed is
 * dropped rather than refused, because none of them decides an outcome.
 */
export function batchOf(items: unknown, maxItems: number): BatchSummary | null {
  const limit = Math.min(maxItems, BATCH_ITEMS_MAX);
  if (!Array.isArray(items) || items.length === 0 || items.length > limit) return null;
  const keys = new Set<string>();
  const read: BatchItemOutcome[] = [];
  for (const candidate of items as readonly unknown[]) {
    const item = itemOf(candidate);
    if (item === null || keys.has(item.key)) return null;
    keys.add(item.key);
    read.push(item);
  }
  return Object.freeze({
    status: batchStatusOf(read.map((item) => item.status)),
    items: Object.freeze(read),
  });
}

/** How many items ended each way. */
export function batchCountsOf(items: readonly { readonly status: BatchItemStatus }[]): BatchCounts {
  const count = (status: BatchItemStatus): number =>
    items.filter((item) => item.status === status).length;
  return {
    items: items.length,
    committed: count("COMMITTED"),
    failed: count("FAILED"),
    indeterminate: count("INDETERMINATE"),
    skipped: count("SKIPPED"),
  };
}

/** An item key: a string of 1 to 200 characters with no control character. */
export function isItemKey(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0) return false;
  if (value.length > BATCH_ITEM_KEY_MAX_LENGTH) return false;
  for (const character of value) {
    const unit = character.charCodeAt(0);
    if (unit < 0x20 || unit === 0x7f) return false;
  }
  return true;
}

function itemOf(candidate: unknown): BatchItemOutcome | null {
  if (typeof candidate !== "object" || candidate === null) return null;
  const item = candidate as Record<string, unknown>;
  const key = item["key"];
  const status = item["status"];
  if (!isItemKey(key) || !STATUSES.has(status as string)) return null;
  const providerReference = providerReferenceOf(item["providerReference"]);
  const reason = item["reason"];
  const evidence = evidenceOf(item["evidence"]);
  return Object.freeze({
    key,
    status: status as BatchItemStatus,
    ...(providerReference === null ? {} : { providerReference }),
    ...(typeof reason === "string" && CODE.test(reason) ? { reason } : {}),
    ...(evidence === null ? {} : { evidence }),
    ...(status === "COMMITTED" && item["confirmation"] === "PENDING"
      ? { confirmation: "PENDING" as const }
      : {}),
  });
}

function evidenceOf(candidate: unknown): BatchItemEvidence | null {
  if (typeof candidate !== "object" || candidate === null) return null;
  const evidence = candidate as Record<string, unknown>;
  const method = evidence["method"];
  const observedAt = evidence["observedAt"];
  const digest = evidence["digest"];
  if (!METHODS.has(method as string)) return null;
  if (typeof observedAt !== "string" || Number.isNaN(Date.parse(observedAt))) return null;
  if (digest !== null && (typeof digest !== "string" || !SHA256.test(digest))) return null;
  return Object.freeze({
    method: method as BatchItemEvidence["method"],
    observedAt,
    digest: digest as BatchItemEvidence["digest"],
  });
}
