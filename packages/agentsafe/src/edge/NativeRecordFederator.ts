import type { FetchLike } from "../handlers/HandlerRegistration.js";
import type { SecurityEvents } from "../incident/SecurityEvents.js";
import { withoutTrailingSlash } from "./Entitlement.js";
import type { DeadLetter, NativeRecordOutbox } from "./NativeRecordOutbox.js";

/** Decionis seals at most this many records per request. */
export const FEDERATION_BATCH_RECORDS = 100;
/** Kept under Decionis's 1 MiB request limit, whatever the records' sizes. */
export const FEDERATION_BATCH_BYTES = 768 * 1024;
/** Batches sent in one round, so a long backlog drains without holding the timer forever. */
const MAX_BATCHES_PER_ROUND = 20;
const TIMEOUT_MS = 15_000;

/**
 * Refusals that say Decionis could not seal right now, not that the record is
 * wrong: the record stays at the front of the queue and is sent again.
 */
const RETRYABLE_REFUSALS: ReadonlySet<string> = new Set(["SEAL_UNAVAILABLE"]);

const CODE = /^[A-Z][A-Z0-9_]{0,63}$/;

interface SealResult {
  readonly record_id?: unknown;
  readonly status?: unknown;
  readonly error?: { readonly code?: unknown } | null;
}

export interface NativeRecordFederatorOptions {
  readonly baseUrl: string;
  readonly installationId: string;
  /** The organisation's key, read at each request: it holds `native:records` for the installation. */
  readonly apiKey: () => string;
  /** The guarded fetch: records go to the authority's origin and nowhere else. */
  readonly fetch: FetchLike;
  readonly outbox: NativeRecordOutbox;
  readonly events: SecurityEvents;
  readonly clock: () => number;
}

/** What one round came to. */
export interface FederationRound {
  readonly sealed: number;
  readonly duplicates: number;
  readonly deadLettered: number;
  /** The batch failure that ended the round, or null when the queue was drained. */
  readonly failure: string | null;
}

/**
 * Sends the queued native records to Decionis (`POST /v1/native/records`),
 * front first, in batches of at most 100. Each answer is read record by
 * record, in order: a sealed or already-held record leaves the queue, a
 * record refused for good leaves it for the dead-letter file, and the first
 * record Decionis could not seal yet stops the round there, so the queue
 * only ever loses a contiguous front. A batch that was not answered at all
 * stays whole and is sent again next round; Decionis answers what it already
 * sealed as duplicates. Never throws, and never touches a decision.
 */
export class NativeRecordFederator {
  private inflight: Promise<FederationRound> | null = null;

  public constructor(private readonly options: NativeRecordFederatorOptions) {}

  /** One round; a round already running is joined rather than doubled. */
  public async drain(): Promise<FederationRound> {
    if (this.inflight !== null) return await this.inflight;
    this.inflight = this.round().finally(() => {
      this.inflight = null;
    });
    return await this.inflight;
  }

  private async round(): Promise<FederationRound> {
    const { outbox, events } = this.options;
    let sealed = 0;
    let duplicates = 0;
    let deadLettered = 0;
    let failure: string | null = null;
    for (let batches = 0; batches < MAX_BATCHES_PER_ROUND; batches += 1) {
      let batch;
      try {
        batch = outbox.next(FEDERATION_BATCH_RECORDS, FEDERATION_BATCH_BYTES);
      } catch {
        failure = "EDGE_RECORDS_OUTBOX_CORRUPT";
        break;
      }
      if (batch.records.length === 0) break;
      const answer = await this.send(batch.records);
      if (!answer.ok) {
        failure = answer.code;
        break;
      }
      let settled = 0;
      const dead: DeadLetter[] = [];
      let stopped: string | null = null;
      for (const [index, result] of answer.results.entries()) {
        const status = result.status;
        if (status === "sealed") sealed += 1;
        else if (status === "duplicate") duplicates += 1;
        else {
          const code =
            typeof result.error?.code === "string" && CODE.test(result.error.code)
              ? result.error.code
              : "EDGE_RECORD_REFUSED";
          if (RETRYABLE_REFUSALS.has(code)) {
            stopped = code;
            break;
          }
          const record = batch.records[index] as Record<string, unknown>;
          dead.push({ record, code });
        }
        settled += 1;
      }
      try {
        outbox.settle(batch, settled, dead, new Date(this.options.clock()).toISOString());
      } catch {
        failure = "EDGE_RECORDS_OUTBOX_WRITE_FAILED";
        break;
      }
      for (const letter of dead) {
        deadLettered += 1;
        events.emit({
          event: "EDGE_RECORD_DEAD_LETTERED",
          record_id: String(letter.record["record_id"]),
          code: letter.code,
        });
      }
      if (stopped !== null) {
        failure = stopped;
        break;
      }
    }
    if (failure !== null) {
      events.emit({
        event: "EDGE_RECORDS_FEDERATION_FAILED",
        code: failure,
        backlog: outbox.backlog,
      });
    }
    if (sealed + duplicates + deadLettered > 0) {
      events.emit({
        event: "EDGE_RECORDS_FEDERATED",
        sealed,
        duplicates,
        dead_lettered: deadLettered,
        backlog: outbox.backlog,
      });
    }
    return { sealed, duplicates, deadLettered, failure };
  }

  /**
   * One request. Its answer is used only when it names every record of the
   * batch, in the batch's order, with a status Decionis gives; anything else
   * is a batch that was not answered.
   */
  private async send(
    records: readonly Record<string, unknown>[],
  ): Promise<{ ok: true; results: readonly SealResult[] } | { ok: false; code: string }> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), TIMEOUT_MS);
    try {
      const response = await this.options.fetch(
        `${withoutTrailingSlash(this.options.baseUrl)}/v1/native/records`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${this.options.apiKey()}`,
            "content-type": "application/json",
            accept: "application/json",
          },
          body: JSON.stringify({ installation_id: this.options.installationId, records }),
          signal: controller.signal,
        },
      );
      let body: unknown = null;
      try {
        body = await response.json();
      } catch {
        // A body that is not JSON carries no code and no results.
      }
      if (response.status !== 200) {
        const error = (body as { error?: unknown } | null)?.error;
        return {
          ok: false,
          code:
            typeof error === "string" && CODE.test(error)
              ? error
              : `EDGE_RECORDS_HTTP_${response.status}`,
        };
      }
      const results = (body as { results?: unknown } | null)?.results;
      if (
        !Array.isArray(results) ||
        results.length !== records.length ||
        !results.every(
          (result: SealResult, index) =>
            result !== null &&
            typeof result === "object" &&
            result.record_id === records[index]?.["record_id"] &&
            (result.status === "sealed" ||
              result.status === "duplicate" ||
              result.status === "rejected"),
        )
      ) {
        return { ok: false, code: "EDGE_RECORDS_RESPONSE_INVALID" };
      }
      return { ok: true, results: results as SealResult[] };
    } catch {
      return { ok: false, code: "EDGE_RECORDS_SEND_FAILED" };
    } finally {
      clearTimeout(timeout);
    }
  }
}
