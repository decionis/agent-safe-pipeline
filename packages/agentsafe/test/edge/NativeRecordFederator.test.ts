import { randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildNativeRecord, nativeRecordKey } from "../../src/edge/NativeRecord.js";
import { NativeRecordFederator } from "../../src/edge/NativeRecordFederator.js";
import { DEAD_LETTER_FILE, NativeRecordOutbox } from "../../src/edge/NativeRecordOutbox.js";
import { collectedEvents } from "../support/Environment.js";
import { edgeDecision, RECORD_KEY_PEM } from "../support/EdgeRecords.js";

const INSTALLATION = "branch-7.executor-0";
const API_KEY = "synthetic-runtime-key";
const key = nativeRecordKey(RECORD_KEY_PEM);

interface Sent {
  readonly url: string;
  readonly authorization: string;
  readonly installation_id: string;
  readonly ids: string[];
}

type Answer = (records: Record<string, unknown>[], call: number) => Response;

/** Seals everything it is sent, unless a test answers otherwise. */
const sealAll: Answer = (records) =>
  Response.json({
    installation_id: INSTALLATION,
    results: records.map((record) => ({ record_id: record["record_id"], status: "sealed" })),
  });

function harness(count: number, answer: Answer = sealAll) {
  const dir = join(mkdtempSync(join(tmpdir(), "edge-federator-")), "edge");
  const outbox = new NativeRecordOutbox(dir, INSTALLATION, "company-1");
  const queued: string[] = [];
  for (let index = 0; index < count; index += 1) {
    const recordId = randomUUID();
    const built = buildNativeRecord({
      decision: edgeDecision(),
      decidedAt: "2026-12-06T10:00:00.000Z",
      tenant: "tenant-1",
      company: "company-1",
      prev: outbox.head,
      key,
      recordId,
    });
    outbox.append(built.record, built.digest);
    queued.push(recordId);
  }
  const sent: Sent[] = [];
  const fetch = (async (url: string, init: RequestInit) => {
    const body = JSON.parse(String(init.body)) as {
      installation_id: string;
      records: Record<string, unknown>[];
    };
    sent.push({
      url,
      authorization: (init.headers as Record<string, string>)["authorization"] ?? "",
      installation_id: body.installation_id,
      ids: body.records.map((record) => String(record["record_id"])),
    });
    return answer(body.records, sent.length);
  }) as typeof globalThis.fetch;
  const lines: string[] = [];
  const federator = new NativeRecordFederator({
    baseUrl: "https://api.decionis.example/",
    installationId: INSTALLATION,
    apiKey: () => API_KEY,
    fetch,
    outbox,
    events: collectedEvents(lines),
    clock: () => Date.parse("2026-12-06T11:00:00.000Z"),
  });
  const events = () =>
    lines
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .filter((line) => String(line["event"]).startsWith("EDGE_RECORD"));
  return { dir, outbox, queued, sent, federator, events };
}

describe("NativeRecordFederator", () => {
  it("sends the queue in chain order, in batches of at most 100, to the installation's records endpoint", async () => {
    const { outbox, queued, sent, federator, events } = harness(250);
    const round = await federator.drain();
    expect(round).toEqual({ sealed: 250, duplicates: 0, deadLettered: 0, failure: null });
    expect(sent.map((call) => call.ids.length)).toEqual([100, 100, 50]);
    expect(sent.flatMap((call) => call.ids)).toEqual(queued);
    for (const call of sent) {
      expect(call.url).toBe("https://api.decionis.example/v1/native/records");
      expect(call.authorization).toBe(`Bearer ${API_KEY}`);
      expect(call.installation_id).toBe(INSTALLATION);
    }
    expect(outbox.backlog).toBe(0);
    expect(events()).toEqual([
      expect.objectContaining({
        event: "EDGE_RECORDS_FEDERATED",
        sealed: 250,
        duplicates: 0,
        dead_lettered: 0,
        backlog: 0,
      }),
    ]);
    // Nothing left: the next round sends nothing.
    await federator.drain();
    expect(sent).toHaveLength(3);
  });

  it("dead-letters a record Decionis refuses for good, never resends it, and goes on past it in order", async () => {
    const { dir, outbox, queued, sent, federator, events } = harness(3, (records) =>
      Response.json({
        results: records.map((record, index) => ({
          record_id: record["record_id"],
          status: index === 1 ? "rejected" : index === 2 ? "duplicate" : "sealed",
          error: index === 1 ? { code: "SIGNATURE_INVALID", message: "no" } : null,
        })),
      }),
    );
    expect(await federator.drain()).toEqual({
      sealed: 1,
      duplicates: 1,
      deadLettered: 1,
      failure: null,
    });
    expect(outbox.backlog).toBe(0);
    const dead = readFileSync(join(dir, DEAD_LETTER_FILE), "utf8").trim().split("\n");
    expect(dead.map((line) => JSON.parse(line) as Record<string, unknown>)).toEqual([
      expect.objectContaining({ record_id: queued[1], code: "SIGNATURE_INVALID" }),
    ]);
    expect(events()).toEqual([
      expect.objectContaining({
        event: "EDGE_RECORD_DEAD_LETTERED",
        record_id: queued[1],
        code: "SIGNATURE_INVALID",
      }),
      expect.objectContaining({ event: "EDGE_RECORDS_FEDERATED", dead_lettered: 1 }),
    ]);
    await federator.drain();
    expect(sent).toHaveLength(1);
  });

  it("stops at the first record Decionis could not seal yet, and starts there next round", async () => {
    const { outbox, queued, sent, federator, events } = harness(4, (records, call) =>
      Response.json({
        results: records.map((record, index) => ({
          record_id: record["record_id"],
          ...(call === 1 && index === 2
            ? { status: "rejected", error: { code: "SEAL_UNAVAILABLE" } }
            : { status: "sealed", error: null }),
        })),
      }),
    );
    expect(await federator.drain()).toMatchObject({ sealed: 2, failure: "SEAL_UNAVAILABLE" });
    expect(outbox.backlog).toBe(2);
    expect(events()).toContainEqual(
      expect.objectContaining({
        event: "EDGE_RECORDS_FEDERATION_FAILED",
        code: "SEAL_UNAVAILABLE",
        backlog: 2,
      }),
    );
    expect(await federator.drain()).toMatchObject({ sealed: 2, failure: null });
    expect(sent[1]?.ids).toEqual(queued.slice(2));
    expect(outbox.backlog).toBe(0);
  });

  it("keeps the whole batch when it was not answered, with Decionis's code or the status", async () => {
    const cases: [Answer, string][] = [
      [
        () => Response.json({ error: "INSTALLATION_NOT_REGISTERED" }, { status: 404 }),
        "INSTALLATION_NOT_REGISTERED",
      ],
      [() => Response.json({ error: "FORBIDDEN" }, { status: 403 }), "FORBIDDEN"],
      [() => new Response("<html>bad gateway</html>", { status: 502 }), "EDGE_RECORDS_HTTP_502"],
      [
        () => Response.json({ error: "not a code, a sentence" }, { status: 400 }),
        "EDGE_RECORDS_HTTP_400",
      ],
      [() => Response.json({ results: [] }), "EDGE_RECORDS_RESPONSE_INVALID"],
      [
        (records) =>
          Response.json({
            results: [...records].reverse().map((record) => ({
              record_id: record["record_id"],
              status: "sealed",
            })),
          }),
        "EDGE_RECORDS_RESPONSE_INVALID",
      ],
      [
        (records) =>
          Response.json({
            results: records.map((record) => ({ record_id: record["record_id"], status: "ok" })),
          }),
        "EDGE_RECORDS_RESPONSE_INVALID",
      ],
      [
        () => {
          throw new Error("connection reset");
        },
        "EDGE_RECORDS_SEND_FAILED",
      ],
    ];
    for (const [answer, code] of cases) {
      const { outbox, federator, events } = harness(2, answer);
      expect(await federator.drain(), code).toMatchObject({ sealed: 0, failure: code });
      expect(outbox.backlog).toBe(2);
      expect(events()).toEqual([
        expect.objectContaining({ event: "EDGE_RECORDS_FEDERATION_FAILED", code, backlog: 2 }),
      ]);
      expect(JSON.stringify(events())).not.toContain(API_KEY);
    }
  });

  it("joins a round already running rather than sending the same batch twice", async () => {
    const { sent, federator } = harness(3);
    const [first, second] = await Promise.all([federator.drain(), federator.drain()]);
    expect(first).toEqual(second);
    expect(sent).toHaveLength(1);
  });
});
