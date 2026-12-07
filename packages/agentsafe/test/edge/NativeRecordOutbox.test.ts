import { randomUUID } from "node:crypto";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildNativeRecord, nativeRecordKey } from "../../src/edge/NativeRecord.js";
import {
  DEAD_LETTER_FILE,
  NativeRecordOutbox,
  OUTBOX_FILE,
  OUTBOX_STATE_FILE,
  OutboxError,
} from "../../src/edge/NativeRecordOutbox.js";
import { edgeDecision, RECORD_KEY_PEM } from "../support/EdgeRecords.js";

const key = nativeRecordKey(RECORD_KEY_PEM);

function directory(): string {
  return join(mkdtempSync(join(tmpdir(), "edge-outbox-")), "edge");
}

function open(dir: string, installation = "branch-7.executor-0", company = "company-1") {
  return new NativeRecordOutbox(dir, installation, company);
}

/** Queues `count` records chained on the outbox's head, as the runtime does. */
function queue(outbox: NativeRecordOutbox, count: number): string[] {
  const ids: string[] = [];
  for (let index = 0; index < count; index += 1) {
    const recordId = randomUUID();
    const { record, digest } = buildNativeRecord({
      decision: edgeDecision({ decision_id: `edge:${recordId}` }),
      decidedAt: "2026-12-06T10:00:00.000Z",
      tenant: "tenant-1",
      company: "company-1",
      prev: outbox.head,
      key,
      recordId,
    });
    outbox.append(record, digest);
    ids.push(recordId);
  }
  return ids;
}

const ids = (batch: { records: readonly Record<string, unknown>[] }): unknown[] =>
  batch.records.map((record) => record["record_id"]);

describe("NativeRecordOutbox", () => {
  it("hands out the queue front first, chained, and keeps the head across a restart", () => {
    const dir = directory();
    const outbox = open(dir);
    expect(outbox.head).toBeNull();
    const queued = queue(outbox, 5);
    expect(outbox.backlog).toBe(5);
    const batch = outbox.next(3, 1 << 20);
    expect(ids(batch)).toEqual(queued.slice(0, 3));
    expect(batch.records[0]?.["prev_record_digest"]).toBeNull();
    for (let index = 1; index < batch.records.length; index += 1) {
      expect(batch.records[index]?.["prev_record_digest"]).toMatch(/^sha256:/);
    }
    const head = outbox.head;
    outbox.close();

    const reopened = open(dir);
    expect(reopened.head).toBe(head);
    expect(reopened.backlog).toBe(5);
    expect(ids(reopened.next(10, 1 << 20))).toEqual(queued);
  });

  it("drops only a settled front, and empties the file once all is settled, keeping the head", () => {
    const dir = directory();
    const outbox = open(dir);
    const queued = queue(outbox, 4);
    const head = outbox.head;
    const first = outbox.next(2, 1 << 20);
    outbox.settle(first, 1, [], "2026-12-06T10:01:00.000Z");
    expect(outbox.backlog).toBe(3);
    expect(ids(outbox.next(10, 1 << 20))).toEqual(queued.slice(1));
    const rest = outbox.next(10, 1 << 20);
    outbox.settle(rest, 3, [], "2026-12-06T10:01:00.000Z");
    expect(outbox.backlog).toBe(0);
    expect(readFileSync(join(dir, OUTBOX_FILE), "utf8")).toBe("");
    expect(JSON.parse(readFileSync(join(dir, OUTBOX_STATE_FILE), "utf8"))).toMatchObject({
      head,
      settled_bytes: 0,
    });
    outbox.close();
    const reopened = open(dir);
    expect(reopened.head).toBe(head);
    // The next record continues the chain from the last one sent.
    queue(reopened, 1);
    expect(reopened.next(1, 1 << 20).records[0]?.["prev_record_digest"]).toBe(head);
  });

  it("keeps a batch within its byte budget, but always hands out at least one record", () => {
    const outbox = open(directory());
    queue(outbox, 3);
    expect(outbox.next(100, 1).records).toHaveLength(1);
    const [first = 0, second = 0] = outbox.next(2, 1 << 20).sizes;
    expect(outbox.next(100, first + second).records).toHaveLength(2);
    expect(outbox.next(100, first + second - 1).records).toHaveLength(1);
  });

  it("writes each dead letter, with its code, before the record leaves the queue", () => {
    const dir = directory();
    const outbox = open(dir);
    const queued = queue(outbox, 2);
    const batch = outbox.next(2, 1 << 20);
    outbox.settle(
      batch,
      2,
      [{ record: batch.records[0] as Record<string, unknown>, code: "SIGNATURE_INVALID" }],
      "2026-12-06T10:02:00.000Z",
    );
    const dead = readFileSync(join(dir, DEAD_LETTER_FILE), "utf8").trim().split("\n");
    expect(dead).toHaveLength(1);
    expect(JSON.parse(dead[0] ?? "null")).toMatchObject({
      at: "2026-12-06T10:02:00.000Z",
      record_id: queued[0],
      code: "SIGNATURE_INVALID",
      record: { record_id: queued[0], schema: "decionis.native-record/1" },
    });
  });

  it("cuts a line a crash left half-written, and refuses a state file it cannot read", () => {
    const dir = directory();
    const outbox = open(dir);
    const queued = queue(outbox, 2);
    const head = outbox.head;
    outbox.settle(outbox.next(1, 1 << 20), 1, [], "2026-12-06T10:03:00.000Z");
    outbox.close();
    appendFileSync(join(dir, OUTBOX_FILE), '{"record_id":"half-writ');
    const repaired = open(dir);
    expect(repaired.head).toBe(head);
    expect(ids(repaired.next(10, 1 << 20))).toEqual(queued.slice(1));
    repaired.close();

    // A state file that is there but unreadable is a refusal, never a guess.
    writeFileSync(join(dir, OUTBOX_STATE_FILE), "");
    expect(() => open(dir)).toThrow(OutboxError);
    writeFileSync(join(dir, OUTBOX_STATE_FILE), "{}");
    expect(() => open(dir)).toThrow("EDGE_RECORDS_OUTBOX_CORRUPT");
  });

  it("resends the whole queue when the state file is gone: Decionis answers what it holds as duplicates", () => {
    const dir = directory();
    const outbox = open(dir);
    const queued = queue(outbox, 3);
    outbox.settle(outbox.next(2, 1 << 20), 2, [], "2026-12-06T10:04:00.000Z");
    outbox.close();
    rmSync(join(dir, OUTBOX_STATE_FILE));
    const reopened = open(dir);
    expect(ids(reopened.next(10, 1 << 20))).toEqual(queued);
  });

  it("refuses to start another installation's chain over records still queued, and starts afresh once none are", () => {
    const dir = directory();
    const outbox = open(dir);
    queue(outbox, 1);
    outbox.close();
    expect(() => open(dir, "branch-8.executor-0")).toThrow(
      "EDGE_RECORDS_OUTBOX_OTHER_INSTALLATION",
    );
    expect(() => open(dir, "branch-7.executor-0", "company-2")).toThrow(
      "EDGE_RECORDS_OUTBOX_OTHER_INSTALLATION",
    );
    const same = open(dir);
    same.settle(same.next(1, 1 << 20), 1, [], "2026-12-06T10:05:00.000Z");
    same.close();
    const other = open(dir, "branch-8.executor-0");
    expect(other.head).toBeNull();
    expect(other.backlog).toBe(0);
  });
});
