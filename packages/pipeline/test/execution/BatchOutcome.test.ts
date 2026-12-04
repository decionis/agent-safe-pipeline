import { describe, expect, it } from "vitest";
import {
  BATCH_ITEMS_MAX,
  BATCH_ITEM_KEY_MAX_LENGTH,
  batchCountsOf,
  batchOf,
  batchStatusOf,
  isItemKey,
} from "../../src/execution/BatchOutcome.js";

const DIGEST = `sha256:${"b".repeat(64)}`;
const AT = "2026-12-04T09:00:00.000Z";

describe("a batch's status", () => {
  it("is derived from its items alone, an unknown item first", () => {
    expect(batchStatusOf([])).toBe("INDETERMINATE");
    expect(batchStatusOf(["COMMITTED", "INDETERMINATE"])).toBe("INDETERMINATE");
    expect(batchStatusOf(["INDETERMINATE", "FAILED"])).toBe("INDETERMINATE");
    expect(batchStatusOf(["COMMITTED"])).toBe("COMMITTED");
    expect(batchStatusOf(["COMMITTED", "COMMITTED"])).toBe("COMMITTED");
    expect(batchStatusOf(["FAILED"])).toBe("FAILED");
    expect(batchStatusOf(["SKIPPED", "FAILED"])).toBe("FAILED");
    expect(batchStatusOf(["SKIPPED"])).toBe("FAILED");
    expect(batchStatusOf(["COMMITTED", "FAILED"])).toBe("PARTIAL");
    expect(batchStatusOf(["SKIPPED", "COMMITTED"])).toBe("PARTIAL");
  });

  it("counts how many items ended each way", () => {
    expect(
      batchCountsOf([
        { status: "COMMITTED" },
        { status: "COMMITTED" },
        { status: "FAILED" },
        { status: "INDETERMINATE" },
        { status: "SKIPPED" },
        { status: "SKIPPED" },
        { status: "SKIPPED" },
      ]),
    ).toEqual({ items: 7, committed: 2, failed: 1, indeterminate: 1, skipped: 3 });
    expect(batchCountsOf([])).toEqual({
      items: 0,
      committed: 0,
      failed: 0,
      indeterminate: 0,
      skipped: 0,
    });
  });
});

describe("an item key", () => {
  it("is 1 to 200 characters with no control character", () => {
    expect(BATCH_ITEM_KEY_MAX_LENGTH).toBe(200);
    expect(isItemKey("k")).toBe(true);
    expect(isItemKey("line 1 ~")).toBe(true);
    expect(isItemKey("x".repeat(200))).toBe(true);
    expect(isItemKey("\u{1F600}")).toBe(true);
    expect(isItemKey("x".repeat(201))).toBe(false);
    expect(isItemKey("")).toBe(false);
    expect(isItemKey(7)).toBe(false);
    expect(isItemKey(null)).toBe(false);
    expect(isItemKey("a\u001fb")).toBe(false);
    expect(isItemKey("\u0000")).toBe(false);
    expect(isItemKey("a\u007f")).toBe(false);
    expect(isItemKey("\u0080")).toBe(true);
    expect(isItemKey("~")).toBe(true);
  });
});

describe("reading a batch", () => {
  it("copies each item field by field and derives the status", () => {
    const read = batchOf(
      [
        {
          key: "a",
          status: "COMMITTED",
          providerReference: "ref-a",
          evidence: { method: "DOWNSTREAM_ACK", observedAt: AT, digest: DIGEST },
          confirmation: "PENDING",
          extra: "dropped",
        },
        { key: "b", status: "FAILED", reason: "LINE_REJECTED" },
        { key: "c", status: "SKIPPED", reason: "AB" },
      ],
      3,
    );
    expect(read).toEqual({
      status: "PARTIAL",
      items: [
        {
          key: "a",
          status: "COMMITTED",
          providerReference: "ref-a",
          evidence: { method: "DOWNSTREAM_ACK", observedAt: AT, digest: DIGEST },
          confirmation: "PENDING",
        },
        { key: "b", status: "FAILED", reason: "LINE_REJECTED" },
        { key: "c", status: "SKIPPED", reason: "AB" },
      ],
    });
    expect(Object.isFrozen(read)).toBe(true);
    expect(Object.isFrozen(read?.items)).toBe(true);
    expect(Object.isFrozen(read?.items[0])).toBe(true);
    expect(Object.isFrozen(read?.items[0]?.evidence)).toBe(true);
  });

  it("cannot read a list that is not one, is empty, or is longer than declared", () => {
    const item = (key: string) => ({ key, status: "COMMITTED" });
    expect(batchOf(undefined, 5)).toBeNull();
    expect(batchOf({ 0: item("a"), length: 1 }, 5)).toBeNull();
    expect(batchOf([], 5)).toBeNull();
    expect(batchOf([item("a"), item("b")], 1)).toBeNull();
    expect(batchOf([item("a"), item("b")], 2)?.status).toBe("COMMITTED");
  });

  it("holds any declaration to 1,000 items", () => {
    expect(BATCH_ITEMS_MAX).toBe(1_000);
    const items = (count: number) =>
      Array.from({ length: count }, (_, index) => ({ key: `k${index}`, status: "COMMITTED" }));
    expect(batchOf(items(1_000), 5_000)?.items).toHaveLength(1_000);
    expect(batchOf(items(1_001), 5_000)).toBeNull();
  });

  it("cannot read an item without a key and a known status, or a key named twice", () => {
    const keyed = Object.assign(() => undefined, { key: "f", status: "COMMITTED" });
    for (const bad of [
      null,
      "a",
      keyed,
      { status: "COMMITTED" },
      { key: "", status: "COMMITTED" },
      { key: "a" },
      { key: "a", status: 1 },
      { key: "a", status: "COMPLETED" },
      { key: "a", status: "committed" },
    ]) {
      expect(batchOf([bad], 5), JSON.stringify(bad)).toBeNull();
    }
    expect(
      batchOf(
        [
          { key: "a", status: "COMMITTED" },
          { key: "a", status: "FAILED" },
        ],
        5,
      ),
    ).toBeNull();
    for (const status of ["COMMITTED", "FAILED", "INDETERMINATE", "SKIPPED"]) {
      expect(batchOf([{ key: "a", status }], 5)?.items[0]?.status).toBe(status);
    }
  });

  it("drops evidence it cannot read, because none of it decides an outcome", () => {
    const only = (extra: Record<string, unknown>) =>
      batchOf([{ key: "a", status: "FAILED", ...extra }], 1)?.items[0];
    expect(only({ providerReference: "" })).toEqual({ key: "a", status: "FAILED" });
    expect(only({ providerReference: 7 })).toEqual({ key: "a", status: "FAILED" });
    for (const reason of ["A", "ab", "1A", "A-B", "xAB", "ABx", "A".repeat(65), 7, ["AB"]]) {
      expect(only({ reason }), String(reason)).toEqual({ key: "a", status: "FAILED" });
    }
    expect(only({ reason: "A".repeat(64) })).toMatchObject({ reason: "A".repeat(64) });
    expect(only({ reason: "A_9" })).toMatchObject({ reason: "A_9" });
    // A confirmation is only ever pending on a commit, and only as PENDING.
    expect(only({ confirmation: "PENDING" })).toEqual({ key: "a", status: "FAILED" });
    expect(batchOf([{ key: "a", status: "COMMITTED", confirmation: "DONE" }], 1)?.items[0]).toEqual(
      { key: "a", status: "COMMITTED" },
    );
  });

  it("reads an item's evidence only when it is well formed", () => {
    const evidenceOf = (evidence: unknown) =>
      batchOf([{ key: "a", status: "COMMITTED", evidence }], 1)?.items[0]?.evidence;
    const good = { method: "READ_AFTER_WRITE", observedAt: AT, digest: DIGEST };
    for (const method of [
      "DOWNSTREAM_ACK",
      "READ_AFTER_WRITE",
      "EVENT_CONFIRMATION",
      "STATE_RECONCILIATION",
      "SIGNED_RECEIPT",
      "EXTERNAL_ATTESTATION",
      "HUMAN_VALIDATION",
    ]) {
      expect(evidenceOf({ ...good, method }), method).toEqual({ ...good, method });
    }
    expect(evidenceOf({ ...good, digest: null })).toEqual({ ...good, digest: null });
    const callable = Object.assign(() => undefined, good);
    for (const bad of [
      null,
      "evidence",
      callable,
      { ...good, method: "GUESSED" },
      { ...good, method: 1 },
      { ...good, observedAt: "yesterday" },
      { ...good, observedAt: 1 },
      { ...good, digest: undefined },
      { ...good, digest: 7 },
      { ...good, digest: [DIGEST] },
      { ...good, digest: `sha256:${"B".repeat(64)}` },
      { ...good, digest: `sha256:${"b".repeat(63)}` },
      { ...good, digest: `xsha256:${"b".repeat(64)}` },
      { ...good, digest: `sha256:${"b".repeat(64)}x` },
    ]) {
      expect(evidenceOf(bad), JSON.stringify(bad)).toBeUndefined();
    }
  });
});
