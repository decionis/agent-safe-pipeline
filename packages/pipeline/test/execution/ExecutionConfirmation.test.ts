import { describe, expect, it } from "vitest";
import {
  CONFIRMATION_DEADLINE_MAX_MS,
  claimEvidenceOf,
  confirmationAnswer,
  confirmationAtDeadline,
  confirmationAuthorization,
  confirmationDispatch,
  confirmationOfBatch,
  confirmationWindowOf,
  effectiveStatus,
  nextCheckOf,
} from "../../src/execution/ExecutionConfirmation.js";
import type {
  ConfirmationItem,
  JournaledConfirmation,
} from "../../src/execution/ExecutionJournal.js";

const HASH = `sha256:${"a".repeat(64)}`;
const DIGEST = `sha256:${"d".repeat(64)}`;
const NOW = Date.parse("2026-12-04T09:00:00.000Z");
const WINDOW = { deadlineMs: 600_000, intervalMs: 60_000 };
const DEADLINE = new Date(NOW + 300_000).toISOString();

function state(overrides: Partial<JournaledConfirmation> = {}): JournaledConfirmation {
  return {
    intentId: "intent-1",
    intentHash: HASH,
    idempotencyKey: "key-1",
    decisionId: "decision-1",
    dossierId: "dossier-1",
    grantId: "grant-1",
    expiresAt: "2026-12-04T09:05:00.000Z",
    claimedAt: null,
    bindingDigest: null,
    nonceDigest: null,
    providerReference: null,
    committedAt: "2026-12-04T08:59:00.000Z",
    deadlineAt: DEADLINE,
    nextCheckAt: "2026-12-04T09:00:00.000Z",
    attempts: 0,
    status: "PENDING",
    reason: null,
    items: [],
    intent: null,
    ...overrides,
  };
}

const item = (
  key: string,
  confirmation: ConfirmationItem["confirmation"],
  status: ConfirmationItem["status"] = "COMMITTED",
  providerReference: string | null = null,
): ConfirmationItem => ({ key, status, providerReference, confirmation });

const BATCH = state({
  items: [
    item("a", "PENDING", "COMMITTED", "ref-a"),
    item("b", "PENDING"),
    item("c", null, "FAILED"),
  ],
});

const answer = (value: unknown) => confirmationAnswer(BATCH, value, NOW, WINDOW);
const single = (value: unknown) => confirmationAnswer(state(), value, NOW, WINDOW);

describe("a confirmation window", () => {
  const executor = (
    confirmation: unknown,
    confirm: unknown = async () => ({ status: "PENDING" }),
  ) => ({ confirmation, confirm }) as Parameters<typeof confirmationWindowOf>[0];

  it("is at most seven days, with an interval no longer than the deadline", () => {
    expect(CONFIRMATION_DEADLINE_MAX_MS).toBe(604_800_000);
    expect(confirmationWindowOf(executor({ deadlineMs: 1, intervalMs: 1 }))).toEqual({
      deadlineMs: 1,
      intervalMs: 1,
    });
    expect(
      confirmationWindowOf(executor({ deadlineMs: 604_800_000, intervalMs: 604_800_000, x: 1 })),
    ).toEqual({ deadlineMs: 604_800_000, intervalMs: 604_800_000 });
    for (const bad of [
      { deadlineMs: 0, intervalMs: 1 },
      { deadlineMs: 604_800_001, intervalMs: 1 },
      { deadlineMs: 10, intervalMs: 0 },
      { deadlineMs: 10, intervalMs: 11 },
      { deadlineMs: 10.5, intervalMs: 1 },
      { deadlineMs: 10, intervalMs: 1.5 },
    ]) {
      expect(confirmationWindowOf(executor(bad)), JSON.stringify(bad)).toBeNull();
    }
  });

  it("is declared only with a confirm to ask", () => {
    expect(confirmationWindowOf(executor(undefined))).toBeNull();
    expect(
      confirmationWindowOf({ confirmation: { deadlineMs: 10, intervalMs: 1 } } as Parameters<
        typeof confirmationWindowOf
      >[0]),
    ).toBeNull();
  });
});

describe("the next check", () => {
  const deadline = NOW + 300_000;

  it("is one interval on, unless the executor named a time, and never past the deadline", () => {
    expect(nextCheckOf(null, NOW, 60_000, deadline)).toBe(new Date(NOW + 60_000).toISOString());
    expect(nextCheckOf("not a time", NOW, 60_000, deadline)).toBe(
      new Date(NOW + 60_000).toISOString(),
    );
    // A number is not a time the executor named, even one that would parse.
    expect(nextCheckOf(2030, NOW, 60_000, deadline)).toBe(new Date(NOW + 60_000).toISOString());
    expect(nextCheckOf(new Date(NOW + 5_000).toISOString(), NOW, 60_000, deadline)).toBe(
      new Date(NOW + 5_000).toISOString(),
    );
    expect(nextCheckOf(new Date(NOW - 5_000).toISOString(), NOW, 60_000, deadline)).toBe(
      new Date(NOW).toISOString(),
    );
    expect(nextCheckOf(new Date(deadline + 1).toISOString(), NOW, 60_000, deadline)).toBe(
      new Date(deadline).toISOString(),
    );
    expect(nextCheckOf(null, NOW, 600_000, deadline)).toBe(new Date(deadline).toISOString());
  });
});

describe("what the authority stated about a claim", () => {
  it("rides on the journal record only in a shape the record holds", () => {
    const authorization = {
      decisionId: "d",
      dossierId: "o",
      grantId: "g",
      intentHash: HASH,
      expiresAt: "2026-12-04T09:05:00.000Z",
    };
    expect(claimEvidenceOf(authorization)).toEqual({});
    expect(
      claimEvidenceOf({
        ...authorization,
        claimedAt: "2026-12-04T09:00:00.000Z",
        bindingDigest: DIGEST,
        nonceDigest: HASH,
      }),
    ).toEqual({
      claimed_at: "2026-12-04T09:00:00.000Z",
      binding_digest: DIGEST,
      nonce_digest: HASH,
    });
    expect(
      claimEvidenceOf({
        ...authorization,
        claimedAt: "yesterday",
        bindingDigest: `sha256:${"D".repeat(64)}`,
        nonceDigest: `${HASH}0`,
      }),
    ).toEqual({});
    expect(
      claimEvidenceOf({ ...authorization, bindingDigest: `x${DIGEST}`, nonceDigest: "sha256:" }),
    ).toEqual({});
  });

  it("rebuilds the grant and the dispatched attempt from the journal's record", () => {
    expect(confirmationAuthorization(state())).toEqual({
      decisionId: "decision-1",
      dossierId: "dossier-1",
      grantId: "grant-1",
      intentHash: HASH,
      expiresAt: "2026-12-04T09:05:00.000Z",
    });
    const stated = confirmationAuthorization(
      state({ claimedAt: "2026-12-04T08:58:00.000Z", bindingDigest: DIGEST, nonceDigest: HASH }),
    );
    expect(stated).toMatchObject({
      claimedAt: "2026-12-04T08:58:00.000Z",
      bindingDigest: DIGEST,
      nonceDigest: HASH,
    });
    expect(Object.isFrozen(stated)).toBe(true);
    const dispatch = confirmationDispatch(state());
    expect(dispatch).toEqual({
      version: "agent-safe.recovery/1",
      decisionId: "decision-1",
      dossierId: "dossier-1",
      grantId: "grant-1",
      intentHash: HASH,
      expiresAt: "2026-12-04T09:05:00.000Z",
      idempotencyKey: "key-1",
    });
    expect(Object.isFrozen(dispatch)).toBe(true);
  });
});

describe("the deadline", () => {
  it("settles every item still waiting as unknown, without asking", () => {
    expect(confirmationAtDeadline(BATCH)).toEqual({
      status: "INDETERMINATE",
      reason: "CONFIRMATION_DEADLINE_PASSED",
      nextCheckAt: null,
      items: [
        item("a", "INDETERMINATE", "COMMITTED", "ref-a"),
        item("b", "INDETERMINATE"),
        item("c", null, "FAILED"),
      ],
      settled: [item("a", "INDETERMINATE", "COMMITTED", "ref-a"), item("b", "INDETERMINATE")],
      evidence: undefined,
      result: null,
    });
    expect(confirmationAtDeadline(state())).toMatchObject({
      status: "INDETERMINATE",
      items: [],
      settled: [],
    });
  });
});

describe("one call's answer", () => {
  const unreadable = {
    status: "PENDING",
    reason: "CONFIRMATION_UNREADABLE",
    nextCheckAt: new Date(NOW + 60_000).toISOString(),
    items: [],
    settled: [],
    evidence: undefined,
    result: null,
  };

  it("is an answer nobody can read unless it is one", () => {
    const callable = Object.assign(() => undefined, { status: "CONFIRMED" });
    for (const value of [undefined, null, "CONFIRMED", callable, {}, { status: "COMPLETED" }]) {
      expect(single(value)).toEqual(unreadable);
    }
  });

  it("settles as the evidence says, with the executor's record of it", () => {
    const evidence = { version: "1.0" };
    expect(single({ status: "CONFIRMED", evidence, result: { posted: 1 } })).toEqual({
      status: "CONFIRMED",
      reason: null,
      nextCheckAt: null,
      items: [],
      settled: [],
      evidence,
      result: { posted: 1 },
    });
    expect(single({ status: "CONFIRMED" })).toMatchObject({ result: null, evidence: undefined });
    expect(single({ status: "FAILED", reason: "FEED_REJECTED" })).toMatchObject({
      status: "FAILED",
      reason: "FEED_REJECTED",
      nextCheckAt: null,
    });
    for (const reason of [undefined, null, "lower", "X", "AB-C", "xAB", 7, ["AB"]]) {
      expect(single({ status: "FAILED", reason }).reason, String(reason)).toBe("PROVIDER_REFUSED");
    }
  });

  it("is told nothing about items, because it has none", () => {
    expect(
      single({ status: "CONFIRMED", items: [{ key: "a", status: "CONFIRMED" }] }),
    ).toMatchObject({ status: "CONFIRMED" });
  });

  it("stays pending until the time the executor named, held to the deadline", () => {
    const later = new Date(NOW + 30_000).toISOString();
    expect(single({ status: "PENDING", nextCheckAt: later })).toEqual({
      status: "PENDING",
      reason: null,
      nextCheckAt: later,
      items: [],
      settled: [],
      evidence: undefined,
      result: null,
    });
    expect(single({ status: "PENDING" }).nextCheckAt).toBe(new Date(NOW + 60_000).toISOString());
    expect(
      single({ status: "PENDING", nextCheckAt: new Date(NOW + 900_000).toISOString() }).nextCheckAt,
    ).toBe(DEADLINE);
  });
});

describe("a batch's answer", () => {
  it("without items, settles every item still waiting the same way", () => {
    expect(answer({ status: "CONFIRMED", result: { r: 1 } })).toEqual({
      status: "PARTIAL",
      reason: "BATCH_PARTIAL",
      nextCheckAt: null,
      items: [
        item("a", "CONFIRMED", "COMMITTED", "ref-a"),
        item("b", "CONFIRMED"),
        item("c", null, "FAILED"),
      ],
      settled: [item("a", "CONFIRMED", "COMMITTED", "ref-a"), item("b", "CONFIRMED")],
      evidence: undefined,
      result: { r: 1 },
    });
    expect(answer({ status: "FAILED", reason: "FEED_REJECTED" })).toMatchObject({
      status: "FAILED",
      reason: "FEED_REJECTED",
      items: [
        item("a", "FAILED", "COMMITTED", "ref-a"),
        item("b", "FAILED"),
        item("c", null, "FAILED"),
      ],
    });
    expect(answer({ status: "PENDING" })).toMatchObject({
      status: "PENDING",
      settled: [],
      items: BATCH.items,
    });
  });

  it("with items, settles only those it names, each once, and keeps the rest waiting", () => {
    const later = new Date(NOW + 10_000).toISOString();
    expect(
      answer({
        status: "PENDING",
        nextCheckAt: later,
        items: [
          { key: "a", status: "CONFIRMED", providerReference: "ref-a2" },
          { key: "b", status: "PENDING" },
        ],
      }),
    ).toEqual({
      status: "PENDING",
      reason: null,
      nextCheckAt: later,
      items: [
        item("a", "CONFIRMED", "COMMITTED", "ref-a2"),
        item("b", "PENDING"),
        item("c", null, "FAILED"),
      ],
      settled: [item("a", "CONFIRMED", "COMMITTED", "ref-a2")],
      evidence: undefined,
      result: null,
    });
    expect(
      answer({ status: "PENDING", items: [{ key: "a", status: "FAILED", providerReference: "" }] })
        .items[0],
    ).toEqual(item("a", "FAILED", "COMMITTED", "ref-a"));
  });

  it("settles once nothing waits, from the items as their evidence left them", () => {
    const both = (a: string, b: string) =>
      answer({
        status: "PENDING",
        items: [
          { key: "a", status: a },
          { key: "b", status: b },
        ],
      });
    expect(both("CONFIRMED", "FAILED")).toMatchObject({
      status: "PARTIAL",
      reason: "BATCH_PARTIAL",
    });
    expect(both("FAILED", "FAILED")).toMatchObject({
      status: "FAILED",
      reason: "PROVIDER_REFUSED",
    });
    const all = confirmationAnswer(
      state({ items: [item("a", "PENDING"), item("b", null)] }),
      { status: "CONFIRMED" },
      NOW,
      WINDOW,
    );
    expect(all).toMatchObject({ status: "CONFIRMED", reason: null, nextCheckAt: null });
  });

  it("cannot be read when it names an item it is not waiting for, twice, or wrongly", () => {
    for (const items of [
      "a",
      5,
      {},
      [null],
      ["a"],
      [Object.assign(() => undefined, { key: "a", status: "CONFIRMED" })],
      [{ key: "", status: "CONFIRMED" }],
      [{ key: "c", status: "CONFIRMED" }],
      [{ key: "z", status: "CONFIRMED" }],
      [{ key: "a", status: "DONE" }],
      [{ key: "a" }],
      [
        { key: "a", status: "PENDING" },
        { key: "a", status: "CONFIRMED" },
      ],
    ]) {
      expect(answer({ status: "CONFIRMED", items }), JSON.stringify(items)).toMatchObject({
        status: "PENDING",
        reason: "CONFIRMATION_UNREADABLE",
        settled: [],
      });
    }
  });
});

describe("a settled batch", () => {
  it("is read through the commit's own rule", () => {
    expect(confirmationOfBatch([item("a", "CONFIRMED"), item("b", null)])).toBe("CONFIRMED");
    expect(confirmationOfBatch([item("a", "CONFIRMED"), item("b", "FAILED")])).toBe("PARTIAL");
    expect(confirmationOfBatch([item("a", "INDETERMINATE"), item("b", "CONFIRMED")])).toBe(
      "INDETERMINATE",
    );
    expect(confirmationOfBatch([item("a", "FAILED"), item("b", null, "SKIPPED")])).toBe("FAILED");
    expect(effectiveStatus(item("a", "PENDING"))).toBe("COMMITTED");
    expect(effectiveStatus(item("a", null, "SKIPPED"))).toBe("SKIPPED");
  });
});
