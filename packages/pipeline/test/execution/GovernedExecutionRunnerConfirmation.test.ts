import { describe, expect, it } from "vitest";
import type { AuditRecorder } from "../../src/audit/AuditRecorder.js";
import { createFixtureAuthorityPair } from "../../src/decision/FixtureDecisionAuthority.js";
import type {
  AuthorityEffectEvidence,
  AuthorizationFinalizationInput,
  AuthorizationReconciliationInput,
  AuthorizationVerifier,
} from "../../src/execution/AuthorizationVerifier.js";
import {
  authorizationsFrom,
  confirmationFrom,
  openAttemptsFrom,
  pendingConfirmationsFrom,
  type ExecutionJournal,
  type JournalRecord,
} from "../../src/execution/ExecutionJournal.js";
import type { ExecutorEvidenceLine } from "../../src/execution/ExecutorEvidence.js";
import {
  GovernedExecutionRunner,
  type GovernedExecutionRunnerOptions,
} from "../../src/execution/GovernedExecutionRunner.js";
import type {
  BatchItemOutcome,
  ClaimedExecution,
  ConfirmContext,
  ConfirmResult,
  EffectObservation,
  ExecutionCapability,
  ExecutionEffect,
  ExecutorScope,
  NativeExecutor,
  PreparedAction,
  ReconcileResult,
} from "../../src/execution/NativeExecutor.js";
import type { CapturedIntent } from "../../src/intent/ExecutionIntent.js";
import type { JsonObject } from "../../src/intent/JsonValue.js";

const TENANT = "00000000-0000-4000-8000-000000000006";
const SCOPE: ExecutorScope = {
  orgId: TENANT,
  workspaceId: "workspace-1",
  connectionId: "connection-1",
  connectionRevision: "1",
  environment: "sandbox",
};
const ACTION: JsonObject = { feed: "prices-1", lines: 3 };
const ACTOR = { id: "synthetic-agent-1", type: "agent" };
const DIGEST = `sha256:${"d".repeat(64)}`;
const NONCE = `sha256:${"9".repeat(64)}`;
const EVIDENCE: AuthorityEffectEvidence = {
  version: "1.0",
  status: "CONFIRMED",
  observation_method: "EVENT_CONFIRMATION",
  observer: { id: "feed", version: "1" },
  expected_effect_digest: `sha256:${"e".repeat(64)}`,
  observed_effect_digest: null,
  observed_at: null,
  evidence_digest: null,
  evidence_reference: null,
  execution_correlation_id: "intent",
};
const WINDOW = { deadlineMs: 600_000, intervalMs: 60_000 };

type Observe = () => EffectObservation<JsonObject>;
type Confirm = (context: ConfirmContext) => Promise<ConfirmResult<JsonObject>>;

/** A feed platform: its write is accepted at once, and its evidence comes later. */
class FeedExecutor implements NativeExecutor<JsonObject, JsonObject, JsonObject> {
  public readonly platform = "feed";
  public readonly version = "1.0.0";
  public readonly style = "dispatch" as const;
  public readonly actionTypes = ["feed.submit"];
  public readonly contexts: ConfirmContext[] = [];
  public writes = 0;
  public observation: Observe = () => ({
    status: "COMMITTED",
    reason: null,
    result: { accepted: true },
    confirmation: "PENDING",
    providerReference: "feed-1",
  });
  public answer: Confirm = async () => ({ status: "PENDING" });
  public confirmation?: { deadlineMs: number; intervalMs: number } | undefined = WINDOW;
  public batch?: { maxItems: number } | undefined;

  public async capabilities(): Promise<readonly ExecutionCapability[]> {
    return [
      {
        platform: "feed",
        actionType: "feed.submit",
        enabled: true,
        scopeGranted: true,
        connected: true,
        requirement: "",
      },
    ];
  }

  public async prepare(action: JsonObject): Promise<PreparedAction> {
    return {
      actionType: "feed.submit",
      proposal: { action: "feed.submit", target: "feed:prices", parameters: action },
      downstreamTarget: { system: "feed", operation: "submit" },
      idempotencyKey: "feed-key-1",
      expectedEffectDigest: null,
      requestDigest: `sha256:${"1".repeat(64)}`,
      facts: {},
    };
  }

  public async execute(run: ClaimedExecution<JsonObject>): Promise<ExecutionEffect<JsonObject>> {
    return await run.dispatch.run(async () => {
      this.writes += 1;
      return { kind: "DISPATCHED", receipt: { ok: true } };
    });
  }

  public async observe(): Promise<EffectObservation<JsonObject>> {
    return this.observation();
  }

  public async reconcile(): Promise<ReconcileResult<JsonObject>> {
    return { status: "UNKNOWN" };
  }

  public async confirm(context: ConfirmContext): Promise<ConfirmResult<JsonObject>> {
    this.contexts.push(context);
    return await this.answer(context);
  }
}

/** The published folds over an array, with a failure a test can set per record kind. */
class Journal implements ExecutionJournal {
  public readonly records: JournalRecord[] = [];
  public readonly failing = new Set<string>();
  public async append(record: JournalRecord): Promise<void> {
    if (this.failing.has(record.record)) throw new Error("disk full");
    this.records.push(record);
  }
  public async openAttempts() {
    return openAttemptsFrom(this.records);
  }
  public async authorizationsOf(intentId: string) {
    return authorizationsFrom(this.records, intentId);
  }
  public async confirmationOf(intentId: string) {
    return confirmationFrom(this.records, intentId);
  }
  public async pendingConfirmations() {
    return pendingConfirmationsFrom(this.records);
  }
  public close(): void {}
  public of(kind: string): JournalRecord[] {
    return this.records.filter((record) => record.record === kind);
  }
}

interface Harness {
  readonly runner: GovernedExecutionRunner;
  readonly journal: Journal;
  readonly lines: ExecutorEvidenceLine[];
  readonly finalizations: AuthorizationFinalizationInput[];
  readonly reports: AuthorizationReconciliationInput[];
  readonly events: string[];
  readonly clock: { now: number };
  readonly verifier: AuthorizationVerifier;
  readonly options: (
    extra?: Partial<GovernedExecutionRunnerOptions>,
  ) => GovernedExecutionRunnerOptions;
}

function harness(
  extra: Partial<GovernedExecutionRunnerOptions> = {},
  report: (input: AuthorizationReconciliationInput) => Promise<"RECORDED" | "PENDING"> = async () =>
    "RECORDED",
): Harness {
  const pair = createFixtureAuthorityPair(() => "ALLOW", { unsafeAllowDevelopmentFixture: true });
  const finalizations: AuthorizationFinalizationInput[] = [];
  const reports: AuthorizationReconciliationInput[] = [];
  const events: string[] = [];
  const lines: ExecutorEvidenceLine[] = [];
  const clock = { now: Date.parse("2026-12-04T09:00:00.000Z") };
  const verifier: AuthorizationVerifier = {
    verifyAndConsume: async (captured, decision) => {
      const authorization = await pair.verifier.verifyAndConsume(captured, decision);
      return authorization === null
        ? null
        : Object.freeze({
            ...authorization,
            claimedAt: "2026-12-04T08:59:59.000Z",
            bindingDigest: DIGEST,
            nonceDigest: NONCE,
          });
    },
    finalize: async (input) => {
      finalizations.push(input);
      return "RECORDED";
    },
    reconcile: async (input) => {
      reports.push(input);
      return await report(input);
    },
  };
  const journal = new Journal();
  const audit = {
    requiresDeliveryBeforeExecution: false,
    record: async (input: { eventType: string }) => {
      events.push(input.eventType);
      return true;
    },
  } as unknown as AuditRecorder;
  const options = (more: Partial<GovernedExecutionRunnerOptions> = {}) => ({
    verifier,
    authority: pair.authority,
    journal,
    audit,
    evidence: { emit: (line: ExecutorEvidenceLine) => void lines.push(line) },
    clock: () => clock.now,
    ...extra,
    ...more,
  });
  return {
    runner: new GovernedExecutionRunner(options()),
    journal,
    lines,
    finalizations,
    reports,
    events,
    clock,
    verifier,
    options,
  };
}

async function submitted(
  h: Harness,
  executor: FeedExecutor,
): Promise<{ captured: CapturedIntent; result: Record<string, unknown> }> {
  const { captured, result } = await h.runner.submit(executor, {
    action: ACTION,
    scope: SCOPE,
    actor: ACTOR,
  });
  return { captured, result: result as unknown as Record<string, unknown> };
}

const batchOf =
  (...items: BatchItemOutcome[]): Observe =>
  () => ({
    status: "COMMITTED",
    reason: null,
    result: { accepted: true },
    items,
  });

describe("a commit whose evidence is still to come", () => {
  it("completes, journals the confirmation after the attempt closed, and keeps the claim", async () => {
    const h = harness();
    const executor = new FeedExecutor();
    const { captured, result } = await submitted(h, executor);
    expect(result).toMatchObject({
      outcome: "COMPLETED",
      executed: true,
      result: { accepted: true },
      confirmation: {
        status: "PENDING",
        deadlineAt: "2026-12-04T09:10:00.000Z",
        nextCheckAt: "2026-12-04T09:01:00.000Z",
      },
    });
    expect("batch" in result).toBe(false);
    expect(Object.isFrozen(result["confirmation"])).toBe(true);
    expect(h.finalizations).toHaveLength(1);
    expect(h.finalizations[0]).toMatchObject({ outcome: "COMMITTED", confirmationPending: true });
    const kinds = h.journal.records.map((record) => record.record);
    expect(kinds.slice(-2)).toEqual(["ATTEMPT_CLOSED", "CONFIRMATION_PENDING"]);
    const grantId = (result["authorization"] as { grantId: string }).grantId;
    expect(h.journal.of("CONFIRMATION_PENDING")).toEqual([
      {
        record: "CONFIRMATION_PENDING",
        at: "2026-12-04T09:00:00.000Z",
        intent_id: captured.intent.intentId,
        intent_hash: captured.intentHash,
        idempotency_key: "feed-key-1",
        decision_id: expect.any(String) as string,
        dossier_id: expect.any(String) as string,
        grant_id: grantId,
        expires_at: expect.any(String) as string,
        claimed_at: "2026-12-04T08:59:59.000Z",
        binding_digest: DIGEST,
        nonce_digest: NONCE,
        provider_reference: "feed-1",
        deadline_at: "2026-12-04T09:10:00.000Z",
        next_check_at: "2026-12-04T09:01:00.000Z",
      },
    ]);
    expect(h.events).toContain("EXECUTION_COMPLETED");
    expect(h.lines.at(-1)).toMatchObject({
      stage: "RUN",
      outcome: "COMPLETED",
      confirmation: "PENDING",
    });
    expect("batch" in (h.lines.at(-1) ?? {})).toBe(false);
  });

  it("is a commit as it always was when nobody can ask for it later", async () => {
    const cases: [string, (h: Harness, executor: FeedExecutor) => GovernedExecutionRunner][] = [
      [
        "no window",
        (h, executor) => {
          executor.confirmation = undefined;
          return h.runner;
        },
      ],
      [
        "no journal",
        (h) => {
          const options = h.options();
          return new GovernedExecutionRunner({ ...options, journal: undefined as never });
        },
      ],
      [
        "a journal without confirmations",
        (h) => {
          const bare: ExecutionJournal = {
            append: async (record) => void h.journal.records.push(record),
            openAttempts: async () => [],
            authorizationsOf: async () => [],
            close: () => undefined,
          };
          return new GovernedExecutionRunner(h.options({ journal: bare }));
        },
      ],
    ];
    for (const [name, arrange] of cases) {
      const h = harness();
      const executor = new FeedExecutor();
      const runner = arrange(h, executor);
      const { result } = await runner.submit(executor, {
        action: ACTION,
        scope: SCOPE,
        actor: ACTOR,
      });
      expect(result, name).toMatchObject({ outcome: "COMPLETED", executed: true });
      expect("confirmation" in result, name).toBe(false);
      expect(h.journal.of("CONFIRMATION_PENDING"), name).toEqual([]);
      expect("confirmationPending" in (h.finalizations[0] ?? {}), name).toBe(false);
      expect("confirmation" in (h.lines.at(-1) ?? {}), name).toBe(false);
    }
  });

  it("is never read off anything but a commit", async () => {
    const h = harness();
    const executor = new FeedExecutor();
    executor.observation = () => ({
      status: "FAILED",
      reason: "FEED_REFUSED",
      result: null,
      confirmation: "PENDING",
    });
    const { result } = await submitted(h, executor);
    expect(result).toMatchObject({ outcome: "DEFINITELY_NOT_EXECUTED", reason: "FEED_REFUSED" });
    expect(h.journal.of("CONFIRMATION_PENDING")).toEqual([]);
    expect("confirmationPending" in (h.finalizations[0] ?? {})).toBe(false);
  });

  it("is left a plain commit when the journal cannot take it", async () => {
    const h = harness();
    h.journal.failing.add("CONFIRMATION_PENDING");
    const executor = new FeedExecutor();
    const { result } = await submitted(h, executor);
    expect(result).toMatchObject({ outcome: "COMPLETED", executed: true });
    expect("confirmation" in result).toBe(false);
    expect(h.journal.of("ATTEMPT_CLOSED")).toHaveLength(1);
    expect("confirmation" in (h.lines.at(-1) ?? {})).toBe(false);
  });

  it("journals no provider reference or claim evidence it was not given", async () => {
    const plain = harness();
    const executor = new FeedExecutor();
    executor.observation = () => ({
      status: "COMMITTED",
      reason: null,
      result: { accepted: true },
      confirmation: "PENDING",
    });
    await submitted(plain, executor);
    const record = plain.journal.of("CONFIRMATION_PENDING")[0] as Record<string, unknown>;
    expect(record["provider_reference"]).toBeUndefined();
    expect("provider_reference" in record).toBe(false);
    expect("items" in record).toBe(false);
  });
});

describe("a batch", () => {
  it("is ignored from an executor that declares none, or one it cannot be held to", async () => {
    for (const batch of [undefined, { maxItems: 0 }, { maxItems: 1_001 }, { maxItems: 1.5 }]) {
      const h = harness();
      const executor = new FeedExecutor();
      executor.confirmation = undefined;
      executor.batch = batch;
      executor.observation = () => ({
        status: "FAILED",
        reason: "FEED_REFUSED",
        result: null,
        items: [{ key: "a", status: "COMMITTED" }],
      });
      const { result } = await submitted(h, executor);
      expect(result, JSON.stringify(batch)).toMatchObject({ outcome: "DEFINITELY_NOT_EXECUTED" });
      expect("batch" in result).toBe(false);
    }
  });

  it("is read as one call when the executor reports no items", async () => {
    const h = harness();
    const executor = new FeedExecutor();
    executor.confirmation = undefined;
    executor.batch = { maxItems: 3 };
    executor.observation = () => ({ status: "COMMITTED", reason: null, result: { one: true } });
    const { result } = await submitted(h, executor);
    expect(result).toMatchObject({ outcome: "COMPLETED", result: { one: true } });
    expect("batch" in result).toBe(false);
  });

  it("decides the outcome from its items, whatever the observation's own status", async () => {
    const cases: [BatchItemOutcome[], number, Record<string, unknown>, string][] = [
      [
        [
          { key: "a", status: "COMMITTED", providerReference: "r-a" },
          { key: "b", status: "FAILED", reason: "LINE_REFUSED" },
          { key: "c", status: "SKIPPED" },
        ],
        3,
        {
          outcome: "COMPLETED",
          executed: true,
          result: { accepted: true },
          batch: { status: "PARTIAL" },
        },
        "COMMITTED",
      ],
      [
        [{ key: "a", status: "COMMITTED" }],
        1,
        { outcome: "COMPLETED", result: { accepted: true }, batch: { status: "COMMITTED" } },
        "COMMITTED",
      ],
      [
        [
          { key: "a", status: "SKIPPED" },
          { key: "b", status: "FAILED", reason: "LINE_REFUSED" },
        ],
        1_000,
        {
          outcome: "DEFINITELY_NOT_EXECUTED",
          reason: "LINE_REFUSED",
          batch: { status: "FAILED" },
        },
        "FAILED",
      ],
      [
        [{ key: "a", status: "FAILED" }],
        2,
        { outcome: "DEFINITELY_NOT_EXECUTED", reason: "PROVIDER_REFUSED" },
        "FAILED",
      ],
      [
        [
          { key: "a", status: "COMMITTED" },
          { key: "b", status: "INDETERMINATE" },
        ],
        2,
        { outcome: "UNKNOWN_AFTER_DISPATCH", executed: null, batch: { status: "INDETERMINATE" } },
        "INDETERMINATE",
      ],
    ];
    for (const [items, maxItems, expected, finalized] of cases) {
      const h = harness();
      const executor = new FeedExecutor();
      executor.confirmation = undefined;
      executor.batch = { maxItems };
      executor.observation = () => ({
        status: finalized === "COMMITTED" ? "FAILED" : "COMMITTED",
        reason: "OBSERVATION_REASON",
        result: { accepted: true },
        items,
      });
      const { result } = await submitted(h, executor);
      expect(result, JSON.stringify(items)).toMatchObject(expected);
      expect((result["batch"] as { items: unknown }).items).toEqual(items);
      expect(h.finalizations[0]?.outcome).toBe(finalized);
    }
  });

  it("is an answer nobody can read when its list cannot be read", async () => {
    const h = harness();
    const executor = new FeedExecutor();
    executor.batch = { maxItems: 1 };
    executor.observation = () => ({
      status: "COMMITTED",
      reason: null,
      result: { accepted: true },
      confirmation: "PENDING",
      items: [
        { key: "a", status: "COMMITTED" },
        { key: "b", status: "COMMITTED" },
      ],
    });
    const { result } = await submitted(h, executor);
    expect(result).toMatchObject({
      outcome: "UNKNOWN_AFTER_DISPATCH",
      batch: { status: "INDETERMINATE", items: [] },
    });
    expect(h.journal.of("CONFIRMATION_PENDING")).toEqual([]);
    expect(h.lines.at(-1)?.batch).toEqual({
      status: "INDETERMINATE",
      items: 0,
      committed: 0,
      failed: 0,
      indeterminate: 0,
      skipped: 0,
    });
  });

  it("marks its committed items pending, and only when the runner can ask", async () => {
    const items: BatchItemOutcome[] = [
      { key: "a", status: "COMMITTED", providerReference: "r-a" },
      { key: "b", status: "COMMITTED", confirmation: "PENDING" },
      { key: "c", status: "FAILED", reason: "LINE_REFUSED" },
    ];
    const h = harness();
    const executor = new FeedExecutor();
    executor.batch = { maxItems: 3 };
    executor.observation = batchOf(...items);
    const { result } = await submitted(h, executor);
    expect(result).toMatchObject({ outcome: "COMPLETED", confirmation: { status: "PENDING" } });
    expect((result["batch"] as { items: unknown }).items).toEqual([
      { key: "a", status: "COMMITTED", providerReference: "r-a" },
      { key: "b", status: "COMMITTED", confirmation: "PENDING" },
      { key: "c", status: "FAILED", reason: "LINE_REFUSED" },
    ]);
    expect((h.journal.of("CONFIRMATION_PENDING")[0] as { items: unknown }).items).toStrictEqual([
      { key: "a", status: "COMMITTED", provider_reference: "r-a" },
      { key: "b", status: "COMMITTED", confirmation: "PENDING" },
      { key: "c", status: "FAILED" },
    ]);
    expect(h.lines.at(-1)).toMatchObject({
      confirmation: "PENDING",
      batch: { status: "PARTIAL", items: 3, committed: 2, failed: 1, indeterminate: 0, skipped: 0 },
    });

    const all = harness();
    const marked = new FeedExecutor();
    marked.batch = { maxItems: 3 };
    marked.observation = () => ({ ...batchOf(...items)(), confirmation: "PENDING" });
    const { result: allPending } = await submitted(all, marked);
    expect(
      (allPending["batch"] as { items: BatchItemOutcome[] }).items.map((item) => item.confirmation),
    ).toEqual(["PENDING", "PENDING", undefined]);

    const none = harness();
    const unasked = new FeedExecutor();
    unasked.confirmation = undefined;
    unasked.batch = { maxItems: 3 };
    unasked.observation = () => ({ ...batchOf(...items)(), confirmation: "PENDING" });
    const { result: plain } = await submitted(none, unasked);
    expect("confirmation" in plain).toBe(false);
    expect(
      (plain["batch"] as { items: BatchItemOutcome[] }).items.every(
        (item) => !("confirmation" in item),
      ),
    ).toBe(true);
  });

  it("awaits nothing when no committed item is pending", async () => {
    const h = harness();
    const executor = new FeedExecutor();
    executor.batch = { maxItems: 2 };
    executor.observation = batchOf({ key: "a", status: "COMMITTED" });
    const { result } = await submitted(h, executor);
    expect("confirmation" in result).toBe(false);
    expect(h.journal.of("CONFIRMATION_PENDING")).toEqual([]);

    const one = harness();
    const plain = new FeedExecutor();
    plain.observation = () => ({ status: "COMMITTED", reason: null, result: { accepted: true } });
    const { result: committed } = await submitted(one, plain);
    expect("confirmation" in committed).toBe(false);
    expect(one.journal.of("CONFIRMATION_PENDING")).toEqual([]);
  });
});

describe("confirming", () => {
  async function pendingRun(h: Harness, executor = new FeedExecutor()) {
    const { captured, result } = await submitted(h, executor);
    return { captured, executor, result };
  }

  it("asks the executor with the journal's record of the attempt, and nothing of the caller's", async () => {
    const h = harness();
    const executor = new FeedExecutor();
    executor.batch = { maxItems: 3 };
    executor.observation = batchOf(
      { key: "a", status: "COMMITTED", confirmation: "PENDING", providerReference: "r-a" },
      { key: "b", status: "COMMITTED" },
    );
    const { captured, result } = await pendingRun(h, executor);
    h.clock.now += 60_000;
    await h.runner.confirm(executor, { captured, action: ACTION, scope: SCOPE });
    const authorization = result["authorization"] as Record<string, unknown>;
    expect(executor.contexts).toEqual([
      {
        intent: captured,
        prepared: await executor.prepare(ACTION),
        idempotencyKey: "feed-key-1",
        scope: SCOPE,
        dispatch: {
          version: "agent-safe.recovery/1",
          decisionId: authorization["decisionId"],
          dossierId: authorization["dossierId"],
          grantId: authorization["grantId"],
          intentHash: captured.intentHash,
          expiresAt: authorization["expiresAt"],
          idempotencyKey: "feed-key-1",
        },
        providerReference: null,
        authorization: {
          decisionId: authorization["decisionId"],
          dossierId: authorization["dossierId"],
          grantId: authorization["grantId"],
          intentHash: captured.intentHash,
          expiresAt: authorization["expiresAt"],
          claimedAt: "2026-12-04T08:59:59.000Z",
          bindingDigest: DIGEST,
          nonceDigest: NONCE,
        },
        items: [{ key: "a", providerReference: "r-a" }],
        attempt: 1,
        committedAt: "2026-12-04T09:00:00.000Z",
        deadlineAt: "2026-12-04T09:10:00.000Z",
      },
    ]);
  });

  it("journals a pending answer, reports nothing, and asks again later", async () => {
    const h = harness();
    const { captured, executor, result } = await pendingRun(h);
    h.clock.now += 60_000;
    executor.answer = async () => ({ status: "PENDING", nextCheckAt: "2026-12-04T09:03:00.000Z" });
    const first = await h.runner.confirm(executor, { captured, action: ACTION });
    expect(first).toEqual({
      status: "PENDING",
      attempt: 1,
      reason: null,
      nextCheckAt: "2026-12-04T09:03:00.000Z",
      deadlineAt: "2026-12-04T09:10:00.000Z",
      items: [],
      result: null,
      authorization: expect.objectContaining({
        grantId: (result["authorization"] as { grantId: string }).grantId,
      }) as unknown,
      finalization: null,
    });
    expect(h.journal.of("CONFIRMATION_CHECKED")).toEqual([
      {
        record: "CONFIRMATION_CHECKED",
        at: "2026-12-04T09:01:00.000Z",
        intent_id: captured.intent.intentId,
        intent_hash: captured.intentHash,
        status: "PENDING",
        next_check_at: "2026-12-04T09:03:00.000Z",
      },
    ]);
    expect(h.reports).toEqual([]);
    expect(h.events.at(-1)).toBe("EXECUTION_COMPLETED");
    expect(h.lines.at(-1)).toMatchObject({
      stage: "RECONCILIATION",
      outcome: "COMPLETED",
      executed: true,
      reason: null,
      code: null,
      decision_id: null,
      governed: true,
      finalization: null,
      confirmation: "PENDING",
      scope: null,
    });
    expect("batch" in (h.lines.at(-1) ?? {})).toBe(false);
    executor.answer = async () => ({
      status: "CONFIRMED",
      evidence: EVIDENCE,
      result: { seen: 2 },
    });
    const second = await h.runner.confirm(executor, { captured, action: ACTION, scope: SCOPE });
    expect(second).toMatchObject({
      status: "CONFIRMED",
      attempt: 2,
      reason: null,
      nextCheckAt: null,
      result: { seen: 2 },
      finalization: "RECORDED",
    });
    expect(h.reports).toEqual([
      expect.objectContaining({ outcome: "COMMITTED", effectEvidence: EVIDENCE }) as unknown,
    ]);
    expect(h.reports[0]?.captured).toBe(captured);
    expect(h.events.at(-1)).toBe("RECONCILIATION_COMPLETED");
    expect(h.journal.records.at(-1)).toEqual({
      record: "CONFIRMATION_CHECKED",
      at: "2026-12-04T09:01:00.000Z",
      intent_id: captured.intent.intentId,
      intent_hash: captured.intentHash,
      status: "CONFIRMED",
    });
    expect(h.lines.at(-1)).toMatchObject({
      confirmation: "CONFIRMED",
      outcome: "COMPLETED",
      finalization: "RECORDED",
      scope: { connection_id: "connection-1" },
    });
    // Settled: never asked again, and the authority hears of it once.
    expect(await h.runner.confirm(executor, { captured, action: ACTION })).toEqual({
      status: "REFUSED",
      reason: "CONFIRMATION_NOT_PENDING",
    });
    expect(executor.contexts).toHaveLength(2);
    expect(h.reports).toHaveLength(1);
    expect(executor.writes).toBe(1);
  });

  it("reports a refuted commit as a failure, and a partial batch as a commit", async () => {
    const h = harness();
    const { captured, executor } = await pendingRun(h);
    executor.answer = async () => ({ status: "FAILED", reason: "FEED_REJECTED" });
    expect(await h.runner.confirm(executor, { captured, action: ACTION })).toMatchObject({
      status: "FAILED",
      reason: "FEED_REJECTED",
      finalization: "RECORDED",
    });
    expect(h.reports.map((report) => report.outcome)).toEqual(["FAILED"]);
    expect("effectEvidence" in (h.reports[0] ?? {})).toBe(false);
    expect(h.events.at(-1)).toBe("RECONCILIATION_NOT_EXECUTED");
    expect(h.lines.at(-1)).toMatchObject({
      outcome: "DEFINITELY_NOT_EXECUTED",
      executed: false,
      reason: "FEED_REJECTED",
      confirmation: "FAILED",
    });
    expect(h.journal.records.at(-1)).toMatchObject({ status: "FAILED", reason: "FEED_REJECTED" });

    const b = harness();
    const batch = new FeedExecutor();
    batch.batch = { maxItems: 3 };
    batch.observation = batchOf(
      { key: "a", status: "COMMITTED", confirmation: "PENDING", providerReference: "r-a" },
      { key: "b", status: "COMMITTED", confirmation: "PENDING" },
      { key: "c", status: "SKIPPED" },
    );
    const run = await pendingRun(b, batch);
    batch.answer = async () => ({
      status: "PENDING",
      items: [
        { key: "a", status: "CONFIRMED" },
        { key: "b", status: "FAILED" },
      ],
    });
    const settled = await b.runner.confirm(batch, { captured: run.captured, action: ACTION });
    expect(settled).toMatchObject({
      status: "PARTIAL",
      reason: "BATCH_PARTIAL",
      items: [
        { key: "a", confirmation: "CONFIRMED", providerReference: "r-a" },
        { key: "b", confirmation: "FAILED", providerReference: null },
        { key: "c", confirmation: null },
      ],
    });
    expect(b.reports.map((report) => report.outcome)).toEqual(["COMMITTED"]);
    expect(b.events.at(-1)).toBe("RECONCILIATION_COMPLETED");
    expect(b.journal.records.at(-1)).toStrictEqual({
      record: "CONFIRMATION_CHECKED",
      at: "2026-12-04T09:00:00.000Z",
      intent_id: run.captured.intent.intentId,
      intent_hash: run.captured.intentHash,
      status: "PARTIAL",
      reason: "BATCH_PARTIAL",
      items: [
        { key: "a", confirmation: "CONFIRMED", provider_reference: "r-a" },
        { key: "b", confirmation: "FAILED" },
      ],
    });
    expect(b.lines.at(-1)).toMatchObject({
      outcome: "COMPLETED",
      confirmation: "PARTIAL",
      batch: { status: "PARTIAL", items: 3, committed: 1, failed: 1, indeterminate: 0, skipped: 1 },
    });
  });

  it("settles as unknown past the deadline without asking, and reports nothing", async () => {
    for (const late of [600_000, 600_001]) {
      const h = harness();
      const { captured, executor } = await pendingRun(h);
      h.clock.now += late;
      expect(await h.runner.confirm(executor, { captured, action: ACTION })).toMatchObject({
        status: "INDETERMINATE",
        reason: "CONFIRMATION_DEADLINE_PASSED",
        finalization: null,
      });
      expect(executor.contexts).toEqual([]);
      expect(h.reports).toEqual([]);
      expect(h.events.at(-1)).toBe("RECONCILIATION_UNKNOWN");
      expect(h.lines.at(-1)).toMatchObject({
        outcome: "UNKNOWN_AFTER_DISPATCH",
        executed: null,
        confirmation: "INDETERMINATE",
      });
    }
    const h = harness();
    const { captured, executor } = await pendingRun(h);
    h.clock.now += 599_999;
    await h.runner.confirm(executor, { captured, action: ACTION });
    expect(executor.contexts).toHaveLength(1);
  });

  it("reads a check that throws as an answer nobody can read", async () => {
    const h = harness();
    const { captured, executor } = await pendingRun(h);
    executor.answer = async () => {
      throw new Error("feed down");
    };
    expect(await h.runner.confirm(executor, { captured, action: ACTION })).toMatchObject({
      status: "PENDING",
      reason: "CONFIRMATION_UNREADABLE",
      nextCheckAt: "2026-12-04T09:01:00.000Z",
    });
    expect(h.reports).toEqual([]);
  });

  it("reports nothing an unjournaled check said, and is asked again", async () => {
    const h = harness();
    const { captured, executor } = await pendingRun(h);
    h.journal.failing.add("CONFIRMATION_CHECKED");
    executor.answer = async () => ({ status: "CONFIRMED" });
    expect(await h.runner.confirm(executor, { captured, action: ACTION })).toEqual({
      status: "REFUSED",
      reason: "JOURNAL_UNAVAILABLE",
    });
    expect(h.reports).toEqual([]);
    h.journal.failing.clear();
    expect((await h.runner.confirm(executor, { captured, action: ACTION })).status).toBe(
      "CONFIRMED",
    );
  });

  it("asks once at a time per intent", async () => {
    const h = harness();
    const { captured, executor } = await pendingRun(h);
    let release: () => void = () => undefined;
    executor.answer = async () => {
      await new Promise<void>((resolve) => {
        release = resolve;
      });
      return { status: "CONFIRMED" };
    };
    const first = h.runner.confirm(executor, { captured, action: ACTION });
    const second = h.runner.confirm(executor, { captured, action: ACTION });
    await new Promise((resolve) => setTimeout(resolve, 0));
    release();
    const [a, b] = await Promise.all([first, second]);
    expect(a).toBe(b);
    expect(executor.contexts).toHaveLength(1);
    expect((await h.runner.confirm(executor, { captured, action: ACTION })).status).toBe("REFUSED");
  });

  it("reports to the authority only as the runner is configured to", async () => {
    const cases: [Partial<GovernedExecutionRunnerOptions>, unknown, string | null][] = [
      [{ reportReconciliations: false }, async () => "RECORDED", null],
      [{}, async () => "PENDING", "PENDING"],
      [
        {},
        async () => {
          throw new Error("authority down");
        },
        "PENDING",
      ],
    ];
    for (const [options, report, finalization] of cases) {
      const h = harness(
        options,
        report as (input: AuthorizationReconciliationInput) => Promise<"RECORDED" | "PENDING">,
      );
      const { captured, executor } = await pendingRun(h);
      executor.answer = async () => ({ status: "CONFIRMED" });
      expect((await h.runner.confirm(executor, { captured, action: ACTION })).status).toBe(
        "CONFIRMED",
      );
      expect(h.lines.at(-1)?.finalization).toBe(finalization);
    }
    const h = harness();
    const { captured, executor } = await pendingRun(h);
    const unsupported = new GovernedExecutionRunner(
      h.options({
        verifier: { verifyAndConsume: h.verifier.verifyAndConsume },
      }),
    );
    executor.answer = async () => ({ status: "CONFIRMED" });
    expect(await unsupported.confirm(executor, { captured, action: ACTION })).toMatchObject({
      finalization: "UNSUPPORTED",
    });
  });

  it("refuses what it cannot hold to a pending confirmation of this intent", async () => {
    const h = harness();
    const { captured, executor } = await pendingRun(h);
    const refusal = async (
      runner: GovernedExecutionRunner,
      request: Parameters<GovernedExecutionRunner["confirm"]>[1],
      on: FeedExecutor = executor,
    ) => await runner.confirm(on, request);

    const undeclared = new FeedExecutor();
    undeclared.confirmation = undefined;
    expect(await refusal(h.runner, { captured, action: ACTION }, undeclared)).toEqual({
      status: "REFUSED",
      reason: "CONFIRMATION_UNSUPPORTED",
    });
    const journalless = new GovernedExecutionRunner({
      ...h.options(),
      journal: undefined as never,
    });
    expect(await refusal(journalless, { captured, action: ACTION })).toEqual({
      status: "REFUSED",
      reason: "JOURNAL_UNAVAILABLE",
    });
    const bare = new GovernedExecutionRunner(
      h.options({
        journal: {
          append: async () => undefined,
          openAttempts: async () => [],
          authorizationsOf: async () => [],
          close: () => undefined,
        },
      }),
    );
    expect((await refusal(bare, { captured, action: ACTION })).status).toBe("REFUSED");
    const broken = new GovernedExecutionRunner(
      h.options({
        journal: {
          ...h.journal,
          append: async () => undefined,
          openAttempts: async () => [],
          authorizationsOf: async () => [],
          confirmationOf: async () => {
            throw new Error("db down");
          },
          close: () => undefined,
        },
      }),
    );
    expect(await refusal(broken, { captured, action: ACTION })).toEqual({
      status: "REFUSED",
      reason: "JOURNAL_UNAVAILABLE",
    });
    const tampered = {
      ...captured,
      intent: { ...captured.intent, parameters: { feed: "other", lines: 3 } },
    } as CapturedIntent;
    expect(await refusal(h.runner, { captured: tampered, action: ACTION })).toEqual({
      status: "REFUSED",
      reason: "CONFIRMATION_BINDING_MISMATCH",
    });
    // An intent that no longer re-hashes to itself, whatever else matches.
    expect(
      await refusal(h.runner, {
        captured: { ...captured, canonicalIntent: `${captured.canonicalIntent} ` },
        action: ACTION,
      }),
    ).toEqual({ status: "REFUSED", reason: "CONFIRMATION_BINDING_MISMATCH" });
    expect(await refusal(h.runner, { captured, action: { feed: "other", lines: 3 } })).toEqual({
      status: "REFUSED",
      reason: "CONFIRMATION_BINDING_MISMATCH",
    });
    const pendingRecord = h.journal.of("CONFIRMATION_PENDING")[0] as Extract<
      JournalRecord,
      { record: "CONFIRMATION_PENDING" }
    >;
    for (const changed of [
      { intent_hash: `sha256:${"0".repeat(64)}` },
      { idempotency_key: "another-key" },
    ]) {
      const other = new Journal();
      other.records.push({ ...pendingRecord, ...changed });
      const runner = new GovernedExecutionRunner(h.options({ journal: other }));
      expect(await refusal(runner, { captured, action: ACTION }), JSON.stringify(changed)).toEqual({
        status: "REFUSED",
        reason: "CONFIRMATION_BINDING_MISMATCH",
      });
    }
    const empty = new GovernedExecutionRunner(h.options({ journal: new Journal() }));
    expect(await refusal(empty, { captured, action: ACTION })).toEqual({
      status: "REFUSED",
      reason: "CONFIRMATION_NOT_PENDING",
    });
    expect(executor.contexts).toEqual([]);
    expect(h.journal.of("CONFIRMATION_CHECKED")).toEqual([]);
  });
});

describe("after a restart", () => {
  it("finds every pending confirmation with the intent it was opened for", async () => {
    const h = harness();
    const executor = new FeedExecutor();
    const { captured } = await submitted(h, executor);
    const restarted = new GovernedExecutionRunner(h.options());
    h.clock.now += 59_999;
    expect(await restarted.pendingConfirmations()).toEqual([
      {
        intentId: captured.intent.intentId,
        intentHash: captured.intentHash,
        captured,
        nextCheckAt: "2026-12-04T09:01:00.000Z",
        deadlineAt: "2026-12-04T09:10:00.000Z",
        attempts: 0,
        due: false,
      },
    ]);
    h.clock.now += 1;
    expect((await restarted.pendingConfirmations())[0]?.due).toBe(true);
    executor.answer = async () => ({ status: "CONFIRMED" });
    const found = (await restarted.pendingConfirmations())[0]?.captured as CapturedIntent;
    expect((await restarted.confirm(executor, { captured: found, action: ACTION })).status).toBe(
      "CONFIRMED",
    );
    expect(await restarted.pendingConfirmations()).toEqual([]);
  });

  it("names a confirmation whose intent is gone or no longer hashes, without one", async () => {
    const h = harness();
    await submitted(h, new FeedExecutor());
    const opened = h.journal.of("ATTEMPT_OPENED")[0] as Extract<
      JournalRecord,
      { record: "ATTEMPT_OPENED" }
    >;
    const pending = h.journal.of("CONFIRMATION_PENDING")[0] as JournalRecord;
    const altered = new Journal();
    altered.records.push(
      { ...opened, intent: { ...opened.intent, action: "feed.other" } },
      pending,
    );
    const gone = new Journal();
    gone.records.push(pending);
    for (const journal of [altered, gone]) {
      const runner = new GovernedExecutionRunner(h.options({ journal }));
      expect((await runner.pendingConfirmations())[0]?.captured).toBeNull();
    }
  });

  it("finds nothing without a journal that lists confirmations", async () => {
    const h = harness();
    expect(
      await new GovernedExecutionRunner({
        ...h.options(),
        journal: undefined as never,
      }).pendingConfirmations(),
    ).toEqual([]);
    expect(
      await new GovernedExecutionRunner(
        h.options({
          journal: {
            append: async () => undefined,
            openAttempts: async () => [],
            authorizationsOf: async () => [],
            close: () => undefined,
          },
        }),
      ).pendingConfirmations(),
    ).toEqual([]);
  });
});
