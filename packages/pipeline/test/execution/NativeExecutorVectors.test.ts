import { existsSync } from "node:fs";
import { readFile, readdir } from "node:fs/promises";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { DecisionAuthority } from "../../src/decision/DecisionAuthority.js";
import { createFixtureAuthorityPair } from "../../src/decision/FixtureDecisionAuthority.js";
import { PreDispatchRefusal, ProviderRefusal } from "../../src/execution/ActionRegistry.js";
import type { FixtureAuthorizationVerifier } from "../../src/decision/FixtureDecisionAuthority.js";
import type { AuthorizationVerifier } from "../../src/execution/AuthorizationVerifier.js";
import type { PendingConfirmation } from "../../src/execution/ExecutionConfirmation.js";
import {
  authorizationsFrom,
  confirmationFrom,
  openAttemptsFrom,
  pendingConfirmationsFrom,
  type ExecutionJournal,
  type JournalRecord,
} from "../../src/execution/ExecutionJournal.js";
import type {
  ExecutionRecoveryReference,
  HeldExecution,
} from "../../src/execution/ExecutionOutcome.js";
import type { ExecutorEvidenceLine } from "../../src/execution/ExecutorEvidence.js";
import { GovernedExecutionRunner } from "../../src/execution/GovernedExecutionRunner.js";
import type {
  BatchItemOutcome,
  ClaimedExecution,
  ConfirmationCapability,
  ConfirmContext,
  ConfirmResult,
  EffectObservation,
  ExecutionEffect,
  ExecutorScope,
  NativeExecutor,
  PreparedAction,
  ReconcileResult,
} from "../../src/execution/NativeExecutor.js";
import {
  ExecutorEvidenceLineSchema,
  ExecutorVectorSchema,
  NATIVE_EXECUTOR_SCHEMA_ID,
  nativeExecutorJsonSchema,
  type ExecutorVector,
} from "../../src/execution/NativeExecutorSchema.js";
import type { CapturedIntent } from "../../src/intent/ExecutionIntent.js";
import type { JsonObject } from "../../src/intent/JsonValue.js";

/**
 * The published specification, found by walking up from this file to the
 * repository root, so the test reads the same files from a mutation-testing
 * sandbox (which runs it from a copy of the package) as from the package.
 */
function specification(): URL {
  let directory = new URL("./", import.meta.url);
  for (let depth = 0; depth < 8; depth += 1) {
    const candidate = new URL("spec/executors/native/v1/", directory);
    if (existsSync(candidate)) return candidate;
    directory = new URL("../", directory);
  }
  throw new Error("spec/executors/native/v1 not found above the test");
}

const SPEC = specification();
const VECTORS = new URL("vectors/", SPEC);
const PUBLISHED = new URL("schema.json", SPEC);

const SCOPE: ExecutorScope = {
  orgId: "00000000-0000-4000-8000-000000000005",
  workspaceId: "workspace-vector",
  connectionId: "connection-vector",
  connectionRevision: "1",
  environment: "sandbox",
};

type RunStep = Extract<ExecutorVector["steps"][number], { op: "run" }>;
type ConfirmStep = Extract<ExecutorVector["steps"][number], { op: "confirm" }>;
type Write = RunStep["write"];
type Receipt = {
  readonly status: "POSTED" | "REJECTED" | "UNREADABLE";
  readonly pending?: boolean;
  readonly items?: RunStep["items"];
};

/** The journal a confirming vector runs with: the published folds over an array. */
class VectorJournal implements ExecutionJournal {
  public readonly records: JournalRecord[] = [];
  public async append(record: JournalRecord): Promise<void> {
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
}

const ITEM_STATUS = {
  COMMIT: "COMMITTED",
  REFUSE: "FAILED",
  INDETERMINATE: "INDETERMINATE",
  SKIP: "SKIPPED",
} as const;

/**
 * The vector platform: one action type, a write the vector scripts, a
 * posting receipt in its own vocabulary, and a read-only lookup the vector
 * answers. It does only what the contract lets an executor do.
 */
class VectorExecutor implements NativeExecutor<JsonObject, Receipt, JsonObject> {
  public readonly platform = "vector-platform";
  public readonly version = "1.0.0";
  public readonly actionTypes = ["vector.write"];
  public writes = 0;
  public write: Write = "COMMIT";
  public answer: ReconcileResult<JsonObject>["status"] = "UNKNOWN";
  /** What the next write reports beyond its status: a pending commit, its items. */
  public pending = false;
  public items: RunStep["items"] = undefined;
  /** What the next confirmation check answers. */
  public confirmAnswer: ConfirmStep["answer"] = "PENDING";
  public confirmItems: ConfirmStep["items"] = undefined;
  public readonly batch = { maxItems: 16 };
  public readonly confirmation?: ConfirmationCapability;

  public constructor(
    public readonly style: "dispatch" | "permit",
    window?: ExecutorVector["confirmation"],
  ) {
    if (window !== undefined) {
      this.confirmation = { deadlineMs: window.deadline_ms, intervalMs: window.interval_ms };
    }
  }

  public async capabilities(scope: ExecutorScope) {
    return [
      {
        platform: this.platform,
        actionType: "vector.write",
        enabled: scope.connectionId === SCOPE.connectionId,
        scopeGranted: true,
        connected: true,
        requirement: "",
      },
    ];
  }

  public async prepare(action: JsonObject): Promise<PreparedAction> {
    return {
      actionType: "vector.write",
      proposal: { action: "vector.write", target: "vector:ledger-1", parameters: action },
      downstreamTarget: { system: "vector", operation: "write" },
      idempotencyKey: "vector-key-1",
      expectedEffectDigest: null,
      requestDigest: `sha256:${"0".repeat(64)}`,
      facts: {},
    };
  }

  public async execute(run: ClaimedExecution<JsonObject>): Promise<ExecutionEffect<Receipt>> {
    if (this.style === "permit") {
      return {
        kind: "PERMIT",
        permit: {
          permitId: run.authorization.grantId,
          intentHash: run.intent.intentHash,
          expiresAt: run.authorization.expiresAt,
        },
      };
    }
    if (this.write === "FAIL_BEFORE_DISPATCH")
      throw new PreDispatchRefusal("VECTOR_PAYLOAD_INVALID");
    return await run.dispatch.run(async () => {
      this.writes += 1;
      if (this.write === "THROW_AFTER_DISPATCH") throw new Error("connection reset");
      if (this.write === "REFUSE") throw new ProviderRefusal("VECTOR_PLATFORM_REFUSED");
      if (this.write === "INDETERMINATE") return { kind: "DISPATCHED", receipt: null };
      return {
        kind: "DISPATCHED",
        receipt: { status: "POSTED", pending: this.pending, items: this.items },
      };
    });
  }

  public async observe(effect: ExecutionEffect<Receipt>): Promise<EffectObservation<JsonObject>> {
    const receipt =
      effect.kind === "DISPATCHED" || effect.kind === "RECEIPT" ? effect.receipt : null;
    if (receipt?.status === "POSTED") {
      return {
        status: "COMMITTED",
        reason: null,
        result: { posted: true },
        ...(receipt.pending === true ? { confirmation: "PENDING" as const } : {}),
        ...(receipt.items === undefined
          ? {}
          : {
              items: receipt.items.map((item): BatchItemOutcome => ({
                key: item.key,
                status: ITEM_STATUS[item.write],
                providerReference: `vector-${item.key}`,
                ...(item.write === "REFUSE" ? { reason: "VECTOR_ITEM_REFUSED" } : {}),
                ...(item.write === "SKIP" ? { reason: "VECTOR_ITEM_SKIPPED" } : {}),
                ...(item.pending === true ? { confirmation: "PENDING" as const } : {}),
              })),
            }),
      };
    }
    if (receipt?.status === "REJECTED") {
      return { status: "FAILED", reason: "VECTOR_POSTING_REJECTED", result: null };
    }
    return { status: "INDETERMINATE", reason: null, result: null };
  }

  public async reconcile(): Promise<ReconcileResult<JsonObject>> {
    if (this.answer === "COMPLETED") return { status: "COMPLETED", result: { posted: true } };
    return { status: this.answer };
  }

  /** Reads the platform's later evidence, read-only: the vector says what it shows. */
  public async confirm(context: ConfirmContext): Promise<ConfirmResult<JsonObject>> {
    if (this.confirmAnswer === "THROW") throw new Error("event feed unavailable");
    const items =
      this.confirmItems === undefined
        ? {}
        : { items: this.confirmItems.map((item) => ({ key: item.key, status: item.answer })) };
    if (this.confirmAnswer === "PENDING") return { status: "PENDING", ...items };
    if (this.confirmAnswer === "FAILED") {
      return { status: "FAILED", reason: "VECTOR_FEED_REJECTED", ...items };
    }
    return { status: "CONFIRMED", result: { confirmed: context.attempt }, ...items };
  }
}

/** An authority that cannot be reached: the runner records it as a decision that failed closed. */
const unreachable: DecisionAuthority = {
  evaluate: async () => {
    throw new Error("connect ECONNREFUSED");
  },
};

interface RunState {
  pending: readonly PendingConfirmation[];
  captured: CapturedIntent | null;
  held: HeldExecution | null;
  recovery: ExecutionRecoveryReference | null;
  grantId: string | null;
}

async function vectors(): Promise<readonly { name: string; vector: ExecutorVector }[]> {
  const files = (await readdir(VECTORS)).filter((file) => file.endsWith(".json")).sort();
  return await Promise.all(
    files.map(async (name) => ({
      name,
      vector: ExecutorVectorSchema.parse(
        JSON.parse(await readFile(new URL(name, VECTORS), "utf8")),
      ),
    })),
  );
}

async function play(vector: ExecutorVector): Promise<void> {
  const { authority, verifier } = createFixtureAuthorityPair(() => vector.decision.verdict, {
    unsafeAllowDevelopmentFixture: true,
  });
  const lines: ExecutorEvidenceLine[] = [];
  // What the runner reported to the authority after a reconciliation or a
  // settled confirmation, in order.
  const reports: string[] = [];
  const reporting: AuthorizationVerifier = {
    verifyAndConsume: async (captured, decision) =>
      await verifier.verifyAndConsume(captured, decision),
    finalize: async (input) => await verifier.finalize(input),
    reconcile: async (input) => {
      reports.push(input.outcome);
      return "RECORDED";
    },
  };
  // A vector that confirms runs with a journal: a confirmation is the
  // journal's record of a commit, and a restart reads it back.
  const journal = vector.confirmation === undefined ? undefined : new VectorJournal();
  const runnerOf = (): GovernedExecutionRunner =>
    new GovernedExecutionRunner({
      verifier: reporting,
      authority: vector.decision.fail_closed ? unreachable : authority,
      evidence: { emit: (line) => void lines.push(line) },
      posture:
        vector.posture === "CUSTOM"
          ? { posture: "CUSTOM", decide: () => vector.custom_disposition ?? "NOT_FORWARDED" }
          : { posture: vector.posture },
      ...(journal === undefined ? {} : { journal }),
    });
  let runner = runnerOf();
  const executor = new VectorExecutor(vector.style, vector.confirmation);
  const action: JsonObject = { line: "BC-1", amount_minor: 125_000, currency: "EUR" };
  const state: RunState = {
    pending: [],
    captured: null,
    held: null,
    recovery: null,
    grantId: null,
  };
  const actor = { id: "synthetic-vector-agent", type: "agent" };

  for (const [index, step] of vector.steps.entries()) {
    const at = `step ${index + 1} (${step.op})`;
    if (step.op === "advance") {
      vi.setSystemTime(Date.now() + step.ms);
      continue;
    }
    if (step.op === "restart") {
      runner = runnerOf();
      state.pending = await runner.pendingConfirmations();
      expect(state.pending.length, at).toBe(step.expect.pending);
      state.captured = state.pending[0]?.captured ?? state.captured;
      continue;
    }
    const linesBefore = lines.length;
    if (step.op === "confirm") {
      const reportsBefore = reports.length;
      const captured = state.captured;
      if (captured === null) throw new Error(`${at}: nothing to confirm`);
      executor.confirmAnswer = step.answer;
      executor.confirmItems = step.items;
      const confirmed = await runner.confirm(executor, { captured, action, scope: SCOPE });
      const expected = step.expect;
      expect(confirmed.status, at).toBe(expected.confirmation);
      if (expected.reason !== undefined) expect(confirmed.reason, at).toBe(expected.reason);
      if (expected.writes !== undefined) expect(executor.writes, at).toBe(expected.writes);
      if (expected.reported !== undefined) {
        expect(reports.slice(reportsBefore).at(-1) ?? null, at).toBe(expected.reported);
      }
      if (expected.items !== undefined) {
        const items = confirmed.status === "REFUSED" ? [] : confirmed.items;
        for (const [key, confirmation] of Object.entries(expected.items)) {
          expect(items.find((item) => item.key === key)?.confirmation, `${at}: ${key}`).toBe(
            confirmation,
          );
        }
      }
      expectPublishedLines(lines.slice(linesBefore), at);
      continue;
    }
    let observed: Record<string, unknown>;
    if (step.op === "run" || step.op === "hold") {
      if (step.op === "run") {
        executor.write = step.write;
        executor.pending = step.confirmation === "PENDING";
        executor.items = step.items;
      }
      const submitted = await runner.submit(executor, { action, scope: SCOPE, actor });
      state.captured = submitted.captured;
      const result = submitted.result;
      if (result.outcome === "HELD") state.held = result.held;
      if (result.outcome === "UNKNOWN_AFTER_DISPATCH") state.recovery = result.recovery;
      if (result.authorization !== null) state.grantId = result.authorization.grantId;
      observed = { ...result, permit: "permit" in result };
    } else if (step.op === "present") {
      const presented = await runner.present(requireHeld(state, at));
      if (presented.authorization !== null) state.grantId = presented.authorization.grantId;
      observed = { ...presented, permit: "permit" in presented };
    } else if (step.op === "receipt") {
      const settlement = await runner.settle<Receipt, JsonObject>(requireHeld(state, at), {
        receipt: { status: step.status },
      });
      if (settlement.status === "SETTLED" && settlement.recovery !== undefined) {
        state.recovery = settlement.recovery;
      }
      observed =
        settlement.status === "REFUSED"
          ? { outcome: "REFUSED", reason: settlement.reason }
          : settlement;
    } else {
      executor.answer = step.answer;
      const captured = state.captured;
      const recovery = state.recovery;
      if (captured === null || recovery === null) throw new Error(`${at}: nothing to reconcile`);
      observed = {
        ...(await runner.reconcile(executor, { captured, recovery, action, scope: SCOPE })),
      };
    }

    const expected = step.expect;
    expect(observed["outcome"], at).toBe(expected.outcome);
    if (expected.executed !== undefined) expect(observed["executed"], at).toBe(expected.executed);
    if (expected.reason !== undefined) expect(observed["reason"], at).toBe(expected.reason);
    if (expected.code !== undefined) expect(observed["code"], at).toBe(expected.code);
    if (expected.permit !== undefined) expect(observed["permit"], at).toBe(expected.permit);
    if (expected.writes !== undefined) expect(executor.writes, at).toBe(expected.writes);
    if (expected.finalized !== undefined) {
      expect(finalizedOf(verifier, state.grantId), at).toBe(expected.finalized);
    }
    if (expected.batch !== undefined) {
      expect((observed["batch"] as { status?: string } | undefined)?.status, at).toBe(
        expected.batch,
      );
    }
    if (expected.confirmation !== undefined) {
      expect(
        (observed["confirmation"] as { status?: string } | undefined)?.status ?? null,
        at,
      ).toBe(expected.confirmation);
    }
    const emitted = lines.slice(linesBefore);
    if (expected.disposition !== undefined) {
      expect(emitted.at(-1)?.disposition, at).toBe(expected.disposition);
      if (vector.posture !== "STRICT") {
        expect(
          (observed["unavailable"] as { disposition?: string } | undefined)?.disposition,
          at,
        ).toBe(expected.disposition);
      }
    }
    expectPublishedLines(emitted, at);
  }
}

/** Every line the runner wrote is the published evidence shape. */
function expectPublishedLines(emitted: readonly ExecutorEvidenceLine[], at: string): void {
  for (const line of emitted) {
    const parsed = ExecutorEvidenceLineSchema.safeParse(line);
    expect(parsed.success, `${at}: ${JSON.stringify(parsed.error?.issues ?? [])}`).toBe(true);
  }
}

function requireHeld(state: RunState, at: string): HeldExecution {
  if (state.held === null) throw new Error(`${at}: nothing held`);
  return state.held;
}

function finalizedOf(
  verifier: FixtureAuthorizationVerifier,
  grantId: string | null,
): string | null {
  return grantId === null ? null : (verifier.commitOf(grantId)?.outcome ?? null);
}

describe("agent-safe.executors.native/1 conformance vectors", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("publishes a schema that is exactly the reference implementation's", async () => {
    const published = JSON.parse(await readFile(PUBLISHED, "utf8")) as Record<string, unknown>;
    expect(published["$id"]).toBe(NATIVE_EXECUTOR_SCHEMA_ID);
    expect(published).toEqual(nativeExecutorJsonSchema());
  });

  it("covers both styles, the receipt rules, an indeterminate dispatch and every posture", async () => {
    const all = await vectors();
    const names = all.map(({ name }) => name);
    for (const required of [
      "dispatch-commit.json",
      "permit-settled.json",
      "duplicate-receipt.json",
      "expired-permit.json",
      "replayed-permit.json",
      "dispatch-indeterminate.json",
      "posture-strict.json",
      "posture-bounded-continuity.json",
      "posture-custom-held.json",
    ]) {
      expect(names).toContain(required);
    }
    expect(new Set(all.map(({ vector }) => vector.style))).toEqual(new Set(["dispatch", "permit"]));
  });

  it("holds the runner to every vector", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    for (const { name, vector } of await vectors()) {
      vi.setSystemTime(new Date("2026-10-18T09:00:00.000Z"));
      await expect(play(vector), name).resolves.toBeUndefined();
    }
  });
});
