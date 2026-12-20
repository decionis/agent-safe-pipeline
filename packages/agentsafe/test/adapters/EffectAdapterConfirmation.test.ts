import {
  GovernedExecutionRunner,
  type AuthorizationReconciliationInput,
  type AuthorizationVerifier,
  type ExecutorScope,
} from "@decionis/agent-safe-pipeline";
import { createFixtureAuthorityPair } from "@decionis/agent-safe-pipeline/testing";
import { describe, expect, it } from "vitest";
import type {
  AdapterConfirmation,
  EffectAdapter,
  ProviderConfirmationResult,
  ProviderResult,
} from "../../src/adapters/EffectAdapter.js";
import { EffectAdapterExecutor } from "../../src/adapters/EffectAdapterExecutor.js";
import type { AdapterObservation } from "../../src/adapters/EffectAdapterExecutor.js";
import { BankingAdapter } from "../../src/adapters/banking/BankingAdapter.js";
import type { BankingAction } from "../../src/adapters/banking/BankingAction.js";
import {
  CORE_BANKING_PLATFORM,
  describeBankingAction,
} from "../../src/adapters/banking/BankingExecutor.js";
import { FileExecutionJournal } from "../../src/journal/FileExecutionJournal.js";
import { InMemoryExecutionJournal } from "../../src/journal/InMemoryExecutionJournal.js";
import { bankingAction, observedEffect } from "../support/BankingFixtures.js";
import { effectEvidenceErrors } from "../support/BeapSchema.js";
import { TENANT_ID } from "../support/Environment.js";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const SCOPE: ExecutorScope = {
  orgId: TENANT_ID,
  workspaceId: "fixture-workspace",
  connectionId: "fixture-connection",
  connectionRevision: "1",
  environment: "sandbox",
};
const ACTOR = { id: "synthetic-treasury-agent", type: "AGENT" };

function committed(
  observed: Record<string, unknown> | null,
  confirmation?: "PENDING",
): ProviderResult {
  return {
    status: "COMMITTED",
    providerStatus: "202",
    providerReference: "fixture_txn_7",
    responseDigest: null,
    failureReason: null,
    observed: observed as ProviderResult["observed"],
    observationMethod: "EVENT_CONFIRMATION",
    providerGenerated: true,
    source: "CORE_BANKING_EVENT",
    ...(confirmation === undefined ? {} : { confirmation }),
  };
}

/** A core whose postings are accepted at once and confirmed by an event later. */
function eventedCore(
  answer: (context: AdapterConfirmation) => Promise<ProviderConfirmationResult>,
) {
  const asked: AdapterConfirmation[] = [];
  const banking = new BankingAdapter({
    id: "synthetic-core-banking",
    version: "0.1.0",
    transport: {
      execute: async () => committed(null, "PENDING"),
      reconcile: async () => ({ status: "UNKNOWN" }),
    },
  });
  const adapter: EffectAdapter<BankingAction> = {
    id: banking.id,
    version: banking.version,
    actionTypes: banking.actionTypes,
    prepare: (action) => banking.prepare(action),
    execute: async (execution) => ({
      ...(await banking.execute(execution)),
      confirmation: "PENDING",
    }),
    observeEffect: (result, prepared) => banking.observeEffect(result, prepared),
    reconcile: async (context) => await banking.reconcile(context),
    confirmation: { deadlineMs: 600_000, intervalMs: 60_000 },
    confirm: async (context) => {
      asked.push(context);
      return await answer(context);
    },
  };
  const executor = new EffectAdapterExecutor({
    adapter,
    platform: CORE_BANKING_PLATFORM,
    describe: describeBankingAction,
  });
  return { executor, asked, banking };
}

function runner(journal: InMemoryExecutionJournal | FileExecutionJournal) {
  const pair = createFixtureAuthorityPair(() => "ALLOW", { unsafeAllowDevelopmentFixture: true });
  const reports: AuthorizationReconciliationInput[] = [];
  const verifier: AuthorizationVerifier = {
    verifyAndConsume: async (captured, decision) =>
      await pair.verifier.verifyAndConsume(captured, decision),
    finalize: async (input) => await pair.verifier.finalize(input),
    reconcile: async (input) => {
      reports.push(input);
      return "RECORDED";
    },
  };
  return {
    runner: new GovernedExecutionRunner({ verifier, authority: pair.authority, journal }),
    reports,
  };
}

describe("an effect adapter whose provider confirms later", () => {
  it("commits pending, and confirms from a matching read-back as an effect record", async () => {
    let answer: ProviderConfirmationResult = {
      status: "PENDING",
      nextCheckAt: "2099-01-01T00:00:00.000Z",
    };
    const { executor, asked } = eventedCore(async () => answer);
    expect(executor.confirmation).toEqual({ deadlineMs: 600_000, intervalMs: 60_000 });
    const journal = new InMemoryExecutionJournal();
    const { runner: governed, reports } = runner(journal);
    const action = bankingAction();
    const { captured, result } = await governed.submit(executor, {
      action,
      scope: SCOPE,
      actor: ACTOR,
    });
    expect(result).toMatchObject({ outcome: "COMPLETED", confirmation: { status: "PENDING" } });
    expect((await journal.pendingConfirmations()).map((entry) => entry.intentId)).toEqual([
      captured.intent.intentId,
    ]);

    const waiting = await governed.confirm(executor, { captured, action });
    expect(waiting).toMatchObject({ status: "PENDING", nextCheckAt: expect.any(String) as string });
    expect(asked[0]).toMatchObject({
      idempotencyKey: "synthetic-req-0001",
      providerReference: "fixture_txn_7",
      intentHash: captured.intentHash,
      attempt: 1,
    });
    expect(asked[0]?.prepared.expectedEffectDigest).toMatch(/^sha256:/);

    answer = { status: "CONFIRMED", result: committed(observedEffect(asked[0]!.prepared)) };
    const confirmed = await governed.confirm(executor, { captured, action });
    expect(confirmed).toMatchObject({ status: "CONFIRMED", finalization: "RECORDED" });
    if (confirmed.status === "REFUSED") throw new Error("unreachable");
    const record = (confirmed.result as AdapterObservation).record;
    expect(effectEvidenceErrors(record.evidence)).toEqual([]);
    expect(record.evidence).toMatchObject({
      authority_claim: { claim_id: confirmed.authorization.grantId },
      execution_binding: { binding_id: confirmed.authorization.grantId },
      effect: { observation_method: "EVENT_CONFIRMATION", comparison: "MATCH" },
    });
    expect(reports[0]).toMatchObject({ outcome: "COMMITTED" });
    expect(reports[0]?.effectEvidence?.observation_method).toBe("EVENT_CONFIRMATION");
    expect(await journal.confirmationOf(captured.intent.intentId)).toMatchObject({
      status: "CONFIRMED",
      attempts: 2,
    });
  });

  it("confirms nothing from a read-back that does not match, and records a refusal as one", async () => {
    let answer: ProviderConfirmationResult = {
      status: "CONFIRMED",
      result: committed({ amount: "1.00" }),
    };
    const { executor } = eventedCore(async () => answer);
    const journal = new InMemoryExecutionJournal();
    const { runner: governed, reports } = runner(journal);
    const action = bankingAction();
    const { captured } = await governed.submit(executor, { action, scope: SCOPE, actor: ACTOR });
    expect((await governed.confirm(executor, { captured, action })).status).toBe("PENDING");
    expect(reports).toEqual([]);

    answer = {
      status: "FAILED",
      reason: "POSTING_REVERSED",
      result: { ...committed(null), status: "FAILED", failureReason: "POSTING_REVERSED" },
    };
    expect(await governed.confirm(executor, { captured, action })).toMatchObject({
      status: "FAILED",
      reason: "POSTING_REVERSED",
    });
    expect(reports.map((report) => report.outcome)).toEqual(["FAILED"]);
  });

  it("refuses without a record when the provider gives no result, and with its own code", async () => {
    for (const [answer, reason] of [
      [{ status: "FAILED", reason: "POSTING_REVERSED" }, "POSTING_REVERSED"],
      [{ status: "FAILED" }, "PROVIDER_REFUSED"],
      [
        {
          status: "FAILED",
          result: { ...committed(null), status: "FAILED", failureReason: "LIMIT" },
        },
        "LIMIT",
      ],
      [{ status: "FAILED", result: { ...committed(null), status: "FAILED" } }, "PROVIDER_REFUSED"],
    ] as const) {
      const { executor } = eventedCore(async () => answer as ProviderConfirmationResult);
      const journal = new InMemoryExecutionJournal();
      const { runner: governed } = runner(journal);
      const action = bankingAction();
      const { captured } = await governed.submit(executor, { action, scope: SCOPE, actor: ACTOR });
      expect(await governed.confirm(executor, { captured, action }), reason).toMatchObject({
        status: "FAILED",
        reason,
      });
    }
  });

  it("survives a restart through the file journal", async () => {
    const directory = mkdtempSync(join(tmpdir(), "agentsafe-confirm-"));
    try {
      const { executor } = eventedCore(async () => ({ status: "PENDING" }));
      const first = new FileExecutionJournal(directory);
      const action = bankingAction();
      const { captured } = await runner(first).runner.submit(executor, {
        action,
        scope: SCOPE,
        actor: ACTOR,
      });
      first.close();
      const second = new FileExecutionJournal(directory);
      const resumed = runner(second).runner;
      const [found] = await resumed.pendingConfirmations();
      expect(found?.captured?.intentHash).toBe(captured.intentHash);
      expect(await second.confirmationOf(captured.intent.intentId)).toMatchObject({
        status: "PENDING",
      });
      second.close();
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it("declares nothing for an adapter that cannot confirm", async () => {
    const banking = new BankingAdapter({
      id: "synthetic-core-banking",
      version: "0.1.0",
      transport: {
        execute: async () => committed(null),
        reconcile: async () => ({ status: "UNKNOWN" }),
      },
    });
    const declaredOnly: EffectAdapter<BankingAction> = {
      id: banking.id,
      version: banking.version,
      actionTypes: banking.actionTypes,
      prepare: (action) => banking.prepare(action),
      execute: async (execution) => await banking.execute(execution),
      observeEffect: (result, prepared) => banking.observeEffect(result, prepared),
      reconcile: async (context) => await banking.reconcile(context),
      confirmation: { deadlineMs: 600_000, intervalMs: 60_000 },
    };
    const executor = new EffectAdapterExecutor({
      adapter: declaredOnly,
      platform: CORE_BANKING_PLATFORM,
      describe: describeBankingAction,
    });
    expect(executor.confirmation).toBeUndefined();
    expect(await executor.confirm({} as Parameters<typeof executor.confirm>[0])).toEqual({
      status: "PENDING",
    });
  });
});
