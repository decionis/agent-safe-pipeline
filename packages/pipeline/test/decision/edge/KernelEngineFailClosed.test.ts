import { PolicyKernelTesting, TESTING_WASM_PATH } from "@decionis/policy-kernel/testing";
import { z } from "zod";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  FailClosedDecision,
  type DecisionAuthority,
} from "../../../src/decision/DecisionAuthority.js";
import { immutableDecisionGate } from "../../../src/decision/ImmutableDecisionGate.js";
import { EdgeBundleManager } from "../../../src/decision/edge/EdgeBundleManager.js";
import type { BundleRead } from "../../../src/decision/edge/EdgeBundleSource.js";
import {
  EdgeDecisionAuthority,
  type EdgeDecisionAuthorityOptions,
  type EdgeDecisionRecord,
} from "../../../src/decision/edge/EdgeDecisionAuthority.js";
import type { EdgeEngine } from "../../../src/decision/edge/EdgeEngine.js";
import { EdgeModule } from "../../../src/decision/edge/EdgeModule.js";
import {
  KernelEdgeEngine,
  type PolicyKernelLike,
} from "../../../src/decision/edge/KernelEdgeEngine.js";
import { ActionRegistry } from "../../../src/execution/ActionRegistry.js";
import type { JsonObject } from "../../../src/intent/JsonValue.js";
import {
  LocalAuthorizationVerifier,
  LocalGrants,
} from "../../../src/execution/LocalAuthorizationVerifier.js";
import { InMemoryReplayStore } from "../../../src/execution/ReplayStore.js";
import { SafeExecutor } from "../../../src/execution/SafeExecutor.js";
import { IntentCapture } from "../../../src/intent/IntentCapture.js";
import { FixedSource, PAYMENTS, paymentsRead } from "../../support/EdgeCorpus.js";

/**
 * #470 on the kernel engine: fail-open never overrides a verdict. A local
 * ESCALATE, an intent the kernel says only Decionis can decide
 * (`*_requires_hosted`), an intent already claimed and a decision that could
 * not be recorded are each refused after their verdict (`verdictReached`),
 * so no failure policy opens them. Only an outcome with no verdict at all is
 * left to the failure policy. The kernel is the real one, test build; the
 * rules are checked on the `agentsafe` engine too, on the same module.
 */
const NOW = Date.parse("2026-10-01T12:00:00.000Z");

/** Decionis unreachable: what DecionisGate answers with the network gone. */
const unreachable: DecisionAuthority = {
  evaluationMode: "ENFORCEMENT",
  evaluate: async (captured) =>
    FailClosedDecision.create(captured.intentHash, "AUTHORITY_UNAVAILABLE"),
};

function transfer(amount: number, context: JsonObject = {}) {
  return new IntentCapture({ ttlSeconds: 120 }).capture(
    {
      action: "payments.transfer",
      target: "acct:ops-01",
      parameters: { amount, currency: "USD" },
    },
    {
      tenantId: PAYMENTS.org_id,
      actor: { id: "synthetic-payments-agent", type: "agent", runtime: "agentsafe" },
      downstreamTarget: { system: "core-banking", operation: "transfer" },
      idempotencyKey: `transfer-${amount}`,
      context,
    },
  );
}

async function setup(
  options: {
    onUnavailable?: "hosted" | "block";
    hosted?: DecisionAuthority;
    read?: BundleRead;
    record?: EdgeDecisionAuthorityOptions["record"];
    shareReplay?: boolean;
    kernel?: () => PolicyKernelLike;
    engine?: "kernel" | "agentsafe";
  } = {},
) {
  const module: EdgeEngine =
    options.engine === "agentsafe"
      ? EdgeModule.fromFile(TESTING_WASM_PATH)
      : new KernelEdgeEngine({
          create: options.kernel ?? (() => PolicyKernelTesting.create()),
          jwks: PolicyKernelTesting.jwks(),
        });
  const bundles = new EdgeBundleManager({
    module,
    source: new FixedSource(options.read ?? paymentsRead(NOW)),
    orgId: PAYMENTS.org_id,
  });
  await bundles.refresh();
  const records: EdgeDecisionRecord[] = [];
  const grants = new LocalGrants();
  const replay = new InMemoryReplayStore();
  const authority = new EdgeDecisionAuthority({
    module,
    bundles,
    hosted: options.hosted ?? unreachable,
    grants,
    ...(options.shareReplay === true ? { replay } : {}),
    ...(options.onUnavailable === undefined ? {} : { onUnavailable: options.onUnavailable }),
    record: options.record ?? ((record) => records.push(record)),
  });
  const registry = new ActionRegistry()
    .register("payments.transfer", {
      parametersSchema: z.object({}).passthrough(),
      execute: async () => ({ posted: true }),
    })
    .seal();
  const executor = new SafeExecutor(
    registry,
    new LocalAuthorizationVerifier({ grants, replay, record: () => undefined }),
  );
  return { authority, records, executor };
}

describe("the edge engines never let fail-open override a verdict", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(NOW);
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  describe.each(["kernel", "agentsafe"] as const)("on the %s engine", (engine) => {
    it("refuses a local ESCALATE Decionis cannot be asked about", async () => {
      const { authority, records } = await setup({ engine });
      expect(await authority.evaluate(transfer(50_000))).toMatchObject({
        verdict: "BLOCK",
        failClosed: true,
        verdictReached: true,
        reasonCodes: ["EDGE_ESCALATION_UNAVAILABLE", "AUTHORITY_UNAVAILABLE"],
        authorization: null,
      });
      expect(records[0]).toMatchObject({ verdict: "ESCALATE", delegated: true });
    });

    it("refuses an intent the kernel says only Decionis can decide, either way", async () => {
      const presence = { presence: { verified: true } };
      const hosted = await setup({ engine });
      expect(await hosted.authority.evaluate(transfer(250, presence))).toMatchObject({
        verdictReached: true,
        reasonCodes: ["EDGE_ESCALATION_UNAVAILABLE", "AUTHORITY_UNAVAILABLE"],
      });
      expect(hosted.records[0]).toMatchObject({
        event: "EDGE_UNAVAILABLE",
        module_code: "presence_claim_requires_hosted",
      });
      const block = await setup({ engine, onUnavailable: "block" });
      expect(await block.authority.evaluate(transfer(250, presence))).toMatchObject({
        verdict: "BLOCK",
        verdictReached: true,
        reasonCodes: ["EDGE_MODULE_REFUSED"],
      });
    });

    it("refuses a claimed intent and an unrecorded decision after their verdicts", async () => {
      const claimed = await setup({ engine, shareReplay: true });
      const captured = transfer(250);
      const allowed = await claimed.authority.evaluate(captured);
      expect(allowed.verdict).toBe("ALLOW");
      expect((await claimed.executor.run(captured, allowed)).outcome).toBe("COMPLETED");
      expect(await claimed.authority.evaluate(captured)).toMatchObject({
        verdictReached: true,
        reasonCodes: ["INTENT_ALREADY_CONSUMED"],
      });
      const unrecorded = await setup({
        engine,
        record: () => {
          throw new Error("evidence stream down");
        },
      });
      expect(await unrecorded.authority.evaluate(transfer(250))).toMatchObject({
        verdict: "BLOCK",
        verdictReached: true,
        reasonCodes: ["EDGE_RECORD_UNAVAILABLE"],
      });
    });

    it("leaves an outcome with no verdict to the failure policy", async () => {
      const noBundle = await setup({ engine, read: { ok: false, code: "BUNDLE_HTTP_503" } });
      const decision = await noBundle.authority.evaluate(transfer(250));
      expect(decision).toMatchObject({ failClosed: true, reasonCodes: ["AUTHORITY_UNAVAILABLE"] });
      expect(decision.verdictReached).toBeUndefined();
      const blocked = await setup({
        engine,
        read: { ok: false, code: "BUNDLE_HTTP_503" },
        onUnavailable: "block",
      });
      const refused = await blocked.authority.evaluate(transfer(250));
      expect(refused).toMatchObject({ reasonCodes: ["EDGE_BUNDLE_UNAVAILABLE"] });
      expect(refused.verdictReached).toBeUndefined();
    });
  });

  describe("with the kernel's own words", () => {
    /** A kernel answering `verdict` on the bundle the host loaded. */
    function speaking(verdict: string): () => PolicyKernelLike {
      return () => ({
        abiVersion: () => 12,
        load: () => ({
          handle: 1,
          bundle_id: PAYMENTS.bundle.bundle_id,
          policy_version: PAYMENTS.bundle.version,
          kid: "decionis-policy-bundle-test-1",
          not_before: "2026-10-01T00:00:00.000Z",
          expires_at: "2026-10-02T00:00:00.000Z",
        }),
        decide: () => ({
          verdict,
          reason_codes: ["KERNEL_SAID"],
          policy_version: PAYMENTS.bundle.version,
          bundle: {
            bundle_id: PAYMENTS.bundle.bundle_id,
            policy_version: PAYMENTS.bundle.version,
            kid: "decionis-policy-bundle-test-1",
            jti: "edge-host-1",
          },
          authority_requirement: null,
          evaluation_digest: `sha256:${"a".repeat(64)}`,
        }),
        unload: () => undefined,
      });
    }

    it("decides PROCEED as ALLOW and HOLD as ESCALATE", async () => {
      const proceed = await setup({ kernel: speaking("PROCEED") });
      expect(await proceed.authority.evaluate(transfer(250))).toMatchObject({
        verdict: "ALLOW",
        failClosed: false,
      });
      expect(proceed.records[0]).toMatchObject({ verdict: "ALLOW" });
      const answered = vi.fn(async (captured: { intentHash: string }) =>
        immutableDecisionGate({
          verdict: "ESCALATE",
          decisionId: "hosted-1",
          dossierId: "hosted-dossier-1",
          intentHash: captured.intentHash,
          reasonCodes: ["HOSTED_ESCALATE"],
          authorization: null,
          failClosed: false,
        }),
      );
      const hold = await setup({
        kernel: speaking("HOLD"),
        hosted: {
          evaluationMode: "ENFORCEMENT",
          evaluate: answered as unknown as DecisionAuthority["evaluate"],
        },
      });
      expect(await hold.authority.evaluate(transfer(250))).toMatchObject({
        decisionId: "hosted-1",
      });
      expect(hold.records[0]).toMatchObject({ verdict: "ESCALATE", delegated: true });
    });

    it("treats any other word as a result it cannot read: no verdict, the failure policy", async () => {
      const { authority, records } = await setup({
        kernel: speaking("MAYBE"),
        onUnavailable: "block",
      });
      const decision = await authority.evaluate(transfer(250));
      expect(decision).toMatchObject({
        verdict: "BLOCK",
        failClosed: true,
        reasonCodes: ["EDGE_RESULT_INVALID"],
      });
      expect(decision.verdictReached).toBeUndefined();
      expect(records[0]).toMatchObject({
        event: "EDGE_UNAVAILABLE",
        reason: "EDGE_RESULT_INVALID",
      });
    });
  });
});
