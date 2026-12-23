import { z } from "zod";
import { describe, expect, it, vi } from "vitest";
import { AuditRecorder, type AuditEventV1 } from "../../src/audit/AuditRecorder.js";
import type { DecisionGate } from "../../src/decision/DecisionAuthority.js";
import { createFixtureAuthorityPair } from "../../src/testing/Index.js";
import {
  ActionRegistry,
  PreDispatchRefusal,
  ProviderRefusal,
  type ActionExecutionContext,
} from "../../src/execution/ActionRegistry.js";
import type {
  AuthorizationFinalizationInput,
  AuthorizationVerifier,
  VerifiedAuthorization,
} from "../../src/execution/AuthorizationVerifier.js";
import {
  SafeExecutor,
  type DispatchedAttempts,
  type ExecutionRecoveryReference,
} from "../../src/execution/SafeExecutor.js";
import type {
  EnforcementBoundarySignal,
  WorkloadSignal,
} from "../../src/intent/ExecutionSignals.js";
import {
  parseRecoveryReference,
  serializeRecoveryReference,
} from "../../src/execution/RecoveryReference.js";
import { IntentCapture } from "../../src/intent/IntentCapture.js";

function boundary(id: string): EnforcementBoundarySignal {
  return {
    boundary_id: id,
    agentsafe_version: "0.0.0-test",
    protocol_version: "agent-safe.intent/1",
    deployment_type: "docker",
    environment: "production",
  };
}

const DIGEST_A = `sha256:${"a".repeat(64)}`;
const DIGEST_B = `sha256:${"b".repeat(64)}`;

function workload(digest: string): WorkloadSignal {
  return {
    runtime: "docker",
    artifact_type: "oci",
    image: "ghcr.io/example/payments-agent:1.4.2",
    digest,
    provenance: { source: "docker", trust_level: "supplied" },
  };
}

function capturedFor(digest: string | null) {
  return new IntentCapture({ ttlSeconds: 120 }).capture(
    {
      action: "refund_order",
      target: "shopify:order:58291",
      parameters: { amount: 350, currency: "USD" },
    },
    {
      tenantId: "00000000-0000-4000-8000-000000000002",
      actor: { id: "synthetic-refund-agent", type: "AI_AGENT" },
      downstreamTarget: { system: "shopify", operation: "refund" },
      idempotencyKey: "refund-350",
      context: {},
      ...(digest === null ? {} : { signals: { workload: workload(digest) } }),
    },
  );
}

function captured(amount = 350, boundaryId: string | null = null) {
  return new IntentCapture({ ttlSeconds: 120 }).capture(
    {
      action: "refund_order",
      target: "shopify:order:58291",
      parameters: { amount, currency: "USD" },
    },
    {
      tenantId: "00000000-0000-4000-8000-000000000002",
      actor: { id: "synthetic-refund-agent", type: "AI_AGENT" },
      downstreamTarget: { system: "shopify", operation: "refund" },
      idempotencyKey: `refund-${amount}`,
      context: {},
      ...(boundaryId === null ? {} : { signals: { boundary: boundary(boundaryId) } }),
    },
  );
}

function setup(verdict: "ALLOW" | "BLOCK" | "ESCALATE" = "ALLOW") {
  const execute = vi.fn(
    async ({
      parameters,
      dispatch,
    }: ActionExecutionContext<{ amount: number; currency: string }>) =>
      await dispatch.run(async (idempotencyKey) => ({
        refundId: `refund-${parameters.amount}`,
        idempotencyKey,
      })),
  );
  const registry = new ActionRegistry()
    .register("refund_order", {
      parametersSchema: z.object({ amount: z.number().positive(), currency: z.string().length(3) }),
      execute,
    })
    .seal();
  const pair = createFixtureAuthorityPair(() => verdict, {
    unsafeAllowDevelopmentFixture: true,
  });
  return { execute, pair, registry, executor: new SafeExecutor(registry, pair.verifier) };
}

/** The same setup, standing at a named enforcement boundary. */
function setupAt(boundaryId: string) {
  const parts = setup();
  return {
    ...parts,
    executor: new SafeExecutor(parts.registry, parts.pair.verifier, undefined, { boundaryId }),
  };
}

function authorizationFor(
  decision: DecisionGate,
  intentHash: string,
  overrides: Partial<VerifiedAuthorization> = {},
): VerifiedAuthorization {
  if (decision.dossierId === null || decision.authorization === null) {
    throw new Error("TEST_DECISION_MISSING_AUTHORIZATION");
  }
  return {
    decisionId: decision.decisionId,
    dossierId: decision.dossierId,
    grantId: "grant-1",
    intentHash,
    expiresAt: decision.authorization.expiresAt,
    ...overrides,
  };
}

describe("SafeExecutor", () => {
  it("executes a trusted registered handler only after consuming a bound ALLOW", async () => {
    const { execute, pair, executor } = setup();
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);

    expect(Object.isFrozen(decision)).toBe(true);
    expect(Object.isFrozen(decision.reasonCodes)).toBe(true);
    expect(Object.isFrozen(decision.authorization)).toBe(true);

    const result = await executor.run<{ refundId: string }>(intent, decision);

    expect(result.executed).toBe(true);
    expect(result).toMatchObject({ outcome: "COMPLETED", recovered: false });
    expect(execute).toHaveBeenCalledTimes(1);
    if (result.executed) {
      expect(result.result.refundId).toBe("refund-350");
      expect(Object.isFrozen(result.authorization)).toBe(true);
    }
  });

  it("does not execute BLOCK or ESCALATE decisions", async () => {
    for (const verdict of ["BLOCK", "ESCALATE"] as const) {
      const { execute, pair, executor } = setup(verdict);
      const intent = captured();
      const result = await executor.run(intent, await pair.authority.evaluate(intent));
      expect(result).toMatchObject({ executed: false, reason: "DECISION_NOT_ALLOW" });
      expect(execute).not.toHaveBeenCalled();
    }
  });

  it("executes an intent captured at this boundary", async () => {
    const { execute, pair, executor } = setupAt("prod-payments-eu");
    const intent = captured(350, "prod-payments-eu");
    const result = await executor.run(intent, await pair.authority.evaluate(intent));

    expect(result).toMatchObject({ outcome: "COMPLETED", executed: true });
    expect(execute).toHaveBeenCalledTimes(1);
  });

  it("refuses an authority issued through another boundary, before consuming it", async () => {
    const { execute, pair, executor } = setupAt("prod-payments-eu");
    // The authority is real and the intent conforms; it was simply admitted
    // somewhere else. Boundary B may not spend boundary A's grant.
    const elsewhere = captured(350, "staging-payments-us");
    const decision = await pair.authority.evaluate(elsewhere);
    const result = await executor.run(elsewhere, decision);

    expect(result).toMatchObject({ executed: false, reason: "BOUNDARY_MISMATCH" });
    expect(execute).not.toHaveBeenCalled();
    // The grant was not consumed, so the boundary that owns it can still use it.
    const owner = new SafeExecutor(setup().registry, pair.verifier, undefined, {
      boundaryId: "staging-payments-us",
    });
    expect(await owner.run(elsewhere, decision)).toMatchObject({ outcome: "COMPLETED" });
  });

  it("refuses an intent that names no boundary at a boundary that expects to be named", async () => {
    const { execute, pair, executor } = setupAt("prod-payments-eu");
    const anonymous = captured(350);
    const result = await executor.run(anonymous, await pair.authority.evaluate(anonymous));

    expect(result).toMatchObject({ executed: false, reason: "BOUNDARY_MISMATCH" });
    expect(execute).not.toHaveBeenCalled();
  });

  it("ignores the boundary entirely when the executor was not given one", async () => {
    const { execute, pair, executor } = setup();
    const elsewhere = captured(350, "some-other-boundary");
    const result = await executor.run(elsewhere, await pair.authority.evaluate(elsewhere));

    expect(result).toMatchObject({ outcome: "COMPLETED", executed: true });
    expect(execute).toHaveBeenCalledTimes(1);
  });

  it("executes an intent the workload it runs as proposed", async () => {
    const parts = setup();
    const executor = new SafeExecutor(parts.registry, parts.pair.verifier, undefined, {
      workloadDigest: DIGEST_A,
    });
    const intent = capturedFor(DIGEST_A);
    const result = await executor.run(intent, await parts.pair.authority.evaluate(intent));

    expect(result).toMatchObject({ outcome: "COMPLETED", executed: true });
    expect(parts.execute).toHaveBeenCalledTimes(1);
  });

  it("refuses an intent proposed by another workload, before consuming its grant", async () => {
    const parts = setup();
    const executor = new SafeExecutor(parts.registry, parts.pair.verifier, undefined, {
      workloadDigest: DIGEST_A,
    });
    // Authority granted to one signed artifact is not authority for the next
    // one to reuse, however valid the grant itself is.
    const other = capturedFor(DIGEST_B);
    const decision = await parts.pair.authority.evaluate(other);
    const result = await executor.run(other, decision);

    expect(result).toMatchObject({ executed: false, reason: "WORKLOAD_MISMATCH" });
    expect(parts.execute).not.toHaveBeenCalled();
    const owner = new SafeExecutor(setup().registry, parts.pair.verifier, undefined, {
      workloadDigest: DIGEST_B,
    });
    expect(await owner.run(other, decision)).toMatchObject({ outcome: "COMPLETED" });
  });

  it("refuses an intent naming no workload where one is bound, and checks none where it is not", async () => {
    const bound = setup();
    const executor = new SafeExecutor(bound.registry, bound.pair.verifier, undefined, {
      workloadDigest: DIGEST_A,
    });
    const anonymous = capturedFor(null);
    expect(
      await executor.run(anonymous, await bound.pair.authority.evaluate(anonymous)),
    ).toMatchObject({ executed: false, reason: "WORKLOAD_MISMATCH" });
    expect(bound.execute).not.toHaveBeenCalled();

    const unbound = setup();
    const elsewhere = capturedFor(DIGEST_B);
    expect(
      await unbound.executor.run(elsewhere, await unbound.pair.authority.evaluate(elsewhere)),
    ).toMatchObject({ outcome: "COMPLETED", executed: true });
  });

  it("rejects approval swapping and altered action parameters", async () => {
    const { execute, pair, executor } = setup();
    const approved = captured(350);
    const altered = captured(351);
    const result = await executor.run(altered, await pair.authority.evaluate(approved));

    expect(result).toMatchObject({ executed: false, reason: "INTENT_BINDING_MISMATCH" });
    expect(execute).not.toHaveBeenCalled();
  });

  it("recomputes conformance before consuming a grant", async () => {
    const { execute, pair, registry } = setup();
    const approved = captured();
    const forged = {
      ...approved,
      intent: { ...approved.intent, target: "shopify:order:other" },
    };
    const verifyAndConsume = vi.fn(pair.verifier.verifyAndConsume.bind(pair.verifier));

    const result = await new SafeExecutor(registry, { verifyAndConsume }).run(
      forged,
      await pair.authority.evaluate(approved),
    );

    expect(result).toMatchObject({ executed: false, reason: "INTENT_CONFORMANCE_FAILED" });
    expect(verifyAndConsume).not.toHaveBeenCalled();
    expect(execute).not.toHaveBeenCalled();
  });

  it("rejects every captured-intent envelope mismatch and malformed intent", async () => {
    const { execute, pair, registry } = setup();
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);
    const differentHash = `sha256:${"0".repeat(64)}` as const;
    const cyclicContext: Record<string, unknown> = {};
    cyclicContext.self = cyclicContext;
    const cases = [
      {
        captured: { ...intent, intentHash: differentHash },
        decision: { ...decision, intentHash: differentHash },
      },
      { captured: { ...intent, canonicalIntent: "{}" }, decision },
      { captured: { ...intent, byteLength: intent.byteLength + 1 }, decision },
      {
        captured: {
          ...intent,
          intent: { ...intent.intent, context: cyclicContext as never },
        },
        decision,
      },
    ];

    for (const candidate of cases) {
      const verifyAndConsume = vi.fn();
      await expect(
        new SafeExecutor(registry, { verifyAndConsume }).run(
          candidate.captured,
          candidate.decision,
        ),
      ).resolves.toMatchObject({ executed: false, reason: "INTENT_CONFORMANCE_FAILED" });
      expect(verifyAndConsume).not.toHaveBeenCalled();
    }
    expect(execute).not.toHaveBeenCalled();
  });

  it("rechecks conformance after authorization consumption", async () => {
    const { execute, pair, registry } = setup();
    const intent = { ...captured() };
    const decision = await pair.authority.evaluate(intent);
    const verifier = {
      verifyAndConsume: vi.fn(async () => {
        intent.canonicalIntent = "{}";
        return authorizationFor(decision, intent.intentHash);
      }),
    };

    await expect(new SafeExecutor(registry, verifier).run(intent, decision)).resolves.toMatchObject(
      {
        executed: false,
        reason: "INTENT_CONFORMANCE_FAILED",
      },
    );
    expect(verifier.verifyAndConsume).toHaveBeenCalledOnce();
    expect(execute).not.toHaveBeenCalled();
  });

  it("does not execute an ALLOW response that is missing its authorization grant", async () => {
    const { execute, pair, executor } = setup();
    const intent = captured();
    const decision = { ...(await pair.authority.evaluate(intent)), authorization: null };

    expect(await executor.run(intent, decision)).toMatchObject({
      executed: false,
      reason: "AUTHORIZATION_MISSING",
    });
    expect(execute).not.toHaveBeenCalled();
  });

  it("rejects observational artifacts and malformed authorization before verification", async () => {
    const { execute, pair, registry } = setup();
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);
    const permissiveVerifier = {
      verifyAndConsume: vi.fn(async () => authorizationFor(decision, intent.intentHash)),
    };
    const executor = new SafeExecutor(registry, permissiveVerifier);
    const observational = [
      { ...decision, authority: "OBSERVATIONAL" },
      { ...decision, mode: "SHADOW" },
    ] as unknown as DecisionGate[];

    for (const candidate of observational) {
      expect(await executor.run(intent, candidate)).toMatchObject({
        outcome: "BLOCKED",
        reason: "DECISION_NOT_AUTHORITATIVE",
      });
    }
    for (const authorization of [undefined, "token"]) {
      expect(
        await executor.run(intent, { ...decision, authorization } as unknown as DecisionGate),
      ).toMatchObject({ outcome: "BLOCKED", reason: "AUTHORIZATION_MISSING" });
    }
    expect(permissiveVerifier.verifyAndConsume).not.toHaveBeenCalled();
    expect(execute).not.toHaveBeenCalled();
  });

  it("allows exactly one execution under one grant across 100 concurrent claims", async () => {
    const { execute, pair, executor } = setup();
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);

    const results = await Promise.all(
      Array.from({ length: 100 }, async () => executor.run(intent, decision)),
    );

    expect(results.filter((result) => result.executed)).toHaveLength(1);
    expect(execute).toHaveBeenCalledTimes(1);
    expect(
      results.filter((result) => !result.executed && result.reason === "AUTHORIZATION_INVALID"),
    ).toHaveLength(99);
  });

  it("does not consume a grant before action parameters pass the trusted schema", async () => {
    const { execute, pair, executor } = setup();
    const invalid = captured(-1);
    const decision = await pair.authority.evaluate(invalid);

    await expect(executor.run(invalid, decision)).rejects.toThrow("ACTION_PARAMETERS_INVALID");
    expect(execute).not.toHaveBeenCalled();
    expect(await pair.verifier.verifyAndConsume(invalid, decision)).not.toBeNull();
  });

  it("blocks verifier failures and mismatched authorization evidence", async () => {
    const { execute, pair, registry } = setup();
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);
    const mismatch = new SafeExecutor(registry, {
      verifyAndConsume: async () => ({
        decisionId: "other-decision",
        dossierId: decision.dossierId ?? "missing",
        grantId: "grant-1",
        intentHash: intent.intentHash,
        expiresAt: decision.authorization?.expiresAt ?? intent.intent.expiresAt,
      }),
    });
    const unavailable = new SafeExecutor(registry, {
      verifyAndConsume: async () => {
        throw new Error("replay store unavailable");
      },
    });

    await expect(mismatch.run(intent, decision)).resolves.toMatchObject({
      executed: false,
      reason: "AUTHORIZATION_INVALID",
    });
    await expect(unavailable.run(intent, decision)).resolves.toMatchObject({
      executed: false,
      reason: "AUTHORIZATION_INVALID",
    });
    expect(execute).not.toHaveBeenCalled();
  });

  it("checks every authorization-evidence binding independently", async () => {
    const { execute, pair, registry } = setup();
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);
    const valid = authorizationFor(decision, intent.intentHash);
    const intentExpiry = Date.parse(intent.intent.expiresAt);
    const cases: Array<{ decision: DecisionGate; authorization: VerifiedAuthorization }> = [
      { decision, authorization: { ...valid, decisionId: "other-decision" } },
      { decision, authorization: { ...valid, dossierId: "other-dossier" } },
      { decision, authorization: { ...valid, grantId: "" } },
      {
        decision,
        authorization: { ...valid, intentHash: `sha256:${"0".repeat(64)}` },
      },
      {
        decision,
        authorization: {
          ...valid,
          expiresAt: new Date(Date.parse(valid.expiresAt) + 1_000).toISOString(),
        },
      },
      {
        decision: {
          ...decision,
          authorization: { ...decision.authorization!, expiresAt: "2000-01-01T00:00:00.000Z" },
        },
        authorization: { ...valid, expiresAt: "2000-01-01T00:00:00.000Z" },
      },
      {
        decision: {
          ...decision,
          authorization: {
            ...decision.authorization!,
            expiresAt: new Date(intentExpiry + 1_000).toISOString(),
          },
        },
        authorization: { ...valid, expiresAt: new Date(intentExpiry + 1_000).toISOString() },
      },
    ];

    for (const candidate of cases) {
      const executor = new SafeExecutor(registry, {
        verifyAndConsume: async () => candidate.authorization,
      });
      await expect(executor.run(intent, candidate.decision)).resolves.toMatchObject({
        executed: false,
        reason: "AUTHORIZATION_INVALID",
      });
    }
    expect(execute).not.toHaveBeenCalled();
  });

  it("allows authorization evidence expiring exactly with its intent", async () => {
    const { execute, pair, registry } = setup();
    const intent = captured();
    const original = await pair.authority.evaluate(intent);
    const expiresAt = intent.intent.expiresAt;
    const decision = {
      ...original,
      authorization: { ...original.authorization!, expiresAt },
    };
    const verifier = {
      verifyAndConsume: async () => authorizationFor(decision, intent.intentHash, { expiresAt }),
    };

    await expect(new SafeExecutor(registry, verifier).run(intent, decision)).resolves.toMatchObject(
      {
        executed: true,
      },
    );
    expect(execute).toHaveBeenCalledOnce();
  });

  it("rejects authorization evidence expiring at the current instant", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-08-16T00:00:00.000Z"));
    try {
      const { execute, pair, registry } = setup();
      const intent = captured();
      const original = await pair.authority.evaluate(intent);
      const expiresAt = new Date().toISOString();
      const decision = {
        ...original,
        authorization: { ...original.authorization!, expiresAt },
      };
      const verifier = {
        verifyAndConsume: async () => authorizationFor(decision, intent.intentHash, { expiresAt }),
      };

      await expect(
        new SafeExecutor(registry, verifier).run(intent, decision),
      ).resolves.toMatchObject({ executed: false, reason: "AUTHORIZATION_INVALID" });
      expect(execute).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it("classifies and redacts a handler failure before provider dispatch", async () => {
    const registry = new ActionRegistry()
      .register("refund_order", {
        parametersSchema: z.object({ amount: z.number(), currency: z.string() }),
        execute: () => {
          throw new Error("provider response containing sensitive data");
        },
      })
      .seal();
    const pair = createFixtureAuthorityPair(() => "ALLOW", {
      unsafeAllowDevelopmentFixture: true,
    });
    const intent = captured();

    await expect(
      new SafeExecutor(registry, pair.verifier).run(intent, await pair.authority.evaluate(intent)),
    ).resolves.toEqual(
      expect.objectContaining({
        outcome: "FAILED_BEFORE_DISPATCH",
        executed: false,
        reason: "HANDLER_FAILED_BEFORE_DISPATCH",
        result: null,
      }),
    );
  });

  it("reports a provider's own refusal as a fact, with nothing left to reconcile", async () => {
    const registry = new ActionRegistry()
      .register("refund_order", {
        parametersSchema: z.object({ amount: z.number(), currency: z.string() }),
        execute: async ({ dispatch }) =>
          await dispatch.run(async () => {
            throw new ProviderRefusal("POLICY_STATE_CHANGED");
          }),
      })
      .seal();
    const pair = createFixtureAuthorityPair(() => "ALLOW", {
      unsafeAllowDevelopmentFixture: true,
    });
    const intent = captured();
    const result = await new SafeExecutor(registry, pair.verifier).run(
      intent,
      await pair.authority.evaluate(intent),
    );
    expect(result).toMatchObject({
      outcome: "DEFINITELY_NOT_EXECUTED",
      executed: false,
      recovered: false,
      reason: "POLICY_STATE_CHANGED",
      result: null,
    });
    // Nothing to reconcile: the outcome is known, so there is no recovery
    // reference to present and no second dispatch to be tempted by.
    expect("recovery" in result).toBe(false);
    expect(result.authorization).not.toBeNull();
  });

  it("will not let a refusal be claimed for a request that was never sent", async () => {
    // Thrown before the dispatch, a refusal is a handler failure: nothing
    // reached the provider, so nothing was refused, and calling it
    // "definitely not executed" would be a claim about a provider that was
    // never asked.
    const registry = new ActionRegistry()
      .register("refund_order", {
        parametersSchema: z.object({ amount: z.number(), currency: z.string() }),
        execute: () => {
          throw new ProviderRefusal("NEVER_SENT");
        },
      })
      .seal();
    const pair = createFixtureAuthorityPair(() => "ALLOW", {
      unsafeAllowDevelopmentFixture: true,
    });
    const intent = captured();
    const result = await new SafeExecutor(registry, pair.verifier).run(
      intent,
      await pair.authority.evaluate(intent),
    );
    expect(result).toMatchObject({
      outcome: "FAILED_BEFORE_DISPATCH",
      executed: false,
      reason: "HANDLER_FAILED_BEFORE_DISPATCH",
    });
    // A refusal that names no code carries no code key at all, not an undefined one.
    expect("code" in result).toBe(false);
  });

  it("carries a handler's refusal code on the result, beside the category", async () => {
    const registry = new ActionRegistry()
      .register("refund_order", {
        parametersSchema: z.object({ amount: z.number(), currency: z.string() }),
        execute: () => {
          throw new PreDispatchRefusal("PAYLOAD_BINDING_MISMATCH");
        },
      })
      .seal();
    const pair = createFixtureAuthorityPair(() => "ALLOW", {
      unsafeAllowDevelopmentFixture: true,
    });
    const intent = captured();
    const result = await new SafeExecutor(registry, pair.verifier).run(
      intent,
      await pair.authority.evaluate(intent),
    );
    expect(result).toMatchObject({
      outcome: "FAILED_BEFORE_DISPATCH",
      executed: false,
      reason: "HANDLER_FAILED_BEFORE_DISPATCH",
      code: "PAYLOAD_BINDING_MISMATCH",
    });
  });

  it("finalizes every consumed grant with the attempt outcome without changing the result", async () => {
    const scenarios: Array<{
      readonly execute: (context: ActionExecutionContext<{ amount: number }>) => Promise<unknown>;
      readonly outcome:
        | "COMPLETED"
        | "FAILED_BEFORE_DISPATCH"
        | "DEFINITELY_NOT_EXECUTED"
        | "UNKNOWN_AFTER_DISPATCH";
      readonly commit: "COMMITTED" | "FAILED" | "INDETERMINATE";
      readonly eventType: string;
      readonly reasonCodes: readonly string[];
    }> = [
      {
        execute: async ({ dispatch }) => await dispatch.run(async () => "done"),
        outcome: "COMPLETED",
        commit: "COMMITTED",
        eventType: "EXECUTION_COMPLETED",
        reasonCodes: ["COMMIT_FINALIZATION_RECORDED"],
      },
      {
        execute: async () => {
          throw new Error("before dispatch");
        },
        outcome: "FAILED_BEFORE_DISPATCH",
        commit: "FAILED",
        eventType: "EXECUTION_FAILED_BEFORE_DISPATCH",
        reasonCodes: ["HANDLER_FAILED_BEFORE_DISPATCH", "COMMIT_FINALIZATION_RECORDED"],
      },
      {
        // A handler that refuses before the dispatch says why, and the code
        // follows the category into the audit trail.
        execute: async () => {
          throw new PreDispatchRefusal("PAYLOAD_BINDING_MISMATCH");
        },
        outcome: "FAILED_BEFORE_DISPATCH",
        commit: "FAILED",
        eventType: "EXECUTION_FAILED_BEFORE_DISPATCH",
        reasonCodes: [
          "HANDLER_FAILED_BEFORE_DISPATCH",
          "PAYLOAD_BINDING_MISMATCH",
          "COMMIT_FINALIZATION_RECORDED",
        ],
      },
      {
        execute: async ({ dispatch }) =>
          await dispatch.run(async () => {
            throw new Error("after dispatch");
          }),
        outcome: "UNKNOWN_AFTER_DISPATCH",
        commit: "INDETERMINATE",
        eventType: "EXECUTION_OUTCOME_UNKNOWN",
        reasonCodes: ["PROVIDER_OUTCOME_UNKNOWN", "COMMIT_FINALIZATION_RECORDED"],
      },
      {
        // The provider was reached and said no. That is an outcome, so the
        // commit is `FAILED` rather than indeterminate.
        execute: async ({ dispatch }) =>
          await dispatch.run(async () => {
            throw new ProviderRefusal("INSUFFICIENT_FUNDS");
          }),
        outcome: "DEFINITELY_NOT_EXECUTED",
        commit: "FAILED",
        eventType: "EXECUTION_REFUSED_AFTER_DISPATCH",
        reasonCodes: ["INSUFFICIENT_FUNDS", "COMMIT_FINALIZATION_RECORDED"],
      },
    ];

    for (const scenario of scenarios) {
      const pair = createFixtureAuthorityPair(() => "ALLOW", {
        unsafeAllowDevelopmentFixture: true,
      });
      const finalize = vi.fn(async () => "RECORDED" as const);
      const verifier: AuthorizationVerifier = {
        verifyAndConsume: (c, d) => pair.verifier.verifyAndConsume(c, d),
        finalize,
      };
      const registry = new ActionRegistry()
        .register("refund_order", {
          parametersSchema: z.object({ amount: z.number(), currency: z.string() }),
          execute: scenario.execute as never,
        })
        .seal();
      const events: AuditEventV1[] = [];
      const audit = new AuditRecorder({
        sink: {
          write: (event) => {
            events.push(event);
          },
        },
      });
      const intent = captured();
      const decision = await pair.authority.evaluate(intent);

      const result = await new SafeExecutor(registry, verifier, audit).run(intent, decision);

      expect(result, scenario.outcome).toMatchObject({
        outcome: scenario.outcome,
        finalization: "RECORDED",
      });
      if (result.outcome === "BLOCKED") throw new Error("TEST_EXPECTED_CONSUMED_GRANT");
      expect(finalize).toHaveBeenCalledTimes(1);
      expect(finalize).toHaveBeenCalledWith({
        captured: intent,
        decision,
        authorization: result.authorization,
        outcome: scenario.commit,
      });
      const terminal = events.at(-1);
      expect(terminal?.eventType).toBe(scenario.eventType);
      expect(terminal?.reasonCodes).toEqual(scenario.reasonCodes);
    }
  });

  it("forwards the provider's effect receipt to the finalization, whichever way the attempt ended", async () => {
    // A receipt is the provider's own signed word about the effect. It rides
    // on the attempt: the commit, the provider's refusal and the unknown
    // outcome can each carry one, a failure before dispatch never can, and an
    // attempt that brought none back finalizes exactly as before.
    const RECEIPT = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJnMSJ9.c2ln";
    const scenarios: Array<{
      readonly execute: (context: ActionExecutionContext<{ amount: number }>) => Promise<unknown>;
      readonly commit: "COMMITTED" | "FAILED" | "INDETERMINATE";
      readonly receipt: string | null;
    }> = [
      {
        execute: async ({ dispatch }) =>
          await dispatch.run(async () => {
            dispatch.receipt(RECEIPT);
            return "done";
          }),
        commit: "COMMITTED",
        receipt: RECEIPT,
      },
      {
        execute: async ({ dispatch }) => await dispatch.run(async () => "done"),
        commit: "COMMITTED",
        receipt: null,
      },
      {
        execute: async ({ dispatch }) =>
          await dispatch.run(async () => {
            dispatch.receipt(RECEIPT);
            throw new ProviderRefusal("INSUFFICIENT_FUNDS");
          }),
        commit: "FAILED",
        receipt: RECEIPT,
      },
      {
        execute: async ({ dispatch }) =>
          await dispatch.run(async () => {
            dispatch.receipt(RECEIPT);
            throw new Error("after dispatch");
          }),
        commit: "INDETERMINATE",
        receipt: RECEIPT,
      },
    ];
    for (const scenario of scenarios) {
      const pair = createFixtureAuthorityPair(() => "ALLOW", {
        unsafeAllowDevelopmentFixture: true,
      });
      const finalize = vi.fn<(input: AuthorizationFinalizationInput) => Promise<"RECORDED">>(
        async () => "RECORDED",
      );
      const verifier: AuthorizationVerifier = {
        verifyAndConsume: (c, d) => pair.verifier.verifyAndConsume(c, d),
        finalize,
      };
      const registry = new ActionRegistry()
        .register("refund_order", {
          parametersSchema: z.object({ amount: z.number(), currency: z.string() }),
          execute: scenario.execute as never,
        })
        .seal();
      const intent = captured();
      const decision = await pair.authority.evaluate(intent);
      const result = await new SafeExecutor(
        registry,
        verifier,
        new AuditRecorder({ sink: { write: () => {} } }),
      ).run(intent, decision);
      if (result.outcome === "BLOCKED") throw new Error("TEST_EXPECTED_CONSUMED_GRANT");
      expect(finalize).toHaveBeenCalledTimes(1);
      expect(finalize.mock.calls[0]?.[0]).toEqual({
        captured: intent,
        decision,
        authorization: result.authorization,
        outcome: scenario.commit,
        ...(scenario.receipt === null ? {} : { effectReceipt: scenario.receipt }),
      });
    }
  });

  it("reports PENDING or UNSUPPORTED finalization and never lets it alter execution", async () => {
    const finalizers: Array<[AuthorizationVerifier["finalize"], string]> = [
      [undefined, "UNSUPPORTED"],
      [async () => "PENDING", "PENDING"],
      [async () => "bogus" as unknown as "PENDING", "PENDING"],
      [
        async () => {
          throw new Error("finalize offline");
        },
        "PENDING",
      ],
    ];

    for (const [finalize, expected] of finalizers) {
      const { execute, pair, registry } = setup();
      const verifier: AuthorizationVerifier = {
        verifyAndConsume: (c, d) => pair.verifier.verifyAndConsume(c, d),
        ...(finalize === undefined ? {} : { finalize }),
      };
      const events: AuditEventV1[] = [];
      const audit = new AuditRecorder({
        sink: {
          write: (event) => {
            events.push(event);
          },
        },
      });
      const intent = captured();
      const decision = await pair.authority.evaluate(intent);

      const result = await new SafeExecutor(registry, verifier, audit).run(intent, decision);

      expect(result, expected).toMatchObject({
        outcome: "COMPLETED",
        executed: true,
        finalization: expected,
      });
      expect(execute).toHaveBeenCalledTimes(1);
      expect(events.at(-1)?.reasonCodes).toEqual([`COMMIT_FINALIZATION_${expected}`]);
    }
  });

  it.each(["provider timeout", "connection reset"])(
    "returns an unknown outcome after %s and never invokes the handler twice for one grant",
    async (failure) => {
      const execute = vi.fn(
        async ({ dispatch }: ActionExecutionContext<{ amount: number; currency: string }>) =>
          await dispatch.run(async () => {
            throw new Error(failure);
          }),
      );
      const registry = new ActionRegistry()
        .register("refund_order", {
          parametersSchema: z.object({ amount: z.number(), currency: z.string() }),
          execute,
        })
        .seal();
      const pair = createFixtureAuthorityPair(() => "ALLOW", {
        unsafeAllowDevelopmentFixture: true,
      });
      const intent = captured();
      const decision = await pair.authority.evaluate(intent);
      const executor = new SafeExecutor(registry, pair.verifier);

      const first = await executor.run(intent, decision);
      expect(first).toMatchObject({
        outcome: "UNKNOWN_AFTER_DISPATCH",
        executed: null,
        reason: "PROVIDER_OUTCOME_UNKNOWN",
        recovery: {
          version: "agent-safe.recovery/1",
          intentHash: intent.intentHash,
          idempotencyKey: intent.intent.idempotencyKey,
        },
      });
      await expect(executor.run(intent, decision)).resolves.toMatchObject({
        outcome: "BLOCKED",
        reason: "AUTHORIZATION_INVALID",
      });
      expect(execute).toHaveBeenCalledTimes(1);
    },
  );

  it("propagates cancellation to the provider and preserves a longer configured lookup deadline", async () => {
    const signals: (AbortSignal | undefined)[] = [];
    let finish: (() => void) | undefined;
    const registry = new ActionRegistry({ reconciliationTimeoutMs: 9_000 })
      .register("refund_order", {
        parametersSchema: z.object({ amount: z.number(), currency: z.string() }),
        execute: async ({ dispatch }) =>
          await dispatch.run(async () => {
            throw new Error("response lost");
          }),
        reconcile: async ({ signal }) => {
          signals.push(signal);
          return await new Promise<{ status: "COMPLETED"; result: string }>((resolve) => {
            finish = () => resolve({ status: "COMPLETED", result: "original" });
          });
        },
      })
      .seal();
    const pair = createFixtureAuthorityPair(() => "ALLOW", { unsafeAllowDevelopmentFixture: true });
    const intent = captured(),
      executor = new SafeExecutor(registry, pair.verifier);
    const attempt = await executor.run(intent, await pair.authority.evaluate(intent));
    if (attempt.outcome !== "UNKNOWN_AFTER_DISPATCH") throw new Error("TEST_EXPECTED_UNKNOWN");

    vi.useFakeTimers();
    try {
      const caller = new AbortController();
      const first = executor.reconcile(intent, attempt.recovery, caller.signal);
      await vi.advanceTimersByTimeAsync(0);
      expect(signals[0]?.aborted).toBe(false);
      caller.abort();
      expect(await first).toMatchObject({ outcome: "UNKNOWN_AFTER_DISPATCH" });
      expect(signals[0]?.aborted).toBe(true);

      const second = executor.reconcile(intent, attempt.recovery);
      await vi.advanceTimersByTimeAsync(6_000);
      expect(signals).toHaveLength(2);
      expect(signals[1]?.aborted).toBe(false);
      finish?.();
      expect(await second).toMatchObject({ outcome: "COMPLETED", result: "original" });
    } finally {
      vi.useRealTimers();
    }
  });

  it("reconciles concurrent recovery attempts once and returns the provider's original result", async () => {
    let release: (() => void) | undefined;
    const reconcile = vi.fn(
      async () =>
        await new Promise<{ status: "COMPLETED"; result: { refundId: string } }>((resolve) => {
          release = () => resolve({ status: "COMPLETED", result: { refundId: "provider-123" } });
        }),
    );
    const registry = new ActionRegistry()
      .register("refund_order", {
        parametersSchema: z.object({ amount: z.number(), currency: z.string() }),
        execute: async ({ dispatch }) =>
          await dispatch.run(async () => {
            throw new Error("response lost");
          }),
        reconcile,
      })
      .seal();
    const pair = createFixtureAuthorityPair(() => "ALLOW", {
      unsafeAllowDevelopmentFixture: true,
    });
    const intent = captured();
    const executor = new SafeExecutor(registry, pair.verifier);
    const attempt = await executor.run(intent, await pair.authority.evaluate(intent));
    if (attempt.outcome !== "UNKNOWN_AFTER_DISPATCH") throw new Error("TEST_EXPECTED_UNKNOWN");

    const first = executor.reconcile<{ refundId: string }>(intent, attempt.recovery);
    const second = executor.reconcile<{ refundId: string }>(intent, attempt.recovery);
    await vi.waitFor(() => expect(reconcile).toHaveBeenCalledTimes(1));
    release?.();

    await expect(first).resolves.toMatchObject({
      outcome: "COMPLETED",
      executed: true,
      recovered: true,
      result: { refundId: "provider-123" },
      authorization: {
        decisionId: attempt.recovery.decisionId,
        dossierId: attempt.recovery.dossierId,
        grantId: attempt.recovery.grantId,
        intentHash: attempt.recovery.intentHash,
        expiresAt: attempt.recovery.expiresAt,
      },
    });
    await expect(second).resolves.toMatchObject({
      outcome: "COMPLETED",
      executed: true,
      recovered: true,
    });
    expect(reconcile).toHaveBeenCalledWith(
      expect.objectContaining({ idempotencyKey: intent.intent.idempotencyKey }),
    );
  });

  it("preserves unknown recovery state and accepts a provider proof that no action occurred", async () => {
    const reconciliation = vi
      .fn()
      .mockRejectedValueOnce(new Error("lookup unavailable"))
      .mockResolvedValueOnce({ status: "NOT_EXECUTED" as const });
    const registry = new ActionRegistry()
      .register("refund_order", {
        parametersSchema: z.object({ amount: z.number(), currency: z.string() }),
        execute: async ({ dispatch }) =>
          await dispatch.run(async () => {
            throw new Error("response lost");
          }),
        reconcile: reconciliation,
      })
      .seal();
    const pair = createFixtureAuthorityPair(() => "ALLOW", {
      unsafeAllowDevelopmentFixture: true,
    });
    const intent = captured();
    const executor = new SafeExecutor(registry, pair.verifier);
    const attempt = await executor.run(intent, await pair.authority.evaluate(intent));
    if (attempt.outcome !== "UNKNOWN_AFTER_DISPATCH") throw new Error("TEST_EXPECTED_UNKNOWN");

    await expect(executor.reconcile(intent, attempt.recovery)).resolves.toMatchObject({
      outcome: "UNKNOWN_AFTER_DISPATCH",
      executed: null,
      reason: "PROVIDER_OUTCOME_UNKNOWN",
      recovery: attempt.recovery,
    });
    await expect(executor.reconcile(intent, attempt.recovery)).resolves.toMatchObject({
      outcome: "DEFINITELY_NOT_EXECUTED",
      executed: false,
      recovered: true,
      reason: "PROVIDER_CONFIRMED_NOT_EXECUTED",
    });
  });

  it("rejects every altered recovery binding independently", async () => {
    const { pair, executor } = setup();
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);
    const recovery = {
      version: "agent-safe.recovery/1" as const,
      ...authorizationFor(decision, intent.intentHash),
      idempotencyKey: intent.intent.idempotencyKey,
    };
    const malformedIntent = { ...intent, canonicalIntent: "{}" };
    const cases = [
      { captured: intent, recovery: { ...recovery, version: "agent-safe.recovery/2" } },
      {
        captured: intent,
        recovery: { ...recovery, intentHash: `sha256:${"0".repeat(64)}` },
      },
      { captured: intent, recovery: { ...recovery, idempotencyKey: "other-operation" } },
      { captured: malformedIntent, recovery },
    ];

    for (const candidate of cases) {
      await expect(
        executor.reconcile(candidate.captured, candidate.recovery as never),
      ).resolves.toMatchObject({
        outcome: "BLOCKED",
        reason: "RECOVERY_BINDING_MISMATCH",
      });
    }
  });

  /**
   * An executor whose provider lost the answer, so every attempt stays
   * unknown until reconciled, with the lookup and the audit stream exposed.
   */
  function lostAnswer(attempts?: DispatchedAttempts) {
    const reconcile = vi.fn(async () => ({
      status: "COMPLETED" as const,
      result: { refundId: "provider-123" },
    }));
    const registry = new ActionRegistry()
      .register("refund_order", {
        parametersSchema: z.object({ amount: z.number(), currency: z.string() }),
        execute: async ({ dispatch }) =>
          await dispatch.run(async () => {
            throw new Error("response lost");
          }),
        reconcile,
      })
      .seal();
    const pair = createFixtureAuthorityPair(() => "ALLOW", {
      unsafeAllowDevelopmentFixture: true,
    });
    const events: AuditEventV1[] = [];
    const audit = new AuditRecorder({
      sink: {
        write: (event) => {
          events.push(event);
        },
      },
    });
    const executor = new SafeExecutor(registry, pair.verifier, audit, {
      ...(attempts === undefined ? {} : { attempts }),
    });
    return { reconcile, pair, events, executor };
  }

  async function unknownAttempt(parts: ReturnType<typeof lostAnswer>) {
    const intent = captured();
    const attempt = await parts.executor.run(intent, await parts.pair.authority.evaluate(intent));
    if (attempt.outcome !== "UNKNOWN_AFTER_DISPATCH") throw new Error("TEST_EXPECTED_UNKNOWN");
    return { intent, attempt };
  }

  it("restores a persisted reference on a new executor and performs only a read", async () => {
    const first = lostAnswer();
    const { intent, attempt } = await unknownAttempt(first);
    const stored = serializeRecoveryReference(attempt.recovery, intent);
    const restored = parseRecoveryReference(stored, intent);
    expect(Object.isFrozen(restored)).toBe(true);
    expect(serializeRecoveryReference(restored, intent)).toBe(stored);
    const restarted = lostAnswer({ authorizationsOf: async () => [attempt.authorization] });
    await expect(restarted.executor.reconcile(intent, restored)).resolves.toMatchObject({
      outcome: "COMPLETED",
      recovered: true,
    });
    expect(restarted.reconcile).toHaveBeenCalledTimes(1);
    expect(first.reconcile).not.toHaveBeenCalled();
    for (const [key, value] of Object.entries({
      executionToken: "synthetic",
      credentials: {},
      parameters: {},
      result: {},
      version: "other",
      decisionId: " ",
      dossierId: "x".repeat(201),
      grantId: "bad\nidentifier",
      intentHash: "sha256:abc",
      expiresAt: "2025-02-30T00:00:00Z",
      idempotencyKey: "unrelated",
    })) {
      const changed = { ...restored, [key]: value };
      expect(() => parseRecoveryReference(JSON.stringify(changed), intent)).toThrow();
      await expect(restarted.executor.reconcile(intent, changed)).resolves.toMatchObject({
        outcome: "BLOCKED",
      });
    }
    expect(restarted.reconcile).toHaveBeenCalledTimes(1);
    expect(() => parseRecoveryReference("{", intent)).toThrow("RECOVERY_REFERENCE_INVALID");
    expect(() => parseRecoveryReference(" ".repeat(16_385), intent)).toThrow(
      "RECOVERY_REFERENCE_INVALID",
    );
  });

  function bindingOf(recovery: ExecutionRecoveryReference): VerifiedAuthorization {
    return {
      decisionId: recovery.decisionId,
      dossierId: recovery.dossierId,
      grantId: recovery.grantId,
      intentHash: recovery.intentHash,
      expiresAt: recovery.expiresAt,
    };
  }

  function reconciliationEvents(events: readonly AuditEventV1[]) {
    return events.filter((event) => event.eventType.startsWith("RECONCILIATION_"));
  }

  it("records a reconciliation it cannot hold against its own record as non-authoritative", async () => {
    const parts = lostAnswer();
    const { intent, attempt } = await unknownAttempt(parts);

    await expect(parts.executor.reconcile(intent, attempt.recovery)).resolves.toMatchObject({
      outcome: "COMPLETED",
    });

    expect(reconciliationEvents(parts.events)).toEqual([
      expect.objectContaining({
        eventType: "RECONCILIATION_COMPLETED",
        authority: "NON_AUTHORITATIVE",
      }),
    ]);
  });

  it("records a reconciliation under a journaled binding as authoritative", async () => {
    let journaled: VerifiedAuthorization[] = [];
    const parts = lostAnswer({ authorizationsOf: async () => await Promise.resolve(journaled) });
    const { intent, attempt } = await unknownAttempt(parts);
    const binding = bindingOf(attempt.recovery);
    // An earlier attempt at the same intent, under another grant, is not the
    // one being reconciled; the matching record is.
    journaled = [{ ...binding, grantId: "grant-earlier" }, binding];

    await expect(parts.executor.reconcile(intent, attempt.recovery)).resolves.toMatchObject({
      outcome: "COMPLETED",
      authorization: binding,
    });

    expect(reconciliationEvents(parts.events)).toEqual([
      expect.objectContaining({
        eventType: "RECONCILIATION_COMPLETED",
        authority: "AUTHORITATIVE",
        correlation: expect.objectContaining({ grantId: binding.grantId }) as unknown,
      }),
    ]);
  });

  it("refuses a presented grant its own record does not hold, before the provider is asked", async () => {
    let journaled: VerifiedAuthorization[] = [];
    const parts = lostAnswer({ authorizationsOf: async () => await Promise.resolve(journaled) });
    const { intent, attempt } = await unknownAttempt(parts);
    const binding = bindingOf(attempt.recovery);
    const differences: Partial<VerifiedAuthorization>[] = [
      { decisionId: "decision-other" },
      { dossierId: "dossier-other" },
      { grantId: "grant-other" },
      { intentHash: `sha256:${"0".repeat(64)}` },
      { expiresAt: new Date(Date.parse(binding.expiresAt) + 1_000).toISOString() },
    ];

    for (const difference of differences) {
      journaled = [{ ...binding, ...difference }];
      await expect(parts.executor.reconcile(intent, attempt.recovery)).resolves.toMatchObject({
        outcome: "BLOCKED",
        reason: "RECOVERY_BINDING_MISMATCH",
        authorization: null,
      });
    }
    // The compromised-principal case: a valid intent and idempotency key, and
    // a grant the executor never dispatched under.
    journaled = [binding];
    await expect(
      parts.executor.reconcile(intent, { ...attempt.recovery, grantId: "grant-forged" }),
    ).resolves.toMatchObject({ outcome: "BLOCKED", reason: "RECOVERY_BINDING_MISMATCH" });

    expect(parts.reconcile).not.toHaveBeenCalled();
    expect(reconciliationEvents(parts.events)).toEqual([]);
  });

  it("refuses to reconcile an intent it never dispatched", async () => {
    const parts = lostAnswer({ authorizationsOf: async () => await Promise.resolve([]) });
    const { intent, attempt } = await unknownAttempt(parts);

    await expect(parts.executor.reconcile(intent, attempt.recovery)).resolves.toMatchObject({
      outcome: "BLOCKED",
      reason: "RECOVERY_ATTEMPT_UNKNOWN",
      authorization: null,
    });
    expect(parts.reconcile).not.toHaveBeenCalled();
    expect(parts.events.at(-1)).toMatchObject({
      eventType: "EXECUTION_BLOCKED",
      reasonCodes: ["RECOVERY_ATTEMPT_UNKNOWN"],
    });
  });

  it("emits the ordered, redacted authorization and execution lifecycle", async () => {
    const { execute, pair, registry } = setup();
    const events: AuditEventV1[] = [];
    const audit = new AuditRecorder({
      sink: {
        write: (event) => {
          events.push(event);
        },
      },
    });
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);

    await expect(
      new SafeExecutor(registry, pair.verifier, audit).run(intent, decision),
    ).resolves.toMatchObject({
      outcome: "COMPLETED",
    });

    expect(events.map((event) => event.eventType)).toEqual([
      "INTENT_CAPTURED",
      "AUTHORITY_DECISION",
      "GRANT_CONSUMED",
      "EXECUTION_STARTED",
      "EXECUTION_COMPLETED",
    ]);
    expect(events[2]?.correlation).toMatchObject({
      intentId: intent.intent.intentId,
      intentHash: intent.intentHash,
      decisionId: decision.decisionId,
      dossierId: decision.dossierId,
    });
    expect(JSON.stringify(events)).not.toContain("fixture-token");
    expect(JSON.stringify(events)).not.toContain("refundId");
    expect(execute).toHaveBeenCalledTimes(1);
  });

  it("fails before provider dispatch when required audit delivery fails after grant consumption", async () => {
    const { execute, pair, registry } = setup();
    const write = vi
      .fn()
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error("audit unavailable"))
      .mockResolvedValue(undefined);
    const audit = new AuditRecorder({
      sink: { write },
      failurePolicy: "REQUIRE_BEFORE_EXECUTION",
    });
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);
    const verifyAndConsume = vi.fn(pair.verifier.verifyAndConsume.bind(pair.verifier));

    await expect(
      new SafeExecutor(registry, { verifyAndConsume }, audit).run(intent, decision),
    ).resolves.toMatchObject({
      outcome: "FAILED_BEFORE_DISPATCH",
      executed: false,
      reason: "AUDIT_UNAVAILABLE",
    });
    expect(verifyAndConsume).toHaveBeenCalledTimes(1);
    expect(execute).not.toHaveBeenCalled();
  });

  it("fails before provider dispatch when required execution-start evidence is unavailable", async () => {
    const { execute, pair, registry } = setup();
    const write = vi
      .fn()
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error("audit unavailable"))
      .mockResolvedValue(undefined);
    const audit = new AuditRecorder({
      sink: { write },
      failurePolicy: "REQUIRE_BEFORE_EXECUTION",
    });
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);
    const verifyAndConsume = vi.fn(pair.verifier.verifyAndConsume.bind(pair.verifier));

    await expect(
      new SafeExecutor(registry, { verifyAndConsume }, audit).run(intent, decision),
    ).resolves.toMatchObject({
      outcome: "FAILED_BEFORE_DISPATCH",
      executed: false,
      reason: "AUDIT_UNAVAILABLE",
    });
    expect(verifyAndConsume).toHaveBeenCalledTimes(1);
    expect(execute).not.toHaveBeenCalled();
  });

  it("does not consume a grant when required initial audit evidence is unavailable", async () => {
    const { execute, pair, registry } = setup();
    const audit = new AuditRecorder({
      sink: {
        write: async () => {
          throw new Error("audit unavailable");
        },
      },
      failurePolicy: "REQUIRE_BEFORE_EXECUTION",
    });
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);
    const verifyAndConsume = vi.fn(pair.verifier.verifyAndConsume.bind(pair.verifier));

    await expect(
      new SafeExecutor(registry, { verifyAndConsume }, audit).run(intent, decision),
    ).resolves.toMatchObject({
      outcome: "BLOCKED",
      executed: false,
      reason: "AUDIT_UNAVAILABLE",
    });
    expect(verifyAndConsume).not.toHaveBeenCalled();
    expect(execute).not.toHaveBeenCalled();
  });

  it("requires both initial audit events under the strict delivery policy", async () => {
    const { execute, pair, registry } = setup();
    const write = vi
      .fn()
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error("decision audit unavailable"))
      .mockResolvedValue(undefined);
    const audit = new AuditRecorder({
      sink: { write },
      failurePolicy: "REQUIRE_BEFORE_EXECUTION",
    });
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);
    const verifyAndConsume = vi.fn(pair.verifier.verifyAndConsume.bind(pair.verifier));

    await expect(
      new SafeExecutor(registry, { verifyAndConsume }, audit).run(intent, decision),
    ).resolves.toMatchObject({ outcome: "BLOCKED", reason: "AUDIT_UNAVAILABLE" });
    expect(verifyAndConsume).not.toHaveBeenCalled();
    expect(execute).not.toHaveBeenCalled();
  });

  it("keeps best-effort audit failure from changing successful execution", async () => {
    const { execute, pair, registry } = setup();
    const audit = new AuditRecorder({
      sink: {
        write: async () => {
          throw new Error("audit unavailable");
        },
      },
      failurePolicy: "BEST_EFFORT",
    });
    const intent = captured();

    await expect(
      new SafeExecutor(registry, pair.verifier, audit).run(
        intent,
        await pair.authority.evaluate(intent),
      ),
    ).resolves.toMatchObject({ outcome: "COMPLETED", executed: true, recovered: false });
    expect(execute).toHaveBeenCalledTimes(1);
  });

  it("forbids the fixture authority in production even with explicit development opt-in", () => {
    const previous = process.env.NODE_ENV;
    process.env.NODE_ENV = "production";
    try {
      expect(() =>
        createFixtureAuthorityPair(() => "ALLOW", {
          unsafeAllowDevelopmentFixture: true,
        }),
      ).toThrow("FIXTURE_AUTHORITY_FORBIDDEN");
    } finally {
      if (previous === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = previous;
    }
  });
});

describe("SafeExecutor held grants", () => {
  function heldSetup(verdict: "ALLOW" | "BLOCK" = "ALLOW") {
    const parts = setup(verdict);
    const verifyAndConsume = vi.fn(parts.pair.verifier.verifyAndConsume.bind(parts.pair.verifier));
    const finalize = vi.fn(async () => "RECORDED" as const);
    const events: AuditEventV1[] = [];
    const audit = new AuditRecorder({
      sink: {
        write: (event) => {
          events.push(event);
        },
      },
    });
    const executor = new SafeExecutor(parts.registry, { verifyAndConsume, finalize }, audit);
    return { ...parts, verifyAndConsume, finalize, events, executor };
  }

  it("admits an ALLOW and holds its grant without consuming it or running anything", async () => {
    const { execute, pair, verifyAndConsume, events, executor } = heldSetup();
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);

    const held = await executor.hold(intent, decision);

    expect(held).toMatchObject({
      outcome: "HELD",
      executed: false,
      result: null,
      authorization: null,
    });
    if (held.outcome !== "HELD") throw new Error("TEST_EXPECTED_HOLD");
    expect(Object.isFrozen(held.held)).toBe(true);
    expect(held.held).toEqual({
      captured: intent,
      decision,
      expiresAt: decision.authorization?.expiresAt,
    });
    expect(verifyAndConsume).not.toHaveBeenCalled();
    expect(execute).not.toHaveBeenCalled();
    expect(events.map((event) => event.eventType)).toEqual([
      "INTENT_CAPTURED",
      "AUTHORITY_DECISION",
      "GRANT_HELD",
    ]);
  });

  it("refuses to hold what run would refuse", async () => {
    const { pair, events, executor } = heldSetup("BLOCK");
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);
    await expect(executor.hold(intent, decision)).resolves.toMatchObject({
      outcome: "BLOCKED",
      reason: "DECISION_NOT_ALLOW",
    });
    expect(events.map((event) => event.eventType)).not.toContain("GRANT_HELD");
  });

  it("holds under the strict audit policy only when the hold itself is recorded", async () => {
    const { pair, registry } = setup();
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);
    const strict = (write: () => Promise<void>) =>
      new SafeExecutor(
        registry,
        pair.verifier,
        new AuditRecorder({ sink: { write }, failurePolicy: "REQUIRE_BEFORE_EXECUTION" }),
      );
    await expect(strict(async () => {}).hold(intent, decision)).resolves.toMatchObject({
      outcome: "HELD",
    });
    const write = vi
      .fn()
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error("audit unavailable"))
      .mockResolvedValue(undefined);
    await expect(strict(write).hold(intent, decision)).resolves.toMatchObject({
      outcome: "BLOCKED",
      reason: "AUDIT_UNAVAILABLE",
    });
    // Best effort, a hold that could not be recorded is still a hold.
    const lossy = vi
      .fn()
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error("audit unavailable"));
    await expect(
      new SafeExecutor(
        registry,
        pair.verifier,
        new AuditRecorder({ sink: { write: lossy }, failurePolicy: "BEST_EFFORT" }),
      ).hold(intent, decision),
    ).resolves.toMatchObject({ outcome: "HELD" });
  });

  it("claims a held grant exactly once, concurrently or later, and never dispatches", async () => {
    const { execute, pair, verifyAndConsume, events, executor } = heldSetup();
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);
    const held = await executor.hold(intent, decision);
    if (held.outcome !== "HELD") throw new Error("TEST_EXPECTED_HOLD");

    const [first, second] = await Promise.all([
      executor.claimHeld(held.held),
      executor.claimHeld(held.held),
    ]);

    expect(first).toMatchObject({
      outcome: "CLAIMED",
      authorization: { decisionId: decision.decisionId, intentHash: intent.intentHash },
    });
    expect(second).toMatchObject({ outcome: "BLOCKED", reason: "AUTHORIZATION_INVALID" });
    await expect(executor.claimHeld(held.held)).resolves.toMatchObject({
      outcome: "BLOCKED",
      reason: "AUTHORIZATION_INVALID",
    });
    expect(verifyAndConsume).toHaveBeenCalledTimes(1);
    expect(execute).not.toHaveBeenCalled();
    expect(
      events
        .map((event) => event.eventType)
        .slice(3)
        .sort(),
    ).toEqual(["EXECUTION_BLOCKED", "EXECUTION_BLOCKED", "EXECUTION_STARTED", "GRANT_CONSUMED"]);
  });

  it("claims only a hold this executor issued", async () => {
    const { pair, verifyAndConsume, executor, registry } = heldSetup();
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);
    const forged = Object.freeze({
      captured: intent,
      decision,
      expiresAt: decision.authorization?.expiresAt ?? "",
    });
    await expect(executor.claimHeld(forged)).resolves.toMatchObject({
      outcome: "BLOCKED",
      reason: "AUTHORIZATION_INVALID",
    });
    const other = await new SafeExecutor(registry, pair.verifier).hold(intent, decision);
    if (other.outcome !== "HELD") throw new Error("TEST_EXPECTED_HOLD");
    await expect(executor.claimHeld(other.held)).resolves.toMatchObject({
      outcome: "BLOCKED",
      reason: "AUTHORIZATION_INVALID",
    });
    expect(verifyAndConsume).not.toHaveBeenCalled();
  });

  it("checks what a held claim returns as run does, and settles nothing it did not claim", async () => {
    const { pair, registry } = setup();
    const intent = captured();
    const decision = await pair.authority.evaluate(intent);
    const finalize = vi.fn(async () => "RECORDED" as const);
    const executor = new SafeExecutor(registry, {
      verifyAndConsume: async () => authorizationFor(decision, intent.intentHash, { grantId: "" }),
      finalize,
    });
    const held = await executor.hold(intent, decision);
    if (held.outcome !== "HELD") throw new Error("TEST_EXPECTED_HOLD");
    await expect(executor.claimHeld(held.held)).resolves.toMatchObject({
      outcome: "BLOCKED",
      reason: "AUTHORIZATION_INVALID",
    });
    await expect(executor.settleHeld(held.held, "COMMITTED")).rejects.toThrow(
      "HELD_EXECUTION_NOT_CLAIMED",
    );
    expect(finalize).not.toHaveBeenCalled();
  });

  it("settles a claimed hold once, with the outcome and any receipt, under the outcome's own record", async () => {
    const scenarios = [
      { outcome: "COMMITTED", eventType: "EXECUTION_COMPLETED", receipt: "a.b.c" },
      { outcome: "FAILED", eventType: "EXECUTION_REFUSED_AFTER_DISPATCH", receipt: null },
      { outcome: "INDETERMINATE", eventType: "EXECUTION_OUTCOME_UNKNOWN", receipt: null },
    ] as const;
    for (const scenario of scenarios) {
      const { pair, finalize, events, executor } = heldSetup();
      const intent = captured();
      const decision = await pair.authority.evaluate(intent);
      const held = await executor.hold(intent, decision);
      if (held.outcome !== "HELD") throw new Error("TEST_EXPECTED_HOLD");
      await expect(executor.settleHeld(held.held, scenario.outcome)).rejects.toThrow(
        "HELD_EXECUTION_NOT_CLAIMED",
      );
      const claim = await executor.claimHeld(held.held);
      if (claim.outcome !== "CLAIMED") throw new Error("TEST_EXPECTED_CLAIM");

      const finalization =
        scenario.receipt === null
          ? await executor.settleHeld(held.held, scenario.outcome)
          : await executor.settleHeld(held.held, scenario.outcome, scenario.receipt);

      expect(finalization, scenario.outcome).toBe("RECORDED");
      expect(finalize).toHaveBeenCalledTimes(1);
      expect(finalize).toHaveBeenCalledWith({
        captured: intent,
        decision,
        authorization: claim.authorization,
        outcome: scenario.outcome,
        ...(scenario.receipt === null ? {} : { effectReceipt: scenario.receipt }),
      });
      expect(events.at(-1)?.eventType).toBe(scenario.eventType);
      expect(events.at(-1)?.reasonCodes).toEqual(["COMMIT_FINALIZATION_RECORDED"]);
      expect(events.at(-1)?.correlation.grantId).toBe(claim.authorization.grantId);
      await expect(executor.settleHeld(held.held, scenario.outcome)).rejects.toThrow(
        "HELD_EXECUTION_NOT_CLAIMED",
      );
      expect(finalize).toHaveBeenCalledTimes(1);
    }
  });
});

describe("SafeExecutor as the runner's registry face", () => {
  it("leaves the dispatch window to its handlers, exactly as before the runner", async () => {
    const { execute, pair, registry } = setup();
    // A claim lease that has already closed: the runner itself would refuse to
    // dispatch, but behind this face the handler bounds its own dispatch.
    const verifier: AuthorizationVerifier = {
      verifyAndConsume: async (captured, decision) => {
        const authorization = await pair.verifier.verifyAndConsume(captured, decision);
        return authorization === null
          ? null
          : Object.freeze({ ...authorization, leaseExpiresAt: "2000-01-01T00:00:00.000Z" });
      },
      finalize: async (input) => await pair.verifier.finalize(input),
    };
    const intent = captured();
    const result = await new SafeExecutor(registry, verifier).run(
      intent,
      await pair.authority.evaluate(intent),
    );
    expect(result.outcome).toBe("COMPLETED");
    expect(execute).toHaveBeenCalledTimes(1);
  });

  it("makes no reconciliation report to the authority, exactly as before the runner", async () => {
    const registry = new ActionRegistry()
      .register("refund_order", {
        parametersSchema: z.object({ amount: z.number(), currency: z.string() }),
        execute: async ({ dispatch }) =>
          await dispatch.run(async () => {
            throw new Error("response lost");
          }),
        reconcile: () => ({ status: "COMPLETED", result: { refundId: "provider-1" } }),
      })
      .seal();
    const pair = createFixtureAuthorityPair(() => "ALLOW", {
      unsafeAllowDevelopmentFixture: true,
    });
    const reconcile = vi.fn(async () => "RECORDED" as const);
    const verifier: AuthorizationVerifier = {
      verifyAndConsume: async (captured, decision) =>
        await pair.verifier.verifyAndConsume(captured, decision),
      finalize: async (input) => await pair.verifier.finalize(input),
      reconcile,
    };
    const intent = captured();
    const executor = new SafeExecutor(registry, verifier);
    const attempt = await executor.run(intent, await pair.authority.evaluate(intent));
    if (attempt.outcome !== "UNKNOWN_AFTER_DISPATCH") throw new Error("TEST_EXPECTED_UNKNOWN");
    expect((await executor.reconcile(intent, attempt.recovery)).outcome).toBe("COMPLETED");
    expect(reconcile).not.toHaveBeenCalled();
  });
});
