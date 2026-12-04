import {
  ActionRegistry,
  IndeterminateOutcome,
  IntentCapture,
  JsonObjectSchema,
  MonotonicDeadline,
  PreDispatchRefusal,
  type CapturedIntent,
  type ClaimedExecution,
  type JsonObject,
  type NativeExecutor,
  type ProviderDispatch,
} from "@decionis/agent-safe-pipeline";
import { describe, expect, it } from "vitest";
import {
  dispatchActionHandler,
  type RegistryAction,
} from "../../../src/adapters/DispatchActionHandler.js";
import {
  HttpForwardExecutor,
  httpOutcomeOf,
  type HttpAnswer,
  type HttpForwardExecutorOptions,
  type HttpForwardReceipt,
} from "../../../src/adapters/http/HttpForwardExecutor.js";
import { TENANT_ID } from "../../support/Environment.js";

const RECEIPT = "eyJhbGciOiJFZERTQSJ9.e30.c2ln";

function captured(): CapturedIntent {
  return new IntentCapture({ ttlSeconds: 300 }).capture(
    { action: "forward_request", target: "payout:1", parameters: { amountMinor: 5_000 } },
    {
      tenantId: TENANT_ID,
      actor: { id: "synthetic-agent", type: "AI_AGENT" },
      downstreamTarget: { system: "payout-rail", operation: "create", environment: "production" },
      context: {},
      idempotencyKey: "payout-1",
    },
  );
}

const authorization = (intent: CapturedIntent, expiresInMs = 60_000) => ({
  decisionId: "d1",
  dossierId: "dss1",
  grantId: "g1",
  intentHash: intent.intentHash,
  expiresAt: new Date(Date.now() + expiresInMs).toISOString(),
});

interface Trace {
  sent: number;
  landed: number;
  answered: HttpForwardReceipt<number>[];
  budgets: number[];
}

type Options = HttpForwardExecutorOptions<JsonObject, string, number, { status: number }>;

function executor(
  answer: () => Promise<HttpAnswer<number>>,
  overrides: Partial<Options> = {},
): { executor: HttpForwardExecutor<JsonObject, string, number, { status: number }>; trace: Trace } {
  const trace: Trace = { sent: 0, landed: 0, answered: [], budgets: [] };
  const built = new HttpForwardExecutor<JsonObject, string, number, { status: number }>({
    platform: "test-http",
    actionTypes: ["forward_request"],
    timeoutMs: 1_000,
    redirectsCommit: false,
    stage: async () => await Promise.resolve({ request: "staged" }),
    send: async (_staged, deadline) => {
      trace.sent += 1;
      trace.budgets.push(deadline.budgetMs);
      return await answer();
    },
    resultOf: (reply) => ({ status: reply.status }),
    answered: (_run, receipt) => {
      trace.answered.push(receipt);
    },
    landed: async () => {
      trace.landed += 1;
      return await Promise.resolve();
    },
    ...overrides,
  });
  return { executor: built, trace };
}

const status =
  (code: number, receipt: string | null = null) =>
  async () =>
    await Promise.resolve({ status: code, receipt, response: code });

function registryWith(
  built: NativeExecutor<RegistryAction<JsonObject>, unknown, unknown>,
  reconciles = false,
) {
  return new ActionRegistry()
    .register(
      "forward_request",
      dispatchActionHandler(built, { schema: JsonObjectSchema, reconciles }),
    )
    .seal();
}

describe("the HTTP outcome table", () => {
  it("commits a 2xx, refuses a 4xx other than a 408, and leaves the rest unknown", () => {
    expect(httpOutcomeOf(200, false)).toBe("COMMITTED");
    expect(httpOutcomeOf(299, false)).toBe("COMMITTED");
    expect(httpOutcomeOf(422, false)).toBe("FAILED");
    expect(httpOutcomeOf(408, false)).toBe("INDETERMINATE");
    expect(httpOutcomeOf(500, false)).toBe("INDETERMINATE");
    expect(httpOutcomeOf(100, true)).toBe("INDETERMINATE");
  });

  it("commits a 3xx only for a family that relays redirects", () => {
    expect(httpOutcomeOf(302, true)).toBe("COMMITTED");
    expect(httpOutcomeOf(302, false)).toBe("INDETERMINATE");
  });
});

describe("the HTTP forward executor, through the registry", () => {
  it("commits a 2xx with the family's result, and hands the write to `landed`", async () => {
    const intent = captured();
    const { executor: built, trace } = executor(status(201));
    const attempt = await registryWith(built).executeTracked(intent, authorization(intent));
    expect(attempt).toEqual({ status: "COMPLETED", result: { status: 201 }, receipt: null });
    expect(trace).toMatchObject({ sent: 1, landed: 1 });
    expect(trace.answered).toEqual([
      { answered: true, answer: { status: 201, receipt: null, response: 201 } },
    ]);
  });

  it("reports a 4xx as the upstream's refusal after dispatch, with its signed receipt", async () => {
    const intent = captured();
    const { executor: built, trace } = executor(status(422, RECEIPT));
    expect(await registryWith(built).executeTracked(intent, authorization(intent))).toEqual({
      status: "REFUSED_AFTER_DISPATCH",
      reason: "UPSTREAM_STATUS_422",
      receipt: RECEIPT,
    });
    expect(trace.landed).toBe(0);
  });

  it("leaves a 5xx, a 408, a redirect it did not relay and a lost connection unknown", async () => {
    const intent = captured();
    for (const answer of [status(503, RECEIPT), status(408), status(302)]) {
      const { executor: built, trace } = executor(answer);
      const attempt = await registryWith(built).executeTracked(intent, authorization(intent));
      expect(attempt.status).toBe("UNKNOWN_AFTER_DISPATCH");
      expect(trace.landed).toBe(0);
    }
    const lost = executor(async () => await Promise.reject(new Error("socket hang up")));
    expect(await registryWith(lost.executor).executeTracked(intent, authorization(intent))).toEqual(
      { status: "UNKNOWN_AFTER_DISPATCH", receipt: null },
    );
    expect(lost.trace.answered).toEqual([{ answered: false, failure: "UPSTREAM_TRANSPORT" }]);
  });

  it("keeps a transport failure's code when it is one", async () => {
    const intent = captured();
    const { executor: built, trace } = executor(
      async () => await Promise.reject(new Error("UPSTREAM_RESPONSE_TOO_LARGE")),
    );
    await registryWith(built).executeTracked(intent, authorization(intent));
    expect(trace.answered).toEqual([{ answered: false, failure: "UPSTREAM_RESPONSE_TOO_LARGE" }]);
  });

  it("fails before dispatch, keeping the code, when staging refuses, and sends nothing", async () => {
    const intent = captured();
    const refusing = executor(status(201), {
      stage: async () => await Promise.reject(new PreDispatchRefusal("CREDENTIAL_UNAVAILABLE")),
    });
    expect(
      await registryWith(refusing.executor).executeTracked(intent, authorization(intent)),
    ).toEqual({ status: "FAILED_BEFORE_DISPATCH", code: "CREDENTIAL_UNAVAILABLE" });
    expect(refusing.trace.sent).toBe(0);
    const failing = executor(status(201), {
      stage: async () => await Promise.reject(new Error("anything")),
    });
    expect(
      await registryWith(failing.executor).executeTracked(intent, authorization(intent)),
    ).toEqual({ status: "FAILED_BEFORE_DISPATCH" });
    expect(failing.trace.sent).toBe(0);
  });

  it("never gives the upstream more time than the grant has left", async () => {
    const intent = captured();
    const { executor: built, trace } = executor(status(201));
    await registryWith(built).executeTracked(intent, authorization(intent, 300));
    expect(trace.budgets[0]).toBeLessThanOrEqual(300);
    expect(trace.budgets[0]).toBeGreaterThan(0);
  });

  it("registers a reconciliation only for a family that can say what an attempt did", async () => {
    const intent = captured();
    const silent = executor(status(201));
    expect(silent.executor.reconciles).toBe(false);
    const action = { captured: intent, parameters: { amountMinor: 5_000 } };
    expect(
      await silent.executor.reconcile({
        intent,
        prepared: silent.executor.prepareNow(action),
        idempotencyKey: "payout-1",
        scope: null,
        providerReference: null,
      }),
    ).toEqual({ status: "UNKNOWN" });
    const lookups: (string | null)[] = [];
    const looking = executor(status(201), {
      lookup: async (context) => {
        lookups.push(context.providerReference);
        return await Promise.resolve({ status: "COMPLETED", result: { status: 200 } });
      },
    });
    expect(looking.executor.reconciles).toBe(true);
    expect(await registryWith(looking.executor, true).reconcile(intent, "payout-1")).toEqual({
      status: "COMPLETED",
      result: { status: 200 },
    });
    expect(lookups).toEqual([null]);
    const notExecuted = executor(status(201), {
      lookup: async () => await Promise.resolve({ status: "NOT_EXECUTED" }),
    });
    expect(await registryWith(notExecuted.executor, true).reconcile(intent, "payout-1")).toEqual({
      status: "NOT_EXECUTED",
    });
  });
});

describe("the HTTP forward executor, on the contract", () => {
  it("prepares the decided intent without reaching anything", async () => {
    const intent = captured();
    const { executor: built, trace } = executor(status(201));
    const prepared = await built.prepare({ captured: intent, parameters: { amountMinor: 5_000 } });
    expect(prepared).toMatchObject({
      actionType: "forward_request",
      idempotencyKey: "payout-1",
      expectedEffectDigest: null,
      facts: {},
    });
    expect(prepared.requestDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(trace.sent).toBe(0);
  });

  it("states every declared action as live", async () => {
    const { executor: built } = executor(status(201));
    expect(
      await built.capabilities({
        orgId: "o",
        workspaceId: "w",
        connectionId: "c",
        connectionRevision: "1",
        environment: "sandbox",
      }),
    ).toEqual([
      {
        platform: "test-http",
        actionType: "forward_request",
        enabled: true,
        scopeGranted: true,
        connected: true,
        requirement: "",
      },
    ]);
  });

  it("observes an effect with no answer as unknown, never as success", async () => {
    const { executor: built } = executor(status(201));
    expect(await built.observe({ kind: "DISPATCHED", receipt: null })).toEqual({
      status: "INDETERMINATE",
      reason: "UPSTREAM_ANSWER_MISSING",
      result: null,
    });
    expect(await built.observe({ kind: "NOT_DISPATCHED", code: "X_Y_Z" })).toMatchObject({
      status: "INDETERMINATE",
    });
  });

  it("runs the send inside the dispatch, once", async () => {
    const intent = captured();
    const { executor: built } = executor(status(201, RECEIPT));
    const order: string[] = [];
    const dispatch: ProviderDispatch = {
      idempotencyKey: "payout-1",
      run: async <T>(operation: (key: string) => Promise<T> | T): Promise<T> => {
        order.push("run");
        return await operation("payout-1");
      },
      receipt: (token) => {
        order.push(`receipt:${token}`);
      },
    };
    const action = { captured: intent, parameters: { amountMinor: 5_000 } };
    const run: ClaimedExecution<RegistryAction<JsonObject>> = {
      action,
      prepared: built.prepareNow(action),
      intent,
      scope: null,
      authorization: authorization(intent),
      idempotencyKey: "payout-1",
      deadline: MonotonicDeadline.after(1_000),
      dispatch,
    };
    const effect = await built.execute(run);
    expect(order).toEqual(["run", `receipt:${RECEIPT}`]);
    expect(effect).toMatchObject({ kind: "DISPATCHED", signedReceipt: RECEIPT });
    expect(await built.observe(effect)).toEqual({
      status: "COMMITTED",
      reason: null,
      result: { status: 201 },
      signedReceipt: RECEIPT,
    });
  });
});

describe("the dispatch bridge", () => {
  const intent = captured();
  const base = {
    platform: "x",
    version: "1",
    actionTypes: [],
    capabilities: async () => await Promise.resolve([]),
    prepare: async () =>
      await Promise.resolve(
        executor(status(201)).executor.prepareNow({
          captured: intent,
          parameters: {},
        }),
      ),
    observe: async () =>
      await Promise.resolve({ status: "INDETERMINATE" as const, reason: null, result: null }),
    reconcile: async () => await Promise.resolve({ status: "UNKNOWN" as const }),
  };

  it("refuses a permit-style executor", () => {
    expect(() =>
      dispatchActionHandler(
        {
          ...base,
          style: "permit",
          execute: async () => await Promise.resolve({ kind: "NOT_DISPATCHED" as const }),
        },
        { schema: JsonObjectSchema, reconciles: false },
      ),
    ).toThrow("EXECUTOR_STYLE_NOT_DISPATCH");
  });

  it("says a write that was never sent is a failure before dispatch, with the executor's code", async () => {
    const registry = registryWith({
      ...base,
      style: "dispatch",
      execute: async () =>
        await Promise.resolve({ kind: "NOT_DISPATCHED" as const, code: "SCOPE_MISSING" }),
    });
    expect(await registry.executeTracked(intent, authorization(intent))).toEqual({
      status: "FAILED_BEFORE_DISPATCH",
      code: "SCOPE_MISSING",
    });
  });

  it("raises an unknown observation as an indeterminate outcome with a default reason", async () => {
    const handler = dispatchActionHandler<JsonObject, unknown, unknown>(
      {
        ...base,
        style: "dispatch",
        execute: async (run) =>
          await run.dispatch.run(
            async () => await Promise.resolve({ kind: "DISPATCHED" as const, receipt: null }),
          ),
      },
      { schema: JsonObjectSchema, reconciles: false },
    );
    const dispatch: ProviderDispatch = {
      idempotencyKey: "payout-1",
      run: async <T>(operation: (key: string) => Promise<T> | T): Promise<T> =>
        await operation("payout-1"),
      receipt: () => undefined,
    };
    const error: unknown = await Promise.resolve(
      handler.execute({ intent, parameters: {}, authorization: authorization(intent), dispatch }),
    ).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(IndeterminateOutcome);
    expect((error as IndeterminateOutcome).reason).toBe("PROVIDER_OUTCOME_UNKNOWN");
  });

  const dispatching = (
    status: "COMMITTED" | "FAILED" | "INDETERMINATE",
    providerReference: unknown,
  ): NativeExecutor<RegistryAction<JsonObject>, unknown, unknown> => ({
    ...base,
    style: "dispatch",
    execute: async (run) =>
      await run.dispatch.run(
        async () => await Promise.resolve({ kind: "DISPATCHED" as const, receipt: null }),
      ),
    observe: async () =>
      await Promise.resolve({
        status,
        reason: status === "FAILED" ? "DECLINED" : null,
        result: status === "COMMITTED" ? { ok: true } : null,
        providerReference: providerReference as string | null,
      }),
  });

  it("hands the provider's reference the executor observed to the registry, whatever the status", async () => {
    const committed = await registryWith(dispatching("COMMITTED", "tx-9")).executeTracked(
      intent,
      authorization(intent),
    );
    expect(committed).toEqual({
      status: "COMPLETED",
      result: { ok: true },
      receipt: null,
      providerReference: "tx-9",
    });
    const refused = await registryWith(dispatching("FAILED", "tx-10")).executeTracked(
      intent,
      authorization(intent),
    );
    expect(refused).toEqual({
      status: "REFUSED_AFTER_DISPATCH",
      reason: "DECLINED",
      receipt: null,
      providerReference: "tx-10",
    });
    const unknown = await registryWith(dispatching("INDETERMINATE", "tx-11")).executeTracked(
      intent,
      authorization(intent),
    );
    expect(unknown).toEqual({
      status: "UNKNOWN_AFTER_DISPATCH",
      receipt: null,
      providerReference: "tx-11",
    });
  });

  it("names no reference when the executor observed none, or one the contract does not carry", async () => {
    for (const reference of [null, undefined, "", "x".repeat(501)]) {
      const attempt = await registryWith(dispatching("COMMITTED", reference)).executeTracked(
        intent,
        authorization(intent),
      );
      expect(attempt).toEqual({ status: "COMPLETED", result: { ok: true }, receipt: null });
    }
  });

  it("raises an unknown observation with the provider's reference it carried", async () => {
    const handler = dispatchActionHandler(dispatching("INDETERMINATE", "tx-12"), {
      schema: JsonObjectSchema,
      reconciles: false,
    });
    const references: string[] = [];
    const dispatch: ProviderDispatch = {
      idempotencyKey: "payout-1",
      run: async <T>(operation: (key: string) => Promise<T> | T): Promise<T> =>
        await operation("payout-1"),
      receipt: () => undefined,
      reference: (reference) => {
        references.push(reference);
      },
    };
    const error: unknown = await Promise.resolve(
      handler.execute({ intent, parameters: {}, authorization: authorization(intent), dispatch }),
    ).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(IndeterminateOutcome);
    expect((error as IndeterminateOutcome).providerReference).toBe("tx-12");
    expect(references).toEqual(["tx-12"]);
  });

  it("hands a reconciliation the provider's reference and the grant the caller's record confirms", async () => {
    const asked: { providerReference: string | null; grantId: string | undefined }[] = [];
    const registry = registryWith(
      {
        ...dispatching("COMMITTED", null),
        reconcile: async (context) => {
          asked.push({
            providerReference: context.providerReference,
            grantId: context.authorization?.grantId,
          });
          return await Promise.resolve({ status: "NOT_EXECUTED" as const });
        },
      },
      true,
    );
    expect(
      await registry.reconcile(intent, "payout-1", {
        providerReference: "tx-13",
        authorization: authorization(intent),
      }),
    ).toEqual({ status: "NOT_EXECUTED" });
    expect(await registry.reconcile(intent, "payout-1")).toEqual({ status: "NOT_EXECUTED" });
    expect(asked).toEqual([
      { providerReference: "tx-13", grantId: "g1" },
      { providerReference: null, grantId: undefined },
    ]);
  });
});
