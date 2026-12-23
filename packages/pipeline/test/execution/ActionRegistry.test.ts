import { ProviderLookup } from "../../src/execution/ProviderLookup.js";
import { z } from "zod";
import { describe, expect, it, vi } from "vitest";
import {
  ActionRegistry,
  PreDispatchRefusal,
  ProviderRefusal,
  type ProviderDispatch,
} from "../../src/execution/ActionRegistry.js";
import { IntentCapture } from "../../src/intent/IntentCapture.js";

function captured(action = "refund_order") {
  return new IntentCapture().capture(
    { action, target: "shopify:order:1", parameters: { amount: 10 } },
    {
      tenantId: "00000000-0000-4000-8000-000000000002",
      actor: { id: "synthetic-refund-agent", type: "AI_AGENT" },
      downstreamTarget: { system: "shopify", operation: "refund" },
      idempotencyKey: `registry-${action}`,
      context: {},
    },
  );
}

const authorization = {
  decisionId: "decision-1",
  dossierId: "dossier-1",
  grantId: "grant-1",
  intentHash: `sha256:${"1".repeat(64)}`,
  expiresAt: "2030-01-01T00:00:00.000Z",
};

describe("ActionRegistry", () => {
  it("rejects duplicate and post-seal registration", () => {
    const handler = {
      parametersSchema: z.object({ amount: z.number() }),
      execute: vi.fn(),
    };
    const registry = new ActionRegistry().register("refund_order", handler);
    expect(() => registry.register("refund_order", handler)).toThrow("ACTION_ALREADY_REGISTERED");
    expect(registry.has("refund_order")).toBe(true);
    expect(registry.has("unknown")).toBe(false);
    registry.seal();
    expect(() => registry.register("another_action", handler)).toThrow("ACTION_REGISTRY_SEALED");
  });

  it("describes a sealed registry's actions with their schemas, in registration order", () => {
    const refund = z.object({ amount: z.number() });
    const cancel = z.object({ order: z.string() });
    const registry = new ActionRegistry()
      .register("refund_order", { parametersSchema: refund, execute: vi.fn() })
      .register("cancel_order", { parametersSchema: cancel, execute: vi.fn() });
    expect(() => registry.describe()).toThrow("ACTION_REGISTRY_NOT_SEALED");
    expect(registry.seal().describe()).toEqual([
      { action: "refund_order", parametersSchema: refund },
      { action: "cancel_order", parametersSchema: cancel },
    ]);
    expect(new ActionRegistry().seal().describe()).toEqual([]);
  });

  it("requires a sealed registry and a registered action", async () => {
    const handler = {
      parametersSchema: z.object({ amount: z.number() }),
      execute: vi.fn(),
    };
    const unsealed = new ActionRegistry().register("refund_order", handler);
    expect(() => unsealed.validate(captured())).toThrow("ACTION_REGISTRY_NOT_SEALED");
    await expect(unsealed.execute(captured(), authorization)).rejects.toThrow(
      "ACTION_REGISTRY_NOT_SEALED",
    );

    const sealed = new ActionRegistry().seal();
    expect(() => sealed.validate(captured("unknown_action"))).toThrow("ACTION_NOT_REGISTERED");
    await expect(sealed.execute(captured("unknown_action"), authorization)).rejects.toThrow(
      "ACTION_NOT_REGISTERED",
    );
  });

  it("returns a stable error for parameters rejected by the trusted schema", async () => {
    const registry = new ActionRegistry()
      .register("refund_order", {
        parametersSchema: z.object({ amount: z.number().positive() }),
        execute: vi.fn(),
      })
      .seal();
    const invalid = new IntentCapture().capture(
      { action: "refund_order", target: "shopify:order:1", parameters: { amount: -1 } },
      {
        tenantId: "00000000-0000-4000-8000-000000000002",
        actor: { id: "synthetic-refund-agent", type: "AI_AGENT" },
        downstreamTarget: { system: "shopify", operation: "refund" },
        idempotencyKey: "registry-invalid",
        context: {},
      },
    );

    expect(() => registry.validate(invalid)).toThrow("ACTION_PARAMETERS_INVALID");
    await expect(registry.execute(invalid, authorization)).rejects.toThrow(
      "ACTION_PARAMETERS_INVALID",
    );
  });

  it("allows only one provider dispatch and exposes the trusted idempotency key", async () => {
    const operation = vi.fn(async (idempotencyKey: string) => idempotencyKey);
    const registry = new ActionRegistry()
      .register("refund_order", {
        parametersSchema: z.object({ amount: z.number() }),
        execute: async ({ dispatch }) => {
          const result = await dispatch.run(operation);
          await expect(dispatch.run(operation)).rejects.toThrow(
            "PROVIDER_DISPATCH_ALREADY_STARTED",
          );
          return result;
        },
      })
      .seal();
    const intent = captured();

    await expect(registry.executeTracked(intent, authorization)).resolves.toMatchObject({
      status: "COMPLETED",
      result: intent.intent.idempotencyKey,
    });
    expect(operation).toHaveBeenCalledTimes(1);
    expect(operation).toHaveBeenCalledWith(intent.intent.idempotencyKey);
  });

  it("carries the provider's receipt on every attempt after the dispatch, and refuses one before it", async () => {
    const RECEIPT = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJnMSJ9.c2ln";
    const attempts = async (body: (dispatch: ProviderDispatch) => Promise<unknown>) => {
      const registry = new ActionRegistry()
        .register("refund_order", {
          parametersSchema: z.object({ amount: z.number() }),
          execute: async ({ dispatch }) => await body(dispatch),
        })
        .seal();
      return await registry.executeTracked(captured(), authorization);
    };
    await expect(
      attempts(async (dispatch) =>
        dispatch.run(() => {
          dispatch.receipt(RECEIPT);
          return "done";
        }),
      ),
    ).resolves.toEqual({ status: "COMPLETED", result: "done", receipt: RECEIPT });
    await expect(attempts(async (dispatch) => dispatch.run(() => "done"))).resolves.toEqual({
      status: "COMPLETED",
      result: "done",
      receipt: null,
    });
    await expect(
      attempts(async (dispatch) =>
        dispatch.run(() => {
          dispatch.receipt(RECEIPT);
          throw new ProviderRefusal("INSUFFICIENT_FUNDS");
        }),
      ),
    ).resolves.toEqual({
      status: "REFUSED_AFTER_DISPATCH",
      reason: "INSUFFICIENT_FUNDS",
      receipt: RECEIPT,
    });
    await expect(
      attempts(async (dispatch) =>
        dispatch.run(() => {
          dispatch.receipt(RECEIPT);
          throw new Error("lost");
        }),
      ),
    ).resolves.toEqual({ status: "UNKNOWN_AFTER_DISPATCH", receipt: RECEIPT });
    // Before the dispatch there is nothing a receipt could describe; the
    // handler's mistake is a failure before dispatch, never a receipt.
    await expect(
      attempts(async (dispatch) => {
        dispatch.receipt(RECEIPT);
        return "never";
      }),
    ).resolves.toEqual({ status: "FAILED_BEFORE_DISPATCH" });
  });

  it("keeps a handler's refusal code before the dispatch, and only before it", async () => {
    const attempts = async (body: (dispatch: ProviderDispatch) => Promise<unknown>) => {
      const registry = new ActionRegistry()
        .register("refund_order", {
          parametersSchema: z.object({ amount: z.number() }),
          execute: async ({ dispatch }) => await body(dispatch),
        })
        .seal();
      return await registry.executeTracked(captured(), authorization);
    };
    // Refused before anything was sent: the code says why.
    await expect(
      attempts(async () => {
        throw new PreDispatchRefusal("PAYLOAD_BINDING_MISMATCH");
      }),
    ).resolves.toEqual({ status: "FAILED_BEFORE_DISPATCH", code: "PAYLOAD_BINDING_MISMATCH" });
    // Any other error before the dispatch is still a failure before dispatch, with no code.
    await expect(
      attempts(async () => {
        throw new Error("credential store unavailable");
      }),
    ).resolves.toEqual({ status: "FAILED_BEFORE_DISPATCH" });
    // Inside the dispatch the request has left: the outcome is unknown, whatever was thrown.
    await expect(
      attempts(async (dispatch) =>
        dispatch.run(() => {
          throw new PreDispatchRefusal("PAYLOAD_BINDING_MISMATCH");
        }),
      ),
    ).resolves.toEqual({ status: "UNKNOWN_AFTER_DISPATCH", receipt: null });
  });

  it("never lets a refusal code carry free text into the audit trail", () => {
    expect(new PreDispatchRefusal("MCP_ARGUMENTS_MISMATCH").code).toBe("MCP_ARGUMENTS_MISMATCH");
    for (const code of ["", "lower_case", "HAS SPACE", "X", "A".repeat(65), "PAN-4111"]) {
      expect(new PreDispatchRefusal(code).code, code).toBe("HANDLER_FAILED_BEFORE_DISPATCH");
    }
  });

  it("bounds a stalled shared lookup, ignores its late answer and permits a fresh lookup", async () => {
    vi.useFakeTimers();
    try {
      let late!: (answer: { status: "NOT_EXECUTED" }) => void;
      let signal: AbortSignal | undefined;
      const read = vi
        .fn()
        .mockImplementationOnce((ctx) => {
          signal = ctx.signal;
          return new Promise((resolve) => {
            late = resolve;
          });
        })
        .mockResolvedValue({ status: "COMPLETED", result: "receipt" });
      const registry = new ActionRegistry({ reconciliationTimeoutMs: 25 })
        .register("refund_order", {
          parametersSchema: z.object({ amount: z.number() }),
          execute: vi.fn(),
          reconcile: read,
        })
        .seal();
      const intent = captured();
      const poll = () => registry.reconcile(intent, intent.intent.idempotencyKey);
      const calls = [poll(), poll()];
      await vi.advanceTimersByTimeAsync(25);
      await expect(Promise.all(calls)).resolves.toEqual([
        { status: "UNKNOWN" },
        { status: "UNKNOWN" },
      ]);
      expect(signal?.aborted).toBe(true);
      expect(read).toHaveBeenCalledTimes(1);
      const replacement = poll();
      late({ status: "NOT_EXECUTED" });
      await expect(replacement).resolves.toEqual({ status: "COMPLETED", result: "receipt" });
      expect(read).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("detaches an aborted waiter, cancels an abandoned lookup and skips a pre-aborted call", async () => {
    let release!: (answer: { status: "NOT_EXECUTED" }) => void;
    const providerSignals: AbortSignal[] = [];
    const registry = new ActionRegistry()
      .register("refund_order", {
        parametersSchema: z.object({ amount: z.number() }),
        execute: vi.fn(),
        reconcile: ({ signal }) => {
          providerSignals.push(signal!);
          return new Promise((resolve) => {
            release = resolve;
          });
        },
      })
      .seal();
    const intent = captured();
    const poll = (signal?: AbortSignal) =>
      registry.reconcile(intent, intent.intent.idempotencyKey, signal ? { signal } : {});
    await expect(poll(AbortSignal.abort())).resolves.toEqual({ status: "UNKNOWN" });
    expect(providerSignals).toHaveLength(0);
    const first = new AbortController();
    const leaving = poll(first.signal);
    const surviving = poll();
    await Promise.resolve();
    first.abort();
    await expect(leaving).resolves.toEqual({ status: "UNKNOWN" });
    expect(providerSignals[0]?.aborted).toBe(false);
    release({ status: "NOT_EXECUTED" });
    await expect(surviving).resolves.toEqual({ status: "NOT_EXECUTED" });
    const last = new AbortController();
    const alone = poll(last.signal);
    await Promise.resolve();
    last.abort();
    await expect(alone).resolves.toEqual({ status: "UNKNOWN" });
    expect(providerSignals[1]?.aborted).toBe(true);
    for (const invalid of [0, -1, 0.5, 60_001, Infinity, NaN]) {
      expect(() => new ActionRegistry({ reconciliationTimeoutMs: invalid })).toThrow(
        "RECONCILIATION_TIMEOUT_INVALID",
      );
    }
  });

  it("converts malformed or rejected reconciliation into UNKNOWN", async () => {
    const reconcile = vi
      .fn()
      .mockResolvedValueOnce({ status: "COMPLETED" })
      .mockRejectedValueOnce(new Error("private provider response"));
    const registry = new ActionRegistry()
      .register("refund_order", {
        parametersSchema: z.object({ amount: z.number() }),
        execute: vi.fn(),
        reconcile,
      })
      .seal();
    const intent = captured();

    await expect(registry.reconcile(intent, intent.intent.idempotencyKey)).resolves.toEqual({
      status: "UNKNOWN",
    });
    await expect(registry.reconcile(intent, intent.intent.idempotencyKey)).resolves.toEqual({
      status: "UNKNOWN",
    });
    await expect(registry.reconcile(intent, "different-key")).rejects.toThrow(
      "RECONCILIATION_BINDING_MISMATCH",
    );
  });
});

it("settles later observers of the same provider read immediately", async () => {
  const answer = { status: "NOT_FOUND" } as const;
  const lookup = new ProviderLookup(1000, async () => answer);
  expect(await lookup.wait()).toBe(answer);
  expect(await lookup.wait()).toBe(answer);
  expect(await lookup.wait(AbortSignal.abort())).toEqual({ status: "UNKNOWN" });
});
