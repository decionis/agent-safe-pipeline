import {
  ActionRegistry,
  IntentCapture,
  JsonObjectSchema,
  ProviderRefusal,
  type CapturedIntent,
  type JsonObject,
} from "@decionis/agent-safe-pipeline";
import { describe, expect, it } from "vitest";
import { dispatchActionHandler } from "../../../src/adapters/DispatchActionHandler.js";
import { jcsDigest } from "../../../src/adapters/JcsDigest.js";
import {
  MCP_TOOL_PLATFORM,
  McpToolExecutor,
  type HeldInvocation,
} from "../../../src/adapters/mcp/McpToolExecutor.js";
import { TENANT_ID } from "../../support/Environment.js";

const ARGUMENTS = { order_id: "ord-1", amount_minor: 1_200 };

function captured(): CapturedIntent {
  return new IntentCapture({ ttlSeconds: 300 }).capture(
    { action: "refund_order", target: "order:ord-1", parameters: ARGUMENTS },
    {
      tenantId: TENANT_ID,
      actor: { id: "synthetic-agent", type: "AI_AGENT" },
      downstreamTarget: { system: "orders", operation: "refund", environment: "sandbox" },
      context: {},
      idempotencyKey: "refund-1",
    },
  );
}

const authorization = (intent: CapturedIntent) => ({
  decisionId: "d1",
  dossierId: "dss1",
  grantId: "g1",
  intentHash: intent.intentHash,
  expiresAt: new Date(Date.now() + 60_000).toISOString(),
});

function run(
  intent: CapturedIntent,
  held: HeldInvocation | undefined,
): { registry: ActionRegistry; executor: McpToolExecutor } {
  const executor = new McpToolExecutor(["refund_order"], (intentId) =>
    intentId === intent.intent.intentId ? held : undefined,
  );
  const registry = new ActionRegistry()
    .register(
      "refund_order",
      dispatchActionHandler(executor, { schema: JsonObjectSchema, reconciles: false }),
    )
    .seal();
  return { registry, executor };
}

const heldWith = (invoke: (args: JsonObject) => Promise<unknown>): HeldInvocation => ({
  invoke,
  digest: jcsDigest(ARGUMENTS),
});

describe("the MCP tool executor", () => {
  it("commits a tool that returned, invoking it once with the bound arguments", async () => {
    const intent = captured();
    const calls: JsonObject[] = [];
    const { registry } = run(
      intent,
      heldWith(async (args) => {
        calls.push(args);
        return await Promise.resolve({ refunded: true });
      }),
    );
    expect(await registry.executeTracked(intent, authorization(intent))).toEqual({
      status: "COMPLETED",
      result: { refunded: true },
      receipt: null,
    });
    expect(calls).toEqual([ARGUMENTS]);
  });

  it("reports a refusal the tool stated as definitely not executed", async () => {
    const intent = captured();
    const { registry } = run(
      intent,
      heldWith(async () => await Promise.reject(new ProviderRefusal("ORDER_ALREADY_REFUNDED"))),
    );
    expect(await registry.executeTracked(intent, authorization(intent))).toEqual({
      status: "REFUSED_AFTER_DISPATCH",
      reason: "ORDER_ALREADY_REFUNDED",
      receipt: null,
    });
  });

  it("leaves a tool that threw anything else unknown, because it may have acted", async () => {
    const intent = captured();
    for (const error of [new Error("ECONNRESET while reading"), new Error("TOOL_TIMEOUT")]) {
      const { registry } = run(
        intent,
        heldWith(async () => await Promise.reject(error)),
      );
      expect(await registry.executeTracked(intent, authorization(intent))).toEqual({
        status: "UNKNOWN_AFTER_DISPATCH",
        receipt: null,
      });
    }
  });

  it("fails before dispatch when nothing is held, or the arguments drifted, and invokes nothing", async () => {
    const intent = captured();
    let invoked = 0;
    const invoke = async () => {
      invoked += 1;
      return await Promise.resolve(null);
    };
    expect(
      await run(intent, undefined).registry.executeTracked(intent, authorization(intent)),
    ).toEqual({ status: "FAILED_BEFORE_DISPATCH" });
    expect(
      await run(intent, {
        invoke,
        digest: jcsDigest({ ...ARGUMENTS, amount_minor: 9_999 }),
      }).registry.executeTracked(intent, authorization(intent)),
    ).toEqual({ status: "FAILED_BEFORE_DISPATCH", code: "MCP_ARGUMENTS_MISMATCH" });
    expect(invoked).toBe(0);
  });

  it("states its governed tools as live, observes a missing answer as unknown, and never claims to reconcile", async () => {
    const intent = captured();
    const { executor, registry } = run(intent, undefined);
    expect(executor.platform).toBe(MCP_TOOL_PLATFORM);
    expect(
      await executor.capabilities({
        orgId: "o",
        workspaceId: "w",
        connectionId: "c",
        connectionRevision: "1",
        environment: "sandbox",
      }),
    ).toMatchObject([{ platform: MCP_TOOL_PLATFORM, actionType: "refund_order", enabled: true }]);
    expect(await executor.observe({ kind: "DISPATCHED", receipt: null })).toEqual({
      status: "INDETERMINATE",
      reason: "MCP_TOOL_ANSWER_MISSING",
      result: null,
    });
    expect(
      await executor.observe({ kind: "DISPATCHED", receipt: { kind: "LOST", failure: "X_Y_Z" } }),
    ).toMatchObject({ status: "INDETERMINATE", reason: "X_Y_Z" });
    expect(await executor.reconcile()).toEqual({ status: "UNKNOWN" });
    expect(await registry.reconcile(intent, "refund-1")).toEqual({ status: "UNKNOWN" });
    expect(await executor.prepare({ captured: intent, parameters: ARGUMENTS })).toMatchObject({
      actionType: "refund_order",
      idempotencyKey: "refund-1",
    });
  });
});
