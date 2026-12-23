import { createHash } from "node:crypto";
import { z } from "zod";
import { describe, expect, it } from "vitest";
import { ActionRegistry, PreDispatchRefusal } from "../../src/execution/ActionRegistry.js";
import { MonotonicDeadline } from "../../src/execution/ExecutionDeadline.js";
import { RegistryExecutor } from "../../src/execution/RegistryExecutor.js";
import { CanonicalIntentHasher } from "../../src/intent/CanonicalIntentHasher.js";
import { IntentCapture } from "../../src/intent/IntentCapture.js";

function capture(expectedEffectDigest?: `sha256:${string}`) {
  return new IntentCapture().capture(
    { action: "refund_order", target: "shop:order:1", parameters: { amount: 5 } },
    {
      tenantId: "00000000-0000-4000-8000-000000000007",
      actor: { id: "synthetic-registry-agent", type: "agent" },
      downstreamTarget: { system: "shop", operation: "refund" },
      idempotencyKey: "refund-5",
      context: {},
      ...(expectedEffectDigest === undefined ? {} : { expectedEffectDigest }),
    },
  );
}

const authorization = (intentHash: string) =>
  Object.freeze({
    decisionId: "decision-1",
    dossierId: "dossier-1",
    grantId: "grant-1",
    intentHash,
    expiresAt: "2099-01-01T00:00:00.000Z",
  });

function registryWith(execute: () => unknown) {
  return new ActionRegistry()
    .register("refund_order", {
      parametersSchema: z.object({ amount: z.number() }),
      execute: execute as never,
    })
    .seal();
}

describe("RegistryExecutor", () => {
  it("describes itself as the registry, with nothing to state about a connection", async () => {
    const executor = new RegistryExecutor(registryWith(() => 1));
    expect(executor).toMatchObject({
      platform: "action-registry",
      version: "registry/1",
      style: "dispatch",
      actionTypes: [],
    });
    expect(await executor.capabilities()).toEqual([]);
  });

  it("prepares exactly the captured intent, its effect commitment included", async () => {
    const executor = new RegistryExecutor(registryWith(() => 1));
    const plain = capture();
    const canonical = CanonicalIntentHasher.stringify({ amount: 5 });
    expect(await executor.prepare(plain)).toEqual({
      actionType: "refund_order",
      proposal: { action: "refund_order", target: "shop:order:1", parameters: { amount: 5 } },
      downstreamTarget: { system: "shop", operation: "refund" },
      idempotencyKey: "refund-5",
      expectedEffectDigest: null,
      requestDigest: `sha256:${createHash("sha256").update(canonical, "utf8").digest("hex")}`,
      facts: {},
    });
    const committed = capture(`sha256:${"c".repeat(64)}`);
    expect((await executor.prepare(committed)).expectedEffectDigest).toBe(
      `sha256:${"c".repeat(64)}`,
    );
  });

  it("carries what the registry reports, verbatim, and reads only a dispatch", async () => {
    const intent = capture();
    const run = (registry: ActionRegistry) =>
      new RegistryExecutor(registry).execute({
        action: intent,
        prepared: {} as never,
        intent,
        scope: null,
        authorization: authorization(intent.intentHash),
        idempotencyKey: "refund-5",
        deadline: MonotonicDeadline.after(1_000),
        dispatch: {} as never,
      });
    expect(
      await run(
        registryWith(() => {
          throw new PreDispatchRefusal("PAYLOAD_BINDING_MISMATCH");
        }),
      ),
    ).toEqual({ kind: "NOT_DISPATCHED", code: "PAYLOAD_BINDING_MISMATCH" });
    const executor = new RegistryExecutor(registryWith(() => 1));
    expect(
      await executor.observe({
        kind: "DISPATCHED",
        receipt: { status: "FAILED_BEFORE_DISPATCH" },
      }),
    ).toStrictEqual({ status: "INDETERMINATE", reason: null, result: null });
    expect(
      await executor.observe({
        kind: "DISPATCHED",
        receipt: { status: "UNKNOWN_AFTER_DISPATCH", receipt: "r.e.c" },
      }),
    ).toStrictEqual({
      status: "INDETERMINATE",
      reason: null,
      result: null,
      signedReceipt: "r.e.c",
    });
    expect(
      await executor.observe({
        kind: "DISPATCHED",
        receipt: { status: "REFUSED_AFTER_DISPATCH", reason: "NO", receipt: null },
      }),
    ).toStrictEqual({ status: "FAILED", reason: "NO", result: null, signedReceipt: null });
    expect(
      await executor.observe({
        kind: "DISPATCHED",
        receipt: { status: "COMPLETED", result: { refundId: "r-1" }, receipt: null },
      }),
    ).toStrictEqual({
      status: "COMMITTED",
      reason: null,
      result: { refundId: "r-1" },
      signedReceipt: null,
    });
  });

  it("carries the reference a handler reported through its dispatch, and hands a reconciliation what the runner knows", async () => {
    const intent = capture();
    const seen: unknown[] = [];
    const registry = new ActionRegistry()
      .register("refund_order", {
        parametersSchema: z.object({ amount: z.number() }),
        execute: async (context) =>
          await context.dispatch.run(() => {
            context.dispatch.reference?.("fixture_refund_ref_1");
            throw new Error("TIMEOUT");
          }),
        reconcile: (context) => {
          seen.push({
            providerReference: context.providerReference,
            grantId: context.authorization?.grantId,
          });
          return { status: "UNKNOWN" };
        },
      })
      .seal();
    const executor = new RegistryExecutor(registry);
    const attempt = await registry.executeTracked(intent, authorization(intent.intentHash));
    expect(attempt).toEqual({
      status: "UNKNOWN_AFTER_DISPATCH",
      receipt: null,
      providerReference: "fixture_refund_ref_1",
    });
    expect(await executor.observe({ kind: "DISPATCHED", receipt: attempt })).toStrictEqual({
      status: "INDETERMINATE",
      reason: null,
      result: null,
      signedReceipt: null,
      providerReference: "fixture_refund_ref_1",
    });
    await executor.reconcile({
      intent,
      prepared: await executor.prepare(intent),
      idempotencyKey: "refund-5",
      scope: null,
      providerReference: "fixture_refund_ref_1",
      authorization: authorization(intent.intentHash),
    });
    await registry.reconcile(intent, "refund-5");
    expect(seen).toEqual([
      { providerReference: "fixture_refund_ref_1", grantId: "grant-1" },
      { providerReference: null, grantId: undefined },
    ]);
  });

  it("names a reference on an observation only when the attempt carries one", async () => {
    const executor = new RegistryExecutor(registryWith(() => null));
    const attempts = [
      { status: "COMPLETED", result: { ok: true }, receipt: null, providerReference: null },
      {
        status: "REFUSED_AFTER_DISPATCH",
        reason: "DECLINED",
        receipt: null,
        providerReference: null,
      },
      { status: "UNKNOWN_AFTER_DISPATCH", receipt: null, providerReference: null },
    ] as const;
    expect(
      await Promise.all(
        attempts.map(
          async (attempt) => await executor.observe({ kind: "DISPATCHED", receipt: attempt }),
        ),
      ),
    ).toStrictEqual([
      { status: "COMMITTED", reason: null, result: { ok: true }, signedReceipt: null },
      { status: "FAILED", reason: "DECLINED", result: null, signedReceipt: null },
      { status: "INDETERMINATE", reason: null, result: null, signedReceipt: null },
    ]);
  });

  it("tells the registry's lookup only what the runner knows of the attempt", async () => {
    const intent = capture();
    const hints: unknown[] = [];
    const registry = {
      reconcile: async (_captured: unknown, _key: string, hint: unknown) => {
        hints.push(hint);
        return await Promise.resolve({ status: "UNKNOWN" as const });
      },
    } as unknown as ActionRegistry;
    const executor = new RegistryExecutor(registry);
    const context = {
      intent,
      prepared: await new RegistryExecutor(registryWith(() => null)).prepare(intent),
      idempotencyKey: "refund-5",
      scope: null,
    };
    await executor.reconcile({ ...context, providerReference: null });
    const signal = new AbortController().signal;
    await executor.reconcile({
      ...context,
      signal,
      providerReference: "fixture_refund_ref_2",
      authorization: authorization(intent.intentHash),
    });
    expect(hints).toStrictEqual([
      { providerReference: null },
      {
        signal,
        providerReference: "fixture_refund_ref_2",
        authorization: authorization(intent.intentHash),
      },
    ]);
  });
});
