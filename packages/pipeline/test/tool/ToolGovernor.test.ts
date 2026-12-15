import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { AuditRecorder } from "../../src/audit/AuditRecorder.js";
import type { DecisionAuthority, DecisionGate } from "../../src/decision/DecisionAuthority.js";
import {
  createFixtureAuthorityPair,
  type FixtureVerdictResolver,
} from "../../src/decision/FixtureDecisionAuthority.js";
import { ProviderRefusal } from "../../src/execution/ActionRegistry.js";
import { CanonicalIntentHasher } from "../../src/intent/CanonicalIntentHasher.js";
import type { CapturedIntent } from "../../src/intent/ExecutionIntent.js";
import type { ShadowObservation } from "../../src/shadow/ShadowPipeline.js";
import { isStandardSchema } from "../../src/tool/StandardSchema.js";
import {
  bindTool,
  createToolGovernor,
  type GovernedToolCall,
  type ToolGovernance,
  type ToolGovernor,
  type ToolGovernorOptions,
} from "../../src/tool/ToolGovernor.js";
import { GovernedToolRefusal, type GovernedToolResult } from "../../src/tool/ToolOutcome.js";
import { fillToolTarget } from "../../src/tool/ToolTarget.js";

/** Not a UUID: the governor must refuse it as a tenant. */
const MALFORMED_ID = "not-a-uuid";

const TENANT = "00000000-0000-4000-8000-000000000001";
const ACTOR = { id: "synthetic-support-agent", type: "AI_AGENT" } as const;

const RefundSchema = z.object({
  orderId: z.string(),
  amountMinor: z.number().int(),
});
type Refund = z.infer<typeof RefundSchema>;

const byAmount: FixtureVerdictResolver = (captured) => {
  const amount = Number(captured.intent.parameters["amountMinor"]);
  return amount > 100_000 ? "BLOCK" : amount > 10_000 ? "ESCALATE" : "ALLOW";
};

function governorOf(
  overrides: Partial<ToolGovernorOptions<{ ticketId: string }>> = {},
  resolver: FixtureVerdictResolver = byAmount,
): ToolGovernor<{ ticketId: string }> {
  const { authority, verifier } = createFixtureAuthorityPair(resolver, {
    unsafeAllowDevelopmentFixture: true,
  });
  return createToolGovernor<{ ticketId: string }>({
    mode: "ENFORCEMENT",
    placement: { inProcess: { authority, verifier, tenantId: TENANT, actor: ACTOR } },
    ...overrides,
  });
}

function governanceOf(
  governor: ToolGovernor<{ ticketId: string }>,
  overrides: Partial<ToolGovernance<Refund, { ticketId: string }>> = {},
): ToolGovernance<Refund, { ticketId: string }> {
  return {
    governor,
    action: "refund_order",
    target: "shop:order:{orderId}",
    downstreamTarget: { system: "shop", operation: "refund" },
    idempotencyKey: (input, call) => `refund-${input.orderId}-${call.context.ticketId}`,
    ...overrides,
  };
}

function callOf(
  input: unknown,
  execute: (input: unknown) => unknown,
  raw: unknown = input,
): GovernedToolCall<{ ticketId: string }> {
  return {
    raw: { readable: true, value: raw },
    given: input,
    call: { callId: "call_synthetic_1", context: { ticketId: "synthetic-ticket-1" } },
    execute,
  };
}

function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((settle) => {
    resolve = settle;
  });
  return { promise, resolve };
}

function refusal(value: unknown): GovernedToolResult["agentsafe"] {
  return (value as GovernedToolResult).agentsafe;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("fillToolTarget", () => {
  it("fills every placeholder from a scalar argument", () => {
    expect(
      fillToolTarget("shop:{store}:order:{orderId}", { store: "eu", orderId: "synthetic-1" }),
    ).toBe("shop:eu:order:synthetic-1");
    expect(fillToolTarget("n:{n}:b:{b}", { n: 7, b: false })).toBe("n:7:b:false");
    expect(fillToolTarget("plain", {})).toBe("plain");
  });

  it("refuses a target with a hole in it rather than guessing", () => {
    expect(fillToolTarget("order:{orderId}", {})).toBeNull();
    expect(fillToolTarget("order:{}", { "": "synthetic-1" })).toBeNull();
    expect(fillToolTarget("order:{orderId}", { orderId: "" })).toBeNull();
    expect(fillToolTarget("order:{orderId}", { orderId: { id: "synthetic-1" } })).toBeNull();
    expect(fillToolTarget("order:{orderId}", { orderId: null })).toBeNull();
    expect(fillToolTarget("order:{orderId", { orderId: "synthetic-1" })).toBeNull();
    expect(fillToolTarget("order:orderId}", { orderId: "synthetic-1" })).toBeNull();
    expect(fillToolTarget("{a}", { a: "x".repeat(501) })).toBeNull();
    expect(fillToolTarget("{a}", { a: "x".repeat(500) })).toHaveLength(500);
    expect(fillToolTarget("", {})).toBeNull();
    const seventeen = Array.from({ length: 17 }, () => "{a}").join(":");
    expect(fillToolTarget(seventeen, { a: "x" })).toBeNull();
    const sixteen = Array.from({ length: 16 }, () => "{a}").join(":");
    expect(fillToolTarget(sixteen, { a: "x" })).toBe(
      Array.from({ length: 16 }, () => "x").join(":"),
    );
  });
});

describe("isStandardSchema", () => {
  it("reads the Standard Schema shape and nothing else", () => {
    expect(isStandardSchema(RefundSchema)).toBe(true);
    expect(isStandardSchema(null)).toBe(false);
    expect(isStandardSchema("schema")).toBe(false);
    expect(isStandardSchema({})).toBe(false);
    expect(isStandardSchema({ "~standard": null })).toBe(false);
    expect(isStandardSchema({ "~standard": { version: 2, validate: () => ({}) } })).toBe(false);
    expect(isStandardSchema({ "~standard": { version: 1 } })).toBe(false);
    const callable = Object.assign(() => undefined, {
      "~standard": { version: 1, vendor: "synthetic", validate: () => ({ value: {} }) },
    });
    expect(isStandardSchema(callable)).toBe(true);
  });
});

describe("createToolGovernor", () => {
  const { authority, verifier } = createFixtureAuthorityPair(byAmount, {
    unsafeAllowDevelopmentFixture: true,
  });
  const inProcess = { authority, verifier, tenantId: TENANT, actor: ACTOR };

  it("has no default mode", () => {
    expect(() =>
      createToolGovernor({ placement: { inProcess } } as unknown as ToolGovernorOptions<unknown>),
    ).toThrow("TOOL_GOVERNOR_MODE_REQUIRED");
  });

  it("takes exactly one placement", () => {
    expect(() =>
      createToolGovernor({
        mode: "SHADOW",
        placement: {},
      } as unknown as ToolGovernorOptions<unknown>),
    ).toThrow("TOOL_GOVERNOR_PLACEMENT_INVALID");
    expect(() =>
      createToolGovernor({
        mode: "SHADOW",
        placement: { inProcess, executor: { url: "https://executor.example", credential: "x" } },
      } as unknown as ToolGovernorOptions<unknown>),
    ).toThrow("TOOL_GOVERNOR_PLACEMENT_INVALID");
  });

  it("refuses an enforcement authority in shadow", () => {
    const enforcing: DecisionAuthority = {
      evaluationMode: "ENFORCEMENT",
      evaluate: async () => await Promise.reject(new Error("unreachable")),
    };
    expect(() =>
      createToolGovernor({
        mode: "SHADOW",
        placement: { inProcess: { ...inProcess, authority: enforcing } },
      }),
    ).toThrow("SHADOW_AUTHORITY_MUST_BE_OBSERVATIONAL");
  });

  it("refuses an unknown refusal style, a non-finite shadow bound and an invalid tenant or actor", () => {
    expect(() =>
      createToolGovernor({
        mode: "ENFORCEMENT",
        placement: { inProcess },
        onRefusal: "ignore",
      } as unknown as ToolGovernorOptions<unknown>),
    ).toThrow("TOOL_GOVERNOR_REFUSAL_INVALID");
    expect(() =>
      createToolGovernor({ mode: "SHADOW", placement: { inProcess }, shadowTimeoutMs: Number.NaN }),
    ).toThrow("SHADOW_TIMEOUT_INVALID");
    expect(() =>
      createToolGovernor({
        mode: "ENFORCEMENT",
        placement: { inProcess: { ...inProcess, tenantId: MALFORMED_ID } },
      }),
    ).toThrow("TOOL_GOVERNOR_CONTEXT_INVALID");
    expect(() =>
      createToolGovernor({
        mode: "ENFORCEMENT",
        placement: { inProcess: { ...inProcess, actor: { id: "", type: "AI_AGENT" } } },
      }),
    ).toThrow("TOOL_GOVERNOR_CONTEXT_INVALID");
  });

  it("names its mode and placement, and nothing else", () => {
    const governor = createToolGovernor({ mode: "ENFORCEMENT", placement: { inProcess } });
    expect(governor).toEqual({ mode: "ENFORCEMENT", placement: "inProcess" });
    expect(Object.isFrozen(governor)).toBe(true);
  });
});

describe("bindTool", () => {
  it("refuses a governor this module did not build", () => {
    const forged = { mode: "ENFORCEMENT", placement: "inProcess" } as ToolGovernor<{
      ticketId: string;
    }>;
    expect(() => bindTool(governanceOf(forged), RefundSchema, "vercel")).toThrow(
      "TOOL_GOVERNANCE_INVALID",
    );
  });

  it("refuses a schema it cannot read", () => {
    expect(() => bindTool(governanceOf(governorOf()), { type: "object" }, "vercel")).toThrow(
      "TOOL_SCHEMA_NOT_STANDARD",
    );
  });

  it("refuses governance that could produce no valid intent", () => {
    const governor = governorOf();
    for (const overrides of [
      { action: "Refund Order" },
      { target: "" },
      { downstreamTarget: { system: "", operation: "refund" } },
      { idempotencyKey: "refund" as unknown as () => string },
      { consequential: "amountMinor" as unknown as readonly string[] },
      { consequential: [1] as unknown as readonly string[] },
    ]) {
      expect(() => bindTool(governanceOf(governor, overrides), RefundSchema, "vercel")).toThrow(
        "TOOL_GOVERNANCE_INVALID",
      );
    }
  });
});

describe("in-process enforcement", () => {
  it("runs an allowed call once, with the arguments the authority saw, and returns its own result", async () => {
    const tool = bindTool(
      governanceOf(governorOf(), { consequential: ["amountMinor", "absent"] }),
      RefundSchema,
      "vercel",
    );
    const execute = vi.fn((input: unknown) => {
      expect(Object.isFrozen(input)).toBe(true);
      return { refunded: (input as Refund).amountMinor };
    });
    const result = await tool.invoke(
      callOf({ orderId: "synthetic-1", amountMinor: 5_000 }, execute),
    );
    expect(result).toEqual({ refunded: 5_000 });
    expect(execute).toHaveBeenCalledTimes(1);
    expect(execute).toHaveBeenCalledWith({ orderId: "synthetic-1", amountMinor: 5_000 });
  });

  it("binds the trusted context, the call id and the consequential names into the intent", async () => {
    const seen: CapturedIntent[] = [];
    const { authority, verifier } = createFixtureAuthorityPair(
      (captured) => {
        seen.push(captured);
        return "ALLOW";
      },
      { unsafeAllowDevelopmentFixture: true },
    );
    const governor = createToolGovernor<{ ticketId: string }>({
      mode: "ENFORCEMENT",
      placement: {
        inProcess: {
          authority,
          verifier,
          tenantId: () => TENANT,
          actor: (context) => ({ ...ACTOR, runtime: context.ticketId }),
        },
      },
      signals: {
        boundary: {
          boundary_id: "synthetic-boundary",
          agentsafe_version: "0.0.0",
          protocol_version: "agent-safe.intent/1",
          deployment_type: "host",
        },
      },
    });
    const tool = bindTool(
      governanceOf(governor, { consequential: ["amountMinor"] }),
      RefundSchema,
      "openai",
    );
    await tool.invoke(callOf({ orderId: "synthetic-1", amountMinor: 5_000 }, () => "ok"));
    const intent = seen[0]?.intent;
    expect(intent?.tenantId).toBe(TENANT);
    expect(intent?.actor).toEqual({ ...ACTOR, runtime: "synthetic-ticket-1" });
    expect(intent?.target).toBe("shop:order:synthetic-1");
    expect(intent?.idempotencyKey).toBe("refund-synthetic-1-synthetic-ticket-1");
    expect(intent?.context).toMatchObject({
      ingress: "tool",
      tool_framework: "openai",
      tool_call_id: "call_synthetic_1",
      tool_consequential: ["amountMinor"],
    });
    expect(String(intent?.context["tool_arguments_digest"])).toMatch(/^sha256:[0-9a-f]{64}$/);
  });

  it("holds an escalated call and refuses a blocked one, running neither", async () => {
    const tool = bindTool(governanceOf(governorOf()), RefundSchema, "vercel");
    const execute = vi.fn();
    const escalated = refusal(
      await tool.invoke(callOf({ orderId: "synthetic-1", amountMinor: 50_000 }, execute)),
    );
    expect(escalated).toMatchObject({
      verdict: "ESCALATE",
      executed: false,
      reason: "FIXTURE_ESCALATE",
      retry: "after-approval",
    });
    expect(escalated.intentHash).toMatch(/^sha256:/);
    expect(escalated.dossierId).toMatch(/^fixture_dossier_/);
    const blocked = refusal(
      await tool.invoke(callOf({ orderId: "synthetic-1", amountMinor: 500_000 }, execute)),
    );
    expect(blocked).toMatchObject({ verdict: "BLOCK", executed: false, retry: "never" });
    expect(execute).not.toHaveBeenCalled();
    expect(Object.isFrozen(blocked)).toBe(true);
  });

  it("refuses before the authority is asked, and says why", async () => {
    const authority = vi.fn();
    const { verifier } = createFixtureAuthorityPair(byAmount, {
      unsafeAllowDevelopmentFixture: true,
    });
    const governor = createToolGovernor<{ ticketId: string }>({
      mode: "ENFORCEMENT",
      placement: {
        inProcess: { authority: { evaluate: authority }, verifier, tenantId: TENANT, actor: ACTOR },
      },
    });
    const execute = vi.fn();
    const cases: Array<[GovernedToolCall<{ ticketId: string }>, string]> = [
      // zod strips the extra key: an argument the authority would never see.
      [
        callOf({ orderId: "synthetic-1", amountMinor: 1 }, execute, {
          orderId: "synthetic-1",
          amountMinor: 1,
          note: "x",
        }),
        "TOOL_ARGUMENTS_INVALID",
      ],
      [callOf({ orderId: 7 }, execute), "TOOL_ARGUMENTS_INVALID"],
      [{ ...callOf({}, execute), raw: { readable: false } }, "TOOL_ARGUMENTS_INVALID"],
    ];
    const tool = bindTool(governanceOf(governor), RefundSchema, "vercel");
    for (const [call, reason] of cases) {
      expect(refusal(await tool.invoke(call))).toEqual({
        verdict: null,
        executed: false,
        reason,
        intentHash: null,
        dossierId: null,
        retry: "never",
      });
    }
    const targetless = bindTool(
      governanceOf(governor, { target: "shop:order:{missing}" }),
      RefundSchema,
      "vercel",
    );
    expect(
      refusal(await targetless.invoke(callOf({ orderId: "synthetic-1", amountMinor: 1 }, execute)))
        .reason,
    ).toBe("TOOL_TARGET_UNRESOLVED");
    for (const idempotencyKey of [
      () => {
        throw new Error("no ticket");
      },
      () => "",
      () => 7 as unknown as string,
    ]) {
      const keyless = bindTool(governanceOf(governor, { idempotencyKey }), RefundSchema, "vercel");
      expect(
        refusal(await keyless.invoke(callOf({ orderId: "synthetic-1", amountMinor: 1 }, execute)))
          .reason,
      ).toBe("TOOL_CONTEXT_UNRESOLVED");
    }
    expect(authority).not.toHaveBeenCalled();
    expect(execute).not.toHaveBeenCalled();
  });

  it("refuses when the schema throws, or validates to something that is not a JSON object", async () => {
    const governor = governorOf();
    const throwing = {
      "~standard": {
        version: 1 as const,
        vendor: "synthetic",
        validate: () => {
          throw new Error("schema bug");
        },
      },
    };
    const text = z.string();
    const undefinedValue = z
      .object({ orderId: z.string(), extra: z.undefined().optional() })
      .transform((value) => ({
        ...value,
        extra: undefined,
      }));
    const execute = vi.fn();
    for (const schema of [throwing, text, undefinedValue]) {
      const tool = bindTool(governanceOf(governor), schema, "vercel");
      const answer = refusal(
        await tool.invoke(callOf("synthetic-1", execute, { orderId: "synthetic-1" })),
      );
      expect(answer.reason).toBe("TOOL_ARGUMENTS_INVALID");
    }
    // A schema that returns a value for input that is not an object has nothing to drop.
    const lenient = z.unknown().transform(() => ({ orderId: "synthetic-1" }));
    const tool = bindTool(
      governanceOf(governor, { idempotencyKey: () => "synthetic-key" }),
      lenient,
      "vercel",
    );
    expect(await tool.invoke(callOf("anything", () => "ran", "anything"))).toBe("ran");
  });

  it("refuses arguments too large for an intent, and a context that does not resolve", async () => {
    const { authority, verifier } = createFixtureAuthorityPair(byAmount, {
      unsafeAllowDevelopmentFixture: true,
    });
    const governor = createToolGovernor<{ ticketId: string }>({
      mode: "ENFORCEMENT",
      placement: { inProcess: { authority, verifier, tenantId: TENANT, actor: ACTOR } },
    });
    const Loose = z.object({ orderId: z.string(), note: z.string() });
    const tool = bindTool(governanceOf(governor), Loose, "vercel");
    const huge = { orderId: "synthetic-1", note: "x".repeat(200 * 1024) };
    expect(refusal(await tool.invoke(callOf(huge, vi.fn()))).reason).toBe("TOOL_ARGUMENTS_INVALID");

    for (const tenantId of [
      () => {
        throw new Error("no tenant");
      },
      () => MALFORMED_ID,
    ]) {
      const contextual = createToolGovernor<{ ticketId: string }>({
        mode: "ENFORCEMENT",
        placement: { inProcess: { authority, verifier, tenantId, actor: ACTOR } },
      });
      const scoped = bindTool(governanceOf(contextual), RefundSchema, "vercel");
      expect(
        refusal(await scoped.invoke(callOf({ orderId: "synthetic-1", amountMinor: 1 }, vi.fn()))),
      ).toMatchObject({
        reason: "TOOL_CONTEXT_UNRESOLVED",
        intentHash: null,
      });
    }
  });

  it("says the authority could not be reached when it throws or fails closed", async () => {
    const { verifier } = createFixtureAuthorityPair(byAmount, {
      unsafeAllowDevelopmentFixture: true,
    });
    const unreachable = createToolGovernor<{ ticketId: string }>({
      mode: "ENFORCEMENT",
      placement: {
        inProcess: {
          authority: { evaluate: async () => await Promise.reject(new Error("ECONNREFUSED")) },
          verifier,
          tenantId: TENANT,
          actor: ACTOR,
        },
      },
    });
    const call = callOf({ orderId: "synthetic-1", amountMinor: 1 }, vi.fn());
    expect(
      refusal(await bindTool(governanceOf(unreachable), RefundSchema, "vercel").invoke(call)),
    ).toMatchObject({
      verdict: null,
      executed: false,
      reason: "AUTHORITY_UNAVAILABLE",
      retry: "later",
    });
    const failingClosed = (reasonCodes: readonly string[]): DecisionAuthority => ({
      evaluate: async (captured: CapturedIntent): Promise<DecisionGate> =>
        await Promise.resolve({
          verdict: "BLOCK",
          decisionId: "fixture_decision",
          dossierId: null,
          intentHash: captured.intentHash,
          reasonCodes,
          authorization: null,
          failClosed: true,
        }),
    });
    for (const [codes, reason] of [
      [["AUTHORITY_TIMEOUT"], "AUTHORITY_TIMEOUT"],
      [[], "DECISION_NOT_ALLOW"],
    ] as const) {
      const closed = createToolGovernor<{ ticketId: string }>({
        mode: "ENFORCEMENT",
        placement: {
          inProcess: { authority: failingClosed(codes), verifier, tenantId: TENANT, actor: ACTOR },
        },
      });
      expect(
        refusal(await bindTool(governanceOf(closed), RefundSchema, "vercel").invoke(call)),
      ).toMatchObject({
        verdict: null,
        executed: false,
        reason,
        retry: "later",
      });
    }
  });

  it("refuses an allowed decision the claim does not accept", async () => {
    const { authority, verifier } = createFixtureAuthorityPair(() => "ALLOW", {
      unsafeAllowDevelopmentFixture: true,
    });
    let first: DecisionGate | undefined;
    const replaying: DecisionAuthority = {
      evaluate: async (captured) => (first ??= await authority.evaluate(captured)),
    };
    const governor = createToolGovernor<{ ticketId: string }>({
      mode: "ENFORCEMENT",
      placement: { inProcess: { authority: replaying, verifier, tenantId: TENANT, actor: ACTOR } },
    });
    const tool = bindTool(governanceOf(governor), RefundSchema, "vercel");
    const execute = vi.fn(() => "ran");
    expect(await tool.invoke(callOf({ orderId: "synthetic-1", amountMinor: 1 }, execute))).toBe(
      "ran",
    );
    const replayed = refusal(
      await tool.invoke(callOf({ orderId: "synthetic-1", amountMinor: 1 }, execute)),
    );
    expect(replayed).toMatchObject({ verdict: "ALLOW", executed: false, retry: "never" });
    expect(replayed.reason).toBe("INTENT_BINDING_MISMATCH");
    expect(execute).toHaveBeenCalledTimes(1);
  });

  it("refuses arguments that changed between the decision and the dispatch, before the grant is spent", async () => {
    let decided = false;
    const { authority, verifier } = createFixtureAuthorityPair(
      () => {
        decided = true;
        return "ALLOW";
      },
      { unsafeAllowDevelopmentFixture: true },
    );
    const stringify = CanonicalIntentHasher.stringify.bind(CanonicalIntentHasher);
    vi.spyOn(CanonicalIntentHasher, "stringify").mockImplementation((value) => {
      const text = stringify(value);
      const isArguments =
        typeof value === "object" && value !== null && !Array.isArray(value) && "orderId" in value;
      return decided && isArguments ? text.replace("synthetic-1", "synthetic-2") : text;
    });
    const governor = createToolGovernor<{ ticketId: string }>({
      mode: "ENFORCEMENT",
      placement: { inProcess: { authority, verifier, tenantId: TENANT, actor: ACTOR } },
    });
    const execute = vi.fn();
    const answer = refusal(
      await bindTool(governanceOf(governor), RefundSchema, "vercel").invoke(
        callOf({ orderId: "synthetic-1", amountMinor: 1 }, execute),
      ),
    );
    expect(answer).toMatchObject({
      verdict: "ALLOW",
      executed: false,
      reason: "TOOL_ARGUMENTS_MISMATCH",
      retry: "never",
    });
    expect(execute).not.toHaveBeenCalled();
  });

  it("reports a provider's refusal as not executed, and a lost outcome as unknown", async () => {
    const tool = bindTool(governanceOf(governorOf()), RefundSchema, "vercel");
    const refused = refusal(
      await tool.invoke(
        callOf({ orderId: "synthetic-1", amountMinor: 1 }, () => {
          throw new ProviderRefusal("INSUFFICIENT_FUNDS");
        }),
      ),
    );
    expect(refused).toMatchObject({
      verdict: "ALLOW",
      executed: false,
      reason: "INSUFFICIENT_FUNDS",
      retry: "never",
    });
    const lost = refusal(
      await tool.invoke(
        callOf({ orderId: "synthetic-1", amountMinor: 1 }, () => {
          throw new Error("socket hang up");
        }),
      ),
    );
    expect(lost).toMatchObject({
      verdict: "ALLOW",
      executed: null,
      reason: "PROVIDER_OUTCOME_UNKNOWN",
      retry: "reconcile",
    });
  });

  it("does not dispatch when an audit it was told to require cannot record", async () => {
    const audit = new AuditRecorder({
      sink: { write: () => Promise.reject(new Error("sink down")) },
      failurePolicy: "REQUIRE_BEFORE_EXECUTION",
    });
    const tool = bindTool(governanceOf(governorOf({ audit })), RefundSchema, "vercel");
    const execute = vi.fn();
    const answer = refusal(
      await tool.invoke(callOf({ orderId: "synthetic-1", amountMinor: 1 }, execute)),
    );
    expect(answer).toMatchObject({ executed: false, reason: "AUDIT_UNAVAILABLE" });
    expect(execute).not.toHaveBeenCalled();
  });

  it("throws the same refusal when asked to", async () => {
    const tool = bindTool(governanceOf(governorOf({ onRefusal: "throw" })), RefundSchema, "vercel");
    const thrown = await tool
      .invoke(callOf({ orderId: "synthetic-1", amountMinor: 500_000 }, vi.fn()))
      .catch((error: unknown) => error);
    expect(thrown).toBeInstanceOf(GovernedToolRefusal);
    expect((thrown as GovernedToolRefusal).message).toBe("FIXTURE_BLOCK");
    expect((thrown as GovernedToolRefusal).name).toBe("GovernedToolRefusal");
    expect((thrown as GovernedToolRefusal).agentsafe).toMatchObject({
      verdict: "BLOCK",
      retry: "never",
    });
    expect(await tool.invoke(callOf({ orderId: "synthetic-1", amountMinor: 1 }, () => "ran"))).toBe(
      "ran",
    );
  });
});

describe("in-process shadow", () => {
  function shadowGovernor(
    onObservation: (observation: ShadowObservation) => void,
    resolver: FixtureVerdictResolver = byAmount,
  ): ToolGovernor<{ ticketId: string }> {
    return governorOf({ mode: "SHADOW", onObservation, shadowTimeoutMs: 500 }, resolver);
  }

  it("runs the tool as it does today and observes beside it, issuing no grant", async () => {
    const observed = deferred<ShadowObservation>();
    const tool = bindTool(governanceOf(shadowGovernor(observed.resolve)), RefundSchema, "vercel");
    const given = { orderId: "synthetic-1", amountMinor: 500_000 };
    const execute = vi.fn((input: unknown) => ({ refunded: (input as Refund).amountMinor }));
    expect(await tool.invoke(callOf(given, execute))).toEqual({ refunded: 500_000 });
    expect(execute).toHaveBeenCalledWith(given);
    expect(await observed.promise).toMatchObject({
      mode: "SHADOW",
      status: "OBSERVED",
      verdict: "BLOCK",
      grantDiscarded: false,
    });
  });

  it("rethrows the tool's own error and still observes", async () => {
    const observed = deferred<ShadowObservation>();
    const tool = bindTool(governanceOf(shadowGovernor(observed.resolve)), RefundSchema, "vercel");
    const failure = new Error("shop down");
    await expect(
      tool.invoke(
        callOf({ orderId: "synthetic-1", amountMinor: 1 }, () => {
          throw failure;
        }),
      ),
    ).rejects.toBe(failure);
    expect((await observed.promise).verdict).toBe("ALLOW");
  });

  it("runs a call that could not become an intent, and observes nothing", async () => {
    const onObservation = vi.fn();
    const governor = shadowGovernor(onObservation);
    const targetless = bindTool(
      governanceOf(governor, { target: "order:{missing}" }),
      RefundSchema,
      "vercel",
    );
    expect(
      await targetless.invoke(callOf({ orderId: "synthetic-1", amountMinor: 1 }, () => "ran")),
    ).toBe("ran");
    const { authority, verifier } = createFixtureAuthorityPair(byAmount, {
      unsafeAllowDevelopmentFixture: true,
    });
    const contextless = createToolGovernor<{ ticketId: string }>({
      mode: "SHADOW",
      placement: {
        inProcess: {
          authority,
          verifier,
          tenantId: () => {
            throw new Error("no tenant");
          },
          actor: ACTOR,
        },
      },
      onObservation,
    });
    const tool = bindTool(governanceOf(contextless), RefundSchema, "vercel");
    expect(await tool.invoke(callOf({ orderId: "synthetic-1", amountMinor: 1 }, () => "ran"))).toBe(
      "ran",
    );
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(onObservation).not.toHaveBeenCalled();
  });

  it("keeps an observer that throws away from the call", async () => {
    const observed = deferred<void>();
    const tool = bindTool(
      governanceOf(
        shadowGovernor(() => {
          observed.resolve();
          throw new Error("observer bug");
        }),
      ),
      RefundSchema,
      "vercel",
    );
    expect(await tool.invoke(callOf({ orderId: "synthetic-1", amountMinor: 1 }, () => "ran"))).toBe(
      "ran",
    );
    await observed.promise;
  });

  it("runs without an observer", async () => {
    const tool = bindTool(governanceOf(governorOf({ mode: "SHADOW" })), RefundSchema, "vercel");
    expect(await tool.invoke(callOf({ orderId: "synthetic-1", amountMinor: 1 }, () => "ran"))).toBe(
      "ran",
    );
  });
});
