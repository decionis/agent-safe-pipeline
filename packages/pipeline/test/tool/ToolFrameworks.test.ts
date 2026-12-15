import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { describe, expect, expectTypeOf, it, vi } from "vitest";
import { z } from "zod";
import {
  createFixtureAuthorityPair,
  type FixtureVerdictResolver,
} from "../../src/decision/FixtureDecisionAuthority.js";
import type { CapturedIntent } from "../../src/intent/ExecutionIntent.js";
import { createToolGovernor, type ToolGovernance } from "../../src/tool/ToolGovernor.js";
import type { GovernedToolResult } from "../../src/tool/ToolOutcome.js";
import { governTool as governLangChainTool } from "../../src/langchain/Index.js";
import { governTool as governOpenAiTool } from "../../src/openai/Index.js";
import { governTool as governVercelTool } from "../../src/vercel/Index.js";

/**
 * Each subpath driven the way its framework calls a tool, with the records
 * the framework coverage vectors under conformance/frameworks hold: the same
 * refund, in each framework's own shape, becomes the same proposal.
 */
/**
 * The framework coverage vectors, found by walking up from this file to the
 * repository root, so the test reads the same files from a mutation-testing
 * sandbox (which runs it from a copy of the package) as from the package.
 */
function frameworksDirectory(): URL {
  let directory = new URL("./", import.meta.url);
  for (let depth = 0; depth < 8; depth += 1) {
    const candidate = new URL("conformance/frameworks/", directory);
    if (existsSync(candidate)) return candidate;
    directory = new URL("../", directory);
  }
  throw new Error("conformance/frameworks not found above the test");
}

const FRAMEWORKS_DIR = frameworksDirectory();

interface CoverageFile {
  readonly record: Record<string, unknown>;
  readonly proposal: { action: string; target: string; parameters: Record<string, unknown> };
  readonly trusted_context: {
    tenantId: string;
    actor: { id: string; type: string; runtime?: string };
    downstreamTarget: { system: string; operation: string; endpoint?: string };
  };
}

async function vector(name: "vercel" | "openai" | "langchain"): Promise<CoverageFile> {
  return JSON.parse(
    await readFile(new URL(`${name}.json`, FRAMEWORKS_DIR), "utf8"),
  ) as CoverageFile;
}

const RefundSchema = z.object({
  orderId: z.string(),
  amountMinor: z.number().int(),
  currency: z.string().length(3),
});
type Refund = z.infer<typeof RefundSchema>;
type Support = { ticketId: string };

function harness(file: CoverageFile, resolver: FixtureVerdictResolver = () => "ALLOW") {
  const seen: CapturedIntent[] = [];
  const { authority, verifier } = createFixtureAuthorityPair(
    (captured, evidence) => {
      seen.push(captured);
      return resolver(captured, evidence);
    },
    { unsafeAllowDevelopmentFixture: true },
  );
  const governor = createToolGovernor<Support>({
    mode: "ENFORCEMENT",
    placement: {
      inProcess: {
        authority,
        verifier,
        tenantId: file.trusted_context.tenantId,
        actor: file.trusted_context.actor,
      },
    },
  });
  const governance: ToolGovernance<Refund, Support> = {
    governor,
    action: file.proposal.action,
    target: "shopify:order:{orderId}",
    downstreamTarget: file.trusted_context.downstreamTarget,
    idempotencyKey: (input, call) => `refund-${input.orderId}-${call.context.ticketId}`,
  };
  return { seen, governance };
}

function expectProposal(
  captured: CapturedIntent | undefined,
  file: CoverageFile,
  callId: string,
): void {
  expect(captured?.intent.action).toBe(file.proposal.action);
  expect(captured?.intent.target).toBe(file.proposal.target);
  expect(captured?.intent.parameters).toEqual(file.proposal.parameters);
  expect(captured?.intent.downstreamTarget).toEqual(file.trusted_context.downstreamTarget);
  expect(captured?.intent.idempotencyKey).toBe("refund-synthetic-1-synthetic-ticket-1");
  expect(captured?.intent.context["tool_call_id"]).toBe(callId);
}

describe("/vercel", () => {
  it("governs a tool-call part as the AI SDK hands it to execute", async () => {
    const file = await vector("vercel");
    const { seen, governance } = harness(file);
    const execute = vi.fn(
      async (input: Refund) => await Promise.resolve({ refunded: input.amountMinor }),
    );
    const refundOrder = governVercelTool(
      { description: "Refund an order", inputSchema: RefundSchema, execute },
      governance,
    );
    expect(refundOrder.description).toBe("Refund an order");
    expect(refundOrder.inputSchema).toBe(RefundSchema);
    const record = file.record as { toolCallId: string; input: Refund };
    const result = await refundOrder.execute(record.input, {
      toolCallId: record.toolCallId,
      experimental_context: { ticketId: "synthetic-ticket-1" },
    });
    expect(result).toEqual({ refunded: 35_000 });
    expectProposal(seen[0], file, record.toolCallId);
    expectTypeOf(refundOrder.execute).returns.toEqualTypeOf<
      Promise<{ refunded: number } | GovernedToolResult>
    >();
    expectTypeOf(refundOrder.execute).parameter(0).toEqualTypeOf<Refund>();
  });

  it("refuses a definition whose schema it cannot read", () => {
    const { governance } = harness({
      record: {},
      proposal: { action: "refund_order", target: "x", parameters: {} },
      trusted_context: {
        tenantId: "00000000-0000-4000-8000-000000000002",
        actor: { id: "synthetic-support-agent", type: "AI_AGENT" },
        downstreamTarget: { system: "shopify", operation: "refund" },
      },
    });
    expect(() =>
      governVercelTool(
        {
          inputSchema: { jsonSchema: { type: "object" } } as unknown as typeof RefundSchema,
          execute: () => "ran",
        },
        governance,
      ),
    ).toThrow("TOOL_SCHEMA_NOT_STANDARD");
  });
});

describe("/openai", () => {
  it("governs a function_call item, reading the arguments as the model wrote them", async () => {
    const file = await vector("openai");
    const { seen, governance } = harness(file);
    const execute = vi.fn<
      (input: Refund, runContext?: unknown, details?: unknown) => { refunded: number }
    >((input) => ({
      refunded: input.amountMinor,
    }));
    const refundOrder = governOpenAiTool(
      {
        name: "refund_order",
        description: "Refund an order",
        parameters: RefundSchema,
        execute,
      },
      governance,
    );
    expect(refundOrder.name).toBe("refund_order");
    const record = file.record as { call_id: string; arguments: string };
    const input = RefundSchema.parse(JSON.parse(record.arguments));
    const details = { toolCall: { callId: record.call_id, arguments: record.arguments } };
    const runContext = { context: { ticketId: "synthetic-ticket-1" } };
    expect(await refundOrder.execute(input, runContext, details)).toEqual({ refunded: 35_000 });
    expectProposal(seen[0], file, record.call_id);
    expect(execute.mock.calls[0]?.[1]).toBe(runContext);
    expect(execute.mock.calls[0]?.[2]).toBe(details);
    expectTypeOf(refundOrder.execute).returns.toEqualTypeOf<
      Promise<{ refunded: number } | GovernedToolResult>
    >();
  });

  it("refuses an argument the SDK's parse dropped, and arguments that are not JSON", async () => {
    const file = await vector("openai");
    const { seen, governance } = harness(file);
    const execute = vi.fn();
    const refundOrder = governOpenAiTool(
      { name: "refund_order", description: "Refund an order", parameters: RefundSchema, execute },
      governance,
    );
    const input = { orderId: "synthetic-1", amountMinor: 35_000, currency: "USD" };
    const runContext = { context: { ticketId: "synthetic-ticket-1" } };
    const smuggled = JSON.stringify({ ...input, refundTo: "synthetic-other-account" });
    for (const text of [smuggled, "{not json"]) {
      const answer = (await refundOrder.execute(input, runContext, {
        toolCall: { callId: "call_synthetic_1", arguments: text },
      })) as GovernedToolResult;
      expect(answer.agentsafe).toMatchObject({ reason: "TOOL_ARGUMENTS_INVALID", executed: false });
    }
    expect(seen).toHaveLength(0);
    expect(execute).not.toHaveBeenCalled();
  });

  it("falls back to the input it was handed when the SDK passes no tool call", async () => {
    const file = await vector("openai");
    const { seen, governance } = harness(file);
    const refundOrder = governOpenAiTool(
      {
        name: "refund_order",
        description: "Refund an order",
        parameters: RefundSchema,
        execute: () => "ran",
      },
      { ...governance, idempotencyKey: (input) => `refund-${input.orderId}` },
    );
    expect(
      await refundOrder.execute({ orderId: "synthetic-1", amountMinor: 1, currency: "USD" }),
    ).toBe("ran");
    expect(seen[0]?.intent.context).not.toHaveProperty("tool_call_id");
  });
});

describe("/langchain", () => {
  it("governs a ToolCall, reading its own args", async () => {
    const file = await vector("langchain");
    const { seen, governance } = harness(file);
    const func = vi.fn<(input: Refund, config?: unknown) => string>(
      (input) => `refunded ${String(input.amountMinor)}`,
    );
    const refundOrder = governLangChainTool(func, { ...governance, schema: RefundSchema });
    const record = file.record as { id: string; args: Refund };
    const config = {
      toolCall: { id: record.id, args: record.args },
      configurable: { ticketId: "synthetic-ticket-1" },
    };
    expect(await refundOrder(record.args, config)).toBe("refunded 35000");
    expectProposal(seen[0], file, record.id);
    expect(func.mock.calls[0]?.[1]).toBe(config);
    expectTypeOf(refundOrder).returns.toEqualTypeOf<Promise<string | GovernedToolResult>>();
  });

  it("refuses an argument the tool call carried and the schema dropped", async () => {
    const file = await vector("langchain");
    const { governance } = harness(file);
    const func = vi.fn();
    const refundOrder = governLangChainTool(func, { ...governance, schema: RefundSchema });
    const args = { orderId: "synthetic-1", amountMinor: 1, currency: "USD" };
    const answer = (await refundOrder(args, {
      toolCall: { id: "call_synthetic_3", args: { ...args, refundTo: "synthetic-other-account" } },
      configurable: { ticketId: "synthetic-ticket-1" },
    })) as GovernedToolResult;
    expect(answer.agentsafe.reason).toBe("TOOL_ARGUMENTS_INVALID");
    expect(func).not.toHaveBeenCalled();
  });

  it("governs a direct invocation with no tool call", async () => {
    const file = await vector("langchain");
    const { governance } = harness(file);
    const refundOrder = governLangChainTool(() => "ran", {
      ...governance,
      idempotencyKey: (input) => `refund-${input.orderId}`,
      schema: RefundSchema,
    });
    expect(await refundOrder({ orderId: "synthetic-1", amountMinor: 1, currency: "USD" })).toBe(
      "ran",
    );
  });

  it("requires the schema, because the function does not carry one", async () => {
    const file = await vector("langchain");
    const { governance } = harness(file);
    expect(() =>
      governLangChainTool(() => "ran", governance as Parameters<typeof governLangChainTool>[1]),
    ).toThrow("TOOL_SCHEMA_NOT_STANDARD");
  });
});
