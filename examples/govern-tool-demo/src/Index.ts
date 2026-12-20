/**
 * governTool() offline: one refund tool per framework shape, wrapped once, driven the way the
 * Vercel AI SDK, the OpenAI Agents SDK and LangChain call a tool's function. No framework
 * package, no model and no network: the decision comes from the development fixture authority.
 * Every expectation is asserted, and the run exits 0 only when all of them hold.
 */
import {
  createToolGovernor,
  type CapturedIntent,
  type DecisionVerdict,
  type GovernedToolOutcome,
  type GovernedToolResult,
} from "@decionis/agent-safe-pipeline";
import { createFixtureAuthorityPair } from "@decionis/agent-safe-pipeline/testing";
import { governTool as governLangChainTool } from "@decionis/agent-safe-pipeline/langchain";
import { governTool as governOpenAiTool } from "@decionis/agent-safe-pipeline/openai";
import { governTool as governVercelTool } from "@decionis/agent-safe-pipeline/vercel";
import { z } from "zod";

const TENANT_ID = "00000000-0000-4000-8000-000000000002";
/** The retry identity the governance derives for the first call: order and ticket. */
const FIRST_RETRY_IDENTITY = "refund-synthetic-1001-synthetic-ticket-1";

/** Trusted context: written by your code, never by the model. */
interface Support {
  readonly ticketId: string;
}

const RefundInput = z.object({
  orderId: z.string(),
  amountMinor: z.number().int().positive(),
  currency: z.string().length(3),
});
type Refund = z.infer<typeof RefundInput>;

// The fixture stands in for Decionis: small refunds pass, larger ones wait for a person, and
// anything above the ceiling is refused.
const asked: CapturedIntent[] = [];
function decide(captured: CapturedIntent): DecisionVerdict {
  asked.push(captured);
  const amount = captured.intent.parameters["amountMinor"];
  if (typeof amount !== "number" || amount > 100_000) return "BLOCK";
  return amount > 10_000 ? "ESCALATE" : "ALLOW";
}

const { authority, verifier } = createFixtureAuthorityPair(decide, {
  unsafeAllowDevelopmentFixture: true,
});
const governor = createToolGovernor<Support>({
  mode: "ENFORCEMENT",
  placement: {
    inProcess: {
      authority,
      verifier,
      tenantId: TENANT_ID,
      actor: { id: "synthetic-support-agent", type: "AI_AGENT" },
    },
  },
});

const refunds: Refund[] = [];
async function refundOrder(input: Refund): Promise<{ refunded: string }> {
  refunds.push(input);
  return await Promise.resolve({ refunded: `${input.orderId}:${String(input.amountMinor)}` });
}

const governance = {
  governor,
  action: "refund_order",
  target: "shop:order:{orderId}",
  downstreamTarget: { system: "shopify", operation: "refund", endpoint: "POST /refunds" },
  idempotencyKey: (input: Refund, call: { context: Support }) =>
    `refund-${input.orderId}-${call.context.ticketId}`,
};

// --- One tool, three framework shapes -------------------------------------------------------

const vercelRefund = governVercelTool(
  { description: "Refund an order", inputSchema: RefundInput, execute: refundOrder },
  governance,
);
const openAiRefund = governOpenAiTool(
  {
    name: "refund_order",
    description: "Refund an order",
    parameters: RefundInput,
    execute: refundOrder,
  },
  governance,
);
const langChainRefund = governLangChainTool(refundOrder, { ...governance, schema: RefundInput });

// --- Expectations ---------------------------------------------------------------------------

function print(line: string, value?: unknown): void {
  const detail = value === undefined ? "" : ` ${JSON.stringify(value, null, 2)}`;
  process.stdout.write(`${line}${detail}\n`);
}

let failures = 0;
function expect(label: string, holds: boolean): void {
  print(`${holds ? "PASS" : "FAIL"}  ${label}`);
  if (!holds) failures += 1;
}

function outcomeOf(result: unknown): GovernedToolOutcome | null {
  return typeof result === "object" && result !== null && "agentsafe" in result
    ? (result as GovernedToolResult).agentsafe
    : null;
}

// 1. ALLOW: the AI SDK hands execute the parsed input and its options.
{
  const result = await vercelRefund.execute(
    { orderId: "synthetic-1001", amountMinor: 4_500, currency: "USD" },
    { toolCallId: "call_synthetic_1", experimental_context: { ticketId: "synthetic-ticket-1" } },
  );
  print("\nALLOW  (Vercel AI SDK shape)", result);
  expect("the refund ran", outcomeOf(result) === null && refunds.length === 1);
  expect("it ran once, with the arguments the authority saw", refunds[0]?.amountMinor === 4_500);
  expect(
    "the authority saw the filled target and trusted context",
    asked[0]?.intent.target === "shop:order:synthetic-1001" &&
      asked[0].intent.tenantId === TENANT_ID &&
      asked[0].intent.idempotencyKey === FIRST_RETRY_IDENTITY,
  );
}

// 2. ESCALATE: the Agents SDK hands execute the input, the run context and the raw call.
{
  const args = { orderId: "synthetic-1002", amountMinor: 35_000, currency: "USD" };
  const result = await openAiRefund.execute(
    args,
    { context: { ticketId: "synthetic-ticket-2" } },
    { toolCall: { callId: "call_synthetic_2", arguments: JSON.stringify(args) } },
  );
  const outcome = outcomeOf(result);
  print("\nESCALATE  (OpenAI Agents SDK shape)", outcome);
  expect("the refund was held for a person", outcome?.verdict === "ESCALATE");
  expect("nothing ran", outcome?.executed === false && refunds.length === 1);
  expect("the model is told to wait for approval", outcome?.retry === "after-approval");
}

// 3. BLOCK: LangChain hands the function the input and a config carrying the ToolCall.
{
  const args = { orderId: "synthetic-1003", amountMinor: 900_000, currency: "USD" };
  const result = await langChainRefund(args, {
    toolCall: { id: "call_synthetic_3", args },
    configurable: { ticketId: "synthetic-ticket-3" },
  });
  const outcome = outcomeOf(result);
  print("\nBLOCK  (LangChain shape)", outcome);
  expect("the refund was refused", outcome?.verdict === "BLOCK");
  expect("nothing ran", outcome?.executed === false && refunds.length === 1);
  expect("the model is told not to retry", outcome?.retry === "never");
}

// 4. A changed argument: the model adds a field the schema strips. The authority would never
//    have seen it, so the call is refused before anyone is asked.
{
  const parsed = { orderId: "synthetic-1004", amountMinor: 2_000, currency: "USD" };
  const sent = JSON.stringify({ ...parsed, refundTo: "synthetic-other-account" });
  const before = asked.length;
  const result = await openAiRefund.execute(
    parsed,
    { context: { ticketId: "synthetic-ticket-4" } },
    { toolCall: { callId: "call_synthetic_4", arguments: sent } },
  );
  const outcome = outcomeOf(result);
  print("\nCHANGED ARGUMENT  (OpenAI Agents SDK shape)", outcome);
  expect("the call was refused", outcome?.reason === "TOOL_ARGUMENTS_INVALID");
  expect("nothing ran", outcome?.executed === false && refunds.length === 1);
  expect("the authority was never asked", asked.length === before);
}

print(
  failures === 0 ? "\nEvery expectation held." : `\n${String(failures)} expectation(s) failed.`,
);
process.exitCode = failures === 0 ? 0 : 1;
