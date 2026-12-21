import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

/**
 * A synthetic billing MCP server, written with the MCP SDK and knowing
 * nothing of AgentSafe: the upstream `agentsafe mcp` and the gateway's `/mcp`
 * stand in front of in the interoperability run. `received` is told of each
 * call, so the run can show which calls reached it.
 */
export function billingServer(
  received: (tool: string, args: Record<string, unknown>) => void,
): McpServer {
  const server = new McpServer({ name: "synthetic-billing", version: "0.1.0" });
  server.registerTool(
    "refund_payment",
    {
      description: "Refund part or all of a payment.",
      inputSchema: { paymentId: z.string().min(1).max(64), amountMinor: z.number().int() },
    },
    async (args) => {
      received("refund_payment", args);
      return {
        content: [{ type: "text", text: `refunded ${args.amountMinor} on ${args.paymentId}` }],
      };
    },
  );
  server.registerTool(
    "get_payment",
    {
      description: "Read a payment.",
      inputSchema: { paymentId: z.string().min(1).max(64) },
      annotations: { readOnlyHint: true },
    },
    async (args) => {
      received("get_payment", args);
      return { content: [{ type: "text", text: `payment ${args.paymentId}: settled` }] };
    },
  );
  server.registerTool(
    "close_account",
    {
      description: "Close a customer's account.",
      inputSchema: { accountId: z.string() },
      annotations: { readOnlyHint: false, destructiveHint: true },
    },
    async (args) => {
      received("close_account", args);
      return { content: [{ type: "text", text: `closed ${args.accountId}` }] };
    },
  );
  return server;
}
