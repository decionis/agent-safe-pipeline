import { appendFileSync } from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

/**
 * A synthetic billing MCP server, written with the MCP SDK and knowing
 * nothing of AgentSafe: the upstream `agentsafe mcp` stands in front of in
 * the interoperability run. Each call it receives is appended to the file
 * `UPSTREAM_CALLS` names, so the run can show which calls reached it.
 */
const server = new McpServer({ name: "synthetic-billing", version: "0.1.0" });
const calls = process.env["UPSTREAM_CALLS"];

function received(tool: string, args: Record<string, unknown>): void {
  if (calls !== undefined) appendFileSync(calls, `${JSON.stringify({ tool, arguments: args })}\n`);
}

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
  { description: "Read a payment.", inputSchema: { paymentId: z.string().min(1).max(64) } },
  async (args) => {
    received("get_payment", args);
    return { content: [{ type: "text", text: `payment ${args.paymentId}: settled` }] };
  },
);

server.registerTool(
  "close_account",
  { description: "Close a customer's account.", inputSchema: { accountId: z.string() } },
  async (args) => {
    received("close_account", args);
    return { content: [{ type: "text", text: `closed ${args.accountId}` }] };
  },
);

await server.connect(new StdioServerTransport());
