import { appendFileSync } from "node:fs";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { billingServer } from "./Billing.js";

/**
 * The synthetic billing server on stdio, started by `agentsafe mcp` as its
 * child in the interoperability run. Each call it receives is appended to
 * the file `UPSTREAM_CALLS` names.
 */
const calls = process.env["UPSTREAM_CALLS"];
const server = billingServer((tool, args) => {
  if (calls !== undefined) appendFileSync(calls, `${JSON.stringify({ tool, arguments: args })}\n`);
});

await server.connect(new StdioServerTransport());
