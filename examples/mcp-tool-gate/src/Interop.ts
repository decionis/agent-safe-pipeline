import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

/**
 * Interoperability: the MCP SDK's own client talks to `agentsafe mcp`, which
 * stands in front of an MCP SDK server started as its child. No key is set,
 * so the local demo authority decides: ALLOW up to 10000 minor units,
 * ESCALATE up to 100000, BLOCK above. Exits non-zero on any mismatch.
 */
const cli = fileURLToPath(new URL("../../../packages/agentsafe/dist/Cli.js", import.meta.url));
const upstream = fileURLToPath(new URL("./Upstream.js", import.meta.url));
const work = mkdtempSync(join(tmpdir(), "agentsafe-mcp-interop-"));
const profile = join(work, "billing.mcp.json");
writeFileSync(
  profile,
  JSON.stringify({
    profile: "agent-safe.profile.mcp/1",
    id: "billing/mcp/v1",
    title: "Synthetic billing MCP server",
    system: "billing.example",
    tools: [
      {
        tool: "refund_payment",
        action: "payment.refund",
        operation: "payments.refund",
        summary: "Refund part or all of a payment.",
        target: "billing:payment:{paymentId}",
        consequential: ["paymentId", "amountMinor"],
        arguments: {
          paymentId: { type: "string", required: true, maxLength: 64 },
          amountMinor: { type: "integer", required: true },
        },
      },
    ],
  }),
);

let failures = 0;
function check(name: string, ok: boolean, detail: unknown): void {
  process.stdout.write(`${ok ? "ok  " : "FAIL"} ${name}\n`);
  if (!ok) {
    failures += 1;
    process.stdout.write(`     ${JSON.stringify(detail)}\n`);
  }
}

interface Called {
  readonly isError?: boolean;
  readonly structuredContent?: Record<string, unknown>;
  readonly content?: unknown;
}

async function session(mode: "SHADOW" | "ENFORCEMENT"): Promise<{ client: Client; calls: string }> {
  const calls = join(work, `${mode}.calls.jsonl`);
  writeFileSync(calls, "");
  const environment: Record<string, string> = {};
  for (const name of ["PATH", "SYSTEMROOT"]) {
    const value = process.env[name];
    if (value !== undefined) environment[name] = value;
  }
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [
      cli,
      "mcp",
      "--mode",
      mode,
      "--profile",
      profile,
      "--read",
      "get_payment",
      "--",
      process.execPath,
      upstream,
    ],
    // No key and a fresh home: the local demo authority, never a stored login.
    env: {
      ...environment,
      HOME: work,
      AGENTSAFE_HOME: work,
      XDG_CONFIG_HOME: work,
      UPSTREAM_CALLS: calls,
    },
    stderr: "ignore",
  });
  const client = new Client({ name: "interop-client", version: "0.1.0" });
  await client.connect(transport);
  return { client, calls };
}

function reached(calls: string): string[] {
  return readFileSync(calls, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => (JSON.parse(line) as { tool: string }).tool);
}

async function call(client: Client, name: string, args: Record<string, unknown>): Promise<Called> {
  return (await client.callTool({ name, arguments: args })) as Called;
}

try {
  const enforce = await session("ENFORCEMENT");
  const server = enforce.client.getServerVersion();
  check("initialize: the proxy answers as agentsafe", server?.name === "agentsafe", server);
  check(
    "initialize: tools capability only",
    JSON.stringify(enforce.client.getServerCapabilities()) ===
      JSON.stringify({ tools: { listChanged: true } }),
    enforce.client.getServerCapabilities(),
  );
  await enforce.client.ping();
  const { tools } = await enforce.client.listTools();
  const names = tools.map((tool) => tool.name).sort();
  check(
    "tools/list: governed and read tools only",
    JSON.stringify(names) === JSON.stringify(["get_payment", "refund_payment"]),
    names,
  );
  const described = tools.find((tool) => tool.name === "refund_payment");
  check(
    "tools/list: the upstream's own description and schema",
    described?.description === "Refund part or all of a payment." &&
      described.inputSchema.properties?.["amountMinor"] !== undefined,
    described,
  );

  const read = await call(enforce.client, "get_payment", { paymentId: "p-1" });
  check("read: forwarded", read.isError !== true, read);
  const allowed = await call(enforce.client, "refund_payment", {
    paymentId: "p-1",
    amountMinor: 5000,
  });
  check(
    "ALLOW: forwarded once, the server's own result",
    allowed.isError !== true && JSON.stringify(allowed.content).includes("refunded 5000"),
    allowed,
  );
  const escalated = await call(enforce.client, "refund_payment", {
    paymentId: "p-2",
    amountMinor: 50_000,
  });
  check(
    "ESCALATE: not run, retry after approval",
    escalated.isError === true &&
      escalated.structuredContent?.["verdict"] === "ESCALATE" &&
      escalated.structuredContent["executed"] === false &&
      escalated.structuredContent["retry"] === "after-approval",
    escalated,
  );
  const blocked = await call(enforce.client, "refund_payment", {
    paymentId: "p-3",
    amountMinor: 500_000,
  });
  check(
    "BLOCK: not run, never retry",
    blocked.isError === true &&
      blocked.structuredContent?.["verdict"] === "BLOCK" &&
      blocked.structuredContent["retry"] === "never",
    blocked,
  );
  const unsorted = await call(enforce.client, "close_account", { accountId: "a-1" });
  check(
    "unsorted tool: refused, not bound",
    unsorted.isError === true && unsorted.structuredContent?.["reason"] === "MCP_TOOL_NOT_BOUND",
    unsorted,
  );
  await enforce.client.close();
  const enforced = reached(enforce.calls);
  check(
    "ENFORCEMENT: only the read and the allowed call reached the server",
    JSON.stringify(enforced) === JSON.stringify(["get_payment", "refund_payment"]),
    enforced,
  );

  const shadow = await session("SHADOW");
  const observed = await call(shadow.client, "refund_payment", {
    paymentId: "p-4",
    amountMinor: 500_000,
  });
  check(
    "SHADOW: a would-be BLOCK still runs",
    observed.isError !== true && JSON.stringify(observed.content).includes("refunded 500000"),
    observed,
  );
  await shadow.client.close();
  check(
    "SHADOW: the call reached the server",
    JSON.stringify(reached(shadow.calls)) === JSON.stringify(["refund_payment"]),
    reached(shadow.calls),
  );
} finally {
  rmSync(work, { recursive: true, force: true });
}

process.stdout.write(
  failures === 0 ? "interop: all checks passed\n" : `interop: ${failures} check(s) failed\n`,
);
process.exitCode = failures === 0 ? 0 : 1;
