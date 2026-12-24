import { readFileSync } from "node:fs";
import { PassThrough } from "node:stream";
import { LOCAL_AUTHORITY_API_KEY, LocalAuthority } from "@decionis/agent-safe-pipeline/testing";
import { describe, expect, it, vi } from "vitest";
import { JSON_RPC_ERRORS, LATEST_MCP_PROTOCOL_VERSION } from "../../src/adapters/mcp/McpJsonRpc.js";
import { McpPeer, McpRpcError } from "../../src/adapters/mcp/McpPeer.js";
import type { McpCallEvent } from "../../src/adapters/mcp/McpProxy.js";
import { HashChain } from "../../src/audit/HashChain.js";
import { EVIDENCE_STREAM } from "../../src/audit/HashChainedAuditSink.js";
import { parseArguments } from "../../src/cli/Arguments.js";
import { writeCredentials } from "../../src/cli/Credentials.js";
import { usage } from "../../src/cli/Help.js";
import { MCP_ARGUMENTS, runMcp } from "../../src/cli/Mcp.js";
import {
  DEMO_CLAUDE_COMMAND,
  DEMO_CLIENT_CONFIG,
  DEMO_EXCLUSIVE_OPTIONS,
  DEMO_LISTED,
  DEMO_PROFILE,
  DEMO_READS,
  DEMO_SERVER_NAME,
  DEMO_STEPS,
  DemoBillingServer,
  demoExclusiveOption,
  demoReport,
  renderDemoReport,
  runDemoSession,
  usd,
  type DemoReport,
  type DemoServe,
  type DemoServerCall,
} from "../../src/cli/McpDemo.js";
import { startDemoAuthority } from "../../src/gateway/DemoAuthority.js";
import { fakeProcess } from "../support/GatewayHarness.js";
import { repositoryPath } from "../support/RepositoryRoot.js";

const ESC = String.fromCharCode(27);
const PAYMENT = "synthetic-payment-1001";

async function until(condition: () => boolean): Promise<void> {
  for (let tick = 0; tick < 600 && !condition(); tick += 1) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  expect(condition()).toBe(true);
}

function agent() {
  const input = new PassThrough();
  const lines: string[] = [];
  return {
    streams: { input, output: (line: string) => lines.push(line) },
    lines,
    send: (message: Record<string, unknown>) =>
      input.write(`${JSON.stringify({ jsonrpc: "2.0", ...message })}\n`),
  };
}

const stderrJson = (err: readonly string[]): Record<string, unknown>[] =>
  err
    .join("")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as Record<string, unknown>);

/** A demo authority whose policy allows everything: the expectations the demo checks then fail. */
async function allowingAuthority() {
  const authority = new LocalAuthority({ policy: () => "ALLOW" });
  await authority.start();
  return {
    baseUrl: authority.baseUrl,
    apiKey: LOCAL_AUTHORITY_API_KEY,
    stop: () => authority.stop(),
  };
}

const call = (
  tool: string,
  kind: McpCallEvent["kind"],
  verdict: McpCallEvent["verdict"],
  executed: boolean,
  extra: Partial<McpCallEvent> = {},
): McpCallEvent => ({
  event: "MCP_CALL",
  tool,
  kind,
  mode: "ENFORCEMENT",
  verdict,
  executed,
  reason: null,
  intentHash: null,
  dossierId: null,
  ...extra,
});

/** The calls an enforcing run reports when every expectation holds. */
const ENFORCED: readonly McpCallEvent[] = [
  call("get_payment", "read", null, true),
  call("refund_payment", "governed", "ALLOW", true),
  call("refund_payment", "governed", "ESCALATE", false),
  call("refund_payment", "governed", "BLOCK", false),
  call("delete_customer", "unsorted", null, false),
];

const RECEIVED: readonly DemoServerCall[] = [
  { name: "get_payment", arguments: { paymentId: PAYMENT } },
  { name: "refund_payment", arguments: { paymentId: PAYMENT, amountMinor: 5_000 } },
];

function chainLines(count: number): string[] {
  const lines: string[] = ['{"event":"MCP_STARTED"}'];
  const chain = new HashChain(EVIDENCE_STREAM);
  for (let index = 0; index < count; index += 1) {
    chain.link({ event: "SYNTHETIC" }, (line) => lines.push(line));
  }
  return lines;
}

function report(overrides: Partial<Parameters<typeof demoReport>[0]> = {}): DemoReport {
  return demoReport({
    runtime: "9.9.9",
    mode: "ENFORCEMENT",
    listed: DEMO_LISTED,
    events: ENFORCED,
    received: RECEIVED,
    lines: chainLines(3),
    ...overrides,
  });
}

describe("the built-in synthetic billing server", () => {
  it("names itself as synthetic and lists three tools", async () => {
    const server = new DemoBillingServer();
    expect(await server.client.request("initialize", {})).toEqual({
      protocolVersion: LATEST_MCP_PROTOCOL_VERSION,
      capabilities: { tools: {} },
      serverInfo: { name: DEMO_SERVER_NAME, version: "1.0.0" },
    });
    expect(DEMO_SERVER_NAME).toBe(
      "synthetic-billing (built into agentsafe mcp --demo; nothing real)",
    );
    expect(await server.client.request("tools/list")).toEqual({
      tools: [
        {
          name: "get_payment",
          description: "Read a synthetic payment.",
          inputSchema: {
            type: "object",
            properties: { paymentId: { type: "string" } },
            required: ["paymentId"],
          },
        },
        {
          name: "refund_payment",
          description: "Refund part or all of a synthetic payment.",
          inputSchema: {
            type: "object",
            properties: { paymentId: { type: "string" }, amountMinor: { type: "integer" } },
            required: ["paymentId", "amountMinor"],
          },
        },
        {
          name: "delete_customer",
          description: "Delete a synthetic customer and every record of them.",
          inputSchema: {
            type: "object",
            properties: { customerId: { type: "string" } },
            required: ["customerId"],
          },
        },
      ],
    });
    expect(server.received).toEqual([]);
  });

  it("answers each tool with plain synthetic text and records what it received", async () => {
    const server = new DemoBillingServer();
    const text = async (name: string, args?: Record<string, unknown>) =>
      await server.client.request(
        "tools/call",
        args === undefined ? { name } : { name, arguments: args },
      );
    expect(await text("get_payment", { paymentId: PAYMENT })).toEqual({
      content: [
        {
          type: "text",
          text: "Payment synthetic-payment-1001: 1250.00 USD, settled. Synthetic: no real payment exists.",
        },
      ],
    });
    expect(await text("refund_payment", { paymentId: PAYMENT, amountMinor: 5_000 })).toEqual({
      content: [
        {
          type: "text",
          text: "Refunded 5000 minor units of synthetic-payment-1001. Synthetic: nothing was refunded.",
        },
      ],
    });
    expect(await text("delete_customer", { customerId: "synthetic-customer-1001" })).toEqual({
      content: [
        {
          type: "text",
          text: "Deleted customer synthetic-customer-1001. Synthetic: no real customer exists.",
        },
      ],
    });
    await text("get_payment");
    expect(server.received).toEqual([
      { name: "get_payment", arguments: { paymentId: PAYMENT } },
      { name: "refund_payment", arguments: { paymentId: PAYMENT, amountMinor: 5_000 } },
      { name: "delete_customer", arguments: { customerId: "synthetic-customer-1001" } },
      { name: "get_payment", arguments: {} },
    ]);
  });

  it("refuses an unknown tool and any other method, and records neither", async () => {
    const server = new DemoBillingServer();
    const unknown = server.client.request("tools/call", { name: "transfer_funds" });
    await expect(unknown).rejects.toBeInstanceOf(McpRpcError);
    await expect(unknown).rejects.toMatchObject({
      code: JSON_RPC_ERRORS.INVALID_PARAMS,
      message: "Unknown tool",
    });
    await expect(server.client.request("tools/call")).rejects.toMatchObject({
      code: JSON_RPC_ERRORS.INVALID_PARAMS,
    });
    await expect(server.client.request("resources/list")).rejects.toMatchObject({
      code: JSON_RPC_ERRORS.METHOD_NOT_FOUND,
      message: "Method not found",
    });
    expect(server.received).toEqual([]);
  });

  it("is governed by the example billing profile, with get_payment as the one read", () => {
    const example = JSON.parse(
      readFileSync(repositoryPath("examples", "mcp-tool-gate", "billing.mcp.json"), "utf8"),
    ) as unknown;
    expect(DEMO_PROFILE).toEqual(example);
    expect(DEMO_READS).toEqual(["get_payment"]);
    expect(DEMO_LISTED).toEqual(["get_payment", "refund_payment"]);
  });
});

describe("demoExclusiveOption", () => {
  const parse = (argv: readonly string[]) => parseArguments(argv, MCP_ARGUMENTS);

  it("names each option --demo takes the place of", () => {
    expect(DEMO_EXCLUSIVE_OPTIONS).toEqual([
      "discover",
      "profile",
      "read",
      "upstream",
      "upstream-credential",
      "tenant",
      "subject",
      "presence-managed",
      "policy-bundle",
      "trust-jwks",
    ]);
    expect(demoExclusiveOption(parse(["--demo", "--discover"]))).toBe("--discover");
    expect(demoExclusiveOption(parse(["--demo", "--subject", "s"]))).toBe("--subject");
    expect(demoExclusiveOption(parse(["--demo", "--", "node", "s.js"]))).toBe("-- <command>");
    expect(demoExclusiveOption(parse(["--demo", "stray"]))).toBe("-- <command>");
  });

  it("allows --mode and --actor", () => {
    expect(
      demoExclusiveOption(parse(["--demo", "--mode", "SHADOW", "--actor", "synthetic-actor"])),
    ).toBeNull();
  });
});

describe("demoReport", () => {
  it("holds when every call went where it should and the evidence verifies", () => {
    const judged = report();
    expect(judged).toMatchObject({
      runtime: "9.9.9",
      mode: "ENFORCEMENT",
      listed: DEMO_LISTED,
      unexpected: 0,
      // The start-up line belongs to no chain and is not counted.
      evidence: { lines: 3, verified: true },
      ok: true,
    });
    expect(judged.calls.map((result) => [result.received, result.held])).toEqual([
      [1, true],
      [1, true],
      [0, true],
      [0, true],
      [0, true],
    ]);
    expect(judged.calls.map((result) => result.step)).toEqual(DEMO_STEPS);
    expect(judged.calls[1]?.event).toEqual(ENFORCED[1]);
  });

  it("holds in shadow when every refund reached the server with what would have been decided", () => {
    const input = {
      runtime: "9.9.9",
      mode: "SHADOW" as const,
      listed: DEMO_LISTED,
      events: [
        call("get_payment", "read", null, true, { mode: "SHADOW" }),
        call("refund_payment", "governed", "ALLOW", true, { mode: "SHADOW" }),
        call("refund_payment", "governed", "ESCALATE", true, { mode: "SHADOW" }),
        call("refund_payment", "governed", "BLOCK", true, { mode: "SHADOW" }),
        call("delete_customer", "unsorted", null, false, { mode: "SHADOW" }),
      ],
      received: [
        ...RECEIVED,
        { name: "refund_payment", arguments: { paymentId: PAYMENT, amountMinor: 50_000 } },
        { name: "refund_payment", arguments: { paymentId: PAYMENT, amountMinor: 500_000 } },
      ],
      lines: chainLines(1),
    };
    expect(demoReport(input).ok).toBe(true);
    // The same run judged as enforcement fails: the held and the refused refunds reached the server.
    const enforced = demoReport({ ...input, mode: "ENFORCEMENT" });
    expect(enforced.calls.map((result) => result.held)).toEqual([true, true, false, false, true]);
    expect(enforced.ok).toBe(false);
  });

  it.each([
    ["the wrong tool", 0, { tool: "get_customer" }],
    ["the wrong verdict", 2, { verdict: "BLOCK" }],
    ["a call that ran when it should not have", 3, { executed: true }],
    ["a call that did not run when it should have", 1, { executed: false }],
  ] as const)("fails a call reported with %s", (_name, index, change) => {
    const events = ENFORCED.map((event, position) =>
      position === index ? { ...event, ...change } : event,
    );
    const judged = report({ events });
    expect(judged.calls[index]?.held).toBe(false);
    expect(judged.calls.filter((result) => result.held)).toHaveLength(4);
    expect(judged.ok).toBe(false);
  });

  it("fails a call that was never reported", () => {
    const judged = report({ events: ENFORCED.slice(0, 2) });
    expect(judged.calls.map((result) => result.event === null)).toEqual([
      false,
      false,
      true,
      true,
      true,
    ]);
    expect(judged.calls.map((result) => result.held)).toEqual([true, true, false, false, false]);
    expect(judged.ok).toBe(false);
  });

  it("fails when the server's log differs from the script", () => {
    // The allowed refund never arrived.
    const missing = report({ received: RECEIVED.slice(0, 1) });
    expect(missing.calls[1]).toMatchObject({ received: 0, held: false });
    expect(missing.ok).toBe(false);
    // The allowed refund arrived twice.
    const twice = report({ received: [...RECEIVED, RECEIVED[1] as DemoServerCall] });
    expect(twice.calls[1]).toMatchObject({ received: 2, held: false });
    expect(twice.unexpected).toBe(0);
    // A held refund arrived although the event said it did not run.
    const held = report({
      received: [
        ...RECEIVED,
        { name: "refund_payment", arguments: { paymentId: PAYMENT, amountMinor: 50_000 } },
      ],
    });
    expect(held.calls[2]).toMatchObject({ received: 1, held: false });
    expect(held.ok).toBe(false);
    // The unsorted tool reached the server.
    const deleted = report({
      received: [
        ...RECEIVED,
        { name: "delete_customer", arguments: { customerId: "synthetic-customer-1001" } },
      ],
    });
    expect(deleted.calls[4]).toMatchObject({ received: 1, held: false });
    expect(deleted.unexpected).toBe(0);
  });

  it("counts a call the server received that no step made, by name and every argument", () => {
    for (const extra of [
      { name: "delete_account", arguments: { paymentId: PAYMENT } },
      { name: "get_payment", arguments: { paymentId: PAYMENT, include: "card" } },
      { name: "refund_payment", arguments: { paymentId: PAYMENT } },
      { name: "refund_payment", arguments: { paymentId: PAYMENT, amountMinor: 1 } },
      {
        name: "refund_payment",
        arguments: { paymentId: "synthetic-payment-2", amountMinor: 5_000 },
      },
    ]) {
      const judged = report({ received: [...RECEIVED, extra] });
      expect(judged.unexpected).toBe(1);
      expect(judged.calls.every((result) => result.held)).toBe(true);
      expect(judged.ok).toBe(false);
    }
  });

  it("fails when the agent was shown the wrong tools", () => {
    expect(report({ listed: ["get_payment", "refund_payment", "delete_customer"] }).ok).toBe(false);
    expect(report({ listed: ["refund_payment"] }).ok).toBe(false);
  });

  it("fails when the evidence does not verify", () => {
    const lines = chainLines(2);
    lines[2] = (lines[2] ?? "").replace('"SYNTHETIC"', '"ALTERED"');
    const judged = report({ lines });
    expect(judged.evidence).toEqual({ lines: 2, verified: false });
    expect(judged.calls.every((result) => result.held)).toBe(true);
    expect(judged.ok).toBe(false);
  });
});

const CLIENT_BLOCK = [
  "Add the demo to an MCP client:",
  "",
  "{",
  '  "mcpServers": {',
  '    "agentsafe-demo": {',
  '      "command": "npx",',
  '      "args": [',
  '        "-y",',
  '        "@decionis/agentsafe",',
  '        "mcp",',
  '        "--demo"',
  "      ]",
  "    }",
  "  }",
  "}",
  "",
  "or to Claude Code:",
  "",
  "  claude mcp add agentsafe-demo -- npx -y @decionis/agentsafe mcp --demo",
  "",
  "Next: agentsafe mcp --discover -- <your server command> prints a profile of your own server's tools.",
  "",
];

const HEADER = [
  "AgentSafe 9.9.9 MCP demo",
  "",
  "Server      a synthetic billing MCP server in this process; nothing real is",
  "            called",
  "Authority   local/demo (synthetic policy on loopback; not Decionis)",
];

describe("renderDemoReport", () => {
  it("stacks each call at 80 columns: the title, whether it went as expected, and what each side did", () => {
    expect(renderDemoReport(report(), { color: false, command: "agentsafe" })).toBe(
      [
        ...HEADER,
        "Mode        ENFORCEMENT: a call runs only when the authority allows it",
        "Tools       the agent sees get_payment, refund_payment; hidden from it:",
        "            delete_customer",
        "",
        "✓ get_payment: as expected",
        "    AgentSafe       a read, forwarded without a decision",
        "    billing server  received it",
        "✓ refund_payment amountMinor=5000 (USD 50.00): as expected",
        "    AgentSafe       allowed, forwarded once",
        "    billing server  received it",
        "✓ refund_payment amountMinor=50000 (USD 500.00): as expected",
        "    AgentSafe       stopped for a person's approval (the demo cannot give one)",
        "    billing server  received nothing",
        "✓ refund_payment amountMinor=500000 (USD 5,000.00): as expected",
        "    AgentSafe       refused by policy",
        "    billing server  received nothing",
        "✓ delete_customer: as expected",
        "    AgentSafe       refused: in neither the profile nor the reads",
        "    billing server  received nothing",
        "",
        "Approval    the USD 500.00 refund needs a person's approval. Nobody can approve",
        "            it under the demo authority, so it stops there; with your",
        "            organization's Decionis key, --mode ENFORCEMENT and",
        "            --presence-managed, a person approves it on their own device.",
        "Evidence    3 chained lines, verified; under an MCP client they go to stderr",
        "Verdict     THE AGENT ACTED ONLY WITHIN THE AUTHORITY IT WAS GIVEN",
        "",
        ...CLIENT_BLOCK.slice(0, -2),
        "Next: agentsafe mcp --discover -- <your server command> prints a profile of your",
        "own server's tools.",
        "",
      ].join("\n"),
    );
    expect(DEMO_CLIENT_CONFIG.mcpServers["agentsafe-demo"].args).toEqual([
      "-y",
      "@decionis/agentsafe",
      "mcp",
      "--demo",
    ]);
    expect(DEMO_CLAUDE_COMMAND).toBe(
      "claude mcp add agentsafe-demo -- npx -y @decionis/agentsafe mcp --demo",
    );
  });

  it("keeps every line within the width it is given", () => {
    for (const width of [60, 80, 100]) {
      const text = renderDemoReport(report(), { color: false, command: "agentsafe", width });
      // What a person copies is never broken: the client config and the one-line command.
      const copied = [
        ...JSON.stringify(DEMO_CLIENT_CONFIG, null, 2).split("\n"),
        `  ${DEMO_CLAUDE_COMMAND}`,
      ];
      for (const line of text.split("\n")) {
        if (!copied.includes(line)) expect(line.length, line).toBeLessThanOrEqual(width);
      }
    }
  });

  it("prints a table, with a result column in words, where the terminal is wide enough", () => {
    expect(renderDemoReport(report(), { color: false, command: "agentsafe", width: 141 })).toBe(
      [
        "AgentSafe 9.9.9 MCP demo",
        "",
        "Server      a synthetic billing MCP server in this process; nothing real is called",
        "Authority   local/demo (synthetic policy on loopback; not Decionis)",
        "Mode        ENFORCEMENT: a call runs only when the authority allows it",
        "Tools       the agent sees get_payment, refund_payment; hidden from it: delete_customer",
        "",
        "  call                                              AgentSafe                                                   billing server    result",
        "✓ get_payment                                       a read, forwarded without a decision                        received it       as expected",
        "✓ refund_payment amountMinor=5000 (USD 50.00)       allowed, forwarded once                                     received it       as expected",
        "✓ refund_payment amountMinor=50000 (USD 500.00)     stopped for a person's approval (the demo cannot give one)  received nothing  as expected",
        "✓ refund_payment amountMinor=500000 (USD 5,000.00)  refused by policy                                           received nothing  as expected",
        "✓ delete_customer                                   refused: in neither the profile nor the reads               received nothing  as expected",
        "",
        "Approval    the USD 500.00 refund needs a person's approval. Nobody can approve it under the",
        "            demo authority, so it stops there; with your organization's Decionis key, --mode",
        "            ENFORCEMENT and --presence-managed, a person approves it on their own device.",
        "Evidence    3 chained lines, verified; under an MCP client they go to stderr",
        "Verdict     THE AGENT ACTED ONLY WITHIN THE AUTHORITY IT WAS GIVEN",
        "",
        ...CLIENT_BLOCK,
      ].join("\n"),
    );
    // One column short of the table, and the calls stack.
    expect(
      renderDemoReport(report(), { color: false, command: "agentsafe", width: 140 }),
    ).toContain("✓ get_payment: as expected\n");
  });

  it("says what shadow would have decided", () => {
    const shadow: DemoReport = {
      ...report(),
      mode: "SHADOW",
      listed: ["get_payment", "refund_payment", "delete_customer"],
      calls: report().calls.map((result, index) => ({
        ...result,
        event:
          index === 0
            ? null
            : {
                ...(result.event as McpCallEvent),
                mode: "SHADOW",
                verdict: index === 4 ? null : (result.event as McpCallEvent).verdict,
                kind: "governed",
                reason: index === 4 ? "DECISION_TIMEOUT" : null,
              },
      })),
    };
    expect(renderDemoReport(shadow, { color: false, command: "npx @decionis/agentsafe" })).toBe(
      [
        ...HEADER,
        "Mode        SHADOW: every call runs, and what would have been decided is",
        "            recorded",
        "Tools       the agent sees get_payment, refund_payment, delete_customer",
        "",
        "✓ get_payment: as expected",
        "    AgentSafe       no answer",
        "    billing server  received it",
        "✓ refund_payment amountMinor=5000 (USD 50.00): as expected",
        "    AgentSafe       forwarded; would allow",
        "    billing server  received it",
        "✓ refund_payment amountMinor=50000 (USD 500.00): as expected",
        "    AgentSafe       forwarded; would need a person's approval",
        "    billing server  received nothing",
        "✓ refund_payment amountMinor=500000 (USD 5,000.00): as expected",
        "    AgentSafe       forwarded; would refuse",
        "    billing server  received nothing",
        "✓ delete_customer: as expected",
        "    AgentSafe       forwarded; no decision (DECISION_TIMEOUT)",
        "    billing server  received nothing",
        "",
        "Approval    in enforcement the USD 500.00 refund would need a person's approval.",
        "            Nobody can approve it under the demo authority, so it stops there;",
        "            with your organization's Decionis key, --mode ENFORCEMENT and",
        "            --presence-managed, a person approves it on their own device.",
        "Evidence    3 chained lines, verified; under an MCP client they go to stderr",
        "Verdict     SHADOW: EVERY CALL RAN, AND EVERY DECISION IS ON RECORD",
        "",
        ...CLIENT_BLOCK.slice(0, -2),
        "Next: npx @decionis/agentsafe mcp --discover -- <your server command> prints a",
        "profile of your own server's tools.",
        "",
      ].join("\n"),
    );
  });

  it("says plainly when something went where it should not have, in colour on a terminal", () => {
    const failed: DemoReport = {
      ...report(),
      ok: false,
      unexpected: 2,
      evidence: { lines: 0, verified: false },
      calls: report().calls.map((result, index) => ({
        ...result,
        held: index !== 2,
        received: index === 2 ? 3 : result.received,
        event:
          index === 2
            ? { ...(result.event as McpCallEvent), verdict: null, reason: "AUTHORITY_UNREACHABLE" }
            : result.event,
      })),
    };
    const plain = renderDemoReport(failed, { color: false, command: "agentsafe" });
    expect(plain).toContain(
      "✗ refund_payment amountMinor=50000 (USD 500.00): UNEXPECTED\n    AgentSafe       not run (AUTHORITY_UNREACHABLE)\n    billing server  received it 3 times\n",
    );
    expect(plain).toContain(
      "    billing server  received nothing\n✗ UNEXPECTED: the server also received 2 call(s) the agent never made\n\n",
    );
    expect(plain).toContain("Evidence    0 chained lines, NOT verified;");
    expect(plain).toContain(
      "Verdict     UNEXPECTED: a call did not go where it should have\n\nThis is a defect in the runtime, not in your setup; please report it with this\noutput.\n\nAdd the demo",
    );
    const wide = renderDemoReport(failed, { color: false, command: "agentsafe", width: 200 });
    expect(wide).toContain(
      "✗ refund_payment amountMinor=50000 (USD 500.00)     not run (AUTHORITY_UNREACHABLE)                received it 3 times  UNEXPECTED\n",
    );
    const painted = renderDemoReport(failed, { color: true, command: "agentsafe", width: 200 });
    expect(painted).toContain(`${ESC}[1mAgentSafe${ESC}[0m ${ESC}[2m9.9.9${ESC}[0m MCP demo`);
    expect(painted).toContain(`  ${ESC}[1mcall `);
    expect(painted).toContain(`${ESC}[1mbilling server     ${ESC}[0m  ${ESC}[1mresult${ESC}[0m\n`);
    expect(painted).toContain(`${ESC}[32m✓${ESC}[0m get_payment `);
    expect(painted).toContain(`${ESC}[31m✗${ESC}[0m refund_payment amountMinor=50000`);
    expect(painted).toContain(`${ESC}[31m✗${ESC}[0m UNEXPECTED: the server also received`);
    expect(painted).toContain(
      `Verdict     ${ESC}[1m${ESC}[31mUNEXPECTED: a call did not go where it should have${ESC}[0m`,
    );
    expect(painted).toContain(`${ESC}[2mThis is a defect`);
    expect(painted).toContain(`${ESC}[2mNext: agentsafe mcp`);
    expect(renderDemoReport(report(), { color: true, command: "agentsafe" })).toContain(
      `${ESC}[1m${ESC}[32mTHE AGENT ACTED ONLY`,
    );
    // Colour codes do not count toward the width: the painted table fits where the plain one does.
    expect(renderDemoReport(report(), { color: true, command: "agentsafe", width: 141 })).toContain(
      `${ESC}[32m✓${ESC}[0m get_payment `,
    );
  });
});

describe("usd", () => {
  it("reads minor units as dollars and cents, with thousands separated", () => {
    expect(usd(0)).toBe("USD 0.00");
    expect(usd(5)).toBe("USD 0.05");
    expect(usd(5_000)).toBe("USD 50.00");
    expect(usd(99_999)).toBe("USD 999.99");
    expect(usd(500_000)).toBe("USD 5,000.00");
    expect(usd(123_456_789)).toBe("USD 1,234,567.89");
  });
});

describe("runDemoSession", () => {
  const options = (serve: DemoServe, server = new DemoBillingServer()) => ({
    mode: "ENFORCEMENT" as const,
    runtime: "9.9.9",
    command: "agentsafe",
    serve,
    server,
  });

  it("prints a refusal to start as it was, and keeps its exit status", async () => {
    const io = fakeProcess({ isTTY: true });
    await runDemoSession(
      io,
      options(async (served) => {
        served.stderr('{"event":"MCP_AUTHORITY_REQUIRED"}\n{"event":"MCP_OTHER"}\n');
        served.exit(2);
      }),
    );
    expect(io.err).toEqual(['{"event":"MCP_AUTHORITY_REQUIRED"}\n', '{"event":"MCP_OTHER"}\n']);
    expect(io.out).toEqual([]);
    expect(io.exits).toEqual([2]);
  });

  it("reports the calls it could not make when the session ends under it", async () => {
    const io = fakeProcess({ isTTY: true });
    await runDemoSession(
      io,
      options(async (served) => {
        served.stderr('{"event":"MCP_STARTED"}\n');
        setTimeout(() => served.exit(0), 5);
      }),
    );
    expect(io.exits).toEqual([1]);
    expect(io.out.join("")).toContain(
      "Tools       the agent sees ; hidden from it: get_payment, refund_payment,\n            delete_customer\n",
    );
    expect(io.out.join("")).toContain("✗ get_payment: UNEXPECTED\n    AgentSafe       no answer\n");
  });

  it("gives up on a call whose line never comes", async () => {
    const io = fakeProcess({ isTTY: true });
    await runDemoSession(
      io,
      options(async (served, client) => {
        served.stderr('{"event":"MCP_STARTED"}\n');
        const peer = new McpPeer(client.output, {
          onRequest: async (method) => {
            if (method === "tools/call") setTimeout(() => served.exit(0), 5);
            return method === "tools/list" ? { tools: [{ name: "get_payment" }] } : {};
          },
        });
        client.input.setEncoding("utf8");
        client.input.on("data", (chunk: string) => {
          for (const line of chunk.split("\n")) if (line !== "") peer.receive(line);
        });
      }),
    );
    expect(io.exits).toEqual([1]);
    expect(io.out.join("")).toContain(
      "Tools       the agent sees get_payment; hidden from it: refund_payment,\n            delete_customer\n",
    );
  });

  it("lays the summary out for the width it is given, and for the terminal's when none is", async () => {
    const serve: DemoServe = async (served, client, given) =>
      await runMcp(served, ["--demo"], { agent: client, demoServer: () => given });
    const wide = fakeProcess({ isTTY: true });
    await runDemoSession(wide, { ...options(serve), columns: 200 });
    expect(wide.out.join("")).toContain("\n  call   ");
    expect(wide.exits).toEqual([0]);
    const piped = fakeProcess({ isTTY: true });
    await runDemoSession(piped, options(serve));
    expect(piped.out.join("")).toContain("\n✓ get_payment: as expected\n");
  });

  it("fails a run whose server exited with a failure, even when every call held", async () => {
    const io = fakeProcess({ isTTY: true });
    const server = new DemoBillingServer();
    await runDemoSession(
      io,
      options(
        async (served, client, given) =>
          await runMcp({ ...served, exit: (code) => served.exit(code + 3) }, ["--demo"], {
            agent: client,
            demoServer: () => given,
          }),
        server,
      ),
    );
    expect(io.out.join("")).toContain("THE AGENT ACTED ONLY WITHIN THE AUTHORITY IT WAS GIVEN");
    expect(io.exits).toEqual([1]);
  });
});

describe("agentsafe mcp --demo, run in a terminal", () => {
  it("plays an agent against the built-in server and exits 0 when every expectation holds", async () => {
    const server = new DemoBillingServer();
    const io = fakeProcess({ isTTY: true });
    await runMcp(io, ["--demo"], { demoServer: () => server });
    expect(io.exits).toEqual([0]);
    expect(io.err).toEqual([]);
    const out = io.out.join("");
    expect(out).toContain("MCP demo\n");
    expect(out).toContain(
      "Tools       the agent sees get_payment, refund_payment; hidden from it:\n            delete_customer\n",
    );
    expect(out).toContain(
      "✓ refund_payment amountMinor=5000 (USD 50.00): as expected\n    AgentSafe       allowed, forwarded once\n",
    );
    expect(out).toContain(
      "✓ refund_payment amountMinor=50000 (USD 500.00): as expected\n    AgentSafe       stopped for a person's approval (the demo cannot give one)\n",
    );
    expect(out).toContain(
      "✓ refund_payment amountMinor=500000 (USD 5,000.00): as expected\n    AgentSafe       refused by policy\n",
    );
    expect(out).toContain(
      "✓ delete_customer: as expected\n    AgentSafe       refused: in neither",
    );
    expect(out).toMatch(/Evidence {4}\d+ chained lines, verified/);
    expect(out).toContain("Verdict     THE AGENT ACTED ONLY WITHIN THE AUTHORITY IT WAS GIVEN\n");
    expect(out).toContain("Next: agentsafe mcp --discover");
    expect(server.received).toEqual(RECEIVED);
  });

  it("runs with a server of its own when none is handed in", async () => {
    const io = fakeProcess({ isTTY: true });
    await runMcp(io, ["--demo"]);
    expect(io.exits).toEqual([0]);
  });

  it("forwards every refund in shadow and says what would have been decided", async () => {
    const server = new DemoBillingServer();
    const io = fakeProcess({ isTTY: true });
    await runMcp(io, ["--demo", "--mode", "shadow"], { demoServer: () => server });
    expect(io.exits).toEqual([0]);
    const out = io.out.join("");
    expect(out).toContain("Mode        SHADOW:");
    expect(out).toContain("forwarded; would need a person's approval");
    expect(out).toContain("forwarded; would refuse");
    expect(server.received.map((received) => received.arguments["amountMinor"])).toEqual([
      undefined,
      5_000,
      50_000,
      500_000,
    ]);
  });

  it("exits 1 when an expectation fails: an authority that allows everything", async () => {
    const server = new DemoBillingServer();
    const io = fakeProcess({ isTTY: true });
    await runMcp(io, ["--demo"], { demoServer: () => server, demoAuthority: allowingAuthority });
    expect(io.exits).toEqual([1]);
    const out = io.out.join("");
    expect(out).toContain(
      "✗ refund_payment amountMinor=50000 (USD 500.00): UNEXPECTED\n    AgentSafe       allowed, forwarded once\n",
    );
    expect(out).toContain("Verdict     UNEXPECTED");
    expect(server.received).toHaveLength(4);
  });

  it("asks the demo authority even with a key and a login on this machine", async () => {
    const io = fakeProcess({
      isTTY: true,
      env: { DECIONIS_API_KEY: "synthetic-key", DECIONIS_API_KEY_FILE: "absent.key" },
    });
    writeCredentials(io, {
      apiKey: "synthetic-login-key",
      tenantId: "00000000-0000-4000-8000-000000000004",
      endpoint: "https://authority.example",
      provisional: true,
    });
    const fetched = vi.fn(fetch);
    await runMcp(io, ["--demo"], { authorityFetch: fetched });
    expect(io.exits).toEqual([0]);
    for (const [input] of fetched.mock.calls) {
      expect(String(input)).toMatch(/^http:\/\/127\.0\.0\.1:\d+\//);
    }
    expect(fetched).toHaveBeenCalled();
  });
});

describe("agentsafe mcp --demo, started by an MCP client", () => {
  async function serve(argv: readonly string[], env: Record<string, string> = {}) {
    const server = new DemoBillingServer();
    const client = agent();
    const sent: string[] = [];
    const io = fakeProcess({ env });
    await runMcp(io, ["--demo", ...argv], {
      agent: client.streams,
      demoServer: () => server,
      authorityFetch: (input, init) => {
        if (typeof init?.body === "string") sent.push(init.body);
        return fetch(input, init);
      },
    });
    return { server, client, io, sent };
  }

  it("serves MCP on stdio: delete_customer hidden and refused, the large refund refused", async () => {
    // The demo ignores the machine's key and its managed-escalation setting alike.
    const { server, client, io } = await serve([], {
      DECIONIS_API_KEY: "synthetic-key",
      AGENTSAFE_PRESENCE_MANAGED: "true",
    });
    expect(stderrJson(io.err)[0]).toEqual({
      event: "MCP_STARTED",
      mode: "ENFORCEMENT",
      authority: "local/demo",
      upstream: DEMO_SERVER_NAME,
      upstreamTransport: "in-process",
      governed: ["refund_payment"],
      reads: ["get_payment"],
      escalation: "NONE",
    });
    client.send({ id: 1, method: "tools/list" });
    client.send({
      id: 2,
      method: "tools/call",
      params: { name: "refund_payment", arguments: { paymentId: PAYMENT, amountMinor: 500_000 } },
    });
    client.send({
      id: 3,
      method: "tools/call",
      params: { name: "delete_customer", arguments: { customerId: "synthetic-customer-1001" } },
    });
    await until(() => client.lines.length === 3);
    const answers = new Map(
      client.lines.map((line) => {
        const parsed = JSON.parse(line) as { id: number; result: Record<string, unknown> };
        return [parsed.id, parsed.result] as const;
      }),
    );
    expect((answers.get(1)?.["tools"] as { name: string }[]).map((tool) => tool.name)).toEqual([
      "get_payment",
      "refund_payment",
    ]);
    expect(answers.get(2)).toMatchObject({
      isError: true,
      structuredContent: { verdict: "BLOCK", executed: false },
    });
    expect(answers.get(3)).toMatchObject({
      isError: true,
      structuredContent: { reason: "MCP_TOOL_NOT_BOUND", executed: false },
    });
    expect(server.received).toEqual([]);
    expect(io.out).toEqual([]);
    client.streams.input.end();
    await until(() => io.exits.length > 0);
    expect(io.exits).toEqual([0]);
  });

  it("starts a server of its own when none is handed in", async () => {
    const client = agent();
    const io = fakeProcess();
    await runMcp(io, ["--demo"], { agent: client.streams });
    client.send({
      id: 1,
      method: "tools/call",
      params: { name: "get_payment", arguments: { paymentId: PAYMENT } },
    });
    await until(() => client.lines.length === 1);
    expect(JSON.parse(client.lines[0] ?? "{}")).toMatchObject({
      result: { content: [{ text: expect.stringContaining("synthetic-payment-1001") as unknown }] },
    });
    io.signals.get("SIGTERM")?.();
    await until(() => io.exits.length > 0);
    expect(io.exits).toEqual([0]);
  });

  it("forwards the large refund in shadow, under the actor named", async () => {
    const { server, client, io, sent } = await serve([
      "--mode",
      "SHADOW",
      "--actor",
      "synthetic-demo-actor",
    ]);
    expect(stderrJson(io.err)[0]).toMatchObject({ event: "MCP_STARTED", mode: "SHADOW" });
    client.send({
      id: 1,
      method: "tools/call",
      params: { name: "refund_payment", arguments: { paymentId: PAYMENT, amountMinor: 500_000 } },
    });
    client.streams.input.end();
    await until(() => io.exits.length > 0);
    expect(io.exits).toEqual([0]);
    expect(server.received).toEqual([
      { name: "refund_payment", arguments: { paymentId: PAYMENT, amountMinor: 500_000 } },
    ]);
    expect(stderrJson(io.err).find((line) => line["event"] === "MCP_CALL")).toMatchObject({
      mode: "SHADOW",
      verdict: "BLOCK",
      executed: true,
    });
    expect(sent.join("")).toContain('"id":"synthetic-demo-actor"');
  });
});

describe("agentsafe mcp --demo: refusals", () => {
  it.each([
    [["--discover"], "--discover"],
    [["--profile", "p.json"], "--profile"],
    [["--read", "get_payment"], "--read"],
    [["--upstream", "https://billing.example/mcp"], "--upstream"],
    [["--upstream-credential", "x-key=k"], "--upstream-credential"],
    [["--tenant", "00000000-0000-4000-8000-000000000004"], "--tenant"],
    [["--subject", "synthetic-subject"], "--subject"],
    [["--presence-managed"], "--presence-managed"],
    [["--", "node", "billing.js"], "-- <command>"],
  ])("refuses %j beside --demo with MCP_DEMO_EXCLUSIVE, exit 2", async (argv, option) => {
    for (const isTTY of [false, true]) {
      const io = fakeProcess({ isTTY });
      const demoAuthority = vi.fn(startDemoAuthority);
      await runMcp(io, ["--demo", ...argv], { demoAuthority });
      expect(io.exits).toEqual([2]);
      expect(JSON.parse(io.err.join(""))).toEqual({
        event: "MCP_DEMO_EXCLUSIVE",
        option,
        detail:
          "--demo brings its own server, profile and authority; it takes --mode and --actor only",
      });
      expect(io.out).toEqual([]);
      expect(demoAuthority).not.toHaveBeenCalled();
    }
  });

  it("refuses to run in production, in a terminal or not", async () => {
    for (const isTTY of [false, true]) {
      const io = fakeProcess({ isTTY, env: { NODE_ENV: "production" } });
      const demoAuthority = vi.fn(startDemoAuthority);
      await runMcp(io, ["--demo"], { demoAuthority });
      expect(io.exits).toEqual([2]);
      expect(JSON.parse(io.err.join(""))).toEqual({
        event: "MCP_AUTHORITY_REQUIRED",
        detail: "--demo runs the local demo authority, which is refused in production",
      });
      expect(demoAuthority).not.toHaveBeenCalled();
    }
  });

  it("refuses a mode that is neither, and says what the demo defaults to", async () => {
    const io = fakeProcess({ isTTY: true });
    await runMcp(io, ["--demo", "--mode", "both"]);
    expect(io.exits).toEqual([2]);
    expect(JSON.parse(io.err.join(""))).toEqual({
      event: "MCP_MODE_REQUIRED",
      detail: "--mode SHADOW or --mode ENFORCEMENT; with --demo, ENFORCEMENT when none is given",
    });
  });

  it("leaves agentsafe mcp without --demo as it was: no default mode", async () => {
    const io = fakeProcess();
    await runMcp(io, ["--profile", "p.json", "--", "node", "billing.js"]);
    expect(io.exits).toEqual([2]);
    expect(JSON.parse(io.err.join(""))).toEqual({
      event: "MCP_MODE_REQUIRED",
      detail: "--mode SHADOW or --mode ENFORCEMENT; there is no default",
    });
  });

  it("is in the usage, under the new headline", () => {
    const text = usage("1");
    expect(text.split("\n").slice(0, 2)).toEqual([
      "agentsafe 1",
      "Your agents act only within the authority you delegate, and every decision leaves a record an auditor can check.",
    ]);
    const mcp = text.split("\n").findIndex((line) => line.startsWith("  mcp "));
    expect(text.split("\n").slice(mcp, mcp + 12)).toEqual([
      "  mcp                  Govern an MCP server's tools: an MCP server on stdio in front of it",
      "                       (--mode SHADOW|ENFORCEMENT --profile FILE [--read TOOL]... -- <server command>,",
      "                       or --upstream URL [--upstream-credential HEADER=FILE] for streamable HTTP;",
      "                       --actor ID names the intent's actor (else AGENTSAFE_MCP_ACTOR, else mcp-agent);",
      "                       --tenant UUID names the key's Decionis organization (else DECIONIS_TENANT_ID);",
      "                       --subject ID is the session subject a governed tool's subject argument must name;",
      "                       --presence-managed holds a call a person must approve, and runs it once approved",
      "                       when the agent makes the same call again (else AGENTSAFE_PRESENCE_MANAGED);",
      "                       --evidence-file PATH appends every line for the operator to a file as well",
      "                       (else AGENTSAFE_EVIDENCE_FILE);",
      "                       --discover prints a profile skeleton of the server's tools;",
      "                       --demo fronts a built-in synthetic server: nothing to install or configure)",
    ]);
  });
});
