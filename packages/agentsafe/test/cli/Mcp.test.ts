import { EventEmitter } from "node:events";
import { PassThrough, Writable } from "node:stream";
import type { ChildProcess } from "node:child_process";
import { afterAll, describe, expect, it, vi } from "vitest";
import {
  LOCAL_AUTHORITY_API_KEY,
  LocalAuthority,
  LocalPresence,
} from "@decionis/agent-safe-pipeline/testing";
import { parseMessage, resultLine } from "../../src/adapters/mcp/McpJsonRpc.js";
import { usage } from "../../src/cli/Help.js";
import { profileSkeleton, runMcp, type McpDependencies } from "../../src/cli/Mcp.js";
import { writeCredentials } from "../../src/cli/Credentials.js";
import { demoPolicy } from "../../src/gateway/DemoAuthority.js";
import { verifyAuditChain } from "../../src/verify/VerifyAuditChain.js";
import { fakeProcess, LOOPBACK_ORIGIN } from "../support/GatewayHarness.js";
import {
  HTTP_TOOLS,
  startHttpUpstream,
  UPSTREAM_SESSION,
} from "../adapters/mcp/McpHttpUpstream.js";

const PROFILE = JSON.stringify({
  profile: "agent-safe.profile.mcp/1",
  id: "billing/mcp/v1",
  title: "Synthetic billing MCP server",
  system: "billing.example",
  tools: [
    {
      tool: "refund_payment",
      action: "payment.refund",
      operation: "payments.refund",
      summary: "Refund a payment.",
      target: "billing:payment:{paymentId}",
      consequential: ["paymentId", "amountMinor"],
      arguments: {
        paymentId: { type: "string", required: true, maxLength: 64 },
        amountMinor: { type: "integer", required: true },
      },
    },
  ],
});

const TOOLS = [
  {
    name: "refund_payment",
    description: "Refund a payment.",
    inputSchema: {
      type: "object",
      properties: { paymentId: { type: "string" }, amountMinor: { type: "integer" } },
      required: ["paymentId", "amountMinor"],
    },
  },
  {
    name: "get_payment",
    description: "Read a payment.",
    inputSchema: { type: "object", properties: {} },
  },
];

/** A synthetic MCP server as a child process: its stdin read as lines, its answers on stdout. */
function fakeServer(
  options: { readonly protocolVersion?: string; readonly exitOnStart?: boolean } = {},
) {
  const calls: Record<string, unknown>[] = [];
  const stdout = new PassThrough();
  const child = new EventEmitter() as ChildProcess & EventEmitter;
  let buffer = "";
  const stdin = new Writable({
    write(chunk: Buffer, _encoding, done) {
      buffer += chunk.toString("utf8");
      let newline = buffer.indexOf("\n");
      while (newline !== -1) {
        const message = parseMessage(buffer.slice(0, newline));
        buffer = buffer.slice(newline + 1);
        newline = buffer.indexOf("\n");
        if (message.kind !== "request") continue;
        const result =
          message.method === "initialize"
            ? {
                protocolVersion: options.protocolVersion ?? "2025-06-18",
                capabilities: { tools: { listChanged: true } },
                serverInfo: { name: "Billing", version: "1.0.0" },
              }
            : message.method === "tools/list"
              ? { tools: TOOLS }
              : (calls.push(message.params ?? {}), { content: [{ type: "text", text: "done" }] });
        stdout.write(`${resultLine(message.id, result)}\n`);
      }
      done();
    },
  });
  Object.assign(child, {
    stdin,
    stdout,
    exitCode: null,
    kill: vi.fn(() => {
      (child as { exitCode: number | null }).exitCode = 0;
      return true;
    }),
  });
  if (options.exitOnStart === true) queueMicrotask(() => child.emit("exit", 3, null));
  const spawn = vi.fn((command: string, args: readonly string[]) => {
    void command;
    void args;
    return child;
  });
  return { child, spawn, calls, stdout };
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

async function until(condition: () => boolean): Promise<void> {
  for (let tick = 0; tick < 400 && !condition(); tick += 1) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  expect(condition()).toBe(true);
}

function refusal(
  argv: readonly string[],
  files: Record<string, string> = {},
  env: Record<string, string> = {},
) {
  const io = fakeProcess({ files, env });
  return { io, run: runMcp(io, argv, { spawn: fakeServer().spawn }) };
}

describe("agentsafe mcp: refusals to start", () => {
  it("is in the usage", () => {
    expect(usage("1")).toContain("mcp                  Govern an MCP server's tools");
  });

  it.each([
    [["--mode", "SHADOW", "--profile", "p.json"], "MCP_UPSTREAM_REQUIRED"],
    [["--profile", "p.json", "--", "node", "s.js"], "MCP_MODE_REQUIRED"],
    [["--mode", "both", "--profile", "p.json", "--", "node", "s.js"], "MCP_MODE_REQUIRED"],
    [["--mode", "SHADOW", "--", "node", "s.js"], "MCP_PROFILE_REQUIRED"],
    [
      ["--mode", "SHADOW", "--profile", "absent.json", "--", "node", "s.js"],
      "MCP_PROFILE_UNREADABLE",
    ],
    [["--mode", "SHADOW", "--profile", "bad.json", "--", "node", "s.js"], "MCP_PROFILE_INVALID"],
    [
      ["--mode", "SHADOW", "--profile", "invalid.json", "--", "node", "s.js"],
      "MCP_PROFILE_INVALID",
    ],
    [["--mode", "SHADOW", "--unknown", "--", "node"], "MCP_ARGUMENTS_INVALID"],
    [
      ["--mode", "SHADOW", "--profile", "p.json", "--read", "refund_payment", "--", "node", "s.js"],
      "MCP_READ_GOVERNED",
    ],
  ])("refuses %j with %s, exit 2, before any server starts", async (argv, event) => {
    const { io, run } = refusal(argv, {
      "/work/p.json": PROFILE,
      "/work/bad.json": "{",
      "/work/invalid.json": "{}",
    });
    await run;
    expect(io.exits).toEqual([2]);
    expect(JSON.parse(io.err.join(""))).toMatchObject({ event });
    expect(io.out).toEqual([]);
  });
});

describe("agentsafe mcp: governing a server", () => {
  it("governs a call through the demo authority, forwards a read, and stops when the agent closes", async () => {
    const server = fakeServer();
    const client = agent();
    const io = fakeProcess({ files: { "/work/p.json": PROFILE } });
    const dependencies: McpDependencies = { spawn: server.spawn, agent: client.streams };
    await runMcp(
      io,
      [
        "--mode",
        "enforcement",
        "--profile",
        "p.json",
        "--read",
        "get_payment",
        "--",
        "node",
        "billing.js",
        "--flag",
      ],
      dependencies,
    );
    expect(server.spawn).toHaveBeenCalledWith("node", ["billing.js", "--flag"]);
    const started = io.err
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .find((line) => line["event"] === "MCP_STARTED");
    expect(started).toEqual({
      event: "MCP_STARTED",
      mode: "ENFORCEMENT",
      authority: "local/demo",
      upstream: "Billing",
      upstreamTransport: "stdio",
      governed: ["refund_payment"],
      reads: ["get_payment"],
      escalation: "NONE",
    });
    client.send({ id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } });
    client.send({ id: 2, method: "tools/list" });
    client.send({
      id: 3,
      method: "tools/call",
      params: { name: "refund_payment", arguments: { paymentId: "p-1", amountMinor: 500 } },
    });
    client.send({
      id: 4,
      method: "tools/call",
      params: { name: "refund_payment", arguments: { paymentId: "p-2", amountMinor: 500_000 } },
    });
    client.send({ id: 5, method: "tools/call", params: { name: "get_payment", arguments: {} } });
    await until(() => client.lines.length === 5);
    const answers = new Map(
      client.lines.map((line) => {
        const parsed = JSON.parse(line) as { id: number; result: Record<string, unknown> };
        return [parsed.id, parsed.result] as const;
      }),
    );
    expect(answers.get(1)).toMatchObject({
      protocolVersion: "2024-11-05",
      serverInfo: { name: "agentsafe" },
    });
    expect(answers.get(2)).toEqual({ tools: TOOLS });
    expect(answers.get(3)).toEqual({ content: [{ type: "text", text: "done" }] });
    expect(answers.get(4)).toMatchObject({
      isError: true,
      structuredContent: { verdict: "BLOCK", executed: false },
    });
    // The read is forwarded at once; the governed call waits for its decision.
    expect(server.calls).toHaveLength(2);
    expect(server.calls).toContainEqual({
      name: "refund_payment",
      arguments: { paymentId: "p-1", amountMinor: 500 },
    });
    expect(server.calls).toContainEqual({ name: "get_payment", arguments: {} });
    // Evidence and call lines are the operator's, on stderr; stdout carried nothing.
    expect(io.out).toEqual([]);
    expect(io.err.join("")).toContain('"event":"MCP_CALL"');
    client.streams.input.end();
    await until(() => io.exits.length > 0);
    expect(io.exits).toEqual([0]);
    expect(server.child.kill).toHaveBeenCalled();
  });

  it("observes in shadow: a call the demo authority would block still reaches the server", async () => {
    const server = fakeServer();
    const client = agent();
    const io = fakeProcess({
      files: { "/work/p.json": PROFILE },
      env: { AGENTSAFE_MCP_ACTOR: "synthetic-actor" },
    });
    const sent: string[] = [];
    await runMcp(
      io,
      ["--mode", "SHADOW", "--profile", "p.json", "--subject", "c-1", "--", "node", "billing.js"],
      {
        spawn: server.spawn,
        agent: client.streams,
        authorityFetch: (input, init) => {
          if (typeof init?.body === "string") sent.push(init.body);
          return fetch(input, init);
        },
      },
    );
    client.send({
      id: 1,
      method: "tools/call",
      params: { name: "refund_payment", arguments: { paymentId: "p-1", amountMinor: 500_000 } },
    });
    client.streams.input.end();
    await until(() => io.exits.length > 0);
    expect(JSON.parse(client.lines[0] ?? "{}")).toMatchObject({
      result: { content: [{ text: "done" }] },
    });
    expect(server.calls).toHaveLength(1);
    const call = io.err
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .find((line) => line["event"] === "MCP_CALL");
    expect(call).toMatchObject({ mode: "SHADOW", verdict: "BLOCK", executed: true });
    // The intent names the actor the operator configured.
    expect(sent.join("")).toContain('"id":"synthetic-actor"');
  });

  it("relays the upstream server's list_changed notification to the agent", async () => {
    const server = fakeServer();
    const client = agent();
    const io = fakeProcess({ files: { "/work/p.json": PROFILE } });
    await runMcp(io, ["--mode", "SHADOW", "--profile", "p.json", "--", "node", "billing.js"], {
      spawn: server.spawn,
      agent: client.streams,
    });
    server.stdout.write('{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}\n');
    server.stdout.write('{"jsonrpc":"2.0","method":"notifications/message","params":{}}\n');
    await until(() => client.lines.length === 1);
    expect(JSON.parse(client.lines[0] ?? "{}")).toEqual({
      jsonrpc: "2.0",
      method: "notifications/tools/list_changed",
    });
    io.signals.get("SIGTERM")?.();
    await until(() => io.exits.length > 0);
    expect(io.exits).toEqual([0]);
  });

  it("prints a profile skeleton of the server's tools with --discover, and exits 0", async () => {
    const server = fakeServer();
    const io = fakeProcess();
    await runMcp(io, ["--discover", "--", "node", "billing.js"], { spawn: server.spawn });
    await until(() => io.exits.length > 0);
    expect(io.exits).toEqual([0]);
    expect(JSON.parse(io.out.join(""))).toEqual(profileSkeleton("Billing", TOOLS));
    expect(io.err.join("")).toContain("--read refund_payment --read get_payment");
  });

  it("stops with exit 1 when the server speaks a revision the proxy does not", async () => {
    const server = fakeServer({ protocolVersion: "2023-01-01" });
    const io = fakeProcess({ files: { "/work/p.json": PROFILE } });
    await runMcp(io, ["--mode", "SHADOW", "--profile", "p.json", "--", "node", "billing.js"], {
      spawn: server.spawn,
    });
    await until(() => io.exits.length > 0);
    expect(io.exits).toEqual([1]);
    expect(io.err.join("")).toContain("MCP_UPSTREAM_PROTOCOL");
  });

  it("stops with exit 1 when the server exits", async () => {
    const server = fakeServer({ exitOnStart: true });
    const io = fakeProcess({ files: { "/work/p.json": PROFILE } });
    await runMcp(io, ["--mode", "SHADOW", "--profile", "p.json", "--", "node", "billing.js"], {
      spawn: server.spawn,
    });
    await until(() => io.exits.length > 0);
    expect(io.exits).toEqual([1]);
    expect(io.err.join("")).toContain("MCP_UPSTREAM_EXITED");
  });
});

describe("agentsafe mcp: the authority", () => {
  async function start(
    env: Record<string, string>,
    extra: readonly string[] = [],
    mode = "ENFORCEMENT",
  ) {
    const server = fakeServer();
    const io = fakeProcess({ files: { "/work/p.json": PROFILE, "/work/empty.key": "  " }, env });
    await runMcp(
      io,
      ["--mode", mode, "--profile", "p.json", ...extra, "--", "node", "billing.js"],
      {
        spawn: server.spawn,
        agent: agent().streams,
      },
    );
    await until(() => io.exits.length > 0 || io.err.some((line) => line.includes("MCP_STARTED")));
    return io;
  }

  it("refuses the demo authority in production", async () => {
    const io = await start({ NODE_ENV: "production" });
    expect(io.exits).toEqual([2]);
    expect(io.err.join("")).toContain("MCP_AUTHORITY_REQUIRED");
  });

  it("asks for the key's organization with a key", async () => {
    const io = await start({ DECIONIS_API_KEY: "synthetic-key" });
    expect(io.err.join("")).toContain("MCP_TENANT_REQUIRED");
    const invalid = await start({ DECIONIS_API_KEY: "synthetic-key" }, ["--tenant", "not-a-uuid"]);
    expect(invalid.err.join("")).toContain("MCP_TENANT_REQUIRED");
  });

  it("refuses a key file it cannot read", async () => {
    const io = await start({ DECIONIS_API_KEY_FILE: "empty.key" });
    expect(io.err.join("")).toContain("MCP_AUTHORITY_KEY_UNREADABLE");
  });

  it("starts against Decionis with a key and an organization", async () => {
    const io = await start(
      { DECIONIS_API_KEY: "synthetic-key", DECIONIS_API_URL: "https://authority.example" },
      ["--tenant", "00000000-0000-4000-8000-000000000004"],
      "SHADOW",
    );
    expect(io.err.join("")).toContain('"authority":"decionis"');
    io.signals.get("SIGINT")?.();
    await until(() => io.exits.length > 0);
  });

  it("refuses to enforce with a provisional login", async () => {
    const server = fakeServer();
    const io = fakeProcess({ files: { "/work/p.json": PROFILE } });
    writeCredentials(io, {
      apiKey: "synthetic-provisional-key",
      tenantId: "00000000-0000-4000-8000-000000000004",
      endpoint: "https://authority.example",
      provisional: true,
    });
    await runMcp(io, ["--mode", "ENFORCEMENT", "--profile", "p.json", "--", "node", "billing.js"], {
      spawn: server.spawn,
      agent: agent().streams,
    });
    await until(() => io.exits.length > 0);
    expect(io.err.join("")).toContain("MCP_AUTHORITY_SHADOW_ONLY");
  });
});

describe("agentsafe mcp --presence-managed: a held call resumed when the agent makes it again", () => {
  const TENANT = "00000000-0000-4000-8000-000000000004";
  const presence = new LocalPresence({
    pendingLookups: 1,
    roles: { "synthetic-policy-approver": "FINANCE_LEAD" },
  });
  const authority = new LocalAuthority({
    presence,
    policy: demoPolicy,
    managedApproverId: "synthetic-policy-approver",
  });
  afterAll(async () => {
    await authority.stop();
    await presence.stop();
  });

  it.each([
    [
      ["--mode", "SHADOW", "--presence-managed"],
      {},
      "--presence-managed",
      "shadow never escalates",
    ],
    [
      ["--mode", "SHADOW"],
      { AGENTSAFE_PRESENCE_MANAGED: "true" },
      "--presence-managed",
      "shadow never escalates",
    ],
    [
      ["--mode", "ENFORCEMENT"],
      { AGENTSAFE_PRESENCE_MANAGED: "maybe" },
      "AGENTSAFE_PRESENCE_MANAGED",
      "true or false",
    ],
  ])("refuses %j with %j before any server starts", async (argv, env, setting, detail) => {
    const { io, run } = refusal(
      [...argv, "--profile", "p.json", "--", "node", "s.js"],
      { "/work/p.json": PROFILE },
      env,
    );
    await run;
    expect(io.exits).toEqual([2]);
    expect(JSON.parse(io.err.join(""))).toEqual({ event: "MCP_PRESENCE_INVALID", setting, detail });
  });

  it("refuses managed escalation under the demo authority, which holds and orchestrates nothing", async () => {
    const server = fakeServer();
    const io = fakeProcess({ files: { "/work/p.json": PROFILE } });
    await runMcp(
      io,
      ["--mode", "ENFORCEMENT", "--presence-managed", "--profile", "p.json", "--", "node", "b.js"],
      { spawn: server.spawn, agent: agent().streams },
    );
    await until(() => io.exits.length > 0);
    expect(io.exits).toEqual([2]);
    expect(JSON.parse(io.err.join(""))).toEqual({
      event: "MCP_PRESENCE_INVALID",
      setting: "--presence-managed",
      detail: "the demo authority holds; it orchestrates nothing; set DECIONIS_API_KEY",
    });
  });

  it("discovers a server whatever the variable says, since nothing is decided", async () => {
    const server = fakeServer();
    const io = fakeProcess({ env: { AGENTSAFE_PRESENCE_MANAGED: "true" } });
    await runMcp(io, ["--discover", "--", "node", "billing.js"], { spawn: server.spawn });
    await until(() => io.exits.length > 0);
    expect(io.exits).toEqual([0]);
  });

  it("holds an escalated call, and runs it once, as held, when the same call is made after approval", async () => {
    await presence.start();
    await authority.start();
    const server = fakeServer();
    const client = agent();
    const io = fakeProcess({
      files: { "/work/p.json": PROFILE },
      env: {
        DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
        DECIONIS_API_URL: authority.baseUrl,
        DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
        DECIONIS_TENANT_ID: TENANT,
        AGENTSAFE_PRESENCE_MANAGED: "true",
      },
    });
    await runMcp(io, ["--mode", "ENFORCEMENT", "--profile", "p.json", "--", "node", "b.js"], {
      spawn: server.spawn,
      agent: client.streams,
    });
    const lines = () => io.err.map((line) => JSON.parse(line) as Record<string, unknown>);
    expect(lines().find((line) => line["event"] === "MCP_STARTED")).toMatchObject({
      authority: "decionis",
      escalation: "MANAGED",
    });
    const call = { name: "refund_payment", arguments: { paymentId: "p-9", amountMinor: 50_000 } };
    let id = 0;
    const ask = async (): Promise<Record<string, unknown>> => {
      id += 1;
      const sent = id;
      client.send({ id: sent, method: "tools/call", params: call });
      await until(() => client.lines.some((line) => line.includes(`"id":${String(sent)},`)));
      const line = client.lines.find((entry) => entry.includes(`"id":${String(sent)},`)) ?? "{}";
      return (JSON.parse(line) as { result: Record<string, unknown> }).result;
    };
    const held = await ask();
    expect(held).toMatchObject({
      isError: true,
      structuredContent: {
        verdict: "ESCALATE",
        retry: "after-approval",
        hold: { resumable: true, approvalUrl: null },
      },
    });
    // The authority was asked to orchestrate, leaving who approves to the policy.
    const asked = authority.requests.find(
      (entry) => (entry.body as { escalation?: unknown } | null)?.escalation !== undefined,
    );
    expect((asked?.body as { escalation: unknown }).escalation).toEqual({
      mode: "MANAGED",
      verification_requirements: { methods: ["WEBAUTHN"], level: "STANDARD" },
    });
    let answer = held;
    for (let attempt = 0; attempt < 8 && answer["isError"] === true; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 30));
      answer = await ask();
      if (answer["isError"] === true) {
        expect(answer).toMatchObject({
          structuredContent: { verdict: "ESCALATE", retry: "after-approval" },
        });
      }
    }
    expect(answer).toEqual({ content: [{ type: "text", text: "done" }] });
    expect(server.calls).toEqual([call]);
    const calls = lines().filter((line) => line["event"] === "MCP_CALL");
    // At least one resume found the person still deciding.
    expect(calls.some((line) => line["resumed"] === true && line["verdict"] === "ESCALATE")).toBe(
      true,
    );
    expect(calls.at(-1)).toMatchObject({ verdict: "ALLOW", executed: true, resumed: true });
    expect(calls.at(-1)?.["intentHash"]).toBe(calls[0]?.["intentHash"]);
    expect(lines().find((line) => line["event"] === "ESCALATION_HELD")).toMatchObject({
      stream: "agent-safe.gateway-events/1",
      resumable: true,
      held: true,
    });
    expect(verifyAuditChain(io.err.map((line) => line.trimEnd())).ok).toBe(true);
    client.streams.input.end();
    await until(() => io.exits.length > 0);
    expect(io.exits).toEqual([0]);
  }, 30_000);
});

describe("profileSkeleton", () => {
  it("names each tool with its arguments' types, required flags and an empty binding to fill", () => {
    expect(profileSkeleton("Billing", TOOLS)).toEqual({
      profile: "agent-safe.profile.mcp/1",
      id: "billing/mcp/v1",
      title: "Billing MCP server",
      system: "",
      tools: [
        {
          tool: "refund_payment",
          action: "",
          operation: "refund_payment",
          summary: "Refund a payment.",
          target: "",
          consequential: [],
          arguments: {
            paymentId: { type: "string", required: true },
            amountMinor: { type: "integer", required: true },
          },
        },
        {
          tool: "get_payment",
          action: "",
          operation: "get_payment",
          summary: "Read a payment.",
          target: "",
          consequential: [],
          arguments: {},
        },
      ],
    });
  });

  it("makes an id from any server name, and falls back where the schema says little", () => {
    expect(profileSkeleton("9 Lives!", [])["id"]).toBe("s9lives/mcp/v1");
    expect(profileSkeleton("—", [])["id"]).toBe("server/mcp/v1");
    const [tool] = profileSkeleton("x", [
      {
        name: "t",
        description: "d".repeat(400),
        inputSchema: { properties: { a: { type: "null" }, b: {} }, required: "a" },
      },
      { name: "u" },
    ])["tools"] as Record<string, unknown>[];
    expect(tool).toMatchObject({
      summary: "d".repeat(300),
      arguments: { a: { type: "string" }, b: { type: "string" } },
    });
  });
});

describe("agentsafe mcp --upstream: a streamable-HTTP server behind", () => {
  const ENDPOINT = `${LOOPBACK_ORIGIN}:9/mcp`;
  const CREDENTIAL_HEADER = "x-billing-credential";
  const CREDENTIAL_VALUE = "synthetic-billing-credential";
  const FILES = {
    "/work/p.json": PROFILE,
    "/work/billing.credential": `${CREDENTIAL_VALUE}\n`,
    "/work/empty.credential": " \n",
    "/work/broken.credential": "one\ntwo",
  };

  it.each([
    [["--upstream", ENDPOINT, "--", "node", "s.js"], "MCP_UPSTREAM_AMBIGUOUS"],
    [["--upstream", "ftp://billing.example/mcp"], "MCP_UPSTREAM_INVALID"],
    [["--upstream", "http://billing.example/mcp"], "MCP_UPSTREAM_INVALID"],
    [["--upstream", "https://user:pass@billing.example/mcp"], "MCP_UPSTREAM_INVALID"],
    [["--upstream", "not a url"], "MCP_UPSTREAM_INVALID"],
    [
      ["--upstream-credential", `${CREDENTIAL_HEADER}=billing.credential`, "--", "node", "s.js"],
      "MCP_UPSTREAM_CREDENTIAL_INVALID",
    ],
    [
      ["--upstream", ENDPOINT, "--upstream-credential", "billing.credential"],
      "MCP_UPSTREAM_CREDENTIAL_INVALID",
    ],
    [
      ["--upstream", ENDPOINT, "--upstream-credential", "host=billing.credential"],
      "MCP_UPSTREAM_CREDENTIAL_INVALID",
    ],
    [
      ["--upstream", ENDPOINT, "--upstream-credential", `${CREDENTIAL_HEADER}=`],
      "MCP_UPSTREAM_CREDENTIAL_INVALID",
    ],
    [
      ["--upstream", ENDPOINT, "--upstream-credential", `${CREDENTIAL_HEADER}=absent`],
      "MCP_UPSTREAM_CREDENTIAL_UNREADABLE",
    ],
    [
      ["--upstream", ENDPOINT, "--upstream-credential", `${CREDENTIAL_HEADER}=empty.credential`],
      "MCP_UPSTREAM_CREDENTIAL_INVALID",
    ],
    [
      ["--upstream", ENDPOINT, "--upstream-credential", `${CREDENTIAL_HEADER}=broken.credential`],
      "MCP_UPSTREAM_CREDENTIAL_INVALID",
    ],
  ])("refuses %j with %s, exit 2, before anything is reached", async (argv, event) => {
    const server = fakeServer();
    const io = fakeProcess({ files: FILES });
    await runMcp(io, ["--mode", "SHADOW", "--profile", "p.json", ...argv], {
      spawn: server.spawn,
    });
    expect(io.exits).toEqual([2]);
    expect(JSON.parse(io.err.join(""))).toMatchObject({ event });
    expect(io.err.join("")).not.toContain(CREDENTIAL_VALUE);
    expect(server.spawn).not.toHaveBeenCalled();
  });

  it("governs a server's calls over streamable HTTP, presenting a credential the agent never holds", async () => {
    const upstream = await startHttpUpstream({
      stream: true,
      required: { header: CREDENTIAL_HEADER, value: CREDENTIAL_VALUE },
    });
    try {
      const client = agent();
      const io = fakeProcess({ files: FILES });
      await runMcp(
        io,
        [
          "--mode",
          "ENFORCEMENT",
          "--profile",
          "p.json",
          "--read",
          "get_payment",
          "--upstream",
          upstream.url,
          "--upstream-credential",
          `${CREDENTIAL_HEADER.toUpperCase()}=billing.credential`,
        ],
        { agent: client.streams },
      );
      const started = io.err
        .map((line) => JSON.parse(line) as Record<string, unknown>)
        .find((line) => line["event"] === "MCP_STARTED");
      expect(started).toMatchObject({ upstream: "Billing", upstreamTransport: "streamable-http" });
      client.send({ id: 1, method: "initialize", params: { protocolVersion: "2025-11-25" } });
      client.send({
        id: 2,
        method: "tools/call",
        params: { name: "refund_payment", arguments: { paymentId: "p-1", amountMinor: 500 } },
      });
      client.send({
        id: 3,
        method: "tools/call",
        params: { name: "refund_payment", arguments: { paymentId: "p-2", amountMinor: 500_000 } },
      });
      // Two answers, and the list_changed the server sent on the allowed call's stream.
      await until(() => client.lines.length === 4);
      const lines = client.lines.map((line) => JSON.parse(line) as Record<string, unknown>);
      expect(lines).toContainEqual({ jsonrpc: "2.0", method: "notifications/tools/list_changed" });
      expect(lines.find((line) => line["id"] === 2)).toMatchObject({
        result: { content: [{ type: "text", text: "done" }] },
      });
      expect(lines.find((line) => line["id"] === 3)).toMatchObject({
        result: { isError: true, structuredContent: { verdict: "BLOCK", executed: false } },
      });
      expect(upstream.calls).toEqual([
        { name: "refund_payment", arguments: { paymentId: "p-1", amountMinor: 500 } },
      ]);
      expect(io.err.join("")).not.toContain(CREDENTIAL_VALUE);
      client.streams.input.end();
      await until(() => io.exits.length > 0);
      expect(io.exits).toEqual([0]);
      await until(() => upstream.requests.at(-1)?.method === "DELETE");
      expect(upstream.requests.at(-1)?.headers["mcp-session-id"]).toBe(UPSTREAM_SESSION);
    } finally {
      await upstream.close();
    }
  });

  it("discovers a streamable-HTTP server's tools", async () => {
    const upstream = await startHttpUpstream();
    try {
      const io = fakeProcess();
      await runMcp(io, ["--discover", "--upstream", upstream.url]);
      await until(() => io.exits.length > 0);
      expect(io.exits).toEqual([0]);
      expect(JSON.parse(io.out.join(""))).toEqual(profileSkeleton("Billing", HTTP_TOOLS));
    } finally {
      await upstream.close();
    }
  });

  it("stops with exit 1 when the server cannot be reached", async () => {
    const io = fakeProcess({ files: FILES });
    await runMcp(io, ["--mode", "SHADOW", "--profile", "p.json", "--upstream", ENDPOINT], {
      upstreamFetch: () => Promise.reject(new TypeError("fetch failed")),
    });
    await until(() => io.exits.length > 0);
    expect(io.exits).toEqual([1]);
    expect(io.err.join("")).toContain('"detail":"MCP_UPSTREAM_CLOSED"');
  });

  it("stops with exit 1 when the server turns it away", async () => {
    const upstream = await startHttpUpstream({
      required: { header: CREDENTIAL_HEADER, value: CREDENTIAL_VALUE },
    });
    try {
      const io = fakeProcess({ files: FILES });
      await runMcp(io, ["--mode", "SHADOW", "--profile", "p.json", "--upstream", upstream.url]);
      await until(() => io.exits.length > 0);
      expect(io.exits).toEqual([1]);
      expect(io.err.join("")).toContain('"detail":"MCP_UPSTREAM_HTTP_401"');
    } finally {
      await upstream.close();
    }
  });
});
