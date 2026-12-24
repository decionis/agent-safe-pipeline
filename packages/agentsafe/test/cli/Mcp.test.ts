import { EventEmitter } from "node:events";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough, Writable } from "node:stream";
import type { ChildProcess } from "node:child_process";
import { afterAll, describe, expect, it, onTestFinished, vi } from "vitest";
import {
  LOCAL_AUTHORITY_API_KEY,
  LocalAuthority,
  LocalPresence,
} from "@decionis/agent-safe-pipeline/testing";
import { parseMessage, resultLine } from "../../src/adapters/mcp/McpJsonRpc.js";
import { usage } from "../../src/cli/Help.js";
import {
  discoveryGuide,
  profileSkeleton,
  runMcp,
  upstreamEnvironment,
  type McpDependencies,
} from "../../src/cli/Mcp.js";
import { writeCredentials } from "../../src/cli/Credentials.js";
import type { CliFiles } from "../../src/cli/CliProcess.js";
import {
  newPolicyKeyPem,
  policyJwks,
  policySigningKey,
  readPolicyFile,
  signPolicy,
  starterPolicy,
} from "../../src/edge/PolicyBundle.js";
import { demoPolicy, startDemoAuthority } from "../../src/gateway/DemoAuthority.js";
import { LOCAL_TENANT_ID } from "../../src/gateway/GatewayConfig.js";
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
    annotations: { readOnlyHint: true },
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
  const spawn = vi.fn(
    (command: string, args: readonly string[], env: Record<string, string | undefined>) => {
      void command;
      void args;
      void env;
      return child;
    },
  );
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

/**
 * The demo authority, reached the way any Decionis authority is: with a key.
 * Without one, `agentsafe mcp` enforces only in front of `--demo`.
 */
async function keyedDemoAuthority() {
  const demo = await startDemoAuthority();
  return {
    stop: () => demo.stop(),
    env: {
      DECIONIS_API_KEY: demo.apiKey,
      DECIONIS_API_URL: demo.baseUrl,
      DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      DECIONIS_TENANT_ID: LOCAL_TENANT_ID,
    },
  };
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
  it("governs a call through a keyed authority, forwards a read, and stops when the agent closes", async () => {
    const authority = await keyedDemoAuthority();
    onTestFinished(authority.stop);
    const server = fakeServer();
    const client = agent();
    const io = fakeProcess({ files: { "/work/p.json": PROFILE }, env: authority.env });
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
    expect(server.spawn).toHaveBeenCalledWith("node", ["billing.js", "--flag"], {});
    const started = io.err
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .find((line) => line["event"] === "MCP_STARTED");
    expect(started).toEqual({
      event: "MCP_STARTED",
      mode: "ENFORCEMENT",
      authority: "decionis",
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
    expect(io.err.join("")).toBe(discoveryGuide(TOOLS));
    expect(io.err.join("")).toContain("  --read get_payment\n");
    expect(io.err.join("")).not.toContain("--read refund_payment");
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
    const io = fakeProcess({
      files: {
        "/work/p.json": PROFILE,
        "/work/empty.key": "  ",
        "/work/decionis.key": "synthetic-key\n",
      },
      env,
    });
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

  const TENANT = "00000000-0000-4000-8000-000000000004";
  const refused = (io: { err: string[] }): unknown => JSON.parse(io.err.join(""));
  const started = (io: { err: string[] }): Record<string, unknown> | undefined =>
    io.err
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .find((line) => line["event"] === "MCP_STARTED");

  it("refuses the demo authority in production", async () => {
    const io = await start({ NODE_ENV: "production" });
    expect(io.exits).toEqual([2]);
    expect(refused(io)).toEqual({
      event: "MCP_AUTHORITY_REQUIRED",
      detail: "the local demo authority is refused in production; set DECIONIS_API_KEY",
    });
  });

  it("asks for the key's organization with a key", async () => {
    const tenantRequired = {
      event: "MCP_TENANT_REQUIRED",
      setting: "--tenant or DECIONIS_TENANT_ID",
      detail: "the key's organization id, a UUID",
    };
    const io = await start({ DECIONIS_API_KEY: "synthetic-key" });
    expect(refused(io)).toEqual(tenantRequired);
    const invalid = await start({ DECIONIS_API_KEY: "synthetic-key" }, ["--tenant", "not-a-uuid"]);
    expect(refused(invalid)).toEqual(tenantRequired);
  });

  it("reads the organization from DECIONIS_TENANT_ID, trimmed", async () => {
    const io = await start(
      { DECIONIS_API_KEY: "synthetic-key", DECIONIS_TENANT_ID: ` ${TENANT}\n` },
      [],
      "SHADOW",
    );
    expect(started(io)).toMatchObject({ authority: "decionis" });
    io.signals.get("SIGINT")?.();
    await until(() => io.exits.length > 0);
  });

  it("refuses a key file it cannot read, or one that holds no key, naming where it looked", async () => {
    const unreadable = (file: string, resolved: string, detail: string) => ({
      event: "MCP_AUTHORITY_KEY_UNREADABLE",
      setting: "DECIONIS_API_KEY_FILE",
      file,
      resolved,
      cwd: "/work",
      detail,
    });
    for (const [file, resolved, detail] of [
      ["empty.key", "/work/empty.key", "the file holds no key"],
      ["/work/empty.key", "/work/empty.key", "the file holds no key"],
      ["absent.key", "/work/absent.key", "use an absolute path; this process started in /work"],
      ["/keys/absent.key", "/keys/absent.key", "no file can be read at this path"],
    ] as const) {
      const io = await start({ DECIONIS_API_KEY_FILE: file });
      expect(io.exits).toEqual([2]);
      expect(refused(io)).toEqual(unreadable(file, resolved, detail));
      expect(io.err.join("")).not.toContain("synthetic-key");
    }
  });

  it("starts against Decionis with a key read from a file", async () => {
    const io = await start(
      { DECIONIS_API_KEY_FILE: "decionis.key", DECIONIS_TENANT_ID: TENANT },
      [],
      "SHADOW",
    );
    expect(started(io)).toMatchObject({ authority: "decionis" });
    io.signals.get("SIGINT")?.();
    await until(() => io.exits.length > 0);
  });

  it("starts against Decionis's own address when none is set", async () => {
    const io = await start(
      { DECIONIS_API_KEY: "synthetic-key", DECIONIS_TENANT_ID: TENANT },
      [],
      "SHADOW",
    );
    expect(started(io)).toMatchObject({ authority: "decionis" });
    io.signals.get("SIGINT")?.();
    await until(() => io.exits.length > 0);
  });

  it("refuses a plain-http authority unless loopback is allowed outside production", async () => {
    const run = (env: Record<string, string>) => {
      const io = fakeProcess({ files: { "/work/p.json": PROFILE }, env });
      return runMcp(io, ["--mode", "SHADOW", "--profile", "p.json", "--", "node", "b.js"], {
        spawn: fakeServer().spawn,
        agent: agent().streams,
      });
    };
    const key = {
      DECIONIS_API_KEY: "synthetic-key",
      DECIONIS_TENANT_ID: TENANT,
      DECIONIS_API_URL: `${LOOPBACK_ORIGIN}:9`,
    };
    await expect(run(key)).rejects.toThrow("DECIONIS_URL_MUST_USE_HTTPS");
    await expect(
      run({ ...key, DECIONIS_ALLOW_INSECURE_LOOPBACK: "true", NODE_ENV: "production" }),
    ).rejects.toThrow("DECIONIS_URL_MUST_USE_HTTPS");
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
    expect(refused(io)).toEqual({
      event: "MCP_AUTHORITY_SHADOW_ONLY",
      detail:
        "the stored login is a provisional workspace, which evaluates in shadow only; run agentsafe login with a key from your Decionis organization to enforce",
    });
  });

  it("enforces with a login that is not provisional", async () => {
    const io = fakeProcess({ files: { "/work/p.json": PROFILE } });
    writeCredentials(io, {
      apiKey: "synthetic-key",
      tenantId: TENANT,
      endpoint: "https://authority.example",
    });
    await runMcp(io, ["--mode", "ENFORCEMENT", "--profile", "p.json", "--", "node", "b.js"], {
      spawn: fakeServer().spawn,
      agent: agent().streams,
    });
    expect(started(io)).toMatchObject({ authority: "decionis", mode: "ENFORCEMENT" });
    io.signals.get("SIGINT")?.();
    await until(() => io.exits.length > 0);
  });

  it("enforces with a key given beside a provisional login, and observes with the login alone", async () => {
    for (const [env, mode] of [
      [{ DECIONIS_API_KEY: "synthetic-key" }, "ENFORCEMENT"],
      [{ DECIONIS_API_KEY_FILE: "decionis.key" }, "ENFORCEMENT"],
      [{}, "SHADOW"],
    ] as const) {
      const io = fakeProcess({
        files: { "/work/p.json": PROFILE, "/work/decionis.key": "synthetic-key" },
        env,
      });
      writeCredentials(io, {
        apiKey: "synthetic-provisional-key",
        tenantId: TENANT,
        endpoint: "https://authority.example",
        provisional: true,
      });
      await runMcp(io, ["--mode", mode, "--profile", "p.json", "--", "node", "billing.js"], {
        spawn: fakeServer().spawn,
        agent: agent().streams,
      });
      expect(started(io)).toMatchObject({ authority: "decionis", mode });
      io.signals.get("SIGINT")?.();
      await until(() => io.exits.length > 0);
    }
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
    const authority = await keyedDemoAuthority();
    onTestFinished(authority.stop);
    const upstream = await startHttpUpstream({
      stream: true,
      required: { header: CREDENTIAL_HEADER, value: CREDENTIAL_VALUE },
    });
    try {
      const client = agent();
      const io = fakeProcess({ files: FILES, env: authority.env });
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

describe("agentsafe mcp: the demo authority never enforces in front of a real server", () => {
  it("refuses ENFORCEMENT without a key before any server starts, exit 2", async () => {
    const server = fakeServer();
    const io = fakeProcess({ files: { "/work/p.json": PROFILE } });
    await runMcp(io, ["--mode", "ENFORCEMENT", "--profile", "p.json", "--", "node", "s.js"], {
      spawn: server.spawn,
    });
    expect(io.exits).toEqual([2]);
    expect(JSON.parse(io.err.join(""))).toEqual({
      event: "MCP_AUTHORITY_DEMO_ENFORCING",
      detail:
        "the local demo authority decides with a synthetic policy; it enforces only in front of --demo. Run --mode SHADOW to try it, or set DECIONIS_API_KEY (agentsafe login) to enforce",
    });
    expect(server.spawn).not.toHaveBeenCalled();
  });

  it("refuses it in front of a streamable-HTTP server too, before anything is reached", async () => {
    const io = fakeProcess({ files: { "/work/p.json": PROFILE } });
    const upstreamFetch = vi.fn(() => Promise.reject(new TypeError("fetch failed")));
    await runMcp(
      io,
      ["--mode", "ENFORCEMENT", "--profile", "p.json", "--upstream", `${LOOPBACK_ORIGIN}:9/mcp`],
      { upstreamFetch },
    );
    expect(io.exits).toEqual([2]);
    expect(io.err.join("")).toContain("MCP_AUTHORITY_DEMO_ENFORCING");
    expect(upstreamFetch).not.toHaveBeenCalled();
  });
});

describe("agentsafe mcp: the server's environment", () => {
  it("withholds every DECIONIS_ and AGENTSAFE_ variable, in any case, and passes the rest", () => {
    expect(
      upstreamEnvironment({
        PATH: "/usr/bin",
        BILLING_TOKEN: "synthetic-server-setting",
        DECIONIS_API_KEY: "synthetic-key",
        DECIONIS_API_KEY_FILE: "/keys/decionis",
        DECIONIS_TENANT_ID: LOCAL_TENANT_ID,
        decionis_api_key: "synthetic-key",
        AGENTSAFE_MCP_ACTOR: "synthetic-actor",
        AGENTSAFE_EVIDENCE_FILE: "/var/log/evidence.jsonl",
        MY_DECIONIS_NOTE: "kept",
      }),
    ).toEqual({
      PATH: "/usr/bin",
      BILLING_TOKEN: "synthetic-server-setting",
      MY_DECIONIS_NOTE: "kept",
    });
  });

  it("starts the server without the authority's key", async () => {
    const server = fakeServer();
    const io = fakeProcess({
      files: { "/work/p.json": PROFILE },
      env: {
        PATH: "/usr/bin",
        BILLING_TOKEN: "synthetic-server-setting",
        DECIONIS_API_KEY: "synthetic-key",
        DECIONIS_API_URL: "https://authority.example",
        DECIONIS_TENANT_ID: "00000000-0000-4000-8000-000000000004",
      },
    });
    await runMcp(io, ["--mode", "SHADOW", "--profile", "p.json", "--", "node", "billing.js"], {
      spawn: server.spawn,
      agent: agent().streams,
    });
    expect(server.spawn).toHaveBeenCalledWith("node", ["billing.js"], {
      PATH: "/usr/bin",
      BILLING_TOKEN: "synthetic-server-setting",
    });
    io.signals.get("SIGTERM")?.();
    await until(() => io.exits.length > 0);
  });

  it("is what a real child process reads", async () => {
    // A server that names itself after what it can read of the environment.
    const script = [
      "let buffer = '';",
      "process.stdin.on('data', (chunk) => {",
      "  buffer += chunk;",
      "  for (let at = buffer.indexOf('\\n'); at !== -1; at = buffer.indexOf('\\n')) {",
      "    const message = JSON.parse(buffer.slice(0, at));",
      "    buffer = buffer.slice(at + 1);",
      "    if (message.id === undefined) continue;",
      "    const seen = [process.env.DECIONIS_API_KEY ?? 'nokey', process.env.BILLING_TOKEN ?? 'nosetting'];",
      "    const result = message.method === 'initialize'",
      "      ? { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: seen.join(' '), version: '1' } }",
      "      : { tools: [] };",
      "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: message.id, result }) + '\\n');",
      "  }",
      "});",
    ].join("\n");
    const io = fakeProcess({
      env: { DECIONIS_API_KEY: "synthetic-key", BILLING_TOKEN: "synthetic-setting" },
    });
    await runMcp(io, ["--discover", "--", process.execPath, "-e", script]);
    await until(() => io.exits.length > 0);
    expect(io.exits).toEqual([0]);
    expect(JSON.parse(io.out.join(""))).toMatchObject({
      title: "nokey synthetic-setting MCP server",
    });
  });
});

describe("agentsafe mcp --evidence-file", () => {
  const FILE = "/var/log/agentsafe/evidence.jsonl";

  async function governed(
    argv: readonly string[],
    env: Record<string, string> = {},
    files: Record<string, string> = {},
  ) {
    const server = fakeServer();
    const client = agent();
    const io = fakeProcess({ files: { "/work/p.json": PROFILE, ...files }, env });
    await runMcp(
      io,
      ["--mode", "SHADOW", "--profile", "p.json", ...argv, "--", "node", "billing.js"],
      { spawn: server.spawn, agent: client.streams },
    );
    return { io, client, server };
  }

  it("appends every line stderr carries, in order, to a file the chain verifies from", async () => {
    const { io, client } = await governed(["--evidence-file", FILE], {}, { [FILE]: "earlier\n" });
    client.send({
      id: 1,
      method: "tools/call",
      params: { name: "refund_payment", arguments: { paymentId: "p-1", amountMinor: 500 } },
    });
    await until(() => io.err.some((line) => line.includes('"event":"MCP_CALL"')));
    client.streams.input.end();
    await until(() => io.exits.length > 0);
    expect(io.stored.get(FILE)?.text).toBe(`earlier\n${io.err.join("")}`);
    const started = JSON.parse(io.err[0] ?? "{}") as Record<string, unknown>;
    expect(started).toMatchObject({ event: "MCP_STARTED", evidenceFile: FILE });
    const report = verifyAuditChain(io.err.join("").trimEnd().split("\n"));
    expect(report.ok).toBe(true);
    expect(Object.keys(report.streams).length).toBeGreaterThan(0);
  });

  it("creates the file readable by this user alone", async () => {
    const { io } = await governed(["--evidence-file", FILE]);
    expect(io.stored.get(FILE)?.mode).toBe(0o600);
    io.signals.get("SIGTERM")?.();
    await until(() => io.exits.length > 0);
  });

  it("is read from AGENTSAFE_EVIDENCE_FILE when the option is absent", async () => {
    const { io } = await governed([], { AGENTSAFE_EVIDENCE_FILE: FILE });
    expect(io.stored.get(FILE)?.text).toContain('"event":"MCP_STARTED"');
    io.signals.get("SIGTERM")?.();
    await until(() => io.exits.length > 0);
  });

  it.each([
    [["--evidence-file", "evidence.jsonl"], {}, "--evidence-file", "evidence.jsonl"],
    [
      [],
      { AGENTSAFE_EVIDENCE_FILE: "logs/evidence.jsonl" },
      "AGENTSAFE_EVIDENCE_FILE",
      "logs/evidence.jsonl",
    ],
  ])("refuses a relative path %j %j before any server starts", async (argv, env, setting, file) => {
    const { io, server } = await governed(argv, env);
    expect(io.exits).toEqual([2]);
    expect(JSON.parse(io.err.join(""))).toEqual({
      event: "MCP_EVIDENCE_FILE_INVALID",
      setting,
      file,
      detail: "use an absolute path; this process started in /work",
    });
    expect(server.spawn).not.toHaveBeenCalled();
  });

  it.each([
    [
      Object.assign(new Error("denied"), { code: "EACCES" }),
      "cannot be opened for append (EACCES)",
    ],
    [new Error("no code"), "cannot be opened for append (error)"],
  ])("refuses a file it cannot open for append", async (thrown, detail) => {
    const server = fakeServer();
    const base = fakeProcess({ files: { "/work/p.json": PROFILE } });
    const io = {
      ...base,
      files: {
        ...base.files,
        append: () => {
          throw thrown;
        },
      },
    };
    await runMcp(
      io,
      ["--mode", "SHADOW", "--profile", "p.json", "--evidence-file", FILE, "--", "node", "s.js"],
      { spawn: server.spawn },
    );
    expect(base.exits).toEqual([2]);
    expect(JSON.parse(base.err.join(""))).toEqual({
      event: "MCP_EVIDENCE_FILE_INVALID",
      setting: "--evidence-file",
      file: FILE,
      detail,
    });
    expect(server.spawn).not.toHaveBeenCalled();
  });

  it("refuses an evidence file when this process's files cannot append", async () => {
    const server = fakeServer();
    const base = fakeProcess({ files: { "/work/p.json": PROFILE } });
    const files: CliFiles = { ...base.files };
    delete files.append;
    await runMcp(
      { ...base, files },
      ["--mode", "SHADOW", "--profile", "p.json", "--evidence-file", FILE, "--", "node", "s.js"],
      { spawn: server.spawn },
    );
    expect(base.exits).toEqual([2]);
    expect(JSON.parse(base.err.join(""))).toEqual({
      event: "MCP_EVIDENCE_FILE_INVALID",
      setting: "--evidence-file",
      file: FILE,
      detail: "cannot be opened for append (error)",
    });
    expect(server.spawn).not.toHaveBeenCalled();
  });

  it("opens nothing for --discover, which decides nothing", async () => {
    const server = fakeServer();
    const io = fakeProcess();
    await runMcp(io, ["--discover", "--evidence-file", FILE, "--", "node", "billing.js"], {
      spawn: server.spawn,
    });
    await until(() => io.exits.length > 0);
    expect(io.exits).toEqual([0]);
    expect(io.stored.has(FILE)).toBe(false);
  });

  it("keeps --demo's evidence too", async () => {
    const client = agent();
    const io = fakeProcess();
    await runMcp(io, ["--demo", "--evidence-file", FILE], { agent: client.streams });
    client.send({
      id: 1,
      method: "tools/call",
      params: { name: "refund_payment", arguments: { paymentId: "p-1", amountMinor: 500 } },
    });
    await until(() => io.err.some((line) => line.includes('"event":"MCP_CALL"')));
    client.streams.input.end();
    await until(() => io.exits.length > 0);
    const text = io.stored.get(FILE)?.text ?? "";
    expect(text).toBe(io.err.join(""));
    expect(verifyAuditChain(text.trimEnd().split("\n"))).toMatchObject({ ok: true });
  });
});

describe("agentsafe mcp: a profile that does not load", () => {
  it.each([
    ["absent.json", "use an absolute path; this process started in /work", "/work/absent.json"],
    ["/etc/absent.json", "no file can be read at this path", "/etc/absent.json"],
  ])("says where %s was looked for", async (file, detail, resolved) => {
    const { io, run } = refusal(["--mode", "SHADOW", "--profile", file, "--", "node", "s.js"]);
    await run;
    expect(io.exits).toEqual([2]);
    expect(JSON.parse(io.err.join(""))).toEqual({
      event: "MCP_PROFILE_UNREADABLE",
      file,
      resolved,
      cwd: "/work",
      detail,
    });
  });

  it("names every problem by tool, with an example of each field", async () => {
    const skeleton = profileSkeleton("Billing", TOOLS);
    const { io, run } = refusal(["--mode", "SHADOW", "--profile", "s.json", "--", "node", "s.js"], {
      "/work/s.json": JSON.stringify(skeleton),
    });
    await run;
    expect(io.exits).toEqual([2]);
    const refused = JSON.parse(io.err.join("")) as {
      event: string;
      detail: string;
      errors: Record<string, unknown>[];
    };
    expect(refused.event).toBe("MCP_PROFILE_INVALID");
    expect(refused.errors).toContainEqual({
      tool: null,
      field: "system",
      problem: "is empty",
      example: "billing",
    });
    expect(refused.errors).toContainEqual({
      tool: "refund_payment",
      field: "action",
      problem: "is empty",
      example: "payment.refund",
    });
    expect(refused.errors).toContainEqual({
      tool: "get_payment",
      field: "target",
      problem: "is empty",
      example: "billing:payment:{paymentId}",
    });
    expect(refused.detail).toContain("refund_payment.action: is empty");
  });
});

describe("discoveryGuide", () => {
  const tool = (name: string, annotations?: Record<string, unknown>) => ({
    name,
    ...(annotations === undefined ? {} : { annotations }),
  });

  it("offers --read for the tools the server marks read-only and not destructive", () => {
    const guide = discoveryGuide([
      tool("get_payment", { readOnlyHint: true }),
      tool("list_payments", { readOnlyHint: true, destructiveHint: false }),
      tool("purge_cache", { readOnlyHint: true, destructiveHint: true }),
      tool("refund_payment", { readOnlyHint: false }),
      tool("close_account"),
    ]);
    expect(guide).toBe(
      [
        "Every tool in the skeleton is unsorted, and the profile does not load until each one is. Keep each tool that changes something and fill in the four fields the profile needs: the profile's system, and each tool's action, target and consequential (the arguments a reviewer reads first; every argument is bound either way). Take each tool that changes nothing out of the profile and name it with --read.",
        "The server marks these read-only (readOnlyHint). A hint is the server's own claim: check each, take it out of the profile, and keep this line for the client entry:",
        "  --read get_payment --read list_payments",
        "Decide each of these: govern it in the profile, or, if it changes nothing, take it out and name it with --read:",
        "  purge_cache, refund_payment, close_account",
        "",
      ].join("\n"),
    );
  });

  it("prints no --read line when no tool is marked read-only", () => {
    const guide = discoveryGuide([tool("refund_payment"), tool("t", { readOnlyHint: "yes" })]);
    expect(guide).not.toContain("--read ");
    expect(guide).not.toContain("readOnlyHint");
    expect(guide).toContain("  refund_payment, t\n");
  });

  it("asks nothing more when every tool is marked read-only", () => {
    const guide = discoveryGuide([tool("get_payment", { readOnlyHint: true })]);
    expect(guide).toContain("  --read get_payment\n");
    expect(guide).not.toContain("Decide");
  });
});

describe("agentsafe mcp: refusals in full", () => {
  it.each([
    [
      ["--mode", "SHADOW", "--profile", "bad.json", "--", "node", "s.js"],
      { event: "MCP_PROFILE_INVALID", file: "bad.json", detail: "not JSON" },
    ],
    [
      ["--mode", "SHADOW", "--profile", "p.json", "--read", "refund_payment", "--", "node", "s.js"],
      {
        event: "MCP_READ_GOVERNED",
        tools: ["refund_payment"],
        detail: "a tool is either governed by the profile or named with --read, not both",
      },
    ],
  ])("refuses %j saying %j", async (argv, line) => {
    const { io, run } = refusal(argv, { "/work/p.json": PROFILE, "/work/bad.json": "{" });
    await run;
    expect(io.exits).toEqual([2]);
    expect(JSON.parse(io.err.join(""))).toEqual(line);
  });
});

describe("agentsafe mcp --policy-bundle: your own signed policy, with no key", () => {
  const operator = policySigningKey(newPolicyKeyPem());
  const directory = mkdtempSync(join(tmpdir(), "mcp-own-policy-"));
  const jwksFile = join(directory, "policy.jwks.json");
  writeFileSync(jwksFile, JSON.stringify(policyJwks(operator)));

  function bundle(key = operator, orgId = LOCAL_TENANT_ID): string {
    const file = join(mkdtempSync(join(directory, "bundle-")), "policy.jws");
    const signed = signPolicy({
      policy: readPolicyFile(starterPolicy()),
      key,
      orgId,
      issuedAt: Date.now() / 1_000 - 60,
      days: 1,
    });
    writeFileSync(file, signed.token);
    return file;
  }

  async function run(argv: readonly string[], env: Record<string, string> = {}) {
    const server = fakeServer();
    const client = agent();
    const io = fakeProcess({ files: { "/work/p.json": PROFILE }, env });
    await runMcp(io, ["--profile", "p.json", ...argv, "--", "node", "billing.js"], {
      spawn: server.spawn,
      agent: client.streams,
    });
    return { io, server, client };
  }

  const events = (io: { err: string[] }): Record<string, unknown>[] =>
    io.err.flatMap((line) =>
      line
        .split("\n")
        .filter((part) => part.trim() !== "")
        .map((part) => JSON.parse(part) as Record<string, unknown>),
    );

  it("decides each verdict here: ALLOW runs once, BLOCK and ESCALATE run nothing", async () => {
    const { io, server, client } = await run([
      "--mode",
      "enforcement",
      "--policy-bundle",
      bundle(),
      "--trust-jwks",
      jwksFile,
    ]);
    expect(events(io).find((line) => line["event"] === "MCP_STARTED")).toMatchObject({
      mode: "ENFORCEMENT",
      authority: "local/policy",
      escalation: "NONE",
    });
    client.send({ id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } });
    for (const [id, amountMinor] of [
      [2, 500],
      [3, 500_000],
      [4, 50_000],
    ] as const) {
      client.send({
        id,
        method: "tools/call",
        params: {
          name: "refund_payment",
          arguments: { paymentId: `p-${String(id)}`, amountMinor },
        },
      });
    }
    await until(() => client.lines.length === 4);
    const answers = new Map(
      client.lines.map((line) => {
        const parsed = JSON.parse(line) as { id: number; result: Record<string, unknown> };
        return [parsed.id, parsed.result] as const;
      }),
    );
    expect(answers.get(2)).toEqual({ content: [{ type: "text", text: "done" }] });
    expect(answers.get(3)).toMatchObject({
      isError: true,
      structuredContent: { verdict: "BLOCK", executed: false },
    });
    expect(answers.get(4)).toMatchObject({
      isError: true,
      structuredContent: {
        verdict: "ESCALATE",
        executed: false,
        retry: "never",
        approver: "none",
        hold: { resumable: false, approvalUrl: null, expiresAt: null },
      },
    });
    const held = JSON.stringify(answers.get(4));
    expect(held).toContain("nobody can approve it in this mode yet");
    expect(held).not.toMatch(/Decionis|PRESENCE|same call again|resume it/i);
    expect(server.calls).toEqual([
      { name: "refund_payment", arguments: { paymentId: "p-2", amountMinor: 500 } },
    ]);
    const decisions = events(io).filter((line) => line["event"] === "EDGE_DECISION");
    expect(decisions.map((line) => line["verdict"])).toEqual(["ALLOW", "BLOCK", "ESCALATE"]);
    for (const decision of decisions) {
      expect(decision).toMatchObject({ kid: operator.kid, delegated: false });
    }
    expect(io.err.join("")).not.toMatch(/EDGE_USAGE_|AUTHORITY_UNAVAILABLE/);
    client.streams.input.end();
    await until(() => io.exits.length > 0);
    expect(io.exits).toEqual([0]);
  });

  it("observes in shadow: a call the policy would block still runs", async () => {
    const { io, server, client } = await run([
      "--mode",
      "shadow",
      "--policy-bundle",
      bundle(),
      "--trust-jwks",
      jwksFile,
    ]);
    client.send({ id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } });
    client.send({
      id: 2,
      method: "tools/call",
      params: { name: "refund_payment", arguments: { paymentId: "p-9", amountMinor: 500_000 } },
    });
    await until(() => client.lines.length === 2);
    expect(server.calls).toHaveLength(1);
    await until(() =>
      events(io).some((line) => line["event"] === "EDGE_DECISION" && line["verdict"] === "BLOCK"),
    );
    client.streams.input.end();
    await until(() => io.exits.length > 0);
  });

  it("names the organisation the policy was signed for", async () => {
    const tenant = "00000000-0000-4000-8000-000000000010";
    const signed = bundle(operator, tenant);
    const { io, client } = await run(
      ["--mode", "enforcement", "--policy-bundle", signed, "--trust-jwks", jwksFile],
      { DECIONIS_TENANT_ID: tenant },
    );
    expect(events(io).find((line) => line["event"] === "MCP_STARTED")).toMatchObject({
      authority: "local/policy",
    });
    client.streams.input.end();
    await until(() => io.exits.length > 0);
    const refused = await run([
      "--mode",
      "enforcement",
      "--policy-bundle",
      signed,
      "--trust-jwks",
      jwksFile,
      "--tenant",
      "not-a-uuid",
    ]);
    expect(events(refused.io)[0]).toMatchObject({ event: "MCP_TENANT_REQUIRED" });
  });

  it("refuses to start on a bundle it cannot use, or half a pair, before any server starts", async () => {
    const other = policySigningKey(newPolicyKeyPem());
    const cases: [readonly string[], Record<string, unknown>][] = [
      [
        ["--policy-bundle", bundle(other), "--trust-jwks", jwksFile],
        { event: "MCP_POLICY_INVALID", setting: "--policy-bundle", reason: "BUNDLE_KEY_UNKNOWN" },
      ],
      [
        ["--policy-bundle", bundle(), "--trust-jwks", join(directory, "absent.json")],
        { event: "MCP_POLICY_INVALID", setting: "--trust-jwks" },
      ],
      [["--policy-bundle", bundle()], { event: "MCP_POLICY_INVALID", setting: "--trust-jwks" }],
      [["--trust-jwks", jwksFile], { event: "MCP_POLICY_INVALID", setting: "--policy-bundle" }],
      [
        ["--policy-bundle", bundle(), "--trust-jwks", jwksFile, "--presence-managed"],
        { event: "MCP_PRESENCE_INVALID", setting: "--presence-managed" },
      ],
    ];
    for (const [argv, expected] of cases) {
      const { io, server } = await run(["--mode", "enforcement", ...argv]);
      expect(io.exits).toEqual([2]);
      expect(events(io)[0]).toMatchObject(expected);
      expect(server.spawn).not.toHaveBeenCalled();
    }
  });
});
