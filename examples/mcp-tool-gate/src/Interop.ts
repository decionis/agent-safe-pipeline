import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { LOCAL_TENANT_ID, startDemoAuthority } from "@decionis/agentsafe";
import { LOOPBACK_ORIGIN, startHttpBilling } from "./UpstreamHttp.js";

/**
 * Interoperability: the MCP SDK's own clients and servers on both sides of
 * AgentSafe, on every transport it speaks. The demo authority decides:
 * ALLOW up to 10000 minor units, ESCALATE up to 100000, BLOCK above.
 * `agentsafe mcp` enforces only with a key (without one, the demo authority
 * observes in shadow, and enforces only in front of `--demo`), so its
 * enforcing sessions reach the demo authority started here with its key, as
 * they would reach Decionis. Exits non-zero on any mismatch.
 *
 * 1. stdio in front, stdio behind: the SDK's stdio client to `agentsafe mcp`,
 *    an SDK server its child.
 * 2. stdio in front, streamable HTTP behind: `agentsafe mcp --upstream` to an
 *    SDK streamable-HTTP server that requires a credential the agent never holds.
 * 3. streamable HTTP in front and behind: the SDK's streamable-HTTP client to
 *    `/mcp` on `agentsafe proxy`, in front of the same kind of server.
 */
const cli = fileURLToPath(new URL("../../../packages/agentsafe/dist/Cli.js", import.meta.url));
const upstream = fileURLToPath(new URL("./Upstream.js", import.meta.url));
const work = mkdtempSync(join(tmpdir(), "agentsafe-mcp-interop-"));
// The same profile a directory's inspection starts `agentsafe mcp` with (docs/authority/mcp-server.md).
const profile = fileURLToPath(new URL("../billing.mcp.json", import.meta.url));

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

/** The demo authority, reached with a key as Decionis is. */
const authority = await startDemoAuthority();
function keyed(): Record<string, string> {
  return {
    DECIONIS_API_KEY: authority.apiKey,
    DECIONIS_API_URL: authority.baseUrl,
    DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
    DECIONIS_TENANT_ID: LOCAL_TENANT_ID,
  };
}

/** A fresh home and no key unless one is given: never a stored login. */
function environment(extra: Record<string, string> = {}): Record<string, string> {
  const inherited: Record<string, string> = {};
  for (const name of ["PATH", "SYSTEMROOT"]) {
    const value = process.env[name];
    if (value !== undefined) inherited[name] = value;
  }
  return { ...inherited, HOME: work, AGENTSAFE_HOME: work, XDG_CONFIG_HOME: work, ...extra };
}

async function session(
  mode: "SHADOW" | "ENFORCEMENT",
  upstreamArgs: readonly string[] | null = null,
  extraArgs: readonly string[] = [],
): Promise<{ client: Client; calls: string }> {
  const calls = join(work, `${mode}.calls.jsonl`);
  writeFileSync(calls, "");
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
      ...extraArgs,
      ...(upstreamArgs ?? ["--", process.execPath, upstream]),
    ],
    env: environment({ UPSTREAM_CALLS: calls, ...(mode === "ENFORCEMENT" ? keyed() : {}) }),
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

/** Every outcome in enforcement, through whichever transports `client` and AgentSafe use. */
async function enforcement(client: Client, label: string, listChanged: boolean): Promise<void> {
  const server = client.getServerVersion();
  check(
    `${label} initialize: the proxy answers as agentsafe`,
    server?.name === "agentsafe",
    server,
  );
  check(
    `${label} initialize: tools capability only`,
    JSON.stringify(client.getServerCapabilities()) === JSON.stringify({ tools: { listChanged } }),
    client.getServerCapabilities(),
  );
  await client.ping();
  const { tools } = await client.listTools();
  const names = tools.map((tool) => tool.name).sort();
  check(
    `${label} tools/list: governed and read tools only`,
    JSON.stringify(names) === JSON.stringify(["get_payment", "refund_payment"]),
    names,
  );
  const described = tools.find((tool) => tool.name === "refund_payment");
  check(
    `${label} tools/list: the upstream's own description and schema`,
    described?.description === "Refund part or all of a payment." &&
      described.inputSchema.properties?.["amountMinor"] !== undefined,
    described,
  );
  const read = await call(client, "get_payment", { paymentId: "p-1" });
  check(`${label} read: forwarded`, read.isError !== true, read);
  const allowed = await call(client, "refund_payment", { paymentId: "p-1", amountMinor: 5000 });
  check(
    `${label} ALLOW: forwarded once, the server's own result`,
    allowed.isError !== true && JSON.stringify(allowed.content).includes("refunded 5000"),
    allowed,
  );
  const escalated = await call(client, "refund_payment", { paymentId: "p-2", amountMinor: 50_000 });
  check(
    `${label} ESCALATE: not run; the demo authority's hold cannot be resumed, so not retried`,
    escalated.isError === true &&
      escalated.structuredContent?.["verdict"] === "ESCALATE" &&
      escalated.structuredContent["executed"] === false &&
      escalated.structuredContent["retry"] === "never" &&
      escalated.structuredContent["reason"] === "ESCALATION_NOT_RESUMABLE",
    escalated,
  );
  const blocked = await call(client, "refund_payment", { paymentId: "p-3", amountMinor: 500_000 });
  check(
    `${label} BLOCK: not run, never retry`,
    blocked.isError === true &&
      blocked.structuredContent?.["verdict"] === "BLOCK" &&
      blocked.structuredContent["retry"] === "never",
    blocked,
  );
  const unsorted = await call(client, "close_account", { accountId: "a-1" });
  check(
    `${label} unsorted tool: refused, not bound`,
    unsorted.isError === true && unsorted.structuredContent?.["reason"] === "MCP_TOOL_NOT_BOUND",
    unsorted,
  );
}

/** A port nothing listens on now, for the gateway to take. */
async function freePort(): Promise<number> {
  const probe = createServer();
  probe.listen(0, "127.0.0.1");
  await new Promise<void>((resolve) => probe.once("listening", () => resolve()));
  const address = probe.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  return port;
}

/** `agentsafe proxy` with an `mcp` section, ready once its readiness route answers. */
async function gateway(
  billingUrl: string,
  credentialFile: string,
): Promise<{
  readonly url: string;
  readonly process: ChildProcess;
}> {
  const port = await freePort();
  const config = join(work, "agentsafe.json");
  writeFileSync(
    config,
    JSON.stringify({
      version: 1,
      gateway: { listen: `127.0.0.1:${String(port)}`, upstream: new URL(billingUrl).origin },
      mcp: {
        upstream: billingUrl,
        profile,
        read: ["get_payment"],
        upstreamCredential: { header: CREDENTIAL_HEADER, file: credentialFile },
      },
    }),
  );
  const child = spawn(
    process.execPath,
    [cli, "proxy", "--mode", "enforcement", "--config", config],
    { env: environment(), stdio: "ignore" },
  );
  const origin = `${LOOPBACK_ORIGIN}:${String(port)}`;
  for (let attempt = 0; attempt < 200; attempt += 1) {
    try {
      if ((await fetch(`${origin}/_agentsafe/readyz`)).ok)
        return { url: `${origin}/mcp`, process: child };
    } catch {
      // Not listening yet.
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  child.kill();
  throw new Error("the gateway did not become ready");
}

/** The header the HTTP billing server requires, and the value only AgentSafe is given. */
const CREDENTIAL_HEADER = "x-billing-credential";
const CREDENTIAL_VALUE = "synthetic-billing-credential";

/** The CLI run to its end: its exit code, and what it wrote to stdout and stderr. */
async function run(
  args: readonly string[],
  env: Record<string, string>,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  const child = spawn(process.execPath, [cli, ...args], { env, stdio: ["ignore", "pipe", "pipe"] });
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk: Buffer) => (stdout += chunk.toString("utf8")));
  child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString("utf8")));
  const code = await new Promise<number | null>((resolve) => child.on("close", resolve));
  return { code, stdout, stderr };
}

try {
  // 0. Without a key, the demo authority does not enforce in front of a real server.
  const unkeyed = await run(
    ["mcp", "--mode", "ENFORCEMENT", "--profile", profile, "--", process.execPath, upstream],
    environment(),
  );
  check(
    "stdio ENFORCEMENT without a key: refused before the server starts",
    unkeyed.code === 2 && unkeyed.stderr.includes('"event":"MCP_AUTHORITY_DEMO_ENFORCING"'),
    unkeyed,
  );

  // 1. stdio in front, stdio behind, every evidence line kept in a file as well.
  const evidence = join(work, "evidence.jsonl");
  const enforce = await session("ENFORCEMENT", null, ["--evidence-file", evidence]);
  await enforcement(enforce.client, "stdio/stdio", true);
  await enforce.client.close();
  const enforced = reached(enforce.calls);
  check(
    "stdio/stdio ENFORCEMENT: only the read and the allowed call reached the server",
    JSON.stringify(enforced) === JSON.stringify(["get_payment", "refund_payment"]),
    enforced,
  );
  const verified = await run(["verify", "chain", evidence], environment());
  check(
    "stdio/stdio --evidence-file: the file's chains verify",
    verified.code === 0 &&
      Object.keys((JSON.parse(verified.stdout) as { streams: object }).streams).length > 0,
    verified,
  );

  // The server's own hints sort its tools: only the read-only one is offered as --read.
  const discovered = await run(
    ["mcp", "--discover", "--", process.execPath, upstream],
    environment(),
  );
  check(
    "stdio --discover: --read offered for the tool marked read-only, and no other",
    discovered.code === 0 &&
      discovered.stderr.includes("  --read get_payment\n") &&
      !discovered.stderr.includes("--read refund_payment") &&
      !discovered.stderr.includes("--read close_account"),
    discovered,
  );

  const shadow = await session("SHADOW");
  const observed = await call(shadow.client, "refund_payment", {
    paymentId: "p-4",
    amountMinor: 500_000,
  });
  check(
    "stdio/stdio SHADOW: a would-be BLOCK still runs",
    observed.isError !== true && JSON.stringify(observed.content).includes("refunded 500000"),
    observed,
  );
  await shadow.client.close();
  check(
    "stdio/stdio SHADOW: the call reached the server",
    JSON.stringify(reached(shadow.calls)) === JSON.stringify(["refund_payment"]),
    reached(shadow.calls),
  );

  // 2. stdio in front, streamable HTTP behind, the server's credential in a file.
  const credentialFile = join(work, "billing.credential");
  writeFileSync(credentialFile, `${CREDENTIAL_VALUE}\n`);
  const behind = await startHttpBilling({ header: CREDENTIAL_HEADER, value: CREDENTIAL_VALUE });
  try {
    const viaUrl = await session("ENFORCEMENT", [
      "--upstream",
      behind.url,
      "--upstream-credential",
      `${CREDENTIAL_HEADER}=${credentialFile}`,
    ]);
    await enforcement(viaUrl.client, "stdio/http", true);
    await viaUrl.client.close();
    check(
      "stdio/http ENFORCEMENT: only the read and the allowed call reached the server",
      JSON.stringify(behind.reached) === JSON.stringify(["get_payment", "refund_payment"]),
      behind.reached,
    );
    check(
      "stdio/http: every request carried a session and the revision after initialize",
      behind.headers
        .filter((headers) => headers["mcp-session-id"] !== undefined)
        .every((headers) => headers["mcp-protocol-version"] !== undefined) &&
        behind.headers.some((headers) => headers["mcp-session-id"] !== undefined),
      behind.headers.length,
    );
  } finally {
    await behind.close();
  }

  // 3. streamable HTTP in front (`/mcp` on agentsafe proxy) and behind.
  const upstreamHttp = await startHttpBilling({
    header: CREDENTIAL_HEADER,
    value: CREDENTIAL_VALUE,
  });
  let proxy: ChildProcess | null = null;
  try {
    const started = await gateway(upstreamHttp.url, credentialFile);
    proxy = started.process;
    const transport = new StreamableHTTPClientTransport(new URL(started.url));
    const client = new Client({ name: "interop-client", version: "0.1.0" });
    // The SDK's transport types its optional handlers loosely for exactOptionalPropertyTypes.
    await client.connect(transport as Transport);
    await enforcement(client, "http/http", false);
    check("http/http: the gateway named a session", transport.sessionId !== undefined, null);
    await transport.terminateSession();
    await client.close();
    check(
      "http/http ENFORCEMENT: only the read and the allowed call reached the server",
      JSON.stringify(upstreamHttp.reached) === JSON.stringify(["get_payment", "refund_payment"]),
      upstreamHttp.reached,
    );
  } finally {
    proxy?.kill();
    await upstreamHttp.close();
  }
} finally {
  await authority.stop();
  rmSync(work, { recursive: true, force: true });
}

process.stdout.write(
  failures === 0 ? "interop: all checks passed\n" : `interop: ${failures} check(s) failed\n`,
);
process.exitCode = failures === 0 ? 0 : 1;
