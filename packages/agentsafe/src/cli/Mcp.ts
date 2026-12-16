import { spawn, type ChildProcess } from "node:child_process";
import { resolve } from "node:path";
import process from "node:process";
import type { Readable } from "node:stream";
import {
  AuditRecorder,
  DecionisGate,
  DecionisGrantVerifier,
  McpProfileError,
  McpToolProfile,
  ShadowPipeline,
  type JsonObject,
} from "@decionis/agent-safe-pipeline";
import { McpGuard } from "../adapters/mcp/McpGuard.js";
import {
  LineSplitter,
  MAX_MESSAGE_BYTES,
  MCP_PROTOCOL_VERSIONS,
} from "../adapters/mcp/McpJsonRpc.js";
import { McpHttpClient } from "../adapters/mcp/McpHttpClient.js";
import {
  McpPeer,
  McpPeerLost,
  McpRpcError,
  McpUpstreamRefused,
  type McpClient,
} from "../adapters/mcp/McpPeer.js";
import {
  McpProxy,
  MAX_TOOL_LIST_PAGES,
  initializeUpstream,
  upstreamInvoke,
  type McpProxyMode,
} from "../adapters/mcp/McpProxy.js";
import { HashChain } from "../audit/HashChain.js";
import { EVIDENCE_STREAM, HashChainedAuditSink } from "../audit/HashChainedAuditSink.js";
import { EgressPolicy } from "../egress/EgressPolicy.js";
import { GuardedFetch } from "../egress/GuardedFetch.js";
import { startDemoAuthority, type DemoAuthorityHandle } from "../gateway/DemoAuthority.js";
import {
  DEFAULT_AUTHORITY_ENDPOINT,
  GatewayConfigError,
  LOCAL_TENANT_ID,
  checkedUpstreamUrl,
  credentialHeaderAllowed,
} from "../gateway/GatewayConfig.js";
import { Upstream } from "../gateway/Upstream.js";
import { SecurityEvents } from "../incident/SecurityEvents.js";
import { packageVersion } from "../Version.js";
import {
  ArgumentError,
  optionValue,
  optionValues,
  parseArguments,
  type ParsedArguments,
} from "./Arguments.js";
import type { CliProcess } from "./CliProcess.js";
import { readCredentials } from "./Credentials.js";

export const MCP_ARGUMENTS = {
  valued: [
    "mode",
    "profile",
    "read",
    "actor",
    "tenant",
    "subject",
    "upstream",
    "upstream-credential",
  ],
  flags: ["discover"],
} as const;

/** The actor an intent names when `--actor` and `AGENTSAFE_MCP_ACTOR` say nothing. */
export const DEFAULT_MCP_ACTOR = "mcp-agent";

/** How long the upstream server has to answer `initialize`, and then each request. */
export const UPSTREAM_TIMEOUT_MS = 60_000;

/**
 * The most a streamable-HTTP upstream's answer may hold: one message at the
 * framing's bound, and room for the notifications an event stream carries
 * before it.
 */
export const UPSTREAM_MAX_RESPONSE_BYTES = 2 * MAX_MESSAGE_BYTES;

/** The ends of a byte stream the command reads lines from and writes lines to. */
export interface McpStreams {
  readonly input: Readable;
  readonly output: (line: string) => void;
}

export interface McpDependencies {
  /** The agent's side: this process's stdin and stdout when absent. */
  readonly agent?: McpStreams;
  /** Starts the upstream server; `child_process.spawn` when absent. */
  readonly spawn?: (command: string, args: readonly string[]) => ChildProcess;
  readonly demoAuthority?: () => Promise<DemoAuthorityHandle>;
  readonly authorityFetch?: typeof fetch;
  /** The transport under the guarded egress to a `--upstream` server; `node:http(s)` when absent. */
  readonly upstreamFetch?: typeof fetch;
}

/** `--upstream-credential <header>=<file>`, checked: the header and the file its value is read from. */
interface UpstreamCredential {
  readonly header: string;
  readonly file: string;
}

/** A refusal to start: one JSON line on stderr, naming the setting and never a value. */
class McpStartRefusal extends Error {
  public constructor(
    public readonly event: string,
    public readonly detail: Record<string, unknown> = {},
    public readonly exitCode = 2,
  ) {
    super(event);
    this.name = "McpStartRefusal";
  }
}

/** The authority an `agentsafe mcp` process asks, resolved the way the gateway resolves its own. */
interface ResolvedAuthority {
  readonly kind: "LOCAL" | "DECIONIS";
  readonly baseUrl: string;
  readonly apiKey: string;
  readonly tenantId: string;
  readonly allowInsecureLoopback: boolean;
  readonly demo: DemoAuthorityHandle | null;
}

const UUID = /^[\da-f]{8}-[\da-f]{4}-[1-8][\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/i;

async function resolveAuthority(
  io: CliProcess,
  parsed: ParsedArguments,
  mode: McpProxyMode,
  dependencies: McpDependencies,
): Promise<ResolvedAuthority> {
  const credentials = readCredentials(io);
  const keyFile = io.env["DECIONIS_API_KEY_FILE"];
  const keyFromEnvironment = io.env["DECIONIS_API_KEY"];
  const keyFromFile =
    keyFile === undefined ? undefined : io.files.read(resolve(io.cwd, keyFile))?.trim();
  if (keyFile !== undefined && (keyFromFile === undefined || keyFromFile.length === 0)) {
    throw new McpStartRefusal("MCP_AUTHORITY_KEY_UNREADABLE", { setting: "DECIONIS_API_KEY_FILE" });
  }
  const apiKey = keyFromEnvironment ?? keyFromFile ?? credentials?.apiKey;
  if (apiKey === undefined) {
    // No key: the demo authority on loopback, with its synthetic policy.
    if (io.env["NODE_ENV"] === "production") {
      throw new McpStartRefusal("MCP_AUTHORITY_REQUIRED", {
        detail: "the local demo authority is refused in production; set DECIONIS_API_KEY",
      });
    }
    const demo = await (dependencies.demoAuthority ?? startDemoAuthority)();
    return {
      kind: "LOCAL",
      baseUrl: demo.baseUrl,
      apiKey: demo.apiKey,
      tenantId: LOCAL_TENANT_ID,
      allowInsecureLoopback: true,
      demo,
    };
  }
  const fromLogin = keyFromEnvironment === undefined && keyFromFile === undefined;
  if (fromLogin && credentials?.provisional === true && mode === "ENFORCEMENT") {
    throw new McpStartRefusal("MCP_AUTHORITY_SHADOW_ONLY", {
      detail:
        "the stored login is a provisional workspace, which evaluates in shadow only; run agentsafe login with a key from your Decionis organization to enforce",
    });
  }
  const tenantId =
    optionValue(parsed, "tenant") ?? io.env["DECIONIS_TENANT_ID"]?.trim() ?? credentials?.tenantId;
  if (tenantId === undefined || tenantId === null || !UUID.test(tenantId)) {
    throw new McpStartRefusal("MCP_TENANT_REQUIRED", {
      setting: "--tenant or DECIONIS_TENANT_ID",
      detail: "the key's organization id, a UUID",
    });
  }
  const allowInsecureLoopback =
    io.env["DECIONIS_ALLOW_INSECURE_LOOPBACK"] === "true" && io.env["NODE_ENV"] !== "production";
  return {
    kind: "DECIONIS",
    baseUrl: io.env["DECIONIS_API_URL"] ?? credentials?.endpoint ?? DEFAULT_AUTHORITY_ENDPOINT,
    apiKey,
    tenantId,
    allowInsecureLoopback,
    demo: null,
  };
}

/** Lines from a readable stream, fed to `peer`, each bounded. */
function pipeLines(stream: Readable, peer: McpPeer): void {
  const splitter = new LineSplitter(
    (line) => peer.receive(line),
    () => peer.overflow(),
  );
  stream.setEncoding("utf8");
  stream.on("data", (chunk: string) => splitter.push(chunk));
}

/** The upstream server's tools, every page, for `--discover`. */
async function listUpstreamTools(upstream: McpClient): Promise<Record<string, unknown>[]> {
  const tools: Record<string, unknown>[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < MAX_TOOL_LIST_PAGES; page += 1) {
    const answer = (await upstream.request(
      "tools/list",
      cursor === undefined ? undefined : { cursor },
    )) as { tools?: unknown; nextCursor?: unknown } | undefined;
    for (const tool of Array.isArray(answer?.tools) ? answer.tools : []) {
      if (
        typeof tool === "object" &&
        tool !== null &&
        typeof (tool as { name?: unknown }).name === "string"
      ) {
        tools.push(tool as Record<string, unknown>);
      }
    }
    if (typeof answer?.nextCursor !== "string" || answer.nextCursor.length === 0) break;
    cursor = answer.nextCursor;
  }
  return tools;
}

const ARGUMENT_TYPES = new Set(["string", "number", "integer", "boolean", "array", "object"]);

/**
 * A profile skeleton for every upstream tool: the arguments read from each
 * tool's input schema, and everything a person must decide left empty, so
 * the skeleton does not parse until someone has sorted it.
 */
export function profileSkeleton(
  serverName: string,
  tools: readonly Record<string, unknown>[],
): Record<string, unknown> {
  const server = serverName.toLowerCase().replace(/[^a-z0-9]/g, "") || "server";
  const name = /^[a-z]/.test(server) ? server : `s${server}`;
  return {
    profile: "agent-safe.profile.mcp/1",
    id: `${name}/mcp/v1`,
    title: `${serverName} MCP server`,
    system: "",
    tools: tools.map((tool) => {
      const schema = tool["inputSchema"] as
        { properties?: Record<string, { type?: unknown }>; required?: unknown } | undefined;
      const required = new Set(Array.isArray(schema?.required) ? schema.required : []);
      const properties = schema?.properties ?? {};
      return {
        tool: tool["name"],
        action: "",
        operation: tool["name"],
        summary: typeof tool["description"] === "string" ? tool["description"].slice(0, 300) : "",
        target: "",
        consequential: [],
        arguments: Object.fromEntries(
          Object.entries(properties).map(([argument, definition]) => [
            argument,
            {
              type:
                typeof definition.type === "string" && ARGUMENT_TYPES.has(definition.type)
                  ? definition.type
                  : "string",
              ...(required.has(argument) ? { required: true } : {}),
            },
          ]),
        ),
      };
    }),
  };
}

/**
 * `--upstream-credential <header>=<file>`: null when absent, the refusal's
 * event when it cannot be used. The header follows the gateway's rule for an
 * upstream credential; the file must hold one header value now, and is read
 * again at each request.
 */
function upstreamCredential(
  io: CliProcess,
  raw: string | undefined,
): UpstreamCredential | null | string {
  if (raw === undefined) return null;
  const split = raw.indexOf("=");
  const header = split === -1 ? "" : raw.slice(0, split).trim().toLowerCase();
  const file = split === -1 ? "" : raw.slice(split + 1).trim();
  if (header.length === 0 || file.length === 0 || !credentialHeaderAllowed(header, null)) {
    return "MCP_UPSTREAM_CREDENTIAL_INVALID";
  }
  const path = resolve(io.cwd, file);
  const value = io.files.read(path)?.trim();
  if (value === undefined) return "MCP_UPSTREAM_CREDENTIAL_UNREADABLE";
  if (value.length === 0 || !Upstream.isHeaderValue(value))
    return "MCP_UPSTREAM_CREDENTIAL_INVALID";
  return { header, file: path };
}

/**
 * `agentsafe mcp`: an MCP server over this process's stdio, in front of one
 * MCP server: started as a child process, or reached over streamable HTTP
 * with `--upstream` (ADR 0013). stdout is the MCP transport, so every line
 * for the operator goes to stderr.
 */
export async function runMcp(
  io: CliProcess,
  argv: readonly string[],
  dependencies: McpDependencies = {},
): Promise<void> {
  const refuse = (event: string, detail: Record<string, unknown> = {}, code = 2): void => {
    io.stderr(`${JSON.stringify({ event, ...detail })}\n`);
    io.exit(code);
  };
  let parsed: ParsedArguments;
  try {
    parsed = parseArguments(argv, MCP_ARGUMENTS);
  } catch (error) {
    if (error instanceof ArgumentError) {
      refuse("MCP_ARGUMENTS_INVALID", { code: error.code, option: error.option });
      return;
    }
    throw error;
  }
  const [command, ...commandArgs] = parsed.positionals;
  const upstreamRaw = optionValue(parsed, "upstream");
  if (command === undefined && upstreamRaw === undefined) {
    refuse("MCP_UPSTREAM_REQUIRED", {
      detail:
        "name the server after --: agentsafe mcp ... -- node server.js, or with --upstream <url>",
    });
    return;
  }
  if (command !== undefined && upstreamRaw !== undefined) {
    refuse("MCP_UPSTREAM_AMBIGUOUS", {
      detail: "name the server after -- or with --upstream, not both",
    });
    return;
  }
  let upstreamUrl: string | null = null;
  if (upstreamRaw !== undefined) {
    try {
      // The gateway's own rule for an upstream: https, or plain http on loopback.
      upstreamUrl = checkedUpstreamUrl(upstreamRaw, false, "--upstream");
    } catch (error) {
      if (!(error instanceof GatewayConfigError)) throw error;
      refuse("MCP_UPSTREAM_INVALID", { setting: "--upstream", detail: error.message });
      return;
    }
  }
  const credential = upstreamCredential(io, optionValue(parsed, "upstream-credential"));
  if (typeof credential === "string") {
    refuse(credential, { setting: "--upstream-credential" });
    return;
  }
  if (credential !== null && upstreamUrl === null) {
    refuse("MCP_UPSTREAM_CREDENTIAL_INVALID", {
      setting: "--upstream-credential",
      detail: "only with --upstream; a child process takes its credentials from the environment",
    });
    return;
  }
  const discover = parsed.options.get("discover") === true;
  const modeValue = optionValue(parsed, "mode")?.toUpperCase();
  if (!discover && modeValue !== "SHADOW" && modeValue !== "ENFORCEMENT") {
    refuse("MCP_MODE_REQUIRED", {
      detail: "--mode SHADOW or --mode ENFORCEMENT; there is no default",
    });
    return;
  }
  const mode: McpProxyMode = modeValue === "ENFORCEMENT" ? "ENFORCEMENT" : "SHADOW";
  const reads = new Set(optionValues(parsed, "read"));
  let profile: McpToolProfile | null = null;
  const profileFile = optionValue(parsed, "profile");
  if (!discover) {
    if (profileFile === undefined) {
      refuse("MCP_PROFILE_REQUIRED", { detail: "--profile <agent-safe.profile.mcp/1 file>" });
      return;
    }
    const text = io.files.read(resolve(io.cwd, profileFile));
    if (text === null) {
      refuse("MCP_PROFILE_UNREADABLE", { file: profileFile });
      return;
    }
    try {
      profile = McpToolProfile.parse(JSON.parse(text));
    } catch (error) {
      refuse("MCP_PROFILE_INVALID", {
        file: profileFile,
        detail: error instanceof McpProfileError ? error.detail : "not JSON",
      });
      return;
    }
    const both = profile.tools().filter((tool) => reads.has(tool));
    if (both.length > 0) {
      refuse("MCP_READ_GOVERNED", {
        tools: both,
        detail: "a tool is either governed by the profile or named with --read, not both",
      });
      return;
    }
  }

  const agent: McpStreams = dependencies.agent ?? {
    input: process.stdin,
    output: (line: string) => {
      process.stdout.write(`${line}\n`);
    },
  };
  const security = new SecurityEvents((line) => io.stderr(`${line}\n`));
  let front: McpPeer | null = null;
  // The one notification relayed: the agent asks for the list again, and a
  // tool added upstream stays hidden until it is sorted.
  const onNotification = (method: string): void => {
    if (method === "notifications/tools/list_changed") front?.notify(method);
  };
  let child: ChildProcess | null = null;
  let upstream: McpClient;
  let upstreamEgress: GuardedFetch | null = null;
  if (upstreamUrl !== null) {
    // A streamable-HTTP server, through the guarded egress sealed to its one origin.
    upstreamEgress = new GuardedFetch({
      policy: new EgressPolicy([
        { origin: new URL(upstreamUrl).origin, pathPrefixes: ["/"], ca: null, pins: [] },
      ]),
      events: security,
      maxResponseBytes: UPSTREAM_MAX_RESPONSE_BYTES,
      timeoutMs: UPSTREAM_TIMEOUT_MS + 1_000,
      // The server's TLS is its operator's to fix: a refused handshake is the
      // call's failure, not this process's security event.
      reportTls: false,
      ...(dependencies.upstreamFetch === undefined
        ? {}
        : { transport: dependencies.upstreamFetch }),
    });
    upstream = new McpHttpClient({
      url: upstreamUrl,
      fetch: upstreamEgress.fetch,
      timeoutMs: UPSTREAM_TIMEOUT_MS,
      onNotification,
      ...(credential === null
        ? {}
        : {
            credential: {
              header: credential.header,
              // Read at the moment of use, so a rotated file takes effect at once.
              value: () => io.files.read(credential.file)?.trim() ?? "",
            },
          }),
    });
  } else {
    // A child process, spoken to as an MCP client over its stdio.
    const started = (
      dependencies.spawn ??
      ((file, args) =>
        spawn(file, [...args], { stdio: ["pipe", "pipe", "inherit"], env: { ...io.env } }))
    )(command as string, commandArgs);
    child = started;
    upstream = new McpPeer(
      (line) => {
        started.stdin?.write(`${line}\n`);
      },
      { timeoutMs: UPSTREAM_TIMEOUT_MS, onNotification },
    );
  }
  let demo: DemoAuthorityHandle | null = null;
  let finished = false;
  const finish = (code: number): void => {
    if (finished) return;
    finished = true;
    upstream.close();
    front?.close();
    if (child !== null && child.exitCode === null) child.kill();
    // The upstream session's DELETE goes out before the egress it travels on is closed.
    void Promise.all([
      demo?.stop() ?? Promise.resolve(),
      upstream instanceof McpHttpClient ? upstream.ended() : Promise.resolve(),
    ]).finally(() => {
      upstreamEgress?.close();
      io.exit(code);
    });
  };
  if (child !== null) {
    const peer = upstream as McpPeer;
    child.on("error", (error) => {
      io.stderr(
        `${JSON.stringify({ event: "MCP_UPSTREAM_FAILED", detail: (error as { code?: string }).code ?? "SPAWN_FAILED" })}\n`,
      );
      finish(1);
    });
    child.on("exit", (code, signal) => {
      peer.close();
      if (!finished) {
        io.stderr(`${JSON.stringify({ event: "MCP_UPSTREAM_EXITED", code, signal })}\n`);
        finish(1);
      }
    });
    if (child.stdout === null) {
      refuse("MCP_UPSTREAM_FAILED", { detail: "no stdout" }, 1);
      return;
    }
    pipeLines(child.stdout, peer);
  }

  let serverName = command ?? new URL(upstreamUrl as string).host;
  try {
    const opened = await initializeUpstream(upstream, packageVersion());
    if (opened.serverName !== null) serverName = opened.serverName;
  } catch (error) {
    if (error instanceof McpUpstreamRefused && error.message === "MCP_UPSTREAM_PROTOCOL") {
      io.stderr(
        `${JSON.stringify({ event: "MCP_UPSTREAM_PROTOCOL", detail: "the server answered initialize with a revision this proxy does not speak", versions: MCP_PROTOCOL_VERSIONS })}\n`,
      );
      finish(1);
      return;
    }
    io.stderr(
      `${JSON.stringify({ event: "MCP_UPSTREAM_UNAVAILABLE", detail: error instanceof McpRpcError || error instanceof McpPeerLost || error instanceof McpUpstreamRefused ? error.message : "MCP_UPSTREAM_FAILED" })}\n`,
    );
    finish(1);
    return;
  }

  if (discover) {
    try {
      const tools = await listUpstreamTools(upstream);
      io.stdout(`${JSON.stringify(profileSkeleton(serverName, tools), null, 2)}\n`);
      io.stderr(
        `Every tool is unassigned. Keep each tool that changes something in the profile and fill in its action, target and system; name each tool that changes nothing with --read:\n  ${tools.map((tool) => `--read ${String(tool["name"])}`).join(" ")}\n`,
      );
      finish(0);
    } catch {
      io.stderr(`${JSON.stringify({ event: "MCP_UPSTREAM_UNAVAILABLE" })}\n`);
      finish(1);
    }
    return;
  }

  let authority: ResolvedAuthority;
  try {
    authority = await resolveAuthority(io, parsed, mode, dependencies);
  } catch (error) {
    if (error instanceof McpStartRefusal) {
      io.stderr(`${JSON.stringify({ event: error.event, ...error.detail })}\n`);
      finish(error.exitCode);
      return;
    }
    throw error;
  }
  demo = authority.demo;
  const egress = new GuardedFetch({
    policy: new EgressPolicy([
      { origin: new URL(authority.baseUrl).origin, pathPrefixes: ["/"], ca: null, pins: [] },
    ]),
    events: security,
    maxResponseBytes: 1024 * 1024,
    ...(dependencies.authorityFetch === undefined
      ? {}
      : { transport: dependencies.authorityFetch }),
  });
  const connection = {
    baseUrl: authority.baseUrl,
    apiKey: authority.apiKey,
    allowInsecureLoopback: authority.allowInsecureLoopback,
    fetch: egress.fetch,
  };
  const gate = new DecionisGate({
    ...connection,
    mode,
    source: { example: `agentsafe-mcp@${packageVersion()}` },
  });
  // Every step of every governed call is a chained evidence line, on stderr.
  const audit = new AuditRecorder({
    sink: new HashChainedAuditSink(
      (line) => io.stderr(`${line}\n`),
      new HashChain(EVIDENCE_STREAM),
    ),
    failurePolicy: "REQUIRE_BEFORE_EXECUTION",
  });
  const actorId =
    optionValue(parsed, "actor") ?? io.env["AGENTSAFE_MCP_ACTOR"] ?? DEFAULT_MCP_ACTOR;
  const subject = optionValue(parsed, "subject");
  const governedProfile = profile as McpToolProfile;
  const guard = new McpGuard({
    tools: governedProfile.tools().map((tool) => ({
      tool,
      invoke: upstreamInvoke(upstream, tool) as (args: JsonObject) => Promise<unknown>,
    })),
    profile: governedProfile,
    authority: gate,
    verifier: new DecionisGrantVerifier(connection),
    tenantId: authority.tenantId,
    actor: { id: actorId, type: "AI_AGENT", runtime: "mcp" },
    audit,
  });
  const proxy = new McpProxy({
    mode,
    upstream,
    guard,
    reads,
    ...(mode === "SHADOW" ? { shadow: new ShadowPipeline(gate, { audit }) } : {}),
    ...(subject === undefined ? {} : { session: { subject } }),
    serverInfo: { name: "agentsafe", version: packageVersion() },
    onCall: (event) => io.stderr(`${JSON.stringify(event)}\n`),
  });
  // A call in flight when the agent closes its end is let finish: stopping
  // the upstream server under a dispatched call would make its outcome unknown.
  let inFlight = 0;
  let ended = false;
  front = new McpPeer(agent.output, {
    onRequest: async (method, params) => {
      inFlight += 1;
      try {
        return await proxy.handle(method, params);
      } finally {
        inFlight -= 1;
        if (ended && inFlight === 0) void proxy.idle().then(() => finish(0));
      }
    },
  });
  io.stderr(
    `${JSON.stringify({
      event: "MCP_STARTED",
      mode,
      authority: authority.kind === "LOCAL" ? "local/demo" : "decionis",
      upstream: serverName,
      upstreamTransport: upstreamUrl === null ? "stdio" : "streamable-http",
      governed: governedProfile.tools(),
      reads: [...reads],
    })}\n`,
  );
  pipeLines(agent.input, front);
  agent.input.on("end", () => {
    ended = true;
    if (inFlight === 0) void proxy.idle().then(() => finish(0));
  });
  io.onSignal("SIGTERM", () => finish(0));
  io.onSignal("SIGINT", () => finish(0));
}
