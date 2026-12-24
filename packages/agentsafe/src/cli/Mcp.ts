import { spawn, type ChildProcess } from "node:child_process";
import { isAbsolute, resolve } from "node:path";
import process from "node:process";
import type { Readable } from "node:stream";
import {
  AuditRecorder,
  DecionisGate,
  DecionisGrantVerifier,
  McpProfileError,
  McpToolProfile,
  ShadowPipeline,
  type AuthorizationVerifier,
  type DecisionAuthority,
  type EdgeEngine,
  type JsonObject,
  type KernelJwks,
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
import { HashChain, type ChainFields } from "../audit/HashChain.js";
import { OwnPolicyRefused, startOwnPolicy, type OwnPolicyAuthority } from "../edge/OwnPolicy.js";
import { EVIDENCE_STREAM, HashChainedAuditSink } from "../audit/HashChainedAuditSink.js";
import { EgressPolicy } from "../egress/EgressPolicy.js";
import { GuardedFetch } from "../egress/GuardedFetch.js";
import type { EscalationConfig } from "../config/ExecutorConfig.js";
import { startDemoAuthority, type DemoAuthorityHandle } from "../gateway/DemoAuthority.js";
import { GATEWAY_STREAM } from "../gateway/Gateway.js";
import {
  DEFAULT_AUTHORITY_ENDPOINT,
  GatewayConfigError,
  LOCAL_TENANT_ID,
  checkedUpstreamUrl,
  credentialHeaderAllowed,
  parseBoolean,
} from "../gateway/GatewayConfig.js";
import { Upstream } from "../gateway/Upstream.js";
import { SecurityEvents } from "../incident/SecurityEvents.js";
import { EscalationResolver } from "../service/EscalationResolver.js";
import { packageVersion } from "../Version.js";
import {
  ArgumentError,
  optionValue,
  optionValues,
  parseArguments,
  type ParsedArguments,
} from "./Arguments.js";
import type { CliFiles, CliProcess } from "./CliProcess.js";
import { readCredentials } from "./Credentials.js";
import { invocationCommand } from "./Invocation.js";
import {
  DEMO_PROFILE,
  DEMO_READS,
  DemoBillingServer,
  demoExclusiveOption,
  runDemoSession,
} from "./McpDemo.js";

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
    "evidence-file",
    "policy-bundle",
    "trust-jwks",
  ],
  flags: ["discover", "demo", "presence-managed"],
} as const;

/** The variable `--evidence-file` is read from when the option is absent. */
export const EVIDENCE_FILE_VARIABLE = "AGENTSAFE_EVIDENCE_FILE";

/**
 * The variables a child server does not inherit: the authority's key, its
 * organization and every other setting of this process's own.
 */
const WITHHELD_VARIABLE = /^(?:DECIONIS|AGENTSAFE)_/i;

/** The environment a child server starts with: this process's, less every `DECIONIS_` and `AGENTSAFE_` variable. */
export function upstreamEnvironment(
  env: Readonly<Record<string, string | undefined>>,
): Record<string, string | undefined> {
  return Object.fromEntries(Object.entries(env).filter(([name]) => !WITHHELD_VARIABLE.test(name)));
}

/** The variable that turns managed escalation on, as it does for the gateway. */
export const PRESENCE_MANAGED_VARIABLE = "AGENTSAFE_PRESENCE_MANAGED";

/**
 * Managed escalation as a hosted gateway runs it with `presence: { managed:
 * true }` and nothing else: Decionis orchestrates the approval with the
 * approvers the policy names, and this process holds no Presence credential.
 */
export const MANAGED_ESCALATION: EscalationConfig = {
  mode: "MANAGED",
  approverId: null,
  approverRole: null,
  requirements: { methods: ["WEBAUTHN"], level: "STANDARD" },
};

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
  /** Starts the upstream server with the environment it is given; `child_process.spawn` when absent. */
  readonly spawn?: (
    command: string,
    args: readonly string[],
    env: Record<string, string | undefined>,
  ) => ChildProcess;
  readonly demoAuthority?: () => Promise<DemoAuthorityHandle>;
  readonly authorityFetch?: typeof fetch;
  /** The transport under the guarded egress to a `--upstream` server; `node:http(s)` when absent. */
  readonly upstreamFetch?: typeof fetch;
  /** The built-in server `--demo` fronts; a new one when absent. */
  readonly demoServer?: () => DemoBillingServer;
  /** Builds the kernel your own policy is decided by; `@decionis/policy-kernel` when absent. */
  readonly loadKernel?: (trustAnchors: KernelJwks) => EdgeEngine;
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
    public readonly detail: Record<string, unknown>,
  ) {
    super(event);
    this.name = "McpStartRefusal";
  }
}

/** The authority an `agentsafe mcp` process asks, resolved the way the gateway resolves its own. */
interface ResolvedAuthority {
  readonly baseUrl: string;
  readonly apiKey: string;
  readonly tenantId: string;
  readonly allowInsecureLoopback: boolean;
  readonly demo: DemoAuthorityHandle | null;
}

const UUID = /^[\da-f]{8}-[\da-f]{4}-[1-8][\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/i;

/**
 * The authority a key names, read before any server starts. Null when there
 * is no key: the demo authority on loopback decides then, with a synthetic
 * policy, so in shadow only; it enforces only in front of `--demo`.
 */
function keyedAuthority(
  io: CliProcess,
  parsed: ParsedArguments,
  mode: McpProxyMode,
  presenceManaged: boolean,
): ResolvedAuthority | null {
  const credentials = readCredentials(io);
  const keyFile = io.env["DECIONIS_API_KEY_FILE"];
  const keyFromEnvironment = io.env["DECIONIS_API_KEY"];
  let keyFromFile: string | undefined;
  if (keyFile !== undefined) {
    const keyPath = resolve(io.cwd, keyFile);
    keyFromFile = io.files.read(keyPath)?.trim();
    if (!keyFromFile) {
      // The path and the directory, never the key: an MCP client starts this in a directory of its own.
      throw new McpStartRefusal("MCP_AUTHORITY_KEY_UNREADABLE", {
        setting: "DECIONIS_API_KEY_FILE",
        file: keyFile,
        resolved: keyPath,
        cwd: io.cwd,
        detail:
          keyFromFile === ""
            ? "the file holds no key"
            : isAbsolute(keyFile)
              ? "no file can be read at this path"
              : `use an absolute path; this process started in ${io.cwd}`,
      });
    }
  }
  const apiKey = keyFromEnvironment ?? keyFromFile ?? credentials?.apiKey;
  if (apiKey === undefined) {
    if (io.env["NODE_ENV"] === "production") {
      throw new McpStartRefusal("MCP_AUTHORITY_REQUIRED", {
        detail: "the local demo authority is refused in production; set DECIONIS_API_KEY",
      });
    }
    if (presenceManaged) {
      throw new McpStartRefusal("MCP_PRESENCE_INVALID", {
        setting: "--presence-managed",
        detail: "the demo authority holds; it orchestrates nothing; set DECIONIS_API_KEY",
      });
    }
    if (mode === "ENFORCEMENT") {
      throw new McpStartRefusal("MCP_AUTHORITY_DEMO_ENFORCING", {
        detail:
          "the local demo authority decides with a synthetic policy; it enforces only in front of --demo. Run --mode SHADOW to try it, or set DECIONIS_API_KEY (agentsafe login) to enforce",
      });
    }
    return null;
  }
  // A provisional login's key, used because no other key was given.
  if (
    credentials?.provisional === true &&
    keyFromEnvironment === undefined &&
    keyFromFile === undefined &&
    mode === "ENFORCEMENT"
  ) {
    throw new McpStartRefusal("MCP_AUTHORITY_SHADOW_ONLY", {
      detail:
        "the stored login is a provisional workspace, which evaluates in shadow only; run agentsafe login with a key from your Decionis organization to enforce",
    });
  }
  const tenantId =
    optionValue(parsed, "tenant") ?? io.env["DECIONIS_TENANT_ID"]?.trim() ?? credentials?.tenantId;
  if (!UUID.test(String(tenantId))) {
    throw new McpStartRefusal("MCP_TENANT_REQUIRED", {
      setting: "--tenant or DECIONIS_TENANT_ID",
      detail: "the key's organization id, a UUID",
    });
  }
  const allowInsecureLoopback =
    io.env["DECIONIS_ALLOW_INSECURE_LOOPBACK"] === "true" && io.env["NODE_ENV"] !== "production";
  return {
    baseUrl: io.env["DECIONIS_API_URL"] ?? credentials?.endpoint ?? DEFAULT_AUTHORITY_ENDPOINT,
    apiKey,
    tenantId: tenantId as string,
    allowInsecureLoopback,
    demo: null,
  };
}

/** The demo authority on loopback, with its synthetic policy. */
async function localAuthority(dependencies: McpDependencies): Promise<ResolvedAuthority> {
  const demo = await (dependencies.demoAuthority ?? startDemoAuthority)();
  return {
    baseUrl: demo.baseUrl,
    apiKey: demo.apiKey,
    tenantId: LOCAL_TENANT_ID,
    allowInsecureLoopback: true,
    demo,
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
 * Whether a server marks a tool read-only: `readOnlyHint` true and
 * `destructiveHint` not true. A hint is the server's claim about itself, so it
 * only proposes a `--read`; a person still decides.
 */
function hintedReadOnly(tool: Record<string, unknown>): boolean {
  const hints = tool["annotations"] as { readOnlyHint?: unknown; destructiveHint?: unknown } | null;
  return hints?.readOnlyHint === true && hints.destructiveHint !== true;
}

/**
 * What `--discover` tells the operator beside the skeleton: a `--read` line
 * for the tools the server marks read-only, and none for any other, so no
 * tool that changes something is handed out as a read.
 */
export function discoveryGuide(tools: readonly Record<string, unknown>[]): string {
  const name = (tool: Record<string, unknown>): string => String(tool["name"]);
  const reads = tools.filter(hintedReadOnly).map(name);
  const undecided = tools.filter((tool) => !hintedReadOnly(tool)).map(name);
  const lines = [
    "Every tool in the skeleton is unsorted, and the profile does not load until each one is. Keep each tool that changes something and fill in the four fields the profile needs: the profile's system, and each tool's action, target and consequential (the arguments a reviewer reads first; every argument is bound either way). Take each tool that changes nothing out of the profile and name it with --read.",
  ];
  if (reads.length > 0) {
    lines.push(
      "The server marks these read-only (readOnlyHint). A hint is the server's own claim: check each, take it out of the profile, and keep this line for the client entry:",
      `  ${reads.map((tool) => `--read ${tool}`).join(" ")}`,
    );
  }
  if (undecided.length > 0) {
    lines.push(
      "Decide each of these: govern it in the profile, or, if it changes nothing, take it out and name it with --read:",
      `  ${undecided.join(", ")}`,
    );
  }
  return `${lines.join("\n")}\n`;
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
 *
 * `--demo` puts the built-in synthetic server and its profile in place of
 * both, and the local demo authority in place of any key or login; run in a
 * terminal, it plays an agent against itself and prints a summary
 * (`McpDemo.ts`).
 */
export async function runMcp(
  io: CliProcess,
  argv: readonly string[],
  dependencies: McpDependencies = {},
): Promise<void> {
  // Every line for the operator goes to stderr, and to the evidence file once one is open.
  let evidence: ((text: string) => void) | null = null;
  const log = (line: string): void => {
    io.stderr(`${line}\n`);
    evidence?.(`${line}\n`);
  };
  const refuse = (event: string, detail: Record<string, unknown> = {}, code = 2): void => {
    log(JSON.stringify({ event, ...detail }));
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
  const demoRun = parsed.options.get("demo") === true;
  if (demoRun) {
    const option = demoExclusiveOption(parsed);
    if (option !== null) {
      refuse("MCP_DEMO_EXCLUSIVE", {
        option,
        detail:
          "--demo brings its own server, profile and authority; it takes --mode and --actor only",
      });
      return;
    }
    if (io.env["NODE_ENV"] === "production") {
      refuse("MCP_AUTHORITY_REQUIRED", {
        detail: "--demo runs the local demo authority, which is refused in production",
      });
      return;
    }
  }
  const [command, ...commandArgs] = parsed.positionals;
  const upstreamRaw = optionValue(parsed, "upstream");
  if (!demoRun && command === undefined && upstreamRaw === undefined) {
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
  // Nothing real is behind the demo, and its refusals are the point: it enforces unless told not to.
  const modeValue = (
    optionValue(parsed, "mode") ?? (demoRun ? "ENFORCEMENT" : undefined)
  )?.toUpperCase();
  if (!discover && modeValue !== "SHADOW" && modeValue !== "ENFORCEMENT") {
    refuse("MCP_MODE_REQUIRED", {
      detail: demoRun
        ? "--mode SHADOW or --mode ENFORCEMENT; with --demo, ENFORCEMENT when none is given"
        : "--mode SHADOW or --mode ENFORCEMENT; there is no default",
    });
    return;
  }
  const mode: McpProxyMode = modeValue === "ENFORCEMENT" ? "ENFORCEMENT" : "SHADOW";
  // Managed escalation, read as the gateway reads it. The demo ignores the
  // variable, as it ignores any key: its authority orchestrates nothing.
  let presenceManaged = false;
  if (!demoRun && !discover) {
    try {
      presenceManaged =
        parsed.options.get("presence-managed") === true ||
        parseBoolean(io.env[PRESENCE_MANAGED_VARIABLE], PRESENCE_MANAGED_VARIABLE) === true;
    } catch {
      // A value other than true or false, refused as the gateway refuses it.
      refuse("MCP_PRESENCE_INVALID", {
        setting: PRESENCE_MANAGED_VARIABLE,
        detail: "true or false",
      });
      return;
    }
    if (presenceManaged && mode === "SHADOW") {
      refuse("MCP_PRESENCE_INVALID", {
        setting: "--presence-managed",
        detail: "shadow never escalates",
      });
      return;
    }
  }
  // Your own policy: the kernel decides on a bundle you signed, with no key.
  const policyBundle = optionValue(parsed, "policy-bundle");
  const trustJwks = optionValue(parsed, "trust-jwks");
  const ownPolicy = policyBundle !== undefined || trustJwks !== undefined;
  let ownTenant = LOCAL_TENANT_ID;
  if (ownPolicy && !discover) {
    if (policyBundle === undefined || trustJwks === undefined) {
      refuse("MCP_POLICY_INVALID", {
        setting: policyBundle === undefined ? "--policy-bundle" : "--trust-jwks",
        detail: "your own policy needs its signed bundle and the JWKS that trusts its key",
      });
      return;
    }
    if (presenceManaged) {
      refuse("MCP_PRESENCE_INVALID", {
        setting: "--presence-managed",
        detail: "Presence escalation is resolved by Decionis; your own policy has no key",
      });
      return;
    }
    const tenant = optionValue(parsed, "tenant") ?? io.env["DECIONIS_TENANT_ID"]?.trim();
    if (tenant !== undefined) {
      if (!UUID.test(tenant)) {
        refuse("MCP_TENANT_REQUIRED", {
          setting: "--tenant or DECIONIS_TENANT_ID",
          detail: "the organization your policy was signed for (policy sign --org), a UUID",
        });
        return;
      }
      ownTenant = tenant;
    }
  }
  if (demoRun && io.isTTY) {
    // A person at a terminal: the same command, serving an agent in this process.
    await runDemoSession(io, {
      mode,
      runtime: packageVersion(),
      command: invocationCommand(io.env),
      server: dependencies.demoServer?.() ?? new DemoBillingServer(),
      serve: async (served, agent, server) =>
        await runMcp(served, argv, { ...dependencies, agent, demoServer: () => server }),
    });
    return;
  }
  const reads = new Set(demoRun ? DEMO_READS : optionValues(parsed, "read"));
  let profile: McpToolProfile | null = null;
  const profileFile = optionValue(parsed, "profile");
  if (demoRun) {
    profile = McpToolProfile.parse(DEMO_PROFILE);
  } else if (!discover) {
    if (profileFile === undefined) {
      refuse("MCP_PROFILE_REQUIRED", { detail: "--profile <agent-safe.profile.mcp/1 file>" });
      return;
    }
    const resolved = resolve(io.cwd, profileFile);
    const text = io.files.read(resolved);
    if (text === null) {
      refuse("MCP_PROFILE_UNREADABLE", {
        file: profileFile,
        resolved,
        cwd: io.cwd,
        detail: isAbsolute(profileFile)
          ? "no file can be read at this path"
          : `use an absolute path; this process started in ${io.cwd}`,
      });
      return;
    }
    try {
      profile = McpToolProfile.parse(JSON.parse(text));
    } catch (error) {
      refuse(
        "MCP_PROFILE_INVALID",
        error instanceof McpProfileError
          ? { file: profileFile, detail: error.detail, errors: error.errors }
          : { file: profileFile, detail: "not JSON" },
      );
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

  // The authority's settings are checked before any server starts; the demo's needs none.
  let keyed: ResolvedAuthority | null = null;
  if (!demoRun && !discover && !ownPolicy) {
    try {
      keyed = keyedAuthority(io, parsed, mode, presenceManaged);
    } catch (error) {
      // Nothing else is thrown there: a key, its file and a login are read without throwing.
      const refusal = error as McpStartRefusal;
      refuse(refusal.event, refusal.detail);
      return;
    }
  }

  // What the audit contract has no event for (a hold, a refused resume, a
  // decision your own policy made), on the chain a gateway keeps for the same lines.
  const events = new HashChain(GATEWAY_STREAM);
  const link = (fields: Record<string, unknown>): void => {
    events.link({ at: new Date().toISOString(), ...fields } as ChainFields, log);
  };
  let own: OwnPolicyAuthority | null = null;
  if (ownPolicy && !discover) {
    try {
      own = await startOwnPolicy({
        bundleFile: resolve(io.cwd, policyBundle as string),
        jwksFile: resolve(io.cwd, trustJwks as string),
        mode,
        orgId: ownTenant,
        record: (record) => link(JSON.parse(JSON.stringify(record)) as Record<string, unknown>),
        ...(dependencies.loadKernel === undefined ? {} : { loadKernel: dependencies.loadKernel }),
      });
    } catch (error) {
      if (!(error instanceof OwnPolicyRefused)) throw error;
      refuse("MCP_POLICY_INVALID", {
        setting: error.setting,
        reason: error.reason,
        ...(error.detail === null ? {} : { detail: error.detail }),
      });
      return;
    }
  }

  // The evidence lines, kept in a file of the operator's as well as on stderr,
  // which an MCP client may rotate or prefix. Discovery decides nothing.
  const evidenceFile = optionValue(parsed, "evidence-file") ?? io.env[EVIDENCE_FILE_VARIABLE];
  if (evidenceFile !== undefined && !discover) {
    const setting = parsed.options.has("evidence-file")
      ? "--evidence-file"
      : EVIDENCE_FILE_VARIABLE;
    if (!isAbsolute(evidenceFile)) {
      refuse("MCP_EVIDENCE_FILE_INVALID", {
        setting,
        file: evidenceFile,
        detail: `use an absolute path; this process started in ${io.cwd}`,
      });
      return;
    }
    try {
      // A CliFiles without append throws a TypeError here, refused like any other.
      const append = io.files.append as NonNullable<CliFiles["append"]>;
      evidence = append(evidenceFile, 0o600);
    } catch (error) {
      refuse("MCP_EVIDENCE_FILE_INVALID", {
        setting,
        file: evidenceFile,
        detail: `cannot be opened for append (${(error as { code?: string }).code ?? "error"})`,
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
  const security = new SecurityEvents(log);
  let front: McpPeer | null = null;
  // The one notification relayed: the agent asks for the list again, and a
  // tool added upstream stays hidden until it is sorted.
  const onNotification = (method: string): void => {
    if (method === "notifications/tools/list_changed") front?.notify(method);
  };
  let child: ChildProcess | null = null;
  let upstream: McpClient;
  let upstreamEgress: GuardedFetch | null = null;
  if (demoRun) {
    // The built-in synthetic server, in this process.
    upstream = (dependencies.demoServer?.() ?? new DemoBillingServer()).client;
  } else if (upstreamUrl !== null) {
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
      ((file, args, env) => spawn(file, [...args], { stdio: ["pipe", "pipe", "inherit"], env }))
    )(command as string, commandArgs, upstreamEnvironment(io.env));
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
    own?.stop();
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
      log(
        JSON.stringify({
          event: "MCP_UPSTREAM_FAILED",
          detail: (error as { code?: string }).code ?? "SPAWN_FAILED",
        }),
      );
      finish(1);
    });
    child.on("exit", (code, signal) => {
      peer.close();
      if (!finished) {
        log(JSON.stringify({ event: "MCP_UPSTREAM_EXITED", code, signal }));
        finish(1);
      }
    });
    if (child.stdout === null) {
      refuse("MCP_UPSTREAM_FAILED", { detail: "no stdout" }, 1);
      return;
    }
    pipeLines(child.stdout, peer);
  }

  // The name the server gives itself, else how it was reached; the demo's always names itself.
  let serverName: string;
  try {
    const opened = await initializeUpstream(upstream, packageVersion());
    serverName = opened.serverName ?? command ?? new URL(upstreamUrl as string).host;
  } catch (error) {
    if (error instanceof McpUpstreamRefused && error.message === "MCP_UPSTREAM_PROTOCOL") {
      log(
        JSON.stringify({
          event: "MCP_UPSTREAM_PROTOCOL",
          detail: "the server answered initialize with a revision this proxy does not speak",
          versions: MCP_PROTOCOL_VERSIONS,
        }),
      );
      finish(1);
      return;
    }
    log(
      JSON.stringify({
        event: "MCP_UPSTREAM_UNAVAILABLE",
        detail:
          error instanceof McpRpcError ||
          error instanceof McpPeerLost ||
          error instanceof McpUpstreamRefused
            ? error.message
            : "MCP_UPSTREAM_FAILED",
      }),
    );
    finish(1);
    return;
  }

  if (discover) {
    try {
      const tools = await listUpstreamTools(upstream);
      io.stdout(`${JSON.stringify(profileSkeleton(serverName, tools), null, 2)}\n`);
      io.stderr(discoveryGuide(tools));
      finish(0);
    } catch {
      io.stderr(`${JSON.stringify({ event: "MCP_UPSTREAM_UNAVAILABLE" })}\n`);
      finish(1);
    }
    return;
  }

  // Your own policy asks no one. Otherwise the demo asks the demo authority
  // whatever key or login this machine holds, and a key asks Decionis.
  let decider: DecisionAuthority;
  let grants: AuthorizationVerifier;
  let gate: DecionisGate | null = null;
  let tenantId: string;
  let authorityName: string;
  if (own !== null) {
    decider = own.authority;
    grants = own.verifier;
    tenantId = ownTenant;
    authorityName = "local/policy";
  } else {
    const authority = keyed ?? (await localAuthority(dependencies));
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
    gate = new DecionisGate({
      ...connection,
      mode,
      source: { example: `agentsafe-mcp@${packageVersion()}` },
    });
    decider = gate;
    grants = new DecionisGrantVerifier(connection);
    tenantId = authority.tenantId;
    authorityName = authority.demo === null ? "decionis" : "local/demo";
  }
  // Every step of every governed call is a chained evidence line, on stderr.
  const audit = new AuditRecorder({
    sink: new HashChainedAuditSink(log, new HashChain(EVIDENCE_STREAM)),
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
    authority: decider,
    verifier: grants,
    tenantId,
    actor: { id: actorId, type: "AI_AGENT", runtime: "mcp" },
    audit,
    // With managed escalation, a held call is resumed when the agent makes it again.
    ...(presenceManaged && gate !== null
      ? { escalation: new EscalationResolver(MANAGED_ESCALATION, gate, audit, {}, null, gate) }
      : {}),
    // Your own policy: nobody can approve an ESCALATE here, and the model is told so.
    ...(own === null ? {} : { approver: "none" as const }),
    link: (fields) => events.link({ at: new Date().toISOString(), ...fields }, log),
  });
  const proxy = new McpProxy({
    mode,
    upstream,
    guard,
    reads,
    ...(mode === "SHADOW" ? { shadow: new ShadowPipeline(decider, { audit }) } : {}),
    ...(subject === undefined ? {} : { session: { subject } }),
    serverInfo: { name: "agentsafe", version: packageVersion() },
    onCall: (event) => log(JSON.stringify(event)),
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
  log(
    JSON.stringify({
      event: "MCP_STARTED",
      mode,
      authority: authorityName,
      upstream: serverName,
      upstreamTransport: demoRun
        ? "in-process"
        : upstreamUrl === null
          ? "stdio"
          : "streamable-http",
      governed: governedProfile.tools(),
      reads: [...reads],
      escalation: presenceManaged ? "MANAGED" : "NONE",
      // Absent from the line when there is none: JSON has no undefined.
      evidenceFile,
    }),
  );
  pipeLines(agent.input, front);
  agent.input.on("end", () => {
    ended = true;
    if (inFlight === 0) void proxy.idle().then(() => finish(0));
  });
  io.onSignal("SIGTERM", () => finish(0));
  io.onSignal("SIGINT", () => finish(0));
}
