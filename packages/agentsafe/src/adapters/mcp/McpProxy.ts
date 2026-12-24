import {
  ProviderRefusal,
  type JsonObject,
  type ShadowPipeline,
} from "@decionis/agent-safe-pipeline";
import {
  JSON_RPC_ERRORS,
  LATEST_MCP_PROTOCOL_VERSION,
  MCP_PROTOCOL_VERSIONS,
  negotiateProtocolVersion,
} from "./McpJsonRpc.js";
import { McpPeerLost, McpRpcError, McpUpstreamRefused, type McpClient } from "./McpPeer.js";
import type { McpGuard, McpRefusalOutcome, McpSession } from "./McpGuard.js";

/** The most pages of an upstream tool list this proxy reads before it stops asking. */
export const MAX_TOOL_LIST_PAGES = 50;

/** Whether the proxy decides calls (`ENFORCEMENT`) or only observes them (`SHADOW`). */
export type McpProxyMode = "SHADOW" | "ENFORCEMENT";

/** One line of what happened to a call, for the operator: never the arguments or the result. */
export interface McpCallEvent {
  readonly event: "MCP_CALL";
  readonly tool: string;
  readonly kind: "governed" | "read" | "unsorted";
  readonly mode: McpProxyMode;
  /** In enforcement, the verdict; in shadow, what would have been decided, or null. */
  readonly verdict: "ALLOW" | "BLOCK" | "ESCALATE" | null;
  /** Whether the call reached the upstream server; null when nobody can say. */
  readonly executed: boolean | null;
  readonly reason: string | null;
  readonly intentHash: string | null;
  readonly dossierId: string | null;
  /** For a call that did not run, whether trying again can change that. */
  readonly retry?: string;
  /** The call was the same call made again, and resumed the one held for a person. */
  readonly resumed?: true;
}

export interface McpProxyOptions {
  readonly mode: McpProxyMode;
  /** The upstream server, already initialized. */
  readonly upstream: McpClient;
  /** How the agent reached the proxy, as the intent records it: `stdio` unless said otherwise. */
  readonly transport?: "stdio" | "streamable-http";
  /**
   * Whether the agent is told when the tool list changes: true unless said
   * otherwise. False where the proxy has no channel to tell it on, as the
   * gateway's `/mcp`, which answers in JSON and opens no stream.
   */
  readonly listChanged?: boolean;
  /** Governs the tools a profile declares. */
  readonly guard: McpGuard;
  /** The tools forwarded without a decision, by name. */
  readonly reads: ReadonlySet<string>;
  /** Asks the authority beside a call in shadow; required in `SHADOW`. */
  readonly shadow?: ShadowPipeline;
  readonly session?: McpSession;
  readonly serverInfo: { readonly name: string; readonly version: string };
  readonly onCall?: (event: McpCallEvent) => void;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/**
 * A call's answer to the model when it did not run, in `governTool()`'s
 * fields, and, on an `ESCALATE`, whether it is held (`hold`).
 */
export function refusalResult(outcome: McpRefusalOutcome): Record<string, unknown> {
  return {
    content: [{ type: "text", text: refusalSentence(outcome) }],
    structuredContent: {
      verdict: outcome.verdict,
      executed: outcome.executed,
      retry: outcome.retry,
      reason: outcome.reason,
      intentHash: outcome.intentHash,
      dossierId: outcome.dossierId,
      ...(outcome.hold === undefined ? {} : { hold: outcome.hold }),
      ...(outcome.approver === undefined ? {} : { approver: outcome.approver }),
    },
    isError: true,
  };
}

/** What a held call's sentence says to do once it is approved. */
const SAME_CALL_AGAIN =
  "Do not retry until it is approved; then make the same call again, with the same arguments, and it runs once.";

/** One sentence a model can act on: what happened, and whether to try again. */
export function refusalSentence(outcome: McpRefusalOutcome): string {
  const why = `(${outcome.reason})`;
  switch (outcome.retry) {
    case "after-approval":
      if (outcome.hold === undefined) {
        return `Not run: this action needs a person's approval first ${why}. Do not retry until it is approved.`;
      }
      return outcome.resumed === true
        ? `Still not run: this action is waiting for a person's approval ${why}. ${SAME_CALL_AGAIN}`
        : `Not run: this action needs a person's approval first ${why}. ${SAME_CALL_AGAIN}`;
    case "reconcile":
      return outcome.executed === false
        ? `Not run by this call: the same call, approved, is being run by another request ${why}. Do not call it again; check its result instead.`
        : `The call was sent and its outcome is unknown ${why}. It may have taken effect: do not call it again; check its result instead.`;
    case "later":
      return `Not run: the decision could not be made right now ${why}. Nothing happened; it can be tried again later.`;
    case "never":
      if (outcome.verdict === "ESCALATE" && outcome.approver === "none") {
        return `Not run: the operator's own policy escalates this action; it is held, and nobody can approve it in this mode yet ${why}. Do not retry it.`;
      }
      if (outcome.verdict === "ESCALATE") {
        return `Not run: this action needs a person's approval, and no approval can resume it through this server ${why}. Do not retry it.`;
      }
      return outcome.verdict === "BLOCK"
        ? `Not run: policy refused this action ${why}. Do not retry it.`
        : `Not run ${why}. The same call will be refused the same way.`;
  }
}

/**
 * `agentsafe mcp`: an MCP server to the agent and an MCP client to one
 * upstream server (ADR 0013). The agent sees the tools a profile governs and
 * the tools named as reads; a governed call is decided before it reaches the
 * upstream server and forwarded once on `ALLOW`; a read is forwarded as is;
 * any other tool is neither listed nor called.
 *
 * Only tools: the proxy advertises the `tools` capability and answers
 * `initialize`, `ping`, `tools/list` and `tools/call`. Everything else is
 * `METHOD_NOT_FOUND`, so nothing outside a tool call reaches the upstream
 * server through it.
 */
export class McpProxy {
  /** Shadow observations not yet settled; each is bounded by the pipeline's own timeout. */
  private readonly observations = new Set<Promise<void>>();

  public constructor(private readonly options: McpProxyOptions) {
    if (options.mode === "SHADOW" && options.shadow === undefined) {
      throw new Error("MCP_PROXY_SHADOW_PIPELINE_REQUIRED");
    }
  }

  /**
   * The agent's request, answered; throws `McpRpcError` for a JSON-RPC error.
   * `session` is the caller's, when it is known per request (a gateway's
   * subject session); otherwise the proxy's own.
   */
  public async handle(
    method: string,
    params: Record<string, unknown> | undefined,
    session?: McpSession,
  ): Promise<unknown> {
    switch (method) {
      case "initialize":
        return {
          protocolVersion: negotiateProtocolVersion(params?.["protocolVersion"]),
          capabilities: { tools: { listChanged: this.options.listChanged ?? true } },
          serverInfo: this.options.serverInfo,
        };
      case "ping":
        return {};
      case "tools/list":
        return { tools: await this.tools() };
      case "tools/call":
        return await this.call(params, session ?? this.options.session ?? {});
      default:
        throw new McpRpcError(JSON_RPC_ERRORS.METHOD_NOT_FOUND, "Method not found");
    }
  }

  /** Settles once every shadow observation still out has been reported. */
  public async idle(): Promise<void> {
    await Promise.all([...this.observations]);
  }

  /** The kind of tool a name is: governed by the profile, forwarded as a read, or neither. */
  public kindOf(tool: string): "governed" | "read" | "unsorted" {
    if (this.options.guard.governs(tool)) return "governed";
    return this.options.reads.has(tool) ? "read" : "unsorted";
  }

  /** The upstream server's tools the agent may see, as the upstream server describes them. */
  public async tools(): Promise<readonly Record<string, unknown>[]> {
    const listed: Record<string, unknown>[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < MAX_TOOL_LIST_PAGES; page += 1) {
      const answer = await this.upstream(
        "tools/list",
        cursor === undefined ? undefined : { cursor },
      );
      const tools = isRecord(answer) && Array.isArray(answer["tools"]) ? answer["tools"] : [];
      for (const tool of tools) {
        if (
          isRecord(tool) &&
          typeof tool["name"] === "string" &&
          this.kindOf(tool["name"]) !== "unsorted"
        ) {
          listed.push(tool);
        }
      }
      const next = isRecord(answer) ? answer["nextCursor"] : undefined;
      if (typeof next !== "string" || next.length === 0) break;
      cursor = next;
    }
    return listed;
  }

  private async call(
    params: Record<string, unknown> | undefined,
    session: McpSession,
  ): Promise<unknown> {
    const name = params?.["name"];
    const args = params?.["arguments"] ?? {};
    if (typeof name !== "string" || name.length === 0 || !isRecord(args)) {
      throw new McpRpcError(JSON_RPC_ERRORS.INVALID_PARAMS, "Invalid params");
    }
    const kind = this.kindOf(name);
    if (kind === "read") {
      const result = await this.upstream("tools/call", { name, arguments: args });
      this.report({
        tool: name,
        kind,
        verdict: null,
        executed: true,
        reason: null,
        intentHash: null,
        dossierId: null,
      });
      return result;
    }
    if (kind === "unsorted") {
      // Neither listed nor called, in either mode: a tool added upstream is
      // not a path until someone decides which kind it is.
      const outcome: McpRefusalOutcome = {
        verdict: null,
        executed: false,
        reason: "MCP_TOOL_NOT_BOUND",
        intentHash: null,
        dossierId: null,
        retry: "never",
      };
      this.report({ tool: name, kind, ...outcome });
      return refusalResult(outcome);
    }
    const invocation = {
      tool: name,
      arguments: args,
      transport: this.options.transport ?? "stdio",
    };
    if (this.options.mode === "SHADOW") return await this.observe(name, invocation, session);
    const decided = await this.options.guard.decide(invocation, session);
    if (decided.executed === true) {
      this.report({
        tool: name,
        kind,
        verdict: "ALLOW",
        executed: true,
        reason: null,
        intentHash: decided.intentHash,
        dossierId: decided.dossierId,
        ...(decided.resumed === undefined ? {} : { resumed: decided.resumed }),
      });
      return decided.result;
    }
    // The hold is the model's to read; the operator's line names the verdict and the reason.
    const { hold: _hold, ...reported } = decided;
    void _hold;
    this.report({ tool: name, kind, ...reported });
    return refusalResult(decided);
  }

  /**
   * Shadow: the call goes to the upstream server as it would have, and its
   * answer, or its error, goes back unchanged. What would have been decided
   * is reported once the authority answers, without delaying the call.
   */
  private async observe(
    name: string,
    invocation: {
      readonly tool: string;
      readonly arguments: Record<string, unknown>;
      readonly transport: string;
    },
    session: McpSession,
  ): Promise<unknown> {
    const shadow = this.options.shadow as ShadowPipeline;
    const run = await this.options.guard.observe(
      invocation as { tool: string; arguments: JsonObject; transport: string },
      session,
      shadow,
      async () => await this.upstream("tools/call", { name, arguments: invocation.arguments }),
    );
    const executed = run.production.status === "COMPLETED";
    if (run.observation === null) {
      this.report({
        tool: name,
        kind: "governed",
        verdict: null,
        executed,
        reason: run.refused,
        intentHash: null,
        dossierId: null,
      });
    } else {
      const reported = run.observation.then((observation) =>
        this.report({
          tool: name,
          kind: "governed",
          verdict: observation.verdict,
          executed,
          reason:
            observation.status === "OBSERVED"
              ? (observation.reasonCodes[0] ?? null)
              : observation.status,
          intentHash: observation.intentHash,
          dossierId: observation.dossierId,
        }),
      );
      this.observations.add(reported);
      void reported.finally(() => this.observations.delete(reported));
    }
    if (run.production.status === "COMPLETED") return run.production.result;
    throw run.production.error;
  }

  /**
   * A request to the upstream server. Its JSON-RPC error is relayed as is; a
   * server that closed, did not answer or turned the request away is
   * `MCP_UPSTREAM_UNAVAILABLE`, with the reason. Under
   * a governed call, `McpGuard` reads an error answer as a refusal (the
   * server did not act) and a lost answer as unknown (it may have).
   */
  private async upstream(method: string, params?: Record<string, unknown>): Promise<unknown> {
    try {
      return await this.options.upstream.request(method, params);
    } catch (error) {
      if (error instanceof McpRpcError) throw error;
      if (error instanceof McpPeerLost || error instanceof McpUpstreamRefused) {
        throw new McpRpcError(JSON_RPC_ERRORS.INTERNAL_ERROR, "MCP_UPSTREAM_UNAVAILABLE", {
          reason: error.message,
        });
      }
      throw error;
    }
  }

  private report(event: Omit<McpCallEvent, "event" | "mode">): void {
    this.options.onCall?.({ event: "MCP_CALL", mode: this.options.mode, ...event });
  }
}

/**
 * The upstream call a governed tool makes once its grant is claimed. An error
 * the upstream server answered with, or a request it turned away, is a
 * refusal: it says the server did not act. A server that closed, did not
 * answer or failed without saying leaves the outcome unknown.
 */
export function upstreamInvoke(
  upstream: McpClient,
  tool: string,
): (args: JsonObject) => Promise<unknown> {
  return async (args) => {
    try {
      return await upstream.request("tools/call", { name: tool, arguments: args });
    } catch (error) {
      if (error instanceof McpRpcError)
        throw new ProviderRefusal(`MCP_UPSTREAM_ERROR_${String(Math.abs(error.code))}`);
      if (error instanceof McpUpstreamRefused) throw new ProviderRefusal(error.message);
      if (error instanceof McpPeerLost) throw new Error(error.message);
      throw error;
    }
  };
}

/**
 * Opens a session with an upstream server: `initialize`, as AgentSafe, with
 * no capabilities of its own, then `notifications/initialized`. A server
 * that answers with a revision this proxy does not speak is refused
 * (`McpUpstreamRefused`, `MCP_UPSTREAM_PROTOCOL`); the name it gives is
 * returned, when it gives one.
 */
export async function initializeUpstream(
  upstream: McpClient,
  version: string,
): Promise<{ readonly serverName: string | null }> {
  const answer = (await upstream.request("initialize", {
    protocolVersion: LATEST_MCP_PROTOCOL_VERSION,
    capabilities: {},
    clientInfo: { name: "agentsafe", version },
  })) as { protocolVersion?: unknown; serverInfo?: { name?: unknown } } | undefined;
  if (!MCP_PROTOCOL_VERSIONS.some((known) => known === answer?.protocolVersion)) {
    throw new McpUpstreamRefused("MCP_UPSTREAM_PROTOCOL");
  }
  upstream.notify("notifications/initialized");
  const name = answer?.serverInfo?.name;
  return { serverName: typeof name === "string" ? name : null };
}
