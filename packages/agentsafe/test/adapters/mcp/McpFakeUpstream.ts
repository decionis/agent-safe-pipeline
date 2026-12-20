import {
  McpToolProfile,
  ShadowPipeline,
  type DecisionAuthority,
  type JsonObject,
} from "@decionis/agent-safe-pipeline";
import { createFixtureAuthorityPair } from "@decionis/agent-safe-pipeline/testing";
import { McpGuard } from "../../../src/adapters/mcp/McpGuard.js";
import { errorLine, parseMessage, resultLine } from "../../../src/adapters/mcp/McpJsonRpc.js";
import { McpPeer, type McpClient } from "../../../src/adapters/mcp/McpPeer.js";
import {
  McpProxy,
  upstreamInvoke,
  type McpCallEvent,
  type McpProxyMode,
} from "../../../src/adapters/mcp/McpProxy.js";

export const TENANT_ID = "00000000-0000-4000-8000-000000000004";

/** How the synthetic upstream server answers a request: a result, a JSON-RPC error, or never. */
export type UpstreamAnswer =
  | { readonly result: unknown }
  | { readonly error: { readonly code: number; readonly message: string } }
  | { readonly silent: true };

/**
 * A synthetic MCP server on the far side of an `McpPeer`: it records every
 * request it receives and answers through `answer`, after a microtask, as a
 * server on a pipe would.
 */
export function fakeUpstream(
  answer: (method: string, params: Record<string, unknown> | undefined) => UpstreamAnswer,
  options: { readonly timeoutMs?: number } = {},
) {
  const received: { method: string; params: Record<string, unknown> | undefined }[] = [];
  const notifications: string[] = [];
  const peer: McpPeer = new McpPeer(
    (line) => {
      const message = parseMessage(line);
      if (message.kind === "notification") {
        notifications.push(message.method);
        return;
      }
      if (message.kind !== "request") return;
      received.push({ method: message.method, params: message.params });
      const answered = answer(message.method, message.params);
      if ("silent" in answered) return;
      queueMicrotask(() =>
        peer.receive(
          "result" in answered
            ? resultLine(message.id, answered.result)
            : errorLine(message.id, answered.error),
        ),
      );
    },
    { ...(options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs }) },
  );
  const calls = () => received.filter((request) => request.method === "tools/call");
  return { peer, received, calls, notifications };
}

/** A proxy over a synthetic upstream server, with a fixture authority that answers `verdict`. */
export function proxyOver(options: {
  readonly profile: unknown;
  readonly reads?: readonly string[];
  readonly mode: McpProxyMode;
  readonly upstream: McpClient;
  readonly transport?: "stdio" | "streamable-http";
  readonly listChanged?: boolean;
  readonly verdict?: (intent: JsonObject) => "ALLOW" | "BLOCK" | "ESCALATE";
  readonly authority?: DecisionAuthority;
  readonly subject?: string;
}) {
  const profile = McpToolProfile.parse(options.profile);
  const pair = createFixtureAuthorityPair(
    (captured) => options.verdict?.(captured.intent.parameters as JsonObject) ?? "ALLOW",
    { unsafeAllowDevelopmentFixture: true },
  );
  const authority = options.authority ?? pair.authority;
  const guard = new McpGuard({
    tools: profile
      .tools()
      .map((tool) => ({ tool, invoke: upstreamInvoke(options.upstream, tool) })),
    profile,
    authority,
    verifier: pair.verifier,
    tenantId: TENANT_ID,
    actor: { id: "synthetic-mcp-agent", type: "AI_AGENT", runtime: "mcp" },
  });
  const events: McpCallEvent[] = [];
  const proxy = new McpProxy({
    mode: options.mode,
    upstream: options.upstream,
    guard,
    reads: new Set(options.reads ?? []),
    ...(options.mode === "SHADOW" ? { shadow: new ShadowPipeline(authority) } : {}),
    ...(options.subject === undefined ? {} : { session: { subject: options.subject } }),
    ...(options.transport === undefined ? {} : { transport: options.transport }),
    ...(options.listChanged === undefined ? {} : { listChanged: options.listChanged }),
    serverInfo: { name: "agentsafe", version: "0.0.0-test" },
    onCall: (event) => events.push(event),
  });
  return { proxy, guard, events };
}
