import {
  McpToolProfile,
  ShadowPipeline,
  type CapturedIntent,
  type DecisionAuthority,
  type JsonObject,
  type JsonValue,
} from "@decionis/agent-safe-pipeline";
import { createFixtureAuthorityPair } from "@decionis/agent-safe-pipeline/testing";
import { McpGuard, type McpGuardOptions } from "../../../src/adapters/mcp/McpGuard.js";
import type {
  EscalationHandoff,
  EscalationResolution,
  EscalationState,
} from "../../../src/service/EscalationResolver.js";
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
  /** The resolver the guard holds an `ESCALATE` with, made over the fixture authority. */
  readonly escalation?: (authority: DecisionAuthority) => McpGuardOptions["escalation"];
  readonly clock?: () => number;
}) {
  const profile = McpToolProfile.parse(options.profile);
  const pair = createFixtureAuthorityPair(
    (captured) => options.verdict?.(captured.intent.parameters as JsonObject) ?? "ALLOW",
    { unsafeAllowDevelopmentFixture: true },
  );
  const authority = options.authority ?? pair.authority;
  const escalation = options.escalation?.(authority);
  const linked: Readonly<Record<string, JsonValue>>[] = [];
  const guard = new McpGuard({
    tools: profile
      .tools()
      .map((tool) => ({ tool, invoke: upstreamInvoke(options.upstream, tool) })),
    profile,
    authority,
    verifier: pair.verifier,
    tenantId: TENANT_ID,
    actor: { id: "synthetic-mcp-agent", type: "AI_AGENT", runtime: "mcp" },
    ...(escalation === undefined ? {} : { escalation }),
    ...(options.clock === undefined ? {} : { clock: options.clock }),
    link: (fields) => linked.push(fields),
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
  return { proxy, guard, events, linked };
}

/** A managed escalation's state as the authority hands it off, for `captured`. */
export function managedHandoff(
  captured: CapturedIntent,
  expiresAt: string = captured.intent.expiresAt,
): EscalationState {
  return {
    mode: "MANAGED",
    escalation: {
      escalationId: "synthetic-escalation-1",
      intentId: captured.intent.intentId,
      status: "AWAITING_APPROVER",
      outcome: "ESCALATE_PENDING",
      expiresAt,
      reasonCodes: [],
    },
  };
}

/** What a resume finds while the person has not decided. */
export function pendingResolution(reasonCodes: readonly string[] = ["PRESENCE_PENDING"]) {
  return (_captured: CapturedIntent, presented: EscalationHandoff): EscalationResolution => {
    const { intent: _intent, ...handoff } = presented;
    void _intent;
    return { kind: "PENDING", handoff, reasonCodes };
  };
}

/**
 * An escalation resolver double: the first decision is the authority's, a
 * handoff is `handoff`'s (a managed one unless said otherwise), and a resume
 * is whatever `resume` answers. It records every handoff presented to it.
 */
export function escalationDouble(
  authority: DecisionAuthority,
  resume: (
    captured: CapturedIntent,
    presented: EscalationHandoff,
  ) => EscalationResolution | Promise<EscalationResolution>,
  handoff: (captured: CapturedIntent) => EscalationState | null = (captured) =>
    managedHandoff(captured),
) {
  const presented: EscalationHandoff[] = [];
  return {
    presented,
    evaluate: async (captured: CapturedIntent) => await authority.evaluate(captured),
    handoff: async (captured: CapturedIntent) => {
      await Promise.resolve();
      return handoff(captured);
    },
    resume: async (captured: CapturedIntent, given: EscalationHandoff) => {
      presented.push(given);
      return await resume(captured, given);
    },
  };
}
