import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  MCP_PROTOCOL_VERSIONS,
  negotiateProtocolVersion,
  parseMessage,
} from "../../../src/adapters/mcp/McpJsonRpc.js";
import { McpRpcError } from "../../../src/adapters/mcp/McpPeer.js";
import type { McpProxyMode } from "../../../src/adapters/mcp/McpProxy.js";
import { escalationDouble, fakeUpstream, pendingResolution, proxyOver } from "./McpFakeUpstream.js";

interface Exchange {
  readonly description: string;
  readonly mode: McpProxyMode;
  readonly authority?: "ALLOW" | "BLOCK" | "ESCALATE";
  readonly escalation?: "MANAGED";
  /** What the person decided before the same call was made again. */
  readonly resume?: "PENDING" | "ALLOW" | "BLOCK";
  readonly request: { readonly method: string; readonly params?: Record<string, unknown> };
  readonly upstreamCalls: number;
  readonly response: { readonly result?: unknown; readonly error?: { readonly code: number } };
}

interface Vectors {
  readonly protocolVersions: readonly string[];
  readonly negotiation: readonly { readonly requested: unknown; readonly answered: string }[];
  readonly framing: readonly {
    readonly line: string;
    readonly kind: string;
    readonly error?: number;
  }[];
  readonly profile: unknown;
  readonly reads: readonly string[];
  readonly upstreamTools: readonly Record<string, unknown>[];
  readonly upstreamResult: unknown;
  readonly exchanges: readonly Exchange[];
}

/** The vectors live at the repository root; the walk keeps the test runnable from a sandbox copy. */
function vectors(): Vectors {
  let directory = new URL(".", import.meta.url);
  for (let step = 0; step < 8; step += 1) {
    try {
      return JSON.parse(
        readFileSync(new URL("conformance/mcp/proxy-v1.json", directory), "utf8"),
      ) as Vectors;
    } catch {
      directory = new URL("../", directory);
    }
  }
  throw new Error("conformance/mcp/proxy-v1.json not found");
}

const VECTORS = vectors();

/** A vector's response, with its two references to the synthetic upstream server read. */
function expected(response: unknown): unknown {
  if (response === "upstreamResult") return VECTORS.upstreamResult;
  if (response === "upstreamTools[0..1]") return VECTORS.upstreamTools.slice(0, 2);
  if (typeof response !== "object" || response === null || Array.isArray(response)) return response;
  return Object.fromEntries(Object.entries(response).map(([key, value]) => [key, expected(value)]));
}

describe("agentsafe mcp conformance vectors (conformance/mcp/proxy-v1.json)", () => {
  it("names the revisions the proxy speaks, newest first", () => {
    expect(VECTORS.protocolVersions).toEqual([...MCP_PROTOCOL_VERSIONS]);
  });

  it.each(VECTORS.negotiation)("answers initialize for $requested with $answered", (vector) => {
    expect(negotiateProtocolVersion(vector.requested)).toBe(vector.answered);
  });

  it.each(VECTORS.framing)("reads $line as $kind", (vector) => {
    const message = parseMessage(vector.line);
    expect(message.kind).toBe(vector.kind);
    if (vector.error !== undefined) {
      expect(message.kind === "invalid" ? message.error.code : null).toBe(vector.error);
    }
  });

  it.each(VECTORS.exchanges)("$description", async (vector) => {
    const upstream = fakeUpstream((method) =>
      method === "tools/list"
        ? { result: { tools: VECTORS.upstreamTools } }
        : { result: VECTORS.upstreamResult },
    );
    // Once the person approves, the authority decides the same intent again, and allows it.
    let approved = false;
    const { proxy } = proxyOver({
      profile: VECTORS.profile,
      reads: VECTORS.reads,
      mode: vector.mode,
      upstream: upstream.peer,
      verdict: () => (approved ? "ALLOW" : (vector.authority ?? "ALLOW")),
      ...(vector.escalation === undefined
        ? {}
        : {
            escalation: (authority) =>
              escalationDouble(authority, async (captured, presented) => {
                if (vector.resume === "ALLOW") {
                  approved = true;
                  return { kind: "DECISION", decision: await authority.evaluate(captured) };
                }
                if (vector.resume === "BLOCK") {
                  return { kind: "REFUSED", reasonCodes: ["REJECTED"], failClosed: false };
                }
                return pendingResolution()(captured, presented);
              }),
          }),
    });
    const ask = async () => await proxy.handle(vector.request.method, vector.request.params);
    let answer: { result?: unknown; error?: { code: number } };
    try {
      if (vector.resume !== undefined) await ask();
      answer = { result: await ask() };
    } catch (error) {
      if (!(error instanceof McpRpcError)) throw error;
      answer = { error: { code: error.code } };
    }
    await proxy.idle();
    expect(answer).toMatchObject(expected(vector.response) as Record<string, unknown>);
    expect(upstream.calls()).toHaveLength(vector.upstreamCalls);
  });
});
