import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { McpHttpClient } from "../../../src/adapters/mcp/McpHttpClient.js";
import { McpHttpFront } from "../../../src/adapters/mcp/McpHttpFront.js";
import { resultLine } from "../../../src/adapters/mcp/McpJsonRpc.js";
import { LOOPBACK_ORIGIN } from "../../support/GatewayHarness.js";
import { fakeUpstream, proxyOver } from "./McpFakeUpstream.js";

interface FrontVector {
  readonly description: string;
  readonly request: {
    readonly method: string;
    readonly headers: Record<string, string>;
    readonly body?: unknown;
  };
  readonly response: {
    readonly status: number;
    readonly headers?: Record<string, string>;
    readonly session?: boolean;
    readonly body?: unknown;
  };
}

interface Vectors {
  readonly front: readonly FrontVector[];
  readonly events: readonly { readonly stream: string; readonly data: readonly string[] }[];
  readonly statuses: readonly {
    readonly status: number;
    readonly outcome: "executed" | "refused" | "lost";
    readonly reason?: string;
  }[];
}

/** The vectors live at the repository root; the walk keeps the test runnable from a sandbox copy. */
function read(name: string): unknown {
  let directory = new URL(".", import.meta.url);
  for (let step = 0; step < 8; step += 1) {
    try {
      return JSON.parse(readFileSync(new URL(`conformance/mcp/${name}`, directory), "utf8"));
    } catch {
      directory = new URL("../", directory);
    }
  }
  throw new Error(`conformance/mcp/${name} not found`);
}

const VECTORS = read("streamable-http-v1.json") as Vectors;
const PROXY = read("proxy-v1.json") as {
  readonly profile: unknown;
  readonly reads: readonly string[];
  readonly upstreamTools: readonly unknown[];
  readonly upstreamResult: unknown;
};
const ENDPOINT = `${LOOPBACK_ORIGIN}:9/mcp`;

function expected(value: unknown): unknown {
  if (value === "upstreamResult") return PROXY.upstreamResult;
  if (typeof value !== "object" || value === null || Array.isArray(value)) return value;
  return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, expected(item)]));
}

/** The endpoint over the proxy vectors' synthetic upstream, with a session already open. */
async function endpoint(): Promise<{ readonly front: McpHttpFront; readonly session: string }> {
  const front = new McpHttpFront({
    allowedOrigins: new Set(),
    open: () => {
      const upstream = fakeUpstream((method) =>
        method === "tools/list"
          ? { result: { tools: PROXY.upstreamTools } }
          : { result: PROXY.upstreamResult },
      );
      const { proxy } = proxyOver({
        profile: PROXY.profile,
        reads: PROXY.reads,
        mode: "ENFORCEMENT",
        upstream: upstream.peer,
        transport: "streamable-http",
        listChanged: false,
      });
      return Promise.resolve({
        proxy,
        state: () => ({ upstreamSession: null, protocolVersion: null }),
        forward: () => undefined,
        close: () => undefined,
      });
    },
  });
  const opened = await front.handle({
    method: "POST",
    headers: { "content-type": "application/json" },
    body: Buffer.from('{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}'),
  });
  return { front, session: opened.headers["mcp-session-id"] ?? "" };
}

describe("agentsafe mcp streamable-HTTP vectors (conformance/mcp/streamable-http-v1.json)", () => {
  it.each(VECTORS.front)("/mcp: $description", async (vector) => {
    const { front, session } = await endpoint();
    const headers = Object.fromEntries(
      Object.entries(vector.request.headers).map(([name, value]) => [
        name,
        value === "{session}" ? session : value,
      ]),
    );
    const body = vector.request.body;
    const answer = await front.handle({
      method: vector.request.method,
      headers,
      body: Buffer.from(
        body === undefined ? "" : typeof body === "string" ? body : JSON.stringify(body),
        "utf8",
      ),
    });
    expect(answer.status).toBe(vector.response.status);
    expect(answer.headers).toMatchObject(vector.response.headers ?? {});
    if (vector.response.session === true) {
      expect(answer.headers["mcp-session-id"]).toMatch(/^[\x21-\x7e]+$/);
    }
    if (vector.response.body === null) expect(answer.body).toBeNull();
    else if (vector.response.body !== undefined) {
      expect(JSON.parse(answer.body ?? "")).toMatchObject(
        expected(vector.response.body) as Record<string, unknown>,
      );
    }
  });

  it.each(VECTORS.events)("reads the event stream $stream as $data", (vector) => {
    expect(McpHttpClient.events(vector.stream)).toEqual(vector.data);
  });

  it.each(VECTORS.statuses)(
    "reads an upstream's $status under a governed call as $outcome",
    async (vector) => {
      // The session is named on initialize, so a 404 after it is the session gone.
      const fetch = ((_input: string | URL | Request, init?: RequestInit) => {
        const sent = JSON.parse(String(init?.body ?? "{}")) as { id?: number; method?: string };
        if (sent.method === "initialize") {
          return Promise.resolve(
            new Response(
              resultLine(sent.id ?? 0, { protocolVersion: "2025-06-18", capabilities: {} }),
              {
                status: 200,
                headers: { "content-type": "application/json", "mcp-session-id": "s-1" },
              },
            ),
          );
        }
        return Promise.resolve(
          vector.status === 200
            ? new Response(resultLine(sent.id ?? 0, PROXY.upstreamResult), {
                status: 200,
                headers: { "content-type": "application/json" },
              })
            : new Response(null, { status: vector.status }),
        );
      }) as typeof globalThis.fetch;
      const client = new McpHttpClient({ url: ENDPOINT, fetch });
      await client.request("initialize", {});
      const { proxy } = proxyOver({
        profile: PROXY.profile,
        reads: PROXY.reads,
        mode: "ENFORCEMENT",
        upstream: client,
      });
      const answer = (await proxy.handle("tools/call", {
        name: "refund_payment",
        arguments: { paymentId: "synthetic-payment-1", amountMinor: 5000 },
      })) as { structuredContent?: Record<string, unknown> };
      if (vector.outcome === "executed") {
        expect(answer).toEqual(PROXY.upstreamResult);
        return;
      }
      expect(answer.structuredContent).toMatchObject({
        verdict: "ALLOW",
        reason: vector.reason,
        executed: vector.outcome === "refused" ? false : null,
        retry: vector.outcome === "refused" ? "never" : "reconcile",
      });
    },
  );
});
