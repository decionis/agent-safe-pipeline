import { describe, expect, it, vi } from "vitest";
import {
  McpHttpFront,
  type McpFrontSession,
  type McpHttpRequest,
} from "../../../src/adapters/mcp/McpHttpFront.js";
import type { McpProxy } from "../../../src/adapters/mcp/McpProxy.js";
import { fakeUpstream, proxyOver } from "./McpFakeUpstream.js";

const PROFILE = {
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
      subject: "customerId",
      consequential: ["paymentId", "amountMinor"],
      arguments: {
        paymentId: { type: "string", required: true, maxLength: 64 },
        amountMinor: { type: "integer", required: true },
        customerId: { type: "string", required: true },
      },
    },
  ],
};
const ANSWER = { content: [{ type: "text", text: "synthetic answer" }] };
const ALLOWED_ORIGIN = "https://agent.example";

/** A front whose sessions are proxies over synthetic upstream servers, each one counted. */
function front(options: { maxSessions?: number; idleMs?: number; failOpen?: boolean } = {}) {
  let now = 1_000;
  const closed: number[] = [];
  let opened = 0;
  const open = vi.fn(async (): Promise<McpFrontSession> => {
    await Promise.resolve();
    if (options.failOpen === true) throw new Error("MCP_UPSTREAM_CLOSED");
    const index = opened;
    opened += 1;
    const upstream = fakeUpstream((method) =>
      method === "explode" ? { silent: true } : { result: ANSWER },
    );
    const { proxy } = proxyOver({
      profile: PROFILE,
      reads: ["get_payment"],
      mode: "ENFORCEMENT",
      upstream: upstream.peer,
      transport: "streamable-http",
      listChanged: false,
    });
    return {
      proxy,
      close: () => {
        closed.push(index);
      },
    };
  });
  const endpoint = new McpHttpFront({
    open,
    allowedOrigins: new Set([ALLOWED_ORIGIN]),
    credentialHeaders: ["agentsafe-tenant-key"],
    clock: () => now,
    ...(options.maxSessions === undefined ? {} : { maxSessions: options.maxSessions }),
    ...(options.idleMs === undefined ? {} : { idleMs: options.idleMs }),
  });
  return {
    endpoint,
    open,
    closed,
    advance: (ms: number) => {
      now += ms;
    },
  };
}

function post(
  message: unknown,
  headers: Record<string, string> = {},
  method = "POST",
): McpHttpRequest {
  return {
    method,
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      ...headers,
    },
    body: Buffer.from(typeof message === "string" ? message : JSON.stringify(message), "utf8"),
  };
}

const INITIALIZE = {
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: { protocolVersion: "2025-06-18", capabilities: {} },
};

async function initialized(endpoint: McpHttpFront): Promise<string> {
  const answer = await endpoint.handle(post(INITIALIZE));
  return answer.headers["mcp-session-id"] ?? "";
}

describe("McpHttpFront: /mcp over streamable HTTP", () => {
  it("opens a session on initialize, names it, and answers in JSON", async () => {
    const { endpoint, open } = front();
    const answer = await endpoint.handle(post(INITIALIZE));
    expect(answer.status).toBe(200);
    expect(answer.headers["content-type"]).toBe("application/json");
    expect(answer.headers["mcp-session-id"]).toMatch(/^[0-9a-f-]{36}$/);
    expect(JSON.parse(answer.body ?? "")).toEqual({
      jsonrpc: "2.0",
      id: 1,
      result: {
        protocolVersion: "2025-06-18",
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "agentsafe", version: "0.0.0-test" },
      },
    });
    expect(open).toHaveBeenCalledTimes(1);
    expect(endpoint.size).toBe(1);
  });

  it("answers a governed call within its session, with the subject the request names", async () => {
    const { endpoint } = front();
    const session = await initialized(endpoint);
    const call = (customerId: string, subject?: string) =>
      endpoint.handle(
        post(
          {
            jsonrpc: "2.0",
            id: 2,
            method: "tools/call",
            params: {
              name: "refund_payment",
              arguments: { paymentId: "p-1", amountMinor: 500, customerId },
            },
          },
          { "mcp-session-id": session, "mcp-protocol-version": "2025-06-18" },
        ),
        subject === undefined ? {} : { subject },
      );
    const allowed = await call("c-1", "c-1");
    expect(allowed.status).toBe(200);
    expect(JSON.parse(allowed.body ?? "")).toEqual({ jsonrpc: "2.0", id: 2, result: ANSWER });
    const mismatched = JSON.parse((await call("c-2", "c-1")).body ?? "") as {
      result: { structuredContent: { reason: string } };
    };
    expect(mismatched.result.structuredContent.reason).toBe("SUBJECT_MISMATCH");
  });

  it("answers a JSON-RPC error as one, and anything else as an internal error", async () => {
    const { endpoint } = front();
    const session = await initialized(endpoint);
    const unknown = await endpoint.handle(
      post({ jsonrpc: "2.0", id: 3, method: "resources/list" }, { "mcp-session-id": session }),
    );
    expect(JSON.parse(unknown.body ?? "")).toEqual({
      jsonrpc: "2.0",
      id: 3,
      error: { code: -32_601, message: "Method not found" },
    });
    const { endpoint: broken, open } = front();
    open.mockResolvedValueOnce({
      proxy: {
        handle: (method: string) =>
          method === "initialize" ? Promise.resolve({}) : Promise.reject(new Error("boom")),
        idle: () => Promise.resolve(),
      } as unknown as McpProxy,
      close: () => undefined,
    });
    const id = await initialized(broken);
    const failed = await broken.handle(
      post({ jsonrpc: "2.0", id: 4, method: "ping" }, { "mcp-session-id": id }),
    );
    expect(JSON.parse(failed.body ?? "")).toEqual({
      jsonrpc: "2.0",
      id: 4,
      error: { code: -32_603, message: "Internal error" },
    });
  });

  it("takes a notification or a response with 202 and no body", async () => {
    const { endpoint } = front();
    const session = await initialized(endpoint);
    for (const message of [
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: 9, result: {} },
    ]) {
      expect(await endpoint.handle(post(message, { "mcp-session-id": session }))).toEqual({
        status: 202,
        headers: {},
        body: null,
      });
    }
  });

  it.each([
    ["no session", {}, 400, "MCP_SESSION_REQUIRED"],
    ["an unknown session", { "mcp-session-id": "synthetic-unknown" }, 404, "MCP_SESSION_UNKNOWN"],
    [
      "a revision it does not speak",
      { "mcp-protocol-version": "2023-01-01" },
      400,
      "MCP_PROTOCOL_VERSION_UNSUPPORTED",
    ],
    ["an Accept without JSON", { accept: "text/event-stream" }, 406, "MCP_NOT_ACCEPTABLE"],
    ["a body that is not JSON's type", { "content-type": "text/plain" }, 415, "MCP_CONTENT_TYPE"],
    [
      "an origin it does not allow",
      { origin: "https://elsewhere.example" },
      403,
      "MCP_ORIGIN_REFUSED",
    ],
  ])("refuses a request with %s", async (_name, headers, status, code) => {
    const { endpoint } = front();
    const answer = await endpoint.handle(
      post({ jsonrpc: "2.0", id: 5, method: "tools/list" }, headers as Record<string, string>),
    );
    expect(answer.status).toBe(status);
    expect(JSON.parse(answer.body ?? "")).toEqual({ code });
  });

  it("takes an Accept of any JSON, or none at all", async () => {
    const { endpoint } = front();
    for (const accept of ["*/*", "application/*;q=0.5", "text/html, application/json"]) {
      expect((await endpoint.handle(post(INITIALIZE, { accept }))).status).toBe(200);
    }
    const { accept: _dropped, ...withoutAccept } = post(INITIALIZE).headers;
    void _dropped;
    expect((await endpoint.handle({ ...post(INITIALIZE), headers: withoutAccept })).status).toBe(
      200,
    );
  });

  it("answers a body that is not one message as the JSON-RPC error it is, with 400", async () => {
    const { endpoint } = front();
    for (const [body, code] of [
      ["{", -32_700],
      ["[]", -32_600],
    ] as const) {
      const answer = await endpoint.handle(post(body));
      expect(answer.status).toBe(400);
      expect(JSON.parse(answer.body ?? "")).toMatchObject({ error: { code } });
    }
  });

  it("opens no event stream: a GET is 405", async () => {
    const { endpoint } = front();
    const answer = await endpoint.handle({ method: "GET", headers: {}, body: Buffer.alloc(0) });
    expect(answer.status).toBe(405);
    expect(answer.headers["allow"]).toBe("POST, DELETE");
  });

  it("ends a session on DELETE, after its calls, and knows it no more", async () => {
    const { endpoint, closed } = front();
    const session = await initialized(endpoint);
    const remove = {
      method: "DELETE",
      headers: { "mcp-session-id": session },
      body: Buffer.alloc(0),
    };
    expect((await endpoint.handle(remove)).status).toBe(204);
    await vi.waitFor(() => expect(closed).toEqual([0]));
    expect((await endpoint.handle(remove)).status).toBe(404);
    expect(
      (await endpoint.handle({ method: "DELETE", headers: {}, body: Buffer.alloc(0) })).status,
    ).toBe(400);
  });

  it("lets an allowed browser origin read the answer and its session, and answers its preflight", async () => {
    const { endpoint } = front();
    const answer = await endpoint.handle(post(INITIALIZE, { origin: ALLOWED_ORIGIN }));
    expect(answer.headers).toMatchObject({
      "access-control-allow-origin": ALLOWED_ORIGIN,
      "access-control-expose-headers": "mcp-session-id",
      vary: "origin",
    });
    const preflight = endpoint.preflight({
      method: "OPTIONS",
      headers: { origin: ALLOWED_ORIGIN },
      body: Buffer.alloc(0),
    });
    expect(preflight.status).toBe(204);
    expect(preflight.headers["access-control-allow-headers"]).toBe(
      "content-type, accept, mcp-session-id, mcp-protocol-version, agentsafe-tenant-key",
    );
    for (const headers of [{}, { origin: "https://elsewhere.example" }]) {
      expect(endpoint.preflight({ method: "OPTIONS", headers, body: Buffer.alloc(0) }).status).toBe(
        403,
      );
    }
  });

  it("holds no more sessions than its bound, and ends idle ones to make room", async () => {
    const { endpoint, closed, advance } = front({ maxSessions: 1, idleMs: 1_000 });
    await initialized(endpoint);
    const full = await endpoint.handle(post(INITIALIZE));
    expect(full.status).toBe(503);
    expect(full.headers["retry-after"]).toBe("30");
    advance(1_000);
    expect((await endpoint.handle(post(INITIALIZE))).status).toBe(200);
    await vi.waitFor(() => expect(closed).toEqual([0]));
  });

  it("keeps a session with a call in flight past its idle period", async () => {
    const { endpoint, open, advance } = front({ maxSessions: 1, idleMs: 1_000 });
    let release: (() => void) | undefined;
    open.mockResolvedValueOnce({
      proxy: {
        handle: (method: string) =>
          method === "initialize"
            ? Promise.resolve({})
            : new Promise((resolve) => {
                release = () => resolve({});
              }),
        idle: () => Promise.resolve(),
      } as unknown as McpProxy,
      close: () => undefined,
    });
    const session = await initialized(endpoint);
    const pending = endpoint.handle(
      post({ jsonrpc: "2.0", id: 6, method: "ping" }, { "mcp-session-id": session }),
    );
    await vi.waitFor(() => expect(release).toBeDefined());
    advance(5_000);
    expect((await endpoint.handle(post(INITIALIZE))).status).toBe(503);
    release?.();
    expect((await pending).status).toBe(200);
  });

  it("answers initialize with -32603 when the upstream server cannot be opened", async () => {
    const { endpoint } = front({ failOpen: true });
    const answer = await endpoint.handle(post(INITIALIZE));
    expect(answer.status).toBe(200);
    expect(answer.headers["mcp-session-id"]).toBeUndefined();
    expect(JSON.parse(answer.body ?? "")).toEqual({
      jsonrpc: "2.0",
      id: 1,
      error: { code: -32_603, message: "MCP_UPSTREAM_UNAVAILABLE" },
    });
    expect(endpoint.size).toBe(0);
  });

  it("ends every session on close, and opens none after", async () => {
    const { endpoint, closed } = front();
    await initialized(endpoint);
    await initialized(endpoint);
    await endpoint.close();
    expect(closed).toEqual([0, 1]);
    expect(endpoint.size).toBe(0);
    expect((await endpoint.handle(post(INITIALIZE))).status).toBe(503);
  });
});
