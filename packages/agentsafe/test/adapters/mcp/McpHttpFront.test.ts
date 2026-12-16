import { describe, expect, it, vi } from "vitest";
import {
  McpHttpFront,
  type McpFrontSession,
  type McpHttpRequest,
} from "../../../src/adapters/mcp/McpHttpFront.js";
import type { McpProxy } from "../../../src/adapters/mcp/McpProxy.js";
import { McpSessionSeal } from "../../../src/adapters/mcp/McpSessionSeal.js";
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
      state: () => ({ upstreamSession: null, protocolVersion: null }),
      forward: () => undefined,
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
      state: () => ({ upstreamSession: null, protocolVersion: null }),
      forward: () => undefined,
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
      state: () => ({ upstreamSession: null, protocolVersion: null }),
      forward: () => undefined,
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

describe("McpHttpFront: sealed sessions, shared between processes", () => {
  const SEAL = McpSessionSeal.fromKey(Buffer.alloc(32, 3), "tenant-a\nhttps://api.example/mcp");
  const STATE = { upstreamSession: "synthetic-upstream-session-1", protocolVersion: "2025-06-18" };

  /** A sealed endpoint whose sessions are recorded: opened, resumed, forwarded to and closed. */
  function sealed(
    options: { maxSessions?: number; resume?: boolean; forwardHeader?: string } = {},
  ) {
    let now = 5_000;
    const events: string[] = [];
    const session = (name: string): McpFrontSession => {
      const { proxy } = proxyOver({
        profile: PROFILE,
        reads: ["get_payment"],
        mode: "ENFORCEMENT",
        upstream: fakeUpstream(() => ({ result: ANSWER })).peer,
        transport: "streamable-http",
        listChanged: false,
      });
      return {
        proxy,
        state: () => STATE,
        forward: (value) => {
          events.push(`forward ${name} ${String(value)}`);
        },
        close: () => {
          events.push(`close ${name}`);
        },
      };
    };
    let resumed = 0;
    const endpoint = new McpHttpFront({
      allowedOrigins: new Set(),
      seal: SEAL,
      clock: () => now,
      idleMs: 1_000,
      maxAgeMs: 60_000,
      ...(options.maxSessions === undefined ? {} : { maxSessions: options.maxSessions }),
      ...(options.forwardHeader === undefined ? {} : { forwardHeader: options.forwardHeader }),
      open: (forwarded) => {
        events.push(`open ${String(forwarded)}`);
        return Promise.resolve(session("opened"));
      },
      ...(options.resume === false
        ? {}
        : {
            resume: (state) => {
              resumed += 1;
              events.push(
                `resume ${state.upstreamSession ?? "none"} ${state.protocolVersion ?? "none"}`,
              );
              return session(`resumed-${String(resumed)}`);
            },
          }),
    });
    return {
      endpoint,
      events,
      advance: (ms: number) => {
        now += ms;
      },
      now: () => now,
    };
  }

  const READ = {
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name: "get_payment", arguments: {} },
  };

  it("names a session by its sealed state, and continues one it never opened", async () => {
    const { endpoint, events, now } = sealed();
    const id = await initialized(endpoint);
    expect(SEAL.open(id)).toEqual({ ...STATE, issuedAt: now() });
    const elsewhere = SEAL.seal({ ...STATE, issuedAt: now() });
    const answer = await endpoint.handle(post(READ, { "mcp-session-id": elsewhere }));
    expect(answer.status).toBe(200);
    expect(endpoint.size).toBe(2);
    // Held from then on: the next request does not resume it again.
    await endpoint.handle(post(READ, { "mcp-session-id": elsewhere }));
    expect(events.filter((event) => event.startsWith("resume"))).toEqual([
      "resume synthetic-upstream-session-1 2025-06-18",
    ]);
  });

  it("refuses an id it cannot open, one past its age, and any when it cannot resume", async () => {
    const { endpoint, advance, now } = sealed();
    const fresh = SEAL.seal({ ...STATE, issuedAt: now() });
    expect((await endpoint.handle(post(READ, { "mcp-session-id": "s1.AAAA" }))).status).toBe(404);
    advance(59_999);
    expect((await endpoint.handle(post(READ, { "mcp-session-id": fresh }))).status).toBe(200);
    const stale = SEAL.seal({ ...STATE, issuedAt: now() - 60_000 });
    const refused = await endpoint.handle(post(READ, { "mcp-session-id": stale }));
    expect(refused.status).toBe(404);
    expect(JSON.parse(refused.body ?? "")).toEqual({ code: "MCP_SESSION_UNKNOWN" });
    const { endpoint: unable } = sealed({ resume: false });
    expect((await unable.handle(post(READ, { "mcp-session-id": fresh }))).status).toBe(404);
  });

  it("refuses to continue a session when full, as it refuses to open one", async () => {
    const { endpoint, now } = sealed({ maxSessions: 1 });
    await initialized(endpoint);
    const other = SEAL.seal({ ...STATE, issuedAt: now() });
    const full = await endpoint.handle(post(READ, { "mcp-session-id": other }));
    expect(full.status).toBe(503);
    expect(full.headers["retry-after"]).toBe("30");
  });

  it("lets a sealed session go when idle or stopping, and ends it only on the agent's DELETE", async () => {
    const { endpoint, events, advance, now } = sealed();
    const idle = await initialized(endpoint);
    advance(1_000);
    await initialized(endpoint);
    expect(endpoint.size).toBe(1);
    expect(events.some((event) => event.startsWith("close"))).toBe(false);
    // Let go is not ended: the idle one is continued from its id.
    expect((await endpoint.handle(post(READ, { "mcp-session-id": idle }))).status).toBe(200);
    const elsewhere = SEAL.seal({ ...STATE, issuedAt: now() });
    const ended = await endpoint.handle(post(null, { "mcp-session-id": elsewhere }, "DELETE"));
    expect(ended.status).toBe(204);
    await vi.waitFor(() => expect(events.at(-1)).toMatch(/^close resumed-/));
    const closes = events.filter((event) => event.startsWith("close")).length;
    await endpoint.close();
    expect(events.filter((event) => event.startsWith("close")).length).toBe(closes);
  });

  it("forwards the caller's header to the session it opens and on every request", async () => {
    const { endpoint, events } = sealed({ forwardHeader: "x-caller-credential" });
    const id = (
      await endpoint.handle(post(INITIALIZE, { "x-caller-credential": "synthetic-caller-1" }))
    ).headers["mcp-session-id"] as string;
    await endpoint.handle(
      post(READ, { "mcp-session-id": id, "x-caller-credential": "synthetic-caller-2" }),
    );
    await endpoint.handle(post(READ, { "mcp-session-id": id }));
    expect(events).toEqual([
      "open synthetic-caller-1",
      "forward opened synthetic-caller-2",
      "forward opened null",
    ]);
    const { endpoint: plain, events: none } = sealed();
    await plain.handle(post(INITIALIZE, { "x-caller-credential": "synthetic-caller-1" }));
    expect(none).toEqual(["open null"]);
  });
});
