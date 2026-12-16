import { afterEach, describe, expect, it, vi } from "vitest";
import { EgressError } from "../../../src/egress/EgressError.js";
import { EgressPolicy } from "../../../src/egress/EgressPolicy.js";
import { GuardedFetch } from "../../../src/egress/GuardedFetch.js";
import { SecurityEvents } from "../../../src/incident/SecurityEvents.js";
import { McpHttpClient } from "../../../src/adapters/mcp/McpHttpClient.js";
import { resultLine, errorLine } from "../../../src/adapters/mcp/McpJsonRpc.js";
import { McpPeerLost, McpRpcError, McpUpstreamRefused } from "../../../src/adapters/mcp/McpPeer.js";
import { initializeUpstream } from "../../../src/adapters/mcp/McpProxy.js";
import { LOOPBACK_ORIGIN } from "../../support/GatewayHarness.js";
import { proxyOver } from "./McpFakeUpstream.js";
import { startHttpUpstream, UPSTREAM_SESSION } from "./McpHttpUpstream.js";

const ENDPOINT = `${LOOPBACK_ORIGIN}:9/mcp`;
const INITIALIZED = {
  protocolVersion: "2025-06-18",
  capabilities: {},
  serverInfo: { name: "Billing", version: "1.0.0" },
};

interface Sent {
  readonly method: string;
  readonly headers: Record<string, string>;
  readonly body: string | null;
}

/** A transport that answers each POST with what `answer` says, and records what it was sent. */
function scripted(answer: (body: { id?: number; method?: string } | null, sent: Sent) => Response) {
  const sent: Sent[] = [];
  const fetch = vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
    await Promise.resolve();
    const entry: Sent = {
      method: init?.method ?? "GET",
      headers: Object.fromEntries(new Headers(init?.headers).entries()),
      body: typeof init?.body === "string" ? init.body : null,
    };
    sent.push(entry);
    const body =
      entry.body === null ? null : (JSON.parse(entry.body) as { id?: number; method?: string });
    return answer(body, entry);
  });
  return { fetch: fetch as unknown as typeof globalThis.fetch, sent };
}

const json = (text: string, headers: Record<string, string> = {}): Response =>
  new Response(text, { status: 200, headers: { "content-type": "application/json", ...headers } });

/** A server that names a session and answers every request with `result`. */
function answering(result: (method: string | undefined) => unknown = () => ({ ok: true })) {
  return scripted((body) =>
    body?.id === undefined
      ? new Response(null, { status: 202 })
      : json(
          resultLine(body.id, body.method === "initialize" ? INITIALIZED : result(body.method)),
          body.method === "initialize" ? { "mcp-session-id": UPSTREAM_SESSION } : {},
        ),
  );
}

describe("McpHttpClient: the streamable-HTTP client", () => {
  it("names the session and the revision after initialize, and presents the credential on every request", async () => {
    const { fetch, sent } = answering();
    let rotated = "synthetic-credential-1";
    const client = new McpHttpClient({
      url: ENDPOINT,
      fetch,
      credential: { header: "x-billing-credential", value: () => rotated },
    });
    expect(await initializeUpstream(client, "0.0.0-test")).toEqual({ serverName: "Billing" });
    expect(client.sessionId).toBe(UPSTREAM_SESSION);
    rotated = "synthetic-credential-2";
    expect(await client.request("tools/list")).toEqual({ ok: true });
    await vi.waitFor(() => expect(sent).toHaveLength(3));
    const [initialize, initialized, listed] = sent;
    expect(initialize?.headers).toEqual({
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      "x-billing-credential": "synthetic-credential-1",
    });
    expect(initialized?.body).toContain("notifications/initialized");
    expect(initialized?.headers["mcp-session-id"]).toBe(UPSTREAM_SESSION);
    expect(listed?.headers).toMatchObject({
      "mcp-session-id": UPSTREAM_SESSION,
      "mcp-protocol-version": "2025-06-18",
      "x-billing-credential": "synthetic-credential-2",
    });
  });

  it("continues a session another process opened, numbering its requests from a random point", async () => {
    const { fetch, sent } = answering();
    const client = new McpHttpClient({
      url: ENDPOINT,
      fetch,
      resume: { upstreamSession: UPSTREAM_SESSION, protocolVersion: "2025-06-18" },
    });
    expect(client.state).toEqual({
      upstreamSession: UPSTREAM_SESSION,
      protocolVersion: "2025-06-18",
    });
    await client.request("tools/list");
    await client.request("tools/list");
    expect(sent).toHaveLength(2);
    expect(sent[0]?.headers["mcp-session-id"]).toBe(UPSTREAM_SESSION);
    expect(sent[0]?.headers["mcp-protocol-version"]).toBe("2025-06-18");
    const ids = sent.map((entry) => (JSON.parse(entry.body ?? "{}") as { id: number }).id);
    expect(ids[1]).toBe((ids[0] ?? 0) + 1);
    expect(ids[0]).toBeGreaterThan(1);
    expect(ids[0]).toBeLessThan(2 ** 47);
    const fresh = new McpHttpClient({ url: ENDPOINT, fetch: answering().fetch });
    expect(fresh.state).toEqual({ upstreamSession: null, protocolVersion: null });
    const unnamed = answering();
    await new McpHttpClient({
      url: ENDPOINT,
      fetch: unnamed.fetch,
      resume: { upstreamSession: null, protocolVersion: null },
    }).request("tools/list");
    expect(unnamed.sent[0]?.headers["mcp-session-id"]).toBeUndefined();
    expect(unnamed.sent[0]?.headers["mcp-protocol-version"]).toBeUndefined();
  });

  it("sends no credential header while its value is absent", async () => {
    const { fetch, sent } = answering();
    let value: string | null = null;
    const client = new McpHttpClient({
      url: ENDPOINT,
      fetch,
      credential: { header: "x-caller-credential", value: () => value },
    });
    await client.request("tools/list");
    value = "synthetic-caller-credential";
    await client.request("tools/list");
    expect(sent.map((entry) => entry.headers["x-caller-credential"])).toEqual([
      undefined,
      "synthetic-caller-credential",
    ]);
  });

  it("keeps no session a server names with a value outside the transport's rule", async () => {
    const { fetch } = scripted((body) =>
      json(resultLine(body?.id ?? 0, INITIALIZED), { "mcp-session-id": "has space" }),
    );
    const client = new McpHttpClient({ url: ENDPOINT, fetch });
    await client.request("initialize", {});
    expect(client.sessionId).toBeNull();
  });

  it("reads the answer from an event stream, passes notifications on and answers the server's requests", async () => {
    const notified: string[] = [];
    const stream = (id: number) =>
      [
        ": keep-alive",
        "event: message",
        'data: {"jsonrpc":"2.0","method":"notifications/tools/list_changed"}',
        "",
        'data: {"jsonrpc":"2.0","id":"s-1","method":"ping"}',
        "",
        'data: {"jsonrpc":"2.0","id":"s-2","method":"sampling/createMessage"}',
        "",
        `data: ${resultLine(id + 100, { other: true })}`,
        "",
        `data: ${resultLine(id, { tools: [] })}`,
      ].join("\r\n");
    const { fetch, sent } = scripted((body) =>
      body?.method === "tools/list"
        ? new Response(stream(body.id ?? 0), {
            status: 200,
            headers: { "content-type": "text/event-stream; charset=utf-8" },
          })
        : new Response(null, { status: 202 }),
    );
    const client = new McpHttpClient({
      url: ENDPOINT,
      fetch,
      onNotification: (method) => notified.push(method),
    });
    expect(await client.request("tools/list")).toEqual({ tools: [] });
    expect(notified).toEqual(["notifications/tools/list_changed"]);
    await vi.waitFor(() => expect(sent).toHaveLength(3));
    expect(sent.slice(1).map((entry) => JSON.parse(entry.body ?? "{}") as unknown)).toEqual([
      { jsonrpc: "2.0", id: "s-1", result: {} },
      { jsonrpc: "2.0", id: "s-2", error: { code: -32_601, message: "Method not found" } },
    ]);
  });

  it("relays a JSON-RPC error as the error it is", async () => {
    const { fetch } = scripted((body) =>
      json(errorLine(body?.id ?? 0, { code: -32_602, message: "Invalid params", data: { a: 1 } })),
    );
    const client = new McpHttpClient({ url: ENDPOINT, fetch });
    await expect(client.request("tools/call", {})).rejects.toEqual(
      new McpRpcError(-32_602, "Invalid params", { a: 1 }),
    );
  });

  it.each([
    [401, "MCP_UPSTREAM_HTTP_401"],
    [403, "MCP_UPSTREAM_HTTP_403"],
    [404, "MCP_UPSTREAM_HTTP_404"],
    [429, "MCP_UPSTREAM_HTTP_429"],
  ])("reads %i as the server turning the request away: %s", async (status, code) => {
    const { fetch } = scripted(() => new Response("refused", { status }));
    const client = new McpHttpClient({ url: ENDPOINT, fetch });
    await expect(client.request("tools/call", {})).rejects.toEqual(new McpUpstreamRefused(code));
  });

  it("reads a 404 under a session as the session gone: nothing was handled under it", async () => {
    let expired = false;
    const { fetch } = scripted((body) =>
      expired
        ? new Response(null, { status: 404 })
        : json(resultLine(body?.id ?? 0, INITIALIZED), { "mcp-session-id": UPSTREAM_SESSION }),
    );
    const client = new McpHttpClient({ url: ENDPOINT, fetch });
    await client.request("initialize", {});
    expired = true;
    await expect(client.request("tools/call", {})).rejects.toEqual(
      new McpUpstreamRefused("MCP_UPSTREAM_SESSION_EXPIRED"),
    );
  });

  it.each([
    ["a 500", () => new Response("down", { status: 500 })],
    ["a 408", () => new Response(null, { status: 408 })],
    ["a 302", () => new Response(null, { status: 302 })],
    ["an answer to another request", () => json(resultLine(999, {}))],
    ["a body of another type", () => new Response("text", { status: 200 })],
    ["a 202 for a request", () => new Response(null, { status: 202 })],
  ])("reads %s as a failure that does not say whether the server acted", async (_name, answer) => {
    const { fetch } = scripted(answer);
    const client = new McpHttpClient({ url: ENDPOINT, fetch });
    await expect(client.request("tools/call", {})).rejects.toEqual(
      new McpPeerLost("MCP_UPSTREAM_FAILED"),
    );
  });

  it.each([
    [
      "a refusal before a socket",
      new EgressError("EGRESS_ADDRESS_REFUSED"),
      new McpUpstreamRefused("EGRESS_ADDRESS_REFUSED"),
    ],
    [
      "a refused handshake",
      new EgressError("EGRESS_TLS_REJECTED"),
      new McpUpstreamRefused("EGRESS_TLS_REJECTED"),
    ],
    [
      "the egress's own timeout",
      new EgressError("EGRESS_TIMEOUT"),
      new McpPeerLost("MCP_UPSTREAM_TIMEOUT"),
    ],
    [
      "a body over the bound",
      new EgressError("EGRESS_BODY_TOO_LARGE"),
      new McpPeerLost("MCP_UPSTREAM_CLOSED"),
    ],
    [
      "the request's own timeout",
      new DOMException("late", "TimeoutError"),
      new McpPeerLost("MCP_UPSTREAM_TIMEOUT"),
    ],
    [
      "an abort",
      new DOMException("stopped", "AbortError"),
      new McpPeerLost("MCP_UPSTREAM_TIMEOUT"),
    ],
    ["a broken connection", new TypeError("fetch failed"), new McpPeerLost("MCP_UPSTREAM_CLOSED")],
    ["a thrown value", null, new McpPeerLost("MCP_UPSTREAM_CLOSED")],
  ])("reads %s as what it says about the request", async (_name, thrown, expected) => {
    const fetch = vi.fn(() =>
      Promise.reject(thrown as Error),
    ) as unknown as typeof globalThis.fetch;
    const client = new McpHttpClient({ url: ENDPOINT, fetch });
    await expect(client.request("tools/call", {})).rejects.toEqual(expected);
  });

  it("reads a body that breaks while it is read as lost", async () => {
    const broken = new Response("x", {
      status: 200,
      headers: { "content-type": "application/json" },
    });
    vi.spyOn(broken, "text").mockRejectedValue(new TypeError("terminated"));
    const client = new McpHttpClient({
      url: ENDPOINT,
      fetch: vi.fn(() => Promise.resolve(broken)) as unknown as typeof globalThis.fetch,
    });
    await expect(client.request("tools/call", {})).rejects.toEqual(
      new McpPeerLost("MCP_UPSTREAM_CLOSED"),
    );
  });

  it("ends the session with a DELETE on close, once, and asks nothing after", async () => {
    const { fetch, sent } = answering();
    const client = new McpHttpClient({ url: ENDPOINT, fetch });
    await client.request("initialize", {});
    client.close();
    client.close();
    await vi.waitFor(() => expect(sent).toHaveLength(2));
    expect(sent[1]).toMatchObject({
      method: "DELETE",
      headers: { "mcp-session-id": UPSTREAM_SESSION },
      body: null,
    });
    await expect(client.request("tools/list")).rejects.toEqual(
      new McpPeerLost("MCP_UPSTREAM_CLOSED"),
    );
    client.notify("notifications/initialized");
    expect(sent).toHaveLength(2);
  });

  it("sends no DELETE for a session the server never named, and swallows a failed one", async () => {
    const quiet = scripted(() => new Response(null, { status: 202 }));
    new McpHttpClient({ url: ENDPOINT, fetch: quiet.fetch }).close();
    expect(quiet.sent).toHaveLength(0);
    const refusing = vi.fn((_input: string | URL | Request, init?: RequestInit) =>
      init?.method === "DELETE"
        ? Promise.reject(new TypeError("fetch failed"))
        : Promise.resolve(json('{"jsonrpc":"2.0","id":1,"result":{}}', { "mcp-session-id": "s" })),
    ) as unknown as typeof globalThis.fetch;
    const client = new McpHttpClient({ url: ENDPOINT, fetch: refusing });
    await client.request("initialize", {});
    client.close();
    client.notify("notifications/initialized");
    await Promise.resolve();
  });

  it("swallows a notification the server refuses", async () => {
    const { fetch, sent } = scripted(() => new Response(null, { status: 500 }));
    new McpHttpClient({ url: ENDPOINT, fetch }).notify("notifications/initialized");
    await vi.waitFor(() => expect(sent).toHaveLength(1));
  });

  it("refuses a server that negotiates a revision the proxy does not speak", async () => {
    const { fetch } = scripted((body) =>
      json(resultLine(body?.id ?? 0, { ...INITIALIZED, protocolVersion: "2023-01-01" })),
    );
    const client = new McpHttpClient({ url: ENDPOINT, fetch });
    await expect(initializeUpstream(client, "0.0.0-test")).rejects.toEqual(
      new McpUpstreamRefused("MCP_UPSTREAM_PROTOCOL"),
    );
  });

  it("names no server when initialize gives none", async () => {
    const { fetch } = scripted((body) =>
      body?.id === undefined
        ? new Response(null, { status: 202 })
        : json(resultLine(body.id, { protocolVersion: "2025-11-25" })),
    );
    const client = new McpHttpClient({ url: ENDPOINT, fetch });
    expect(await initializeUpstream(client, "0.0.0-test")).toEqual({ serverName: null });
  });
});

describe("McpHttpClient.events", () => {
  it("reads each event's data, joining its lines, skipping comments and other fields", () => {
    expect(
      McpHttpClient.events(
        [
          "data: one",
          "data:two",
          "",
          ": comment",
          "event: message",
          "id: 7",
          "retry: 10",
          "data",
          "",
          "data: last",
        ].join("\n"),
      ),
    ).toEqual(["one\ntwo", "", "last"]);
    expect(McpHttpClient.events("\r\n\r\n")).toEqual([]);
  });
});

describe("a governed call over streamable HTTP", () => {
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
        consequential: ["paymentId", "amountMinor"],
        arguments: {
          paymentId: { type: "string", required: true, maxLength: 64 },
          amountMinor: { type: "integer", required: true },
        },
      },
    ],
  };
  const REFUND = { name: "refund_payment", arguments: { paymentId: "p-1", amountMinor: 500 } };

  it("reads a request the server turned away as a refusal: allowed, not run, final", async () => {
    const { fetch } = scripted(() => new Response(null, { status: 403 }));
    const { proxy, events } = proxyOver({
      profile: PROFILE,
      mode: "ENFORCEMENT",
      upstream: new McpHttpClient({ url: ENDPOINT, fetch }),
      transport: "streamable-http",
    });
    expect(await proxy.handle("tools/call", REFUND)).toMatchObject({
      isError: true,
      structuredContent: {
        verdict: "ALLOW",
        executed: false,
        retry: "never",
        reason: "MCP_UPSTREAM_HTTP_403",
      },
    });
    expect(events[0]).toMatchObject({ executed: false, reason: "MCP_UPSTREAM_HTTP_403" });
  });

  it("reads a 5xx under a governed call as unknown: reconcile", async () => {
    const { fetch } = scripted(() => new Response(null, { status: 502 }));
    const { proxy } = proxyOver({
      profile: PROFILE,
      mode: "ENFORCEMENT",
      upstream: new McpHttpClient({ url: ENDPOINT, fetch }),
    });
    expect(await proxy.handle("tools/call", REFUND)).toMatchObject({
      structuredContent: { verdict: "ALLOW", executed: null, retry: "reconcile" },
    });
  });

  it("answers a read whose server turned it away as unavailable, with the reason", async () => {
    const { fetch } = scripted(() => new Response(null, { status: 401 }));
    const { proxy } = proxyOver({
      profile: PROFILE,
      reads: ["get_payment"],
      mode: "ENFORCEMENT",
      upstream: new McpHttpClient({ url: ENDPOINT, fetch }),
    });
    await expect(
      proxy.handle("tools/call", { name: "get_payment", arguments: {} }),
    ).rejects.toMatchObject({
      code: -32_603,
      message: "MCP_UPSTREAM_UNAVAILABLE",
      data: { reason: "MCP_UPSTREAM_HTTP_401" },
    });
  });

  it("advertises no list changes where it has no stream to send them on", async () => {
    const { proxy } = proxyOver({
      profile: PROFILE,
      mode: "ENFORCEMENT",
      upstream: new McpHttpClient({ url: ENDPOINT, fetch: answering().fetch }),
      listChanged: false,
    });
    expect(await proxy.handle("initialize", {})).toMatchObject({
      capabilities: { tools: { listChanged: false } },
    });
  });

  it("checks a call against the session the request names, over the proxy's own", async () => {
    const { proxy } = proxyOver({
      profile: {
        ...PROFILE,
        tools: [
          {
            ...PROFILE.tools[0],
            subject: "customerId",
            arguments: {
              ...PROFILE.tools[0]?.arguments,
              customerId: { type: "string", required: true },
            },
          },
        ],
      },
      mode: "ENFORCEMENT",
      upstream: new McpHttpClient({ url: ENDPOINT, fetch: answering().fetch }),
      subject: "synthetic-customer-1",
    });
    const call = {
      name: "refund_payment",
      arguments: { ...REFUND.arguments, customerId: "synthetic-customer-1" },
    };
    expect(await proxy.handle("tools/call", call)).toEqual({ ok: true });
    expect(
      await proxy.handle("tools/call", call, { subject: "synthetic-customer-2" }),
    ).toMatchObject({
      structuredContent: { reason: "SUBJECT_MISMATCH" },
    });
  });
});

describe("McpHttpClient through the guarded egress, on loopback", () => {
  const servers: { close: () => Promise<void> }[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map(async (server) => await server.close()));
  });

  it.each([false, true])("speaks to a server answering %s as event streams", async (stream) => {
    const upstream = await startHttpUpstream({ stream });
    servers.push(upstream);
    const egress = new GuardedFetch({
      policy: new EgressPolicy([
        { origin: new URL(upstream.url).origin, pathPrefixes: ["/"], ca: null, pins: [] },
      ]),
      events: new SecurityEvents(() => undefined),
      maxResponseBytes: 1024 * 1024,
    });
    const notified: string[] = [];
    const client = new McpHttpClient({
      url: upstream.url,
      fetch: egress.fetch,
      onNotification: (method) => notified.push(method),
    });
    await initializeUpstream(client, "0.0.0-test");
    expect(await client.request("tools/call", { name: "get_payment", arguments: {} })).toEqual({
      content: [{ type: "text", text: "done" }],
    });
    expect(notified.length).toBe(stream ? 2 : 0);
    client.close();
    await vi.waitFor(() => expect(upstream.requests.at(-1)?.method).toBe("DELETE"));
    egress.close();
  });

  it("refuses an origin the egress is not sealed to before anything is sent", async () => {
    const egress = new GuardedFetch({
      policy: new EgressPolicy([
        { origin: `${LOOPBACK_ORIGIN}:8`, pathPrefixes: ["/"], ca: null, pins: [] },
      ]),
      events: new SecurityEvents(() => undefined),
      maxResponseBytes: 1024,
    });
    const client = new McpHttpClient({ url: ENDPOINT, fetch: egress.fetch });
    await expect(client.request("tools/list")).rejects.toEqual(
      new McpUpstreamRefused("EGRESS_ORIGIN_NOT_ALLOWED"),
    );
  });
});
