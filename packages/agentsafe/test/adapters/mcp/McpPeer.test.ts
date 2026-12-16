import { describe, expect, it, vi } from "vitest";
import {
  JSON_RPC_ERRORS,
  LineSplitter,
  errorLine,
  notificationLine,
  parseMessage,
  requestLine,
  resultLine,
} from "../../../src/adapters/mcp/McpJsonRpc.js";
import { McpPeer, McpPeerLost, McpRpcError } from "../../../src/adapters/mcp/McpPeer.js";

describe("JSON-RPC lines", () => {
  it("writes each message as one line, with any newline in a value escaped", () => {
    expect(requestLine(1, "tools/call", { text: "a\nb" })).toBe(
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"text":"a\\nb"}}',
    );
    expect(requestLine("x", "ping")).toBe('{"jsonrpc":"2.0","id":"x","method":"ping"}');
    expect(notificationLine("notifications/initialized")).toBe(
      '{"jsonrpc":"2.0","method":"notifications/initialized"}',
    );
    expect(notificationLine("n", { a: 1 })).toBe('{"jsonrpc":"2.0","method":"n","params":{"a":1}}');
    expect(resultLine(2, {})).toBe('{"jsonrpc":"2.0","id":2,"result":{}}');
    expect(errorLine(null, { code: -32_700, message: "Parse error" })).toBe(
      '{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}',
    );
  });

  it("keeps an error's data, and answers an id-less error with id null", () => {
    expect(
      parseMessage('{"jsonrpc":"2.0","id":3,"error":{"code":1,"message":"m","data":{"a":1}}}'),
    ).toEqual({
      kind: "error",
      id: 3,
      error: { code: 1, message: "m", data: { a: 1 } },
    });
    expect(parseMessage('{"jsonrpc":"2.0","id":null,"error":{"code":1,"message":"m"}}')).toEqual({
      kind: "error",
      id: null,
      error: { code: 1, message: "m" },
    });
  });

  it("keeps a request's id with invalid params, so the answer reaches the caller", () => {
    expect(parseMessage('{"jsonrpc":"2.0","id":"r","method":"m","params":"x"}')).toEqual({
      kind: "invalid",
      id: "r",
      error: { code: JSON_RPC_ERRORS.INVALID_PARAMS, message: "Invalid params" },
    });
    expect(parseMessage('{"jsonrpc":"2.0","method":"m","params":3}')).toMatchObject({
      kind: "invalid",
      id: null,
    });
  });

  it("refuses a request whose id is null, and a result with no id", () => {
    expect(parseMessage('{"jsonrpc":"2.0","id":null,"method":"m"}')).toMatchObject({
      kind: "invalid",
      error: { code: JSON_RPC_ERRORS.INVALID_REQUEST },
    });
    expect(parseMessage('{"jsonrpc":"2.0","result":{}}')).toMatchObject({ kind: "invalid" });
    expect(parseMessage('{"jsonrpc":"2.0","id":{},"result":{}}')).toMatchObject({
      kind: "invalid",
    });
    expect(parseMessage('"text"')).toMatchObject({ kind: "invalid" });
    expect(parseMessage("null")).toMatchObject({ kind: "invalid" });
  });
});

describe("LineSplitter", () => {
  it("splits chunks into lines, across chunk boundaries, dropping CR and blank lines", () => {
    const lines: string[] = [];
    const splitter = new LineSplitter(
      (line) => lines.push(line),
      () => undefined,
    );
    splitter.push('{"a":');
    splitter.push('1}\r\n\n  \n{"b":2}\n{"c"');
    splitter.push(":3}\n");
    expect(lines).toEqual(['{"a":1}', '{"b":2}', '{"c":3}']);
  });

  it("reports a line longer than the bound once, skips to its end, and reads the next", () => {
    const lines: string[] = [];
    const overflow = vi.fn();
    const splitter = new LineSplitter((line) => lines.push(line), overflow, 8);
    splitter.push("0123456789");
    splitter.push("more of the same line");
    splitter.push("\nshort\n");
    expect(overflow).toHaveBeenCalledTimes(1);
    expect(lines).toEqual(["short"]);
  });

  it("refuses a complete line over the bound that arrived in one chunk", () => {
    const lines: string[] = [];
    const overflow = vi.fn();
    const splitter = new LineSplitter((line) => lines.push(line), overflow, 4);
    splitter.push("123456\nok\n");
    expect(overflow).toHaveBeenCalledTimes(1);
    expect(lines).toEqual(["ok"]);
  });

  it("counts the bound in bytes, not characters", () => {
    const overflow = vi.fn();
    const splitter = new LineSplitter(() => undefined, overflow, 4);
    splitter.push("ééé");
    expect(overflow).toHaveBeenCalledTimes(1);
  });
});

/** Two peers on one in-memory line each way. */
function pair(options: ConstructorParameters<typeof McpPeer>[1] = {}, timeoutMs?: number) {
  const sent: string[] = [];
  let server: McpPeer | null = null;
  const client = new McpPeer(
    (line) => {
      sent.push(line);
      queueMicrotask(() => server?.receive(line));
    },
    { ...(timeoutMs === undefined ? {} : { timeoutMs }) },
  );
  server = new McpPeer((line) => queueMicrotask(() => client.receive(line)), options);
  return { client, server, sent };
}

describe("McpPeer", () => {
  it("matches each answer to its request", async () => {
    const { client } = pair({
      onRequest: async (method, params) =>
        await Promise.resolve({ method, params: params ?? null }),
    });
    const [a, b] = await Promise.all([client.request("one", { n: 1 }), client.request("two")]);
    expect(a).toEqual({ method: "one", params: { n: 1 } });
    expect(b).toEqual({ method: "two", params: null });
  });

  it("rejects with the peer's JSON-RPC error, data and all", async () => {
    const { client } = pair({
      onRequest: async () => {
        await Promise.resolve();
        throw new McpRpcError(-32_602, "Invalid params", { field: "name" });
      },
    });
    const error = await client.request("m").catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(McpRpcError);
    expect(error).toMatchObject({
      code: -32_602,
      message: "Invalid params",
      data: { field: "name" },
    });
  });

  it("answers a handler's own failure as an internal error, never its message", async () => {
    const { client } = pair({
      onRequest: async () => {
        await Promise.resolve();
        throw new Error("a secret path");
      },
    });
    await expect(client.request("m")).rejects.toMatchObject({
      code: -32_603,
      message: "Internal error",
    });
  });

  it("answers every request as method not found when it has no handler", async () => {
    const { client } = pair();
    await expect(client.request("m")).rejects.toMatchObject({ code: -32_601 });
  });

  it("hands notifications to its listener and answers nothing for them", async () => {
    const onNotification = vi.fn();
    const { client, sent } = pair({ onNotification });
    client.notify("notifications/tools/list_changed", { a: 1 });
    await Promise.resolve();
    expect(onNotification).toHaveBeenCalledWith("notifications/tools/list_changed", { a: 1 });
    expect(sent).toHaveLength(1);
  });

  it("loses a request that is not answered in time", async () => {
    vi.useFakeTimers();
    try {
      const peer = new McpPeer(() => undefined, { timeoutMs: 50 });
      const answer = peer.request("m");
      vi.advanceTimersByTime(51);
      await expect(answer).rejects.toEqual(new McpPeerLost("MCP_UPSTREAM_TIMEOUT"));
    } finally {
      vi.useRealTimers();
    }
  });

  it("loses every request still waiting when it closes, refuses new ones, and writes nothing more", async () => {
    const written: string[] = [];
    const peer = new McpPeer((line) => written.push(line));
    const waiting = peer.request("m");
    peer.close();
    peer.close();
    await expect(waiting).rejects.toMatchObject({ message: "MCP_UPSTREAM_CLOSED" });
    await expect(peer.request("n")).rejects.toBeInstanceOf(McpPeerLost);
    peer.notify("x");
    expect(written).toHaveLength(1);
  });

  it("answers an unreadable line, and a line too long, with the error for it", () => {
    const written: string[] = [];
    const peer = new McpPeer((line) => written.push(line));
    peer.receive("not json");
    peer.overflow();
    expect(written.map((line) => JSON.parse(line) as unknown)).toEqual([
      { jsonrpc: "2.0", id: null, error: { code: -32_700, message: "Parse error" } },
      { jsonrpc: "2.0", id: null, error: { code: -32_700, message: "Message too large" } },
    ]);
  });

  it("ignores an answer to a request it never sent", () => {
    const peer = new McpPeer(() => undefined);
    expect(() => {
      peer.receive('{"jsonrpc":"2.0","id":99,"result":{}}');
      peer.receive('{"jsonrpc":"2.0","id":99,"error":{"code":1,"message":"m"}}');
      peer.receive('{"jsonrpc":"2.0","id":null,"error":{"code":1,"message":"m"}}');
    }).not.toThrow();
  });

  it("describes an error as JSON, with data only when there is some", () => {
    expect(new McpRpcError(1, "m").toJson()).toEqual({ code: 1, message: "m" });
    expect(new McpRpcError(1, "m", 0).toJson()).toEqual({ code: 1, message: "m", data: 0 });
  });
});
