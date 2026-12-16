import { describe, expect, it } from "vitest";
import { MIN_SESSION_KEY_BYTES, McpSessionSeal } from "../../../src/adapters/mcp/McpSessionSeal.js";

const KEY = Buffer.alloc(32, 7);
const CONTEXT = "tenant-a\nhttps://api.example/mcp";
const SESSION = {
  upstreamSession: "synthetic-upstream-session-1",
  protocolVersion: "2025-06-18",
  issuedAt: 1_765_000_000_000,
};

/** The sealed bytes of an id, and the id those bytes make. */
const bytesOf = (id: string): Buffer => Buffer.from(id.slice(3), "base64url");
const idOf = (bytes: Buffer): string => `s1.${bytes.toString("base64url")}`;

describe("McpSessionSeal", () => {
  it("opens what it sealed, with no field changed", () => {
    const seal = McpSessionSeal.fromKey(KEY, CONTEXT);
    const id = seal.seal(SESSION);
    expect(id).toMatch(/^s1\.[\w-]+$/);
    expect(seal.open(id)).toEqual(SESSION);
    const none = { upstreamSession: null, protocolVersion: null, issuedAt: 0 };
    expect(seal.open(seal.seal(none))).toEqual(none);
  });

  it("opens an id sealed by an earlier build: replicas on two versions share sessions", () => {
    // Sealed once, with KEY and CONTEXT, and kept: a change to the derivation,
    // the cipher or the layout fails here before it splits a rolling deploy.
    const EARLIER =
      "s1.4yaubQY0UvM5rzEaL_lKTcfNdZgoc3PqhEeAKPzqVGlRFVFi3uJHBgs64fkfTJpJc743rmOhsBPpJ1UvZWcrrqD5YPGv0FHkHlfGOO-MgW1HmRRjeI0kkLDN8Grnnkwx6vMm";
    expect(McpSessionSeal.fromKey(KEY, CONTEXT).open(EARLIER)).toEqual(SESSION);
  });

  it("seals the same state differently each time, and both open", () => {
    const seal = McpSessionSeal.fromKey(KEY, CONTEXT);
    const first = seal.seal(SESSION);
    const second = seal.seal(SESSION);
    expect(first).not.toBe(second);
    expect(seal.open(first)).toEqual(seal.open(second));
  });

  it("does not open under another key or another context, and the agent cannot read it", () => {
    const id = McpSessionSeal.fromKey(KEY, CONTEXT).seal(SESSION);
    expect(McpSessionSeal.fromKey(Buffer.alloc(32, 8), CONTEXT).open(id)).toBeNull();
    expect(McpSessionSeal.fromKey(KEY, "tenant-b\nhttps://api.example/mcp").open(id)).toBeNull();
    expect(bytesOf(id).toString("latin1")).not.toContain(SESSION.upstreamSession);
  });

  it("opens the same id under the same key and context in another process", () => {
    const id = McpSessionSeal.fromKey(Buffer.from(KEY), CONTEXT).seal(SESSION);
    expect(McpSessionSeal.fromKey(Buffer.from(KEY), CONTEXT).open(id)).toEqual(SESSION);
  });

  it("refuses an id that was changed, cut short, or never sealed", () => {
    const seal = McpSessionSeal.fromKey(KEY, CONTEXT);
    const bytes = bytesOf(seal.seal(SESSION));
    for (const at of [0, 12, bytes.length - 17, bytes.length - 1]) {
      const changed = Buffer.from(bytes);
      changed[at] = (changed[at] ?? 0) ^ 1;
      expect(seal.open(idOf(changed)), `byte ${String(at)}`).toBeNull();
    }
    // A tag cut to any length GCM would otherwise take is refused, not checked short.
    expect(seal.open(idOf(bytes.subarray(0, bytes.length - 1)))).toBeNull();
    expect(seal.open(idOf(bytes.subarray(0, bytes.length - 12)))).toBeNull();
    // Exactly a nonce and a tag: there is no state in it to open.
    expect(seal.open(idOf(bytes.subarray(0, 28)))).toBeNull();
    expect(seal.open(idOf(bytes.subarray(0, 27)))).toBeNull();
    expect(seal.open(idOf(Buffer.alloc(0)))).toBeNull();
    expect(seal.open(`s2.${bytes.toString("base64url")}`)).toBeNull();
    expect(seal.open(bytes.toString("base64url"))).toBeNull();
    expect(seal.open("8a6c3e5c-7b6e-4f43-9d3e-0f4c7b5b2a10")).toBeNull();
  });

  it("carries an upstream session id as long as the transport allows", () => {
    const seal = McpSessionSeal.fromKey(KEY, CONTEXT);
    const longest = { ...SESSION, upstreamSession: "u".repeat(256) };
    expect(seal.open(seal.seal(longest))).toEqual(longest);
    expect(seal.open(`s1.${"A".repeat(4_096)}`)).toBeNull();
  });

  it("refuses a key under 32 bytes, and takes one of 32", () => {
    expect(MIN_SESSION_KEY_BYTES).toBe(32);
    expect(() => McpSessionSeal.fromKey(Buffer.alloc(31, 7), CONTEXT)).toThrow(
      "MCP_SESSION_KEY_TOO_SHORT",
    );
    expect(() => McpSessionSeal.fromKey(Buffer.alloc(32, 7), CONTEXT)).not.toThrow();
  });
});
