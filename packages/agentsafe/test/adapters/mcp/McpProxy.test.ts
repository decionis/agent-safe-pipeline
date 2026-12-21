import { describe, expect, it } from "vitest";
import type { DecisionAuthority } from "@decionis/agent-safe-pipeline";
import type { McpGuard } from "../../../src/adapters/mcp/McpGuard.js";
import { McpPeer, McpRpcError } from "../../../src/adapters/mcp/McpPeer.js";
import {
  MAX_TOOL_LIST_PAGES,
  McpProxy,
  refusalResult,
  refusalSentence,
} from "../../../src/adapters/mcp/McpProxy.js";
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

const REFUND = {
  name: "refund_payment",
  arguments: {
    paymentId: "synthetic-payment-1",
    amountMinor: 5000,
    customerId: "synthetic-customer-1",
  },
};
const ANSWER = { content: [{ type: "text", text: "synthetic answer" }] };

function setup(
  answer: Parameters<typeof fakeUpstream>[0] = () => ({ result: ANSWER }),
  options: Partial<Parameters<typeof proxyOver>[0]> = {},
  upstreamOptions: Parameters<typeof fakeUpstream>[1] = {},
) {
  const upstream = fakeUpstream(answer, upstreamOptions);
  const built = proxyOver({
    profile: PROFILE,
    reads: ["get_payment"],
    mode: "ENFORCEMENT",
    upstream: upstream.peer,
    subject: "synthetic-customer-1",
    ...options,
  });
  return { ...built, upstream };
}

describe("agentsafe mcp: governed calls in enforcement", () => {
  it("forwards an allowed call once, with the arguments that were decided, and reports it", async () => {
    const { proxy, upstream, events } = setup();
    expect(await proxy.handle("tools/call", REFUND)).toEqual(ANSWER);
    expect(upstream.calls()).toEqual([{ method: "tools/call", params: REFUND }]);
    expect(events).toEqual([
      expect.objectContaining({
        event: "MCP_CALL",
        mode: "ENFORCEMENT",
        tool: "refund_payment",
        kind: "governed",
        verdict: "ALLOW",
        executed: true,
        reason: null,
        intentHash: expect.stringMatching(/^sha256:/) as unknown,
      }),
    ]);
  });

  it("holds a call for another customer than the session's before the authority is asked", async () => {
    const { proxy, upstream } = setup();
    const answer = (await proxy.handle("tools/call", {
      name: "refund_payment",
      arguments: { ...REFUND.arguments, customerId: "synthetic-customer-2" },
    })) as { structuredContent: Record<string, unknown> };
    expect(answer.structuredContent).toMatchObject({
      verdict: null,
      reason: "SUBJECT_MISMATCH",
      retry: "never",
    });
    expect(upstream.calls()).toHaveLength(0);
  });

  it("reads an upstream error answer as a refusal: the server did not act, so the call is final", async () => {
    const { proxy, events } = setup(() => ({
      error: { code: -32_602, message: "Invalid params" },
    }));
    const answer = await proxy.handle("tools/call", REFUND);
    expect(answer).toMatchObject({
      isError: true,
      structuredContent: { verdict: "ALLOW", executed: false, retry: "never" },
    });
    expect(events[0]).toMatchObject({ executed: false, retry: "never" });
  });

  it("reads a lost upstream answer as unknown: the server may have acted, so reconcile, never retry", async () => {
    const { proxy } = setup(() => ({ silent: true }), {}, { timeoutMs: 20 });
    const answer = (await proxy.handle("tools/call", REFUND)) as {
      structuredContent: unknown;
      content: { text: string }[];
    };
    expect(answer.structuredContent).toMatchObject({
      verdict: "ALLOW",
      executed: null,
      retry: "reconcile",
    });
    expect(answer.content[0]?.text).toMatch(/do not call it again/);
  });

  it("does not run a call when the authority cannot be asked, and says it can be tried later", async () => {
    const failing: DecisionAuthority = {
      evaluate: async () => {
        await Promise.resolve();
        throw new Error("unreachable");
      },
    };
    const { proxy, upstream } = setup(undefined, { authority: failing });
    const answer = await proxy.handle("tools/call", REFUND);
    expect(answer).toMatchObject({
      structuredContent: {
        verdict: null,
        executed: false,
        reason: "AUTHORITY_UNAVAILABLE",
        retry: "later",
      },
    });
    expect(upstream.calls()).toHaveLength(0);
  });

  it("refuses a call whose arguments are not an object, or whose name is missing", async () => {
    const { proxy } = setup();
    for (const params of [
      undefined,
      { name: "" },
      { name: "refund_payment", arguments: [1] },
      { name: 3 },
    ]) {
      await expect(
        proxy.handle("tools/call", params as Record<string, unknown> | undefined),
      ).rejects.toMatchObject({
        code: -32_602,
      });
    }
  });
});

describe("agentsafe mcp: reads, unsorted tools and the tool list", () => {
  it("forwards a read and relays the upstream server's error for one unchanged", async () => {
    const { proxy, events } = setup((_method, params) =>
      params?.["name"] === "get_payment" &&
      (params["arguments"] as { paymentId?: string }).paymentId === "missing"
        ? { error: { code: -32_002, message: "Not found" } }
        : { result: ANSWER },
    );
    expect(
      await proxy.handle("tools/call", { name: "get_payment", arguments: { paymentId: "p" } }),
    ).toEqual(ANSWER);
    expect(await proxy.handle("tools/call", { name: "get_payment" })).toEqual(ANSWER);
    await expect(
      proxy.handle("tools/call", { name: "get_payment", arguments: { paymentId: "missing" } }),
    ).rejects.toMatchObject({ code: -32_002, message: "Not found" });
    expect(events.map((event) => event.kind)).toEqual(["read", "read"]);
  });

  it("answers a lost upstream server as MCP_UPSTREAM_UNAVAILABLE for a read", async () => {
    const { proxy } = setup(() => ({ silent: true }), {}, { timeoutMs: 20 });
    const error = await proxy
      .handle("tools/call", { name: "get_payment", arguments: {} })
      .catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(McpRpcError);
    expect(error).toMatchObject({
      code: -32_603,
      message: "MCP_UPSTREAM_UNAVAILABLE",
      data: { reason: "MCP_UPSTREAM_TIMEOUT" },
    });
  });

  it("reads every page of the upstream tool list, keeping only governed and read tools", async () => {
    const pages: Record<string, unknown> = {
      first: {
        tools: [{ name: "refund_payment" }, { name: "close_account" }],
        nextCursor: "second",
      },
      second: { tools: [{ name: "get_payment" }, "not a tool", { name: 7 }], nextCursor: "" },
    };
    const { proxy, upstream } = setup((_method, params) => ({
      result: pages[(params?.["cursor"] as string | undefined) ?? "first"],
    }));
    expect(await proxy.handle("tools/list", undefined)).toEqual({
      tools: [{ name: "refund_payment" }, { name: "get_payment" }],
    });
    expect(upstream.received.map((request) => request.params)).toEqual([
      undefined,
      { cursor: "second" },
    ]);
  });

  it("stops after a bounded number of pages from a server whose cursor never ends", async () => {
    const { proxy, upstream } = setup(() => ({ result: { tools: [], nextCursor: "again" } }));
    expect(await proxy.handle("tools/list", undefined)).toEqual({ tools: [] });
    expect(upstream.received).toHaveLength(MAX_TOOL_LIST_PAGES);
  });

  it("lists nothing from an answer that is not a tool list", async () => {
    const { proxy } = setup(() => ({ result: "nonsense" }));
    expect(await proxy.handle("tools/list", undefined)).toEqual({ tools: [] });
  });

  it("names each tool's kind", () => {
    const { proxy } = setup();
    expect(
      ["refund_payment", "get_payment", "close_account"].map((tool) => proxy.kindOf(tool)),
    ).toEqual(["governed", "read", "unsorted"]);
  });
});

describe("agentsafe mcp: shadow", () => {
  it("forwards a call the authority would block, unchanged, and reports what it would have decided", async () => {
    const { proxy, upstream, events } = setup(undefined, {
      mode: "SHADOW",
      verdict: () => "BLOCK",
    });
    expect(await proxy.handle("tools/call", REFUND)).toEqual(ANSWER);
    await proxy.idle();
    expect(upstream.calls()).toHaveLength(1);
    expect(events).toEqual([
      expect.objectContaining({
        mode: "SHADOW",
        verdict: "BLOCK",
        executed: true,
        intentHash: expect.stringMatching(/^sha256:/) as unknown,
      }),
    ]);
  });

  it("forwards a call that could not become an intent, and records why", async () => {
    const { proxy, upstream, events } = setup(undefined, { mode: "SHADOW" });
    await proxy.handle("tools/call", { name: "refund_payment", arguments: { paymentId: "x" } });
    expect(upstream.calls()).toHaveLength(1);
    expect(events).toEqual([
      expect.objectContaining({
        verdict: null,
        executed: true,
        reason: "MCP_ARGUMENTS_INVALID",
        intentHash: null,
      }),
    ]);
  });

  it("relays the upstream server's error unchanged, for a refused intent and a captured one alike", async () => {
    const { proxy, events } = setup(
      () => ({ error: { code: -32_000, message: "Upstream refused" } }),
      {
        mode: "SHADOW",
      },
    );
    await expect(proxy.handle("tools/call", REFUND)).rejects.toMatchObject({ code: -32_000 });
    await expect(
      proxy.handle("tools/call", { name: "refund_payment", arguments: {} }),
    ).rejects.toMatchObject({ code: -32_000 });
    await proxy.idle();
    expect(events.map((event) => event.executed)).toEqual([false, false]);
  });

  it("names an observation that did not complete by its status", async () => {
    const failing: DecisionAuthority = {
      evaluate: async () => {
        await Promise.resolve();
        throw new Error("unreachable");
      },
    };
    const { proxy, events } = setup(undefined, { mode: "SHADOW", authority: failing });
    await proxy.handle("tools/call", REFUND);
    await proxy.idle();
    expect(events[0]).toMatchObject({ verdict: null, reason: "UNAVAILABLE" });
  });

  it("refuses to start in shadow without a pipeline to ask", () => {
    const upstream = fakeUpstream(() => ({ result: {} }));
    const { guard } = proxyOver({ profile: PROFILE, mode: "ENFORCEMENT", upstream: upstream.peer });
    expect(
      () =>
        new McpProxy({
          mode: "SHADOW",
          upstream: upstream.peer,
          guard: guard as McpGuard,
          reads: new Set(),
          serverInfo: { name: "agentsafe", version: "0" },
        }),
    ).toThrow("MCP_PROXY_SHADOW_PIPELINE_REQUIRED");
  });
});

describe("what a model reads when a call did not run", () => {
  const base = { intentHash: null, dossierId: null } as const;

  it("says, for each retry, what to do next", () => {
    expect(
      refusalSentence({
        ...base,
        verdict: "ESCALATE",
        executed: false,
        reason: "R",
        retry: "after-approval",
      }),
    ).toBe(
      "Not run: this action needs a person's approval first (R). Do not retry until it is approved.",
    );
    expect(
      refusalSentence({
        ...base,
        verdict: "ALLOW",
        executed: null,
        reason: "R",
        retry: "reconcile",
      }),
    ).toBe(
      "The call was sent and its outcome is unknown (R). It may have taken effect: do not call it again; check its result instead.",
    );
    expect(
      refusalSentence({ ...base, verdict: null, executed: false, reason: "R", retry: "later" }),
    ).toBe(
      "Not run: the decision could not be made right now (R). Nothing happened; it can be tried again later.",
    );
    expect(
      refusalSentence({ ...base, verdict: "BLOCK", executed: false, reason: "R", retry: "never" }),
    ).toBe("Not run: policy refused this action (R). Do not retry it.");
    expect(
      refusalSentence({ ...base, verdict: null, executed: false, reason: "R", retry: "never" }),
    ).toBe("Not run (R). The same call will be refused the same way.");
  });

  it("carries governTool()'s fields as the structured result, and marks it an error", () => {
    expect(
      refusalResult({
        verdict: "BLOCK",
        executed: false,
        reason: "R",
        retry: "never",
        intentHash: "sha256:a",
        dossierId: "d",
      }),
    ).toStrictEqual({
      content: [
        { type: "text", text: "Not run: policy refused this action (R). Do not retry it." },
      ],
      structuredContent: {
        verdict: "BLOCK",
        executed: false,
        retry: "never",
        reason: "R",
        intentHash: "sha256:a",
        dossierId: "d",
      },
      isError: true,
    });
  });
});

describe("the upstream server, as a peer", () => {
  it("loses a call the upstream server never answers when it closes", async () => {
    const peer = new McpPeer(() => undefined);
    const waiting = peer.request("tools/call");
    peer.close();
    await expect(waiting).rejects.toMatchObject({ message: "MCP_UPSTREAM_CLOSED" });
  });
});
