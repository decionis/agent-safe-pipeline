import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import type { ShadowObservation } from "../../src/shadow/ShadowPipeline.js";
import {
  bindTool,
  createToolGovernor,
  type GovernedToolCall,
  type ToolGovernorMode,
} from "../../src/tool/ToolGovernor.js";
import { ToolExecutorClient } from "../../src/tool/ToolExecutorClient.js";
import type { GovernedToolResult } from "../../src/tool/ToolOutcome.js";

const LOOPBACK_ORIGIN = "http://127.0.0.1";
/** What the governance names as the call's retry identity, for order synthetic-1. */
const RETRY_IDENTITY = "refund-synthetic-1";
const RefundSchema = z.object({ orderId: z.string(), amountMinor: z.number().int() });

type Handler = (request: IncomingMessage, body: string, response: ServerResponse) => void;

let server: Server;
let origin: string;
let handler: Handler;
const requests: Array<{ readonly authorization: string | undefined; readonly body: unknown }> = [];

beforeAll(async () => {
  server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      requests.push({
        authorization: request.headers.authorization,
        body: JSON.parse(body) as unknown,
      });
      handler(request, body, response);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  origin = `${LOOPBACK_ORIGIN}:${String((server.address() as AddressInfo).port)}`;
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
});

beforeEach(() => {
  requests.length = 0;
});

function reply(status: number, body: unknown): Handler {
  return (_request, _body, response) => {
    response.writeHead(status, { "content-type": "application/json" });
    response.end(typeof body === "string" ? body : JSON.stringify(body));
  };
}

function actionResponse(overrides: Record<string, unknown>): Record<string, unknown> {
  return {
    mode: "ENFORCEMENT",
    intent_id: "33333333-3333-4333-8333-333333333331",
    intent_hash: `sha256:${"a".repeat(64)}`,
    verdict: "ALLOW",
    decision_id: "fixture_decision",
    dossier_id: "fixture_dossier",
    reason_codes: [],
    fail_closed: false,
    outcome: "COMPLETED",
    executed: true,
    authorization: null,
    finalization: "RECORDED",
    result: { refunded: 5_000 },
    effect: null,
    recovery: null,
    escalation: null,
    ...overrides,
  };
}

function toolFor(
  mode: ToolGovernorMode,
  extra: { onObservation?: (observation: ShadowObservation) => void; url?: string } = {},
) {
  const governor = createToolGovernor({
    mode,
    placement: {
      executor: { url: extra.url ?? origin, credential: () => "synthetic-proposer-token" },
    },
    shadowTimeoutMs: 200,
    ...(extra.onObservation === undefined ? {} : { onObservation: extra.onObservation }),
  });
  return bindTool(
    {
      governor,
      action: "refund_order",
      target: "shop:order:{orderId}",
      downstreamTarget: { system: "shop", operation: "refund" },
      idempotencyKey: (input: z.infer<typeof RefundSchema>) => `refund-${input.orderId}`,
    },
    RefundSchema,
    "openai",
  );
}

function callOf(
  execute: (input: unknown) => unknown = vi.fn(),
  callId?: string,
): GovernedToolCall<unknown> {
  const input = { orderId: "synthetic-1", amountMinor: 5_000 };
  return {
    raw: { readable: true, value: input },
    given: input,
    call: { callId, context: undefined },
    execute,
  };
}

function refusal(value: unknown): GovernedToolResult["agentsafe"] {
  return (value as GovernedToolResult).agentsafe;
}

describe("ToolExecutorClient.normalize", () => {
  it("takes https anywhere and plaintext only on loopback", () => {
    expect(ToolExecutorClient.normalize("https://executor.example:8443/")).toBe(
      "https://executor.example:8443",
    );
    expect(ToolExecutorClient.normalize(`${LOOPBACK_ORIGIN}:9/`)).toBe(`${LOOPBACK_ORIGIN}:9`);
    expect(ToolExecutorClient.normalize("http://localhost:9")).toBe("http://localhost:9");
    expect(ToolExecutorClient.normalize("http://[::1]:9")).toBe("http://[::1]:9");
    expect(() => ToolExecutorClient.normalize("http://executor.example")).toThrow(
      "TOOL_EXECUTOR_URL_MUST_USE_HTTPS",
    );
    expect(() => ToolExecutorClient.normalize("ftp://127.0.0.1")).toThrow(
      "TOOL_EXECUTOR_URL_MUST_USE_HTTPS",
    );
    for (const invalid of [
      "not a url",
      "https://user:secret@executor.example",
      "https://executor.example?x=1",
      "https://executor.example#x",
    ]) {
      expect(() => ToolExecutorClient.normalize(invalid)).toThrow("TOOL_EXECUTOR_URL_INVALID");
    }
  });

  it("is checked when the governor is built", () => {
    expect(() =>
      createToolGovernor({
        mode: "ENFORCEMENT",
        placement: { executor: { url: "http://executor.example", credential: "x" } },
      }),
    ).toThrow("TOOL_EXECUTOR_URL_MUST_USE_HTTPS");
  });
});

describe("executor placement, enforcement", () => {
  it("sends only the proposal and the caller's keys, and returns the handler's result", async () => {
    handler = reply(200, actionResponse({}));
    const execute = vi.fn();
    expect(await toolFor("ENFORCEMENT").invoke(callOf(execute, " call_synthetic_1 "))).toEqual({
      refunded: 5_000,
    });
    // The executor's handler ran; the local execute never does in enforcement.
    expect(execute).not.toHaveBeenCalled();
    expect(requests[0]).toEqual({
      authorization: "Bearer synthetic-proposer-token",
      body: {
        proposal: {
          action: "refund_order",
          target: "shop:order:synthetic-1",
          parameters: { orderId: "synthetic-1", amountMinor: 5_000 },
        },
        idempotency_key: RETRY_IDENTITY,
        correlation_id: "call_synthetic_1",
      },
    });
  });

  it("omits a call id the executor could not carry", async () => {
    handler = reply(200, actionResponse({}));
    await toolFor("ENFORCEMENT").invoke(callOf(vi.fn(), "x".repeat(201)));
    await toolFor("ENFORCEMENT").invoke(callOf(vi.fn(), "   "));
    for (const request of requests) expect(request.body).not.toHaveProperty("correlation_id");
  });

  it("reads each answer in the executor's own vocabulary", async () => {
    const cases: Array<[Record<string, unknown>, Partial<GovernedToolResult["agentsafe"]>]> = [
      [
        {
          verdict: "ESCALATE",
          executed: false,
          outcome: "ESCALATE_PENDING",
          reason_codes: ["PROTOCOL_OUTCOME_ESCALATE", "POLICY_MATCHED", "POLICY_ACTION_ESCALATE"],
        },
        {
          verdict: "ESCALATE",
          executed: false,
          reason: "PROTOCOL_OUTCOME_ESCALATE",
          retry: "after-approval",
        },
      ],
      [
        { verdict: "ESCALATE", executed: false, outcome: "ESCALATE_PENDING", reason_codes: [] },
        { verdict: "ESCALATE", reason: "ESCALATE_PENDING", retry: "after-approval" },
      ],
      [
        { verdict: "BLOCK", executed: false, outcome: "BLOCKED", reason_codes: ["POLICY_LIMIT"] },
        { verdict: "BLOCK", executed: false, reason: "POLICY_LIMIT", retry: "never" },
      ],
      [
        {
          verdict: "BLOCK",
          executed: false,
          outcome: "BLOCKED",
          fail_closed: true,
          reason_codes: ["AUTHORITY_TIMEOUT"],
        },
        { verdict: null, executed: false, reason: "AUTHORITY_TIMEOUT", retry: "later" },
      ],
      [
        { verdict: null, executed: false, outcome: "BLOCKED", reason_codes: [] },
        { verdict: null, reason: "BLOCKED", retry: "later" },
      ],
      [
        {
          verdict: "ALLOW",
          executed: false,
          outcome: "DEFINITELY_NOT_EXECUTED",
          reason_codes: ["POLICY_OK"],
        },
        { verdict: "ALLOW", executed: false, reason: "DEFINITELY_NOT_EXECUTED", retry: "never" },
      ],
      [
        { verdict: "ALLOW", executed: null, outcome: "UNKNOWN_AFTER_DISPATCH" },
        { verdict: "ALLOW", executed: null, reason: "UNKNOWN_AFTER_DISPATCH", retry: "reconcile" },
      ],
    ];
    for (const [response, expected] of cases) {
      handler = reply(200, actionResponse(response));
      const answer = refusal(await toolFor("ENFORCEMENT").invoke(callOf()));
      expect(answer).toMatchObject({
        ...expected,
        intentHash: `sha256:${"a".repeat(64)}`,
        dossierId: "fixture_dossier",
      });
    }
  });

  it("refuses when the executor is in shadow: it ran nothing", async () => {
    handler = reply(200, actionResponse({ mode: "SHADOW", outcome: "OBSERVED", executed: false }));
    expect(refusal(await toolFor("ENFORCEMENT").invoke(callOf()))).toMatchObject({
      verdict: null,
      executed: false,
      reason: "GOVERNOR_MODE_MISMATCH",
      retry: "never",
    });
  });

  it("says nothing ran when the executor refused before acting, and that it may have when it cannot say", async () => {
    const cases: Array<[Handler, Partial<GovernedToolResult["agentsafe"]>]> = [
      [
        reply(401, { code: "UNAUTHENTICATED" }),
        { executed: false, reason: "UNAUTHENTICATED", retry: "never" },
      ],
      [
        reply(400, { code: "not a code" }),
        { executed: false, reason: "EXECUTOR_HTTP_400", retry: "never" },
      ],
      [reply(403, "not json"), { executed: false, reason: "EXECUTOR_HTTP_403", retry: "never" }],
      [reply(503, { code: "HALTED" }), { executed: false, reason: "HALTED", retry: "later" }],
      [
        reply(500, { code: "INTERNAL_ERROR" }),
        { executed: null, reason: "EXECUTOR_HTTP_500", retry: "reconcile" },
      ],
      [reply(204, ""), { executed: null, reason: "EXECUTOR_HTTP_204", retry: "reconcile" }],
      [
        reply(200, { mode: "ENFORCEMENT" }),
        { executed: null, reason: "EXECUTOR_RESPONSE_INVALID", retry: "reconcile" },
      ],
      [
        reply(200, "{"),
        { executed: null, reason: "EXECUTOR_RESPONSE_INVALID", retry: "reconcile" },
      ],
      [
        (_request, _body, response) => {
          response.socket?.destroy();
        },
        { executed: null, reason: "EXECUTOR_UNAVAILABLE", retry: "reconcile" },
      ],
      [
        (_request, _body, response) => {
          response.writeHead(200, { "content-type": "application/json" });
          response.write('{"mode":');
          setTimeout(() => response.socket?.destroy(), 20);
        },
        { executed: null, reason: "EXECUTOR_RESPONSE_INVALID", retry: "reconcile" },
      ],
    ];
    for (const [answer, expected] of cases) {
      handler = answer;
      expect(refusal(await toolFor("ENFORCEMENT").invoke(callOf()))).toMatchObject({
        verdict: null,
        intentHash: null,
        dossierId: null,
        ...expected,
      });
    }
  });

  it("refuses a response larger than it reads", async () => {
    handler = reply(200, actionResponse({ result: "x".repeat(1024 * 1024 + 1) }));
    expect(refusal(await toolFor("ENFORCEMENT").invoke(callOf()))).toMatchObject({
      executed: null,
      reason: "EXECUTOR_RESPONSE_INVALID",
    });
  });

  it("says later when the executor could not be reached at all", async () => {
    const closed = createServer();
    await new Promise<void>((resolve) => closed.listen(0, "127.0.0.1", resolve));
    const port = (closed.address() as AddressInfo).port;
    await new Promise((resolve) => closed.close(resolve));
    const tool = toolFor("ENFORCEMENT", { url: `${LOOPBACK_ORIGIN}:${String(port)}` });
    expect(refusal(await tool.invoke(callOf()))).toMatchObject({
      verdict: null,
      executed: false,
      reason: "EXECUTOR_UNAVAILABLE",
      retry: "later",
    });
  });

  it("refuses a call that could not become a proposal without sending it", async () => {
    handler = reply(200, actionResponse({}));
    const input = { orderId: "synthetic-1" };
    const answer = refusal(
      await toolFor("ENFORCEMENT").invoke({
        raw: { readable: true, value: input },
        given: input,
        call: { callId: undefined, context: undefined },
        execute: vi.fn(),
      }),
    );
    expect(answer.reason).toBe("TOOL_ARGUMENTS_INVALID");
    expect(requests).toHaveLength(0);
  });
});

describe("executor placement, shadow", () => {
  function observing(): {
    tool: ReturnType<typeof toolFor>;
    next: () => Promise<ShadowObservation>;
  } {
    let resolve: (observation: ShadowObservation) => void = () => undefined;
    let pending = new Promise<ShadowObservation>((settle) => (resolve = settle));
    const tool = toolFor("SHADOW", {
      onObservation: (observation) => {
        resolve(observation);
      },
    });
    return {
      tool,
      next: async () => {
        const current = await pending;
        pending = new Promise<ShadowObservation>((settle) => (resolve = settle));
        return current;
      },
    };
  }

  it("runs the local tool and records what the executor observed", async () => {
    handler = reply(
      200,
      actionResponse({
        mode: "SHADOW",
        verdict: "BLOCK",
        outcome: "OBSERVED",
        executed: false,
        reason_codes: ["POLICY_LIMIT"],
      }),
    );
    const { tool, next } = observing();
    const execute = vi.fn(() => "ran");
    expect(await tool.invoke(callOf(execute))).toBe("ran");
    expect(execute).toHaveBeenCalledTimes(1);
    expect(await next()).toMatchObject({
      mode: "SHADOW",
      authority: "OBSERVATIONAL",
      status: "OBSERVED",
      verdict: "BLOCK",
      reasonCodes: ["POLICY_LIMIT"],
      dossierId: "fixture_dossier",
    });
  });

  it("marks an observation it cannot trust as invalid", async () => {
    const { tool, next } = observing();
    handler = reply(
      200,
      actionResponse({ mode: "SHADOW", outcome: "SOMETHING_ELSE", executed: false }),
    );
    await tool.invoke(callOf(() => "ran"));
    expect((await next()).status).toBe("INVALID");
    handler = reply(200, actionResponse({ mode: "ENFORCEMENT", reason_codes: ["POLICY_OK"] }));
    await tool.invoke(callOf(() => "ran"));
    expect(await next()).toMatchObject({
      status: "INVALID",
      reasonCodes: ["GOVERNOR_MODE_MISMATCH", "POLICY_OK"],
    });
  });

  it("records an executor that did not answer, or answered too late, and still runs the tool", async () => {
    const { tool, next } = observing();
    handler = reply(503, { code: "HALTED" });
    expect(await tool.invoke(callOf(() => "ran"))).toBe("ran");
    expect(await next()).toMatchObject({
      status: "UNAVAILABLE",
      intentHash: "",
      reasonCodes: ["HALTED"],
    });

    handler = () => undefined; // never answers
    expect(await tool.invoke(callOf(() => "ran"))).toBe("ran");
    expect(await next()).toMatchObject({
      status: "TIMED_OUT",
      reasonCodes: ["EXECUTOR_UNAVAILABLE"],
    });
    server.closeAllConnections();
  });

  it("records an executor that could not be reached", async () => {
    const closed = createServer();
    await new Promise<void>((resolve) => closed.listen(0, "127.0.0.1", resolve));
    const port = (closed.address() as AddressInfo).port;
    await new Promise((resolve) => closed.close(resolve));
    const observed = new Promise<ShadowObservation>((resolve) => {
      const tool = toolFor("SHADOW", {
        url: `${LOOPBACK_ORIGIN}:${String(port)}`,
        onObservation: resolve,
      });
      void tool.invoke(callOf(() => "ran"));
    });
    expect(await observed).toMatchObject({
      status: "UNAVAILABLE",
      reasonCodes: ["EXECUTOR_UNAVAILABLE"],
    });
  });

  it("rethrows the local tool's own error", async () => {
    handler = reply(200, actionResponse({ mode: "SHADOW", outcome: "OBSERVED", executed: false }));
    const { tool, next } = observing();
    const failure = new Error("shop down");
    await expect(
      tool.invoke(
        callOf(() => {
          throw failure;
        }),
      ),
    ).rejects.toBe(failure);
    expect((await next()).status).toBe("OBSERVED");
  });
});
