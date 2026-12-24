import { describe, expect, it } from "vitest";
import {
  McpToolProfile,
  type CapturedIntent,
  type DecisionAuthority,
} from "@decionis/agent-safe-pipeline";
import { createFixtureAuthorityPair } from "@decionis/agent-safe-pipeline/testing";
import { McpGuard } from "../../../src/adapters/mcp/McpGuard.js";
import { upstreamInvoke } from "../../../src/adapters/mcp/McpProxy.js";
import { MAX_HELD } from "../../../src/gateway/HoldStore.js";
import type {
  EscalationHandoff,
  EscalationResolution,
  EscalationState,
} from "../../../src/service/EscalationResolver.js";
import {
  escalationDouble,
  fakeUpstream,
  managedHandoff,
  pendingResolution,
  proxyOver,
  TENANT_ID,
  type UpstreamAnswer,
} from "./McpFakeUpstream.js";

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

const ANSWER = { content: [{ type: "text", text: "synthetic answer" }] };
const refund = (amountMinor = 50_000, paymentId = "synthetic-payment-1") => ({
  name: "refund_payment",
  arguments: { paymentId, amountMinor },
});

type Resume = (
  captured: CapturedIntent,
  presented: EscalationHandoff,
) => EscalationResolution | Promise<EscalationResolution>;

interface Setup {
  /** What a resume finds; given the fixture authority, which allows once `approve` is called. */
  readonly resume?: (authority: DecisionAuthority, approve: () => void) => Resume;
  readonly handoff?: (captured: CapturedIntent) => EscalationState | null;
  readonly escalation?: boolean;
  readonly mode?: "SHADOW" | "ENFORCEMENT";
  readonly clock?: () => number;
  readonly answer?: () => UpstreamAnswer;
  readonly subject?: string;
}

/**
 * A proxy whose authority escalates every refund until a person approves,
 * then allows it, under an escalation resolver double.
 */
function setup(options: Setup = {}) {
  const upstream = fakeUpstream(options.answer ?? (() => ({ result: ANSWER })));
  let approved = false;
  let evaluations = 0;
  let double: ReturnType<typeof escalationDouble> | undefined;
  const built = proxyOver({
    profile: PROFILE,
    mode: options.mode ?? "ENFORCEMENT",
    upstream: upstream.peer,
    verdict: () => {
      evaluations += 1;
      return approved ? "ALLOW" : "ESCALATE";
    },
    ...(options.clock === undefined ? {} : { clock: options.clock }),
    ...(options.subject === undefined ? {} : { subject: options.subject }),
    ...(options.escalation === false
      ? {}
      : {
          escalation: (authority) => {
            double = escalationDouble(
              authority,
              options.resume?.(authority, () => {
                approved = true;
              }) ?? pendingResolution(),
              options.handoff,
            );
            return double;
          },
        }),
  });
  return {
    ...built,
    upstream,
    presented: () => double?.presented ?? [],
    evaluations: () => evaluations,
  };
}

/** A resume that finds the person approved: the authority decides the held intent again. */
const approves =
  (authority: DecisionAuthority, approve: () => void): Resume =>
  async (captured) => {
    approve();
    return { kind: "DECISION", decision: await authority.evaluate(captured) };
  };

const structured = (result: unknown): Record<string, unknown> =>
  (result as { structuredContent: Record<string, unknown> }).structuredContent;
const sentence = (result: unknown): string =>
  (result as { content: { text: string }[] }).content[0]?.text ?? "";

describe("agentsafe mcp: a call held for a person, with managed escalation", () => {
  it("holds an escalated call and tells the model to make the same call again once approved", async () => {
    const { proxy, upstream, events, linked } = setup();
    const held = await proxy.handle("tools/call", refund());
    expect(upstream.calls()).toHaveLength(0);
    expect(sentence(held)).toBe(
      "Not run: this action needs a person's approval first (PROTOCOL_OUTCOME_ESCALATE). Do not retry until it is approved; then make the same call again, with the same arguments, and it runs once.",
    );
    const content = structured(held);
    expect(content).toMatchObject({
      verdict: "ESCALATE",
      executed: false,
      retry: "after-approval",
      reason: "PROTOCOL_OUTCOME_ESCALATE",
      hold: {
        resumable: true,
        reasonCodes: ["PROTOCOL_OUTCOME_ESCALATE", "POLICY_MATCHED", "POLICY_ACTION_ESCALATE"],
        approvalUrl: null,
      },
    });
    // The hold lapses with the intent, the earlier of the two.
    expect((content["hold"] as { expiresAt: string }).expiresAt).toMatch(/^\d{4}-\d\d-\d\dT/);
    expect(events[0]).not.toHaveProperty("hold");
    expect(events[0]).not.toHaveProperty("resumed");
    expect(events[0]).toMatchObject({ verdict: "ESCALATE", retry: "after-approval" });
    expect(linked).toEqual([
      {
        event: "ESCALATION_HELD",
        intent_id: expect.any(String) as unknown,
        intent_hash: content["intentHash"],
        decision_id: expect.any(String) as unknown,
        dossier_id: content["dossierId"],
        resumable: true,
        held: true,
      },
    ]);
  });

  it("runs the held call once, with the arguments that were held, when the same call is made after approval", async () => {
    const { proxy, upstream, events, presented, evaluations } = setup({ resume: approves });
    const first = structured(await proxy.handle("tools/call", refund()));
    expect(evaluations()).toBe(1);
    // The same call, its arguments in another order: the same canonical arguments.
    const again = await proxy.handle("tools/call", {
      name: "refund_payment",
      arguments: { amountMinor: 50_000, paymentId: "synthetic-payment-1" },
    });
    expect(again).toEqual(ANSWER);
    expect(upstream.calls()).toHaveLength(1);
    // Forwarded as captured and decided, not as the second call wrote them.
    expect(JSON.stringify(upstream.calls()[0]?.params)).toBe(JSON.stringify(refund()));
    // The resolver was asked about the held intent, not a new one.
    expect(presented()).toHaveLength(1);
    expect(presented()[0]).toMatchObject({
      mode: "MANAGED",
      escalation: { escalationId: "synthetic-escalation-1" },
    });
    expect((presented()[0]?.intent as { intentId: string }).intentId).toBe(
      (presented()[0] as { escalation: { intentId: string } }).escalation.intentId,
    );
    expect(events[1]).toMatchObject({
      verdict: "ALLOW",
      executed: true,
      resumed: true,
      intentHash: first["intentHash"],
    });
    // The hold is gone: the same call again is a new intent, decided afresh.
    expect(await proxy.handle("tools/call", refund())).toEqual(ANSWER);
    expect(presented()).toHaveLength(1);
    expect(evaluations()).toBe(3);
    expect(upstream.calls()).toHaveLength(2);
    expect(events[2]).not.toHaveProperty("resumed");
    expect(events[2]?.intentHash).not.toBe(first["intentHash"]);
  });

  it("keeps the hold while the person has not decided, and says it is still waiting", async () => {
    const { proxy, upstream, events, presented, evaluations } = setup();
    const first = structured(await proxy.handle("tools/call", refund()));
    const waiting = await proxy.handle("tools/call", refund());
    expect(sentence(waiting)).toBe(
      "Still not run: this action is waiting for a person's approval (PRESENCE_PENDING). Do not retry until it is approved; then make the same call again, with the same arguments, and it runs once.",
    );
    expect(structured(waiting)).toMatchObject({
      verdict: "ESCALATE",
      executed: false,
      retry: "after-approval",
      reason: "PRESENCE_PENDING",
      intentHash: first["intentHash"],
      dossierId: first["dossierId"],
      hold: {
        resumable: true,
        reasonCodes: ["PRESENCE_PENDING"],
        expiresAt: (first["hold"] as { expiresAt: string }).expiresAt,
      },
    });
    expect(events[1]).toMatchObject({ verdict: "ESCALATE", resumed: true });
    await proxy.handle("tools/call", refund());
    expect(presented()).toHaveLength(2);
    expect(evaluations()).toBe(1);
    expect(upstream.calls()).toHaveLength(0);
  });

  it("says why it is still held in the authority's words when the lookup names no reason", async () => {
    const { proxy } = setup({ resume: () => pendingResolution([]) });
    await proxy.handle("tools/call", refund());
    expect(structured(await proxy.handle("tools/call", refund()))).toMatchObject({
      reason: "PROTOCOL_OUTCOME_ESCALATE",
      hold: { reasonCodes: [] },
    });
  });

  it("drops the hold when the person refuses, and says not to retry", async () => {
    const { proxy, upstream, linked, presented, evaluations, events } = setup({
      resume: () => () => ({ kind: "REFUSED", reasonCodes: ["REJECTED"], failClosed: false }),
    });
    const first = structured(await proxy.handle("tools/call", refund()));
    const refused = await proxy.handle("tools/call", refund());
    expect(sentence(refused)).toBe(
      "Not run: policy refused this action (REJECTED). Do not retry it.",
    );
    expect(structured(refused)).toEqual({
      verdict: "BLOCK",
      executed: false,
      retry: "never",
      reason: "REJECTED",
      intentHash: first["intentHash"],
      dossierId: first["dossierId"],
    });
    expect(events[1]).toMatchObject({ verdict: "BLOCK", resumed: true });
    expect(linked.at(-1)).toEqual({
      event: "ESCALATION_REFUSED",
      intent_id: expect.any(String) as unknown,
      reason_codes: ["REJECTED"],
      fail_closed: false,
    });
    // Nothing is held now: the same call is decided afresh.
    await proxy.handle("tools/call", refund());
    expect(presented()).toHaveLength(1);
    expect(evaluations()).toBe(2);
    expect(upstream.calls()).toHaveLength(0);
  });

  it("drops the hold and says to try later when the lookup fails closed", async () => {
    const { proxy } = setup({
      resume: () => () => ({ kind: "REFUSED", reasonCodes: [], failClosed: true }),
    });
    await proxy.handle("tools/call", refund());
    expect(structured(await proxy.handle("tools/call", refund()))).toMatchObject({
      verdict: null,
      reason: "ESCALATION_REFUSED",
      retry: "later",
    });
  });

  it("treats a changed argument as a new intent, which the hold does not cover", async () => {
    const { proxy, upstream, presented, evaluations } = setup({ resume: approves });
    await proxy.handle("tools/call", refund(50_000));
    const changed = structured(await proxy.handle("tools/call", refund(50_001)));
    expect(changed).toMatchObject({ verdict: "ESCALATE", retry: "after-approval" });
    expect(changed).not.toHaveProperty("resumed");
    expect(presented()).toHaveLength(0);
    expect(evaluations()).toBe(2);
    expect(upstream.calls()).toHaveLength(0);
  });

  it("holds a call by its session subject: another subject's same call is a new intent", async () => {
    const first = setup({ resume: approves, subject: "synthetic-customer-1" });
    await first.proxy.handle("tools/call", refund());
    await first.proxy.handle("tools/call", refund(), { subject: "synthetic-customer-2" });
    expect(first.presented()).toHaveLength(0);
    expect(first.evaluations()).toBe(2);
    expect(await first.proxy.handle("tools/call", refund())).toEqual(ANSWER);
    expect(first.presented()).toHaveLength(1);
  });

  it("forwards two identical calls made at once after approval only once", async () => {
    const { proxy, upstream, events } = setup({ resume: approves });
    await proxy.handle("tools/call", refund());
    const [one, two] = await Promise.all([
      proxy.handle("tools/call", refund()),
      proxy.handle("tools/call", refund()),
    ]);
    expect(upstream.calls()).toHaveLength(1);
    expect(events.slice(1).map((event) => [event.executed, event.resumed])).toEqual(
      expect.arrayContaining([
        [true, true],
        [false, true],
      ]),
    );
    const answers = [one, two];
    expect(
      answers.filter((answer) => JSON.stringify(answer) === JSON.stringify(ANSWER)),
    ).toHaveLength(1);
    const other = answers.find((answer) => JSON.stringify(answer) !== JSON.stringify(ANSWER));
    expect(structured(other)).toMatchObject({
      verdict: "ALLOW",
      executed: false,
      reason: "ESCALATION_ALREADY_RESUMED",
      retry: "reconcile",
    });
    expect(sentence(other)).toBe(
      "Not run by this call: the same call, approved, is being run by another request (ESCALATION_ALREADY_RESUMED). Do not call it again; check its result instead.",
    );
  });

  it("reports a resumed decision that does not run as the refusal it is", async () => {
    const blocked = setup({
      resume: (authority) => async (captured) => ({
        kind: "DECISION",
        decision: await authority.evaluate(captured),
      }),
    });
    await blocked.proxy.handle("tools/call", refund());
    // The fresh decision is still ESCALATE: it is not run, and nothing is held for it any more.
    const again = await blocked.proxy.handle("tools/call", refund());
    expect(structured(again)).toMatchObject({ verdict: "ESCALATE", retry: "after-approval" });
    expect(structured(again)).not.toHaveProperty("hold");
    expect(blocked.events[1]).toMatchObject({ resumed: true, executed: false });
    expect(blocked.upstream.calls()).toHaveLength(0);

    const failing = setup({
      resume: approves,
      answer: () => ({ error: { code: -32602, message: "synthetic refusal" } }),
    });
    await failing.proxy.handle("tools/call", refund());
    expect(structured(await failing.proxy.handle("tools/call", refund()))).toMatchObject({
      verdict: "ALLOW",
      executed: false,
      reason: "MCP_UPSTREAM_ERROR_32602",
      retry: "never",
    });
    expect(failing.events[1]).toMatchObject({ resumed: true });
  });

  it("lets a hold lapse with its escalation, after which the same call is decided afresh", async () => {
    let now = Date.now();
    const lapses = new Date(now + 60_000).toISOString();
    const { proxy, presented, evaluations } = setup({
      clock: () => now,
      handoff: (captured) => managedHandoff(captured, lapses),
    });
    const first = structured(await proxy.handle("tools/call", refund()));
    expect((first["hold"] as { expiresAt: string }).expiresAt).toBe(lapses);
    now += 59_999;
    await proxy.handle("tools/call", refund());
    expect(presented()).toHaveLength(1);
    now += 1;
    const fresh = structured(await proxy.handle("tools/call", refund()));
    expect(presented()).toHaveLength(1);
    expect(evaluations()).toBe(2);
    expect(fresh["intentHash"]).not.toBe(first["intentHash"]);
  });

  it("lets a hold lapse with its intent when the escalation outlives it", async () => {
    let now = Date.now();
    const { proxy, presented } = setup({
      clock: () => now,
      handoff: (captured) =>
        managedHandoff(
          captured,
          new Date(Date.parse(captured.intent.expiresAt) + 60_000).toISOString(),
        ),
    });
    const first = structured(await proxy.handle("tools/call", refund()));
    const expiresAt = Date.parse((first["hold"] as { expiresAt: string }).expiresAt);
    now = expiresAt;
    await proxy.handle("tools/call", refund());
    expect(presented()).toHaveLength(0);
  });

  it("names a direct request's approval page, and holds it as long as the intent when it names no time", async () => {
    const direct = (expiresAt: string | null) => (): EscalationState => ({
      mode: "DIRECT",
      request_id: "synthetic-request-1",
      approval_url: "https://presence.example/approve/synthetic-request-1",
      expires_at: expiresAt,
    });
    const open = setup({ handoff: direct(null) });
    const held = structured(await open.proxy.handle("tools/call", refund()));
    expect(held["hold"]).toMatchObject({
      approvalUrl: "https://presence.example/approve/synthetic-request-1",
    });
    const lapses = new Date(Date.now() + 30_000).toISOString();
    const timed = setup({ handoff: direct(lapses) });
    expect(structured(await timed.proxy.handle("tools/call", refund()))["hold"]).toMatchObject({
      expiresAt: lapses,
    });
    const untimed = Date.parse((held["hold"] as { expiresAt: string }).expiresAt);
    expect(untimed).toBeGreaterThan(Date.parse(lapses));
  });

  it("says a hold it cannot keep is one no approval resumes here", async () => {
    const { proxy, linked } = setup({ handoff: () => null });
    const held = await proxy.handle("tools/call", refund());
    expect(structured(held)).toMatchObject({
      verdict: "ESCALATE",
      retry: "never",
      reason: "ESCALATION_NOT_RESUMABLE",
      hold: {
        resumable: false,
        reasonCodes: [
          "PROTOCOL_OUTCOME_ESCALATE",
          "POLICY_MATCHED",
          "POLICY_ACTION_ESCALATE",
          "ESCALATION_HANDOFF_UNAVAILABLE",
        ],
        expiresAt: null,
        approvalUrl: null,
      },
    });
    expect(linked).toEqual([expect.objectContaining({ resumable: false, held: false })]);
  });

  it("holds no more than its bound, and says so of the call it cannot hold", async () => {
    const { proxy, linked } = setup();
    for (let index = 0; index < MAX_HELD; index += 1) {
      await proxy.handle("tools/call", refund(20_000 + index));
    }
    expect(linked.every((line) => line["held"] === true)).toBe(true);
    const over = structured(await proxy.handle("tools/call", refund(19_999)));
    expect(over).toMatchObject({
      retry: "never",
      reason: "ESCALATION_NOT_RESUMABLE",
      hold: {
        resumable: false,
        reasonCodes: [
          "PROTOCOL_OUTCOME_ESCALATE",
          "POLICY_MATCHED",
          "POLICY_ACTION_ESCALATE",
          "HOLD_CAPACITY_EXCEEDED",
        ],
      },
    });
    expect(linked.at(-1)).toMatchObject({ resumable: true, held: false });
  }, 30_000);

  it("leaves a fail-closed answer to be tried later, without holding it", async () => {
    const failed: DecisionAuthority = {
      evaluate: async (captured) => {
        await Promise.resolve();
        return {
          verdict: "ESCALATE",
          decisionId: "synthetic-decision",
          dossierId: null,
          intentHash: captured.intentHash,
          reasonCodes: ["AUTHORITY_ERROR"],
          authorization: null,
          failClosed: true,
        };
      },
    };
    const upstream = fakeUpstream(() => ({ result: ANSWER }));
    const { proxy, linked } = proxyOver({
      profile: PROFILE,
      mode: "ENFORCEMENT",
      upstream: upstream.peer,
      authority: failed,
      escalation: (authority) => escalationDouble(authority, pendingResolution()),
    });
    expect(structured(await proxy.handle("tools/call", refund()))).toMatchObject({
      verdict: null,
      retry: "later",
      reason: "AUTHORITY_ERROR",
    });
    expect(linked).toEqual([]);
  });

  it("answers the guard's caller in governTool()'s fields, fresh or resumed, and forgets each dispatch", async () => {
    const { guard } = setup({ resume: approves });
    const invocation = { tool: "refund_payment", arguments: refund().arguments };
    expect(await guard.decide(invocation)).toMatchObject({
      verdict: "ESCALATE",
      retry: "after-approval",
    });
    expect(await guard.decide(invocation)).toMatchObject({
      verdict: "ALLOW",
      executed: true,
      resumed: true,
      result: ANSWER,
    });
    expect(await guard.decide(invocation)).toMatchObject({ verdict: "ALLOW", executed: true });
    // What each dispatch was held to is let go once it has run.
    expect((guard as unknown as { held: Map<string, unknown> }).held.size).toBe(0);
  });

  it("holds and resumes a call for a guard given no chain to link to", async () => {
    const upstream = fakeUpstream(() => ({ result: ANSWER }));
    const pair = createFixtureAuthorityPair(() => "ESCALATE", {
      unsafeAllowDevelopmentFixture: true,
    });
    const guard = new McpGuard({
      tools: [{ tool: "refund_payment", invoke: upstreamInvoke(upstream.peer, "refund_payment") }],
      profile: McpToolProfile.parse(PROFILE),
      authority: pair.authority,
      verifier: pair.verifier,
      tenantId: TENANT_ID,
      actor: { id: "synthetic-mcp-agent", type: "AI_AGENT", runtime: "mcp" },
      escalation: escalationDouble(pair.authority, () => ({
        kind: "REFUSED",
        reasonCodes: ["REJECTED"],
        failClosed: false,
      })),
    });
    const invocation = { tool: "refund_payment", arguments: refund().arguments };
    expect(await guard.decide(invocation)).toMatchObject({ retry: "after-approval" });
    expect(await guard.decide(invocation)).toMatchObject({ verdict: "BLOCK", resumed: true });
    expect(upstream.calls()).toHaveLength(0);
  });

  it("changes nothing in shadow: every call is forwarded and nothing is held", async () => {
    const { proxy, upstream, linked, presented } = setup({ mode: "SHADOW", resume: approves });
    expect(await proxy.handle("tools/call", refund())).toEqual(ANSWER);
    expect(await proxy.handle("tools/call", refund())).toEqual(ANSWER);
    await proxy.idle();
    expect(upstream.calls()).toHaveLength(2);
    expect(presented()).toHaveLength(0);
    expect(linked).toEqual([]);
  });
});

describe("agentsafe mcp: a call held for a person, without managed escalation", () => {
  it("tells the model plainly that no approval can resume it here, and links nothing", async () => {
    const { proxy, upstream, events, linked, evaluations } = setup({ escalation: false });
    const held = await proxy.handle("tools/call", refund());
    expect(sentence(held)).toBe(
      "Not run: this action needs a person's approval, and no approval can resume it through this server (ESCALATION_NOT_RESUMABLE). Do not retry it.",
    );
    expect(structured(held)).toMatchObject({
      verdict: "ESCALATE",
      executed: false,
      retry: "never",
      reason: "ESCALATION_NOT_RESUMABLE",
      hold: {
        resumable: false,
        reasonCodes: [
          "PROTOCOL_OUTCOME_ESCALATE",
          "POLICY_MATCHED",
          "POLICY_ACTION_ESCALATE",
          "PRESENCE_NOT_CONFIGURED",
        ],
        expiresAt: null,
        approvalUrl: null,
      },
    });
    expect(events[0]).toMatchObject({ reason: "ESCALATION_NOT_RESUMABLE", retry: "never" });
    expect(linked).toEqual([]);
    // Nothing is held: the same call is decided again.
    await proxy.handle("tools/call", refund());
    expect(evaluations()).toBe(2);
    expect(upstream.calls()).toHaveLength(0);
  });
});
