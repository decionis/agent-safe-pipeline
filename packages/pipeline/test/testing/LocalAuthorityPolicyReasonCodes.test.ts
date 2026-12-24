import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DecionisGate } from "../../src/decision/DecionisGate.js";
import { IntentCapture } from "../../src/intent/IntentCapture.js";
import {
  LOCAL_AUTHORITY_API_KEY,
  LocalAuthority,
  type LocalAuthorityPolicyInput,
} from "../../src/testing/Index.js";

let sequence = 0;

function pay(authority: LocalAuthority, parameters: Record<string, string | number>) {
  sequence += 1;
  const captured = new IntentCapture({ ttlSeconds: 120 }).capture(
    { action: "payment.create", target: "account:synthetic", parameters },
    {
      tenantId: "00000000-0000-4000-8000-000000000005",
      actor: { id: "synthetic-agent", type: "AI_AGENT" },
      downstreamTarget: { system: "ledger", operation: "create", environment: "test" },
      idempotencyKey: `reason-${sequence}`,
      context: {},
    },
  );
  return new DecionisGate({
    baseUrl: authority.baseUrl,
    apiKey: LOCAL_AUTHORITY_API_KEY,
    allowInsecureLoopback: true,
  }).evaluate(captured);
}

const ALLOW = ["PROTOCOL_OUTCOME_APPROVE", "POLICY_MATCHED", "POLICY_ACTION_AUTO_APPROVE"];
const ESCALATE = ["PROTOCOL_OUTCOME_ESCALATE", "POLICY_MATCHED", "POLICY_ACTION_ESCALATE"];
const BLOCK = ["PROTOCOL_OUTCOME_REJECT", "POLICY_MATCHED", "POLICY_ACTION_AUTO_REJECT"];
/** An escalation a REQUIRE_REVIEW rule made, as Decionis derives its codes. */
const REVIEW = ["PROTOCOL_OUTCOME_ESCALATE", "POLICY_MATCHED", "POLICY_ACTION_REQUIRE_REVIEW"];

describe("the local authority's policy reason codes", () => {
  const seen: Array<{ verdict: string; amount: unknown }> = [];
  const named = new LocalAuthority({
    policyReasonCodes: (request: LocalAuthorityPolicyInput, verdict) => {
      seen.push({ verdict, amount: request.action.parameters["amountMinor"] });
      if (verdict === "ESCALATE") return REVIEW;
      // An empty list names nothing: the default stands.
      return verdict === "BLOCK" ? [] : undefined;
    },
  });
  const plain = new LocalAuthority();

  beforeAll(async () => {
    await Promise.all([named.start(), plain.start()]);
  });
  afterAll(async () => {
    await Promise.all([named.stop(), plain.stop()]);
  });

  it("carries the codes the hook gives for the policy's verdict, in order, and the default when it gives none", async () => {
    expect(await pay(named, { amountMinor: 50_000 })).toMatchObject({
      verdict: "ESCALATE",
      reasonCodes: REVIEW,
    });
    expect(await pay(named, { amountMinor: 500_000 })).toMatchObject({
      verdict: "BLOCK",
      reasonCodes: BLOCK,
    });
    expect(await pay(named, { amountMinor: 500 })).toMatchObject({
      verdict: "ALLOW",
      reasonCodes: ALLOW,
    });
    // The hook sees what the policy saw, with the verdict the policy gave.
    expect(seen).toEqual([
      { verdict: "ESCALATE", amount: 50_000 },
      { verdict: "BLOCK", amount: 500_000 },
      { verdict: "ALLOW", amount: 500 },
    ]);
  });

  it("answers without a hook with the codes Decionis gives a decision a rule made", async () => {
    expect((await pay(plain, { memo: "no amount" })).reasonCodes).toEqual(ALLOW);
    expect((await pay(plain, { amountMinor: 500_000 })).reasonCodes).toEqual(BLOCK);
    expect((await pay(plain, { amountMinor: 50_000 })).reasonCodes).toEqual(ESCALATE);
  });
});
