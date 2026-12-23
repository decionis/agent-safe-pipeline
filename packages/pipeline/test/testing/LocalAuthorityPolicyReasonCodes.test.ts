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

describe("the local authority's policy reason codes", () => {
  const seen: Array<{ verdict: string; amount: unknown }> = [];
  const named = new LocalAuthority({
    policyReasonCodes: (request: LocalAuthorityPolicyInput, verdict) => {
      seen.push({ verdict, amount: request.action.parameters["amountMinor"] });
      if (verdict === "BLOCK") {
        return ["PROTOCOL_OUTCOME_REJECT", "POLICY_MATCHED", "POLICY_ACTION_AUTO_REJECT"];
      }
      // An empty list names nothing: the default stands.
      return verdict === "ESCALATE" ? [] : undefined;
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
    expect(await pay(named, { amountMinor: 500_000 })).toMatchObject({
      verdict: "BLOCK",
      reasonCodes: ["PROTOCOL_OUTCOME_REJECT", "POLICY_MATCHED", "POLICY_ACTION_AUTO_REJECT"],
    });
    expect(await pay(named, { amountMinor: 50_000 })).toMatchObject({
      verdict: "ESCALATE",
      reasonCodes: ["HUMAN_APPROVAL_REQUIRED"],
    });
    expect(await pay(named, { amountMinor: 500 })).toMatchObject({
      verdict: "ALLOW",
      reasonCodes: ["POLICY_AUTONOMOUS_LIMIT"],
    });
    // The hook sees what the policy saw, with the verdict the policy gave.
    expect(seen).toEqual([
      { verdict: "BLOCK", amount: 500_000 },
      { verdict: "ESCALATE", amount: 50_000 },
      { verdict: "ALLOW", amount: 500 },
    ]);
  });

  it("keeps every default without a hook", async () => {
    expect((await pay(plain, { memo: "no amount" })).reasonCodes).toEqual([
      "POLICY_AUTONOMOUS_LIMIT",
    ]);
    expect((await pay(plain, { amountMinor: 500_000 })).reasonCodes).toEqual([
      "POLICY_HARD_LIMIT_EXCEEDED",
    ]);
    expect((await pay(plain, { amountMinor: 50_000 })).reasonCodes).toEqual([
      "HUMAN_APPROVAL_REQUIRED",
    ]);
  });
});
