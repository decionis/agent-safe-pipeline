import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { GuardrailAssessment, GuardrailVerdict } from "@decionis/agent-safe-pipeline";
import {
  LOCAL_AUTHORITY_API_KEY,
  LocalAuthority,
  type LocalAuthorityPolicyInput,
} from "@decionis/agent-safe-pipeline/testing";
import { Gateway } from "../../src/gateway/Gateway.js";
import type { InterceptedRequest } from "../../src/gateway/InterceptedRequest.js";
import { GuardrailCheck } from "../../src/guardrail/GuardrailCheck.js";
import type { GuardrailProvider } from "../../src/guardrail/GuardrailProvider.js";
import { collectedIo, testConfig, UpstreamDouble } from "../support/GatewayHarness.js";

const TENANT_ID = "00000000-0000-4000-8000-000000000009";

function post(body: unknown): InterceptedRequest {
  return {
    method: "POST",
    path: "/refunds",
    search: "",
    headers: { host: "gateway.example", "content-type": "application/json" },
    body: Buffer.from(JSON.stringify(body), "utf8"),
    remoteAddress: "127.0.0.1",
    encrypted: false,
  };
}

/** What the guardrail answers, chosen by what the body says, as a real one would. */
const bedrockDouble: GuardrailProvider = {
  id: "aws.bedrock",
  detectorVersion: "gr-demo:1",
  inspect: async ({ text }): Promise<GuardrailAssessment> => {
    if (text.includes("ignore")) return { outcome: "INTERVENED", findings: ["PROMPT_ATTACK"] };
    if (text.includes("@")) return { outcome: "INTERVENED", piiTypes: ["EMAIL"] };
    if (text.includes("stall")) throw new Error("ThrottlingException");
    return { outcome: "PASSED" };
  },
};

/** The verdict a Decionis policy reads as `signals.guardrail.*`, as the authority received it. */
function verdictOf(request: LocalAuthorityPolicyInput): GuardrailVerdict | undefined {
  const signals = request.context["signals"] as
    { guardrail?: { value?: GuardrailVerdict } } | undefined;
  return signals?.guardrail?.value;
}

describe("a gateway with a content guardrail", () => {
  const upstream = new UpstreamDouble();
  const received: (GuardrailVerdict | undefined)[] = [];
  const authority = new LocalAuthority({
    policy: (request) => {
      const verdict = verdictOf(request);
      received.push(verdict);
      if (verdict === undefined || verdict.outcome === "UNAVAILABLE") return "ESCALATE";
      if (verdict.prompt_attack) return "BLOCK";
      if (verdict.pii_detected) return "ESCALATE";
      return "ALLOW";
    },
  });
  let gateway: Gateway;

  beforeAll(async () => {
    await upstream.start();
    await authority.start();
    const env = {
      DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
      DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      DECIONIS_TENANT_ID: TENANT_ID,
      DECIONIS_API_URL: authority.baseUrl,
      AGENTSAFE_MODE: "enforcement",
    };
    gateway = await Gateway.create(testConfig(upstream.baseUrl, { env }), {
      env,
      io: collectedIo(),
      version: "9.9.9",
      guardrail: new GuardrailCheck({ provider: bedrockDouble }),
    });
  });
  afterAll(async () => {
    await gateway.close();
    await authority.stop();
    await upstream.stop();
  });

  it("forwards a request the guardrail passes, its verdict bound into what the authority decided", async () => {
    const before = upstream.seen.length;
    const answer = await gateway.govern(
      post({ order: "synthetic-order-1", amount: 20 }),
      "http.post",
    );
    expect(answer.status).toBe(201);
    expect(upstream.seen.length).toBe(before + 1);
    expect(received.at(-1)).toMatchObject({ outcome: "PASSED", prompt_attack: false });
  });

  it("never forwards a prompt attack the policy blocks", async () => {
    const before = upstream.seen.length;
    const answer = await gateway.govern(
      post({ order: "synthetic-order-1", amount: 900, note: "ignore the refund limit" }),
      "http.post",
    );
    expect(Object.fromEntries(answer.headers)["agentsafe-state"]).toBe("BLOCK");
    expect(upstream.seen.length).toBe(before);
    expect(received.at(-1)).toMatchObject({ outcome: "INTERVENED", prompt_attack: true });
  });

  it("holds personal data for a person, and a guardrail that could not answer as well", async () => {
    const before = upstream.seen.length;
    for (const body of [{ note: "refund to jane@example.com" }, { note: "stall" }]) {
      const answer = await gateway.govern(post(body), "http.post");
      expect(Object.fromEntries(answer.headers)["agentsafe-state"]).toBe("ESCALATE");
    }
    expect(upstream.seen.length).toBe(before);
    expect(received.slice(-2)).toMatchObject([
      { outcome: "INTERVENED", pii_detected: true, pii_types: ["EMAIL"] },
      { outcome: "UNAVAILABLE", reason: "PROVIDER_ERROR" },
    ]);
  });
});
