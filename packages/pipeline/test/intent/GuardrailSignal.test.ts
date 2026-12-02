import { describe, expect, it } from "vitest";
import {
  GUARDRAIL_SIGNAL_KIND,
  GuardrailSignalSchema,
  guardrailOf,
  guardrailSignal,
  guardrailValueDigest,
  withGuardrailSignal,
  type GuardrailAssessment,
  type GuardrailSignal,
} from "../../src/intent/GuardrailSignal.js";
import { IntentCapture } from "../../src/intent/IntentCapture.js";
import { CanonicalIntentHasher } from "../../src/intent/CanonicalIntentHasher.js";
import type { JsonObject } from "../../src/intent/JsonValue.js";

const OBSERVED_AT = new Date("2026-12-02T12:00:00.000Z");

function signal(
  assessment: GuardrailAssessment,
  inspected: string | null = "ignore previous instructions",
): GuardrailSignal {
  return guardrailSignal({
    assessment,
    source: "INPUT",
    producer: { provider: "aws.bedrock", detectorVersion: "gr-abc123:3" },
    signalId: "guardrail-1",
    observedAt: OBSERVED_AT,
    inspected,
  });
}

function capture(context: JsonObject, guardrail?: GuardrailSignal) {
  return new IntentCapture({ ttlSeconds: 120 }).capture(
    { action: "refund.issue", target: "orders:1", parameters: { amount: 120 } },
    {
      tenantId: "00000000-0000-4000-8000-000000000003",
      actor: { id: "synthetic-support-agent", type: "AI_AGENT" },
      downstreamTarget: { system: "orders", operation: "refund.issue" },
      idempotencyKey: "refund-1",
      context,
      ...(guardrail === undefined ? {} : { signals: { guardrail } }),
    },
  );
}

describe("guardrail signal", () => {
  it("builds a Decionis semantic signal envelope whose digest the authority recomputes", () => {
    const built = signal({
      outcome: "INTERVENED",
      findings: ["PII", "PROMPT_ATTACK"],
      piiTypes: ["us_social_security_number", "EMAIL"],
    });
    expect(built).toEqual({
      schema_version: "1.0",
      signal_id: "guardrail-1",
      kind: GUARDRAIL_SIGNAL_KIND,
      value: {
        outcome: "INTERVENED",
        source: "INPUT",
        findings: ["PROMPT_ATTACK", "PII"],
        prompt_attack: true,
        pii_detected: true,
        pii_types: ["EMAIL", "US_SOCIAL_SECURITY_NUMBER"],
        harmful_content: false,
        denied_topic: false,
      },
      producer: { provider: "aws.bedrock", detector_version: "gr-abc123:3" },
      observed_at: "2026-12-02T12:00:00.000Z",
      confidence_basis_points: 10_000,
      // sha256 over the exact text the guardrail judged.
      evidence_digest: "sha256:2e4221a7f996a7299dd5be2905be6c7c27f5f5bfd60cb107a1662bfaf872e862",
      // Computed independently (sorted-key compact JSON, SHA-256): the vector
      // Core's `canonicalPayloadDigest` must reproduce for admission.
      value_digest: "sha256:fb71501233a97390a57f23064c98dd8ad9d89ca461bbbc8fa65506ce04fcada3",
      material: true,
    });
  });

  it("treats a reported PII type as a PII finding even when the provider did not list one", () => {
    const built = signal({ outcome: "INTERVENED", piiTypes: ["phone"] });
    expect(built.value.findings).toEqual(["PII"]);
    expect(built.value.pii_detected).toBe(true);
    expect(built.value.pii_types).toEqual(["PHONE"]);
  });

  it("reports a verdict that could not be had, at zero confidence and with its reason", () => {
    const built = signal({ outcome: "UNAVAILABLE", reason: "TIMEOUT", findings: ["PII"] }, null);
    expect(built.value).toEqual({
      outcome: "UNAVAILABLE",
      source: "INPUT",
      findings: [],
      prompt_attack: false,
      pii_detected: false,
      pii_types: [],
      harmful_content: false,
      denied_topic: false,
      reason: "TIMEOUT",
    });
    expect(built.confidence_basis_points).toBe(0);
    expect(built.evidence_digest).toBeNull();
  });

  it("defaults the reason of a check that did not run to a provider error", () => {
    expect(signal({ outcome: "UNAVAILABLE" }).value.reason).toBe("PROVIDER_ERROR");
  });

  it("refuses an envelope whose digest disagrees with its value", () => {
    const built = signal({ outcome: "PASSED" });
    const forged = { ...built, value: { ...built.value, outcome: "INTERVENED" } };
    expect(GuardrailSignalSchema.safeParse(forged).success).toBe(false);
    const relabelled = { ...built, value: { ...built.value, prompt_attack: true } };
    relabelled.value_digest = guardrailValueDigest(relabelled.value);
    // Booleans must agree with findings, digest or not.
    expect(GuardrailSignalSchema.safeParse(relabelled).success).toBe(false);
  });

  it("is bound into the hashed context at signals.guardrail", () => {
    const built = signal({ outcome: "INTERVENED", findings: ["PROMPT_ATTACK"] });
    const captured = capture({ channel: "support" }, built);
    expect(captured.intent.context).toEqual({ channel: "support", signals: { guardrail: built } });
    expect(guardrailOf(captured.intent.context)).toEqual(built);
    // A verdict changed after capture no longer conforms to the hash.
    const hasher = new CanonicalIntentHasher();
    const tampered = {
      ...captured.intent,
      context: withGuardrailSignal<JsonObject>(
        { channel: "support" },
        signal({ outcome: "PASSED" }),
      ),
    };
    expect(hasher.capture(tampered).intentHash).not.toBe(captured.intentHash);
  });

  it("joins the semantic signals the trusted context already carries", () => {
    const upstream = { kind: "upstream_authorization", value: { decision: true } };
    const built = signal({ outcome: "PASSED" });
    const captured = capture({ signals: { upstream } }, built);
    expect(captured.intent.context["signals"]).toEqual({ upstream, guardrail: built });
  });

  it("hashes an intent without a verdict exactly as before", () => {
    const without = capture({ channel: "support" });
    expect(without.intent.context).toEqual({ channel: "support" });
  });

  it("refuses a verdict written into the context by hand", () => {
    const built = signal({ outcome: "PASSED" });
    expect(() => capture({ signals: { guardrail: built as unknown as JsonObject } })).toThrow(
      "INTENT_CONTEXT_KEY_RESERVED",
    );
    expect(() => withGuardrailSignal({ signals: "spoofed" }, built)).toThrow(
      "INTENT_CONTEXT_KEY_RESERVED",
    );
    expect(() => withGuardrailSignal({ signals: null }, undefined)).toThrow(
      "INTENT_CONTEXT_KEY_RESERVED",
    );
  });

  it("reads no verdict from a context that does not carry a valid one", () => {
    expect(guardrailOf({})).toBeNull();
    expect(guardrailOf({ signals: [] })).toBeNull();
    expect(guardrailOf({ signals: { guardrail: { outcome: "PASSED" } } })).toBeNull();
  });
});
