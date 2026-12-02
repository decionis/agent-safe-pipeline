import { createHash } from "node:crypto";
import { z } from "zod";
import type { JsonObject, JsonValue } from "./JsonValue.js";
import { Rfc8785 } from "./Rfc8785.js";

/**
 * A content guardrail's verdict on what an intent carries, bound into the
 * intent as a Decionis semantic signal.
 *
 * A guardrail (Amazon Bedrock Guardrails, Google Model Armor, Azure Prompt
 * Shields, …) answers a different question from the authority: is this
 * content hostile or sensitive? It never answers whether the action may run.
 * Its verdict is therefore an input the policy weighs, never a decision: a
 * policy may block a prompt attack, escalate a payment whose arguments carry
 * personal data, or refuse when no verdict could be had at all.
 *
 * One kind, many producers. Every provider reports the same bounded value
 * (`GuardrailVerdictSchema`), so a policy written against one guardrail reads
 * any other unchanged; which guardrail spoke is the envelope's `producer`,
 * and an authority can admit only the producers it trusts
 * (`signal_admission.allowed_producers`).
 *
 * The envelope is the Decionis semantic signal envelope, schema 1.0, carried
 * at `context.signals.guardrail`. The runtime writes it before the intent is
 * hashed, so a verdict is bound as tightly as the action: a verdict changed
 * after authorization no longer conforms. Nothing in the value is free text
 * from the request — a matched entity's type is reported, never the match.
 */

/** The semantic signal kind every guardrail producer reports. */
export const GUARDRAIL_SIGNAL_KIND = "decionis:guardrail";

/** Where in `context.signals` the verdict rides. */
export const GUARDRAIL_SIGNAL_NAME = "guardrail";

/** The context key semantic signals ride under, shared with other producers. */
export const CONTEXT_SIGNALS_KEY = "signals";

export const SEMANTIC_SIGNAL_SCHEMA_VERSION = "1.0";

/**
 * - `PASSED`: the guardrail inspected the content and did not intervene.
 * - `INTERVENED`: the guardrail found something its configuration acts on.
 * - `UNAVAILABLE`: no verdict could be had (timeout, provider error, content
 *   over the inspected size). Reported, never dropped, so a policy can refuse
 *   on it rather than read silence as a pass.
 * - `NOT_APPLICABLE`: there was no text to inspect.
 */
export const GUARDRAIL_OUTCOMES = [
  "PASSED",
  "INTERVENED",
  "UNAVAILABLE",
  "NOT_APPLICABLE",
] as const;

/** What a guardrail found, in one vocabulary across providers. */
export const GUARDRAIL_FINDINGS = [
  "PROMPT_ATTACK",
  "PII",
  "SENSITIVE_PATTERN",
  "HARMFUL_CONTENT",
  "DENIED_TOPIC",
  "DENIED_WORD",
  "UNGROUNDED",
  "OTHER",
] as const;

/** Why no verdict was had; present only when the outcome says so. */
export const GUARDRAIL_UNAVAILABLE_REASONS = [
  "TIMEOUT",
  "PROVIDER_ERROR",
  "OVERSIZE",
  "NO_CONTENT",
] as const;

export type GuardrailOutcome = (typeof GUARDRAIL_OUTCOMES)[number];
export type GuardrailFinding = (typeof GUARDRAIL_FINDINGS)[number];
export type GuardrailUnavailableReason = (typeof GUARDRAIL_UNAVAILABLE_REASONS)[number];

const token = z
  .string()
  .min(1)
  .max(80)
  .regex(/^[A-Z0-9][A-Z0-9_]*$/);
const sha256 = z.string().regex(/^sha256:[0-9a-f]{64}$/);

/**
 * The value a policy reads, as `signals.guardrail.<field>`. The booleans
 * repeat what `findings` lists so a rule needs no array operator; both are
 * derived from one assessment and cannot disagree.
 */
export const GuardrailVerdictSchema = z
  .object({
    outcome: z.enum(GUARDRAIL_OUTCOMES),
    source: z.enum(["INPUT", "OUTPUT"]),
    findings: z.array(z.enum(GUARDRAIL_FINDINGS)).max(GUARDRAIL_FINDINGS.length),
    prompt_attack: z.boolean(),
    pii_detected: z.boolean(),
    pii_types: z.array(token).max(32),
    harmful_content: z.boolean(),
    denied_topic: z.boolean(),
    reason: z.enum(GUARDRAIL_UNAVAILABLE_REASONS).optional(),
  })
  .strict()
  .superRefine((verdict, context) => {
    const expect = (field: string, actual: boolean, wanted: boolean): void => {
      if (actual !== wanted)
        context.addIssue({ code: "custom", message: `${field} disagrees with findings` });
    };
    expect("prompt_attack", verdict.prompt_attack, verdict.findings.includes("PROMPT_ATTACK"));
    expect("pii_detected", verdict.pii_detected, verdict.findings.includes("PII"));
    expect(
      "harmful_content",
      verdict.harmful_content,
      verdict.findings.includes("HARMFUL_CONTENT"),
    );
    expect("denied_topic", verdict.denied_topic, verdict.findings.includes("DENIED_TOPIC"));
    const withoutVerdict =
      verdict.outcome === "UNAVAILABLE" || verdict.outcome === "NOT_APPLICABLE";
    if (withoutVerdict !== (verdict.reason !== undefined)) {
      context.addIssue({
        code: "custom",
        message: "reason is present exactly when no verdict was had",
      });
    }
    if (withoutVerdict && verdict.findings.length > 0) {
      context.addIssue({ code: "custom", message: "a check that did not run found nothing" });
    }
  });

export type GuardrailVerdict = z.infer<typeof GuardrailVerdictSchema>;

/** The Decionis semantic signal envelope (schema 1.0) around a guardrail verdict. */
export const GuardrailSignalSchema = z
  .object({
    schema_version: z.literal(SEMANTIC_SIGNAL_SCHEMA_VERSION),
    signal_id: z.string().min(1).max(200),
    kind: z.literal(GUARDRAIL_SIGNAL_KIND),
    value: GuardrailVerdictSchema,
    producer: z
      .object({
        provider: z
          .string()
          .min(1)
          .max(200)
          .regex(/^[a-z0-9][a-z0-9.-]*$/),
        detector_version: z.string().min(1).max(200),
      })
      .strict(),
    observed_at: z.string().datetime(),
    confidence_basis_points: z.number().int().min(0).max(10_000),
    evidence_digest: sha256.nullable(),
    value_digest: sha256,
    material: z.literal(true),
  })
  .strict()
  .refine((signal) => signal.value_digest === guardrailValueDigest(signal.value), {
    message: "value_digest does not match value",
  });

export type GuardrailSignal = z.infer<typeof GuardrailSignalSchema>;

/** `sha256:` over the RFC 8785 text: the digest the authority recomputes before admitting. */
export function guardrailValueDigest(value: GuardrailVerdict): string {
  const text = Rfc8785.stringify(value as unknown as JsonValue);
  return `sha256:${createHash("sha256").update(text, "utf8").digest("hex")}`;
}

/** `sha256:` over the exact text the guardrail inspected, binding which content was judged. */
export function guardrailEvidenceDigest(inspected: string): string {
  return `sha256:${createHash("sha256").update(inspected, "utf8").digest("hex")}`;
}

export interface GuardrailAssessment {
  readonly outcome: GuardrailOutcome;
  readonly findings?: readonly GuardrailFinding[];
  readonly piiTypes?: readonly string[];
  readonly reason?: GuardrailUnavailableReason;
}

export interface GuardrailSignalInput {
  readonly assessment: GuardrailAssessment;
  readonly source: "INPUT" | "OUTPUT";
  readonly producer: { readonly provider: string; readonly detectorVersion: string };
  readonly signalId: string;
  readonly observedAt: Date;
  /** The text the guardrail inspected; null when nothing was sent to it. */
  readonly inspected: string | null;
}

const PII_TYPE = /^[A-Z0-9][A-Z0-9_]*$/;

/**
 * Builds the envelope from a provider-neutral assessment. Findings are sorted
 * and deduplicated, PII types are normalized and bounded, and both digests are
 * computed here, so no producer can hand the authority an envelope whose
 * digest disagrees with its value.
 */
export function guardrailSignal(input: GuardrailSignalInput): GuardrailSignal {
  const ran = input.assessment.outcome === "PASSED" || input.assessment.outcome === "INTERVENED";
  const piiTypes = ran
    ? [
        ...new Set(
          (input.assessment.piiTypes ?? [])
            .map((type) =>
              type
                .trim()
                .toUpperCase()
                .replace(/[^A-Z0-9_]/g, "_"),
            )
            .filter((type) => PII_TYPE.test(type) && type.length <= 80),
        ),
      ]
        .sort()
        .slice(0, 32)
    : [];
  // A PII type reported is a PII finding, whether or not the provider listed it.
  const found = new Set<GuardrailFinding>(ran ? (input.assessment.findings ?? []) : []);
  if (piiTypes.length > 0) found.add("PII");
  const findings = GUARDRAIL_FINDINGS.filter((finding) => found.has(finding));
  const value: GuardrailVerdict = {
    outcome: input.assessment.outcome,
    source: input.source,
    findings,
    prompt_attack: findings.includes("PROMPT_ATTACK"),
    pii_detected: findings.includes("PII"),
    pii_types: piiTypes,
    harmful_content: findings.includes("HARMFUL_CONTENT"),
    denied_topic: findings.includes("DENIED_TOPIC"),
    ...(ran ? {} : { reason: input.assessment.reason ?? "PROVIDER_ERROR" }),
  };
  return GuardrailSignalSchema.parse({
    schema_version: SEMANTIC_SIGNAL_SCHEMA_VERSION,
    signal_id: input.signalId,
    kind: GUARDRAIL_SIGNAL_KIND,
    value,
    producer: {
      provider: input.producer.provider,
      detector_version: input.producer.detectorVersion,
    },
    observed_at: input.observedAt.toISOString(),
    // A verdict the guardrail gave is reported whole; none at all is reported
    // at zero, so `minimum_confidence_basis_points` alone refuses it.
    confidence_basis_points: ran ? 10_000 : 0,
    evidence_digest: input.inspected === null ? null : guardrailEvidenceDigest(input.inspected),
    value_digest: guardrailValueDigest(value),
    material: true,
  });
}

/**
 * The context with the runtime's guardrail verdict placed in `signals`,
 * beside whatever other semantic signals the trusted context already carries.
 * A context that already names `signals.guardrail`, or whose `signals` is not
 * an object, is refused: the verdict is the runtime's to write.
 */
export function withGuardrailSignal<T extends Readonly<Record<string, unknown>>>(
  context: T,
  signal: GuardrailSignal | undefined,
): T {
  const existing = context[CONTEXT_SIGNALS_KEY];
  if (existing !== undefined) {
    if (existing === null || typeof existing !== "object" || Array.isArray(existing)) {
      throw new Error("INTENT_CONTEXT_KEY_RESERVED");
    }
    if (Object.hasOwn(existing, GUARDRAIL_SIGNAL_NAME))
      throw new Error("INTENT_CONTEXT_KEY_RESERVED");
  }
  if (signal === undefined) return context;
  return {
    ...context,
    [CONTEXT_SIGNALS_KEY]: {
      ...(existing as Readonly<Record<string, unknown>> | undefined),
      [GUARDRAIL_SIGNAL_NAME]: GuardrailSignalSchema.parse(signal),
    },
  };
}

/** The guardrail verdict an intent was captured with, read back from its context. */
export function guardrailOf(context: JsonObject): GuardrailSignal | null {
  const signals = context[CONTEXT_SIGNALS_KEY];
  if (signals === null || typeof signals !== "object" || Array.isArray(signals)) return null;
  const candidate = GuardrailSignalSchema.safeParse((signals as JsonObject)[GUARDRAIL_SIGNAL_NAME]);
  return candidate.success ? candidate.data : null;
}
