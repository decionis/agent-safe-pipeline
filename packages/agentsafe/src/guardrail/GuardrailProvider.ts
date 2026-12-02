import type { GuardrailAssessment } from "@decionis/agent-safe-pipeline";

/**
 * A content guardrail, asked by the trusted runtime about what an intent
 * carries before the authority is asked whether it may run.
 *
 * One interface, many implementations. Amazon Bedrock Guardrails is the
 * first (`BedrockGuardrailProvider`); Google Model Armor, Azure Prompt
 * Shields and others are files beside it, each mapping its own response onto
 * the one provider-neutral assessment. A policy written against one reads any
 * other unchanged; the envelope's `producer` says which spoke.
 *
 * A provider answers what the content is, never whether the action may run:
 * that is the policy's, which reads the verdict as `signals.guardrail.*`.
 * It is asked by the runtime, never by the agent, so the agent cannot choose
 * the guardrail, skip it or write its answer.
 */
export interface GuardrailProvider {
  /**
   * The producer this provider reports as, in the semantic signal envelope
   * and so in `signal_admission.allowed_producers`: `aws.bedrock`, …
   */
  readonly id: string;
  /**
   * Which configuration of the guardrail judged, as `detector_version`: for
   * Bedrock the guardrail identifier and version, so a policy can admit only
   * the configuration it was written against.
   */
  readonly detectorVersion: string;
  /**
   * The guardrail's assessment of the text. It throws, or rejects, when no
   * assessment could be had; the check reports that as `UNAVAILABLE` rather
   * than as a pass. It must stop when `signal` aborts.
   */
  inspect(content: GuardrailContent, signal: AbortSignal): Promise<GuardrailAssessment>;
}

/** What is put to a guardrail: the text an intent carries, and which way it flows. */
export interface GuardrailContent {
  /** `INPUT` for what the agent proposes to send; `OUTPUT` for what came back. */
  readonly source: "INPUT" | "OUTPUT";
  readonly text: string;
}
