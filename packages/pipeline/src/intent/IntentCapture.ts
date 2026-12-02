import { randomUUID } from "node:crypto";
import type { AuditRecorder } from "../audit/AuditRecorder.js";
import {
  AgentProposalSchema,
  ExecutionIntentSchema,
  RESERVED_CONTEXT_IDEMPOTENCY_KEY,
  TrustedIntentContextSchema,
  type AgentProposal,
  type CapturedIntent,
  type TrustedIntentContext,
} from "./ExecutionIntent.js";
import {
  RESERVED_CONTEXT_AGENT_SAFE,
  RESERVED_CONTEXT_KEYS,
  signalContext,
} from "./ExecutionSignals.js";
import { CanonicalIntentHasher } from "./CanonicalIntentHasher.js";
import { withGuardrailSignal } from "./GuardrailSignal.js";

export interface IntentCaptureOptions {
  readonly audit?: AuditRecorder;
  readonly hasher?: CanonicalIntentHasher;
  readonly clock?: () => Date;
  readonly createId?: () => string;
  readonly ttlSeconds?: number;
  /**
   * The longest `ttlSeconds` may be: 300 unless raised, and never over seven
   * days. Only a runtime whose escalations leave their approvers to the
   * policy raises it; the authority refuses a longer intent from any other.
   */
  readonly maxTtlSeconds?: number;
}

/** The authority's limit on an intent that leaves its approvers to the policy. */
const MAX_POLICY_ROUTED_INTENT_TTL_SECONDS = 7 * 24 * 60 * 60;

export class IntentCapture {
  private readonly hasher: CanonicalIntentHasher;
  private readonly clock: () => Date;
  private readonly createId: () => string;
  private readonly ttlSeconds: number;
  private readonly audit: AuditRecorder | undefined;

  public constructor(options?: IntentCaptureOptions) {
    this.hasher = options?.hasher ?? new CanonicalIntentHasher();
    this.clock = options?.clock ?? (() => new Date());
    this.createId = options?.createId ?? randomUUID;
    const max = Math.min(
      Math.max(options?.maxTtlSeconds ?? 300, 300),
      MAX_POLICY_ROUTED_INTENT_TTL_SECONDS,
    );
    this.ttlSeconds = Math.min(Math.max(options?.ttlSeconds ?? 60, 1), max);
    this.audit = options?.audit;
  }

  public capture(proposalInput: AgentProposal, trustedInput: TrustedIntentContext): CapturedIntent {
    this.hasher.assertInputBounded(proposalInput);
    this.hasher.assertInputBounded(trustedInput);
    const proposal = AgentProposalSchema.parse(proposalInput);
    const trusted = TrustedIntentContextSchema.parse(trustedInput);
    // The reserved keys are the runtime's to write. A caller that sets one by
    // hand is describing a boundary or a workload the capture did not observe,
    // so the proposal is refused rather than silently overwritten.
    const reserved = [RESERVED_CONTEXT_IDEMPOTENCY_KEY, ...RESERVED_CONTEXT_KEYS];
    if (reserved.some((key) => Object.hasOwn(trusted.context, key))) {
      throw new Error("INTENT_CONTEXT_KEY_RESERVED");
    }
    // The runtime's entries in the `agent_safe` namespace, each only when it
    // has one, so an intent with neither carries no such key and hashes as
    // it did before either existed.
    const agentSafe = {
      ...(trusted.plan === undefined ? {} : { plan: { ...trusted.plan } }),
      ...(trusted.precondition === undefined ? {} : { precondition: { ...trusted.precondition } }),
    };
    const capturedAt = this.clock();
    const expiresAt = new Date(capturedAt.valueOf() + this.ttlSeconds * 1_000);
    const intent = ExecutionIntentSchema.parse({
      version: "agent-safe.intent/1",
      intentId: this.createId(),
      tenantId: trusted.tenantId,
      capturedAt: capturedAt.toISOString(),
      expiresAt: expiresAt.toISOString(),
      actor: trusted.actor,
      action: proposal.action,
      target: proposal.target,
      parameters: proposal.parameters,
      downstreamTarget: trusted.downstreamTarget,
      // A guardrail verdict joins the semantic signals the context already
      // carries; one written by hand into `signals.guardrail` is refused.
      context: withGuardrailSignal(
        {
          ...trusted.context,
          ...(trusted.signals === undefined ? {} : signalContext(trusted.signals)),
          ...(Object.keys(agentSafe).length === 0
            ? {}
            : { [RESERVED_CONTEXT_AGENT_SAFE]: agentSafe }),
        },
        trusted.signals?.guardrail,
      ),
      ...(trusted.correlationId === undefined ? {} : { correlationId: trusted.correlationId }),
      ...(trusted.expectedEffectDigest === undefined
        ? {}
        : { expectedEffectDigest: trusted.expectedEffectDigest }),
      ...(trusted.policyProjection === undefined
        ? {}
        : { policyProjection: trusted.policyProjection }),
      idempotencyKey: trusted.idempotencyKey,
    });
    return this.hasher.capture(intent);
  }

  /** Captures an intent and waits for the optional bounded audit sink once. */
  public async captureAndAudit(
    proposalInput: AgentProposal,
    trustedInput: TrustedIntentContext,
  ): Promise<CapturedIntent> {
    const captured = this.capture(proposalInput, trustedInput);
    await this.audit?.record({ eventType: "INTENT_CAPTURED", captured });
    return captured;
  }
}
