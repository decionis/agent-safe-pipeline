import { randomUUID } from "node:crypto";
import {
  guardrailSignal,
  type GuardrailAssessment,
  type GuardrailSignal,
} from "@decionis/agent-safe-pipeline";
import type { GuardrailContent, GuardrailProvider } from "./GuardrailProvider.js";

export const DEFAULT_GUARDRAIL_TIMEOUT_MS = 2_000;
export const MAX_GUARDRAIL_TIMEOUT_MS = 10_000;
export const DEFAULT_GUARDRAIL_MAX_CHARS = 20_000;
export const MAX_GUARDRAIL_MAX_CHARS = 200_000;

export interface GuardrailCheckOptions {
  readonly provider: GuardrailProvider;
  /** How long the provider may take before the verdict is `UNAVAILABLE`/`TIMEOUT`. */
  readonly timeoutMs?: number;
  /** The most text inspected; more is `UNAVAILABLE`/`OVERSIZE`, never a prefix. */
  readonly maxChars?: number;
  readonly clock?: () => Date;
  readonly createId?: () => string;
}

/**
 * One guardrail, asked once per intent, always answering.
 *
 * The check never throws and never omits: a provider that fails, stalls or is
 * handed more than it may inspect yields an `UNAVAILABLE` verdict at zero
 * confidence, bound into the intent like any other. Fail-closed is then the
 * policy's to express (`signal_admission.minimum_confidence_basis_points`, or
 * a rule on `signals.guardrail.outcome`), and the dossier records that the
 * guardrail did not answer rather than appearing to have passed.
 */
export class GuardrailCheck {
  public readonly provider: GuardrailProvider;
  public readonly timeoutMs: number;
  public readonly maxChars: number;
  private readonly clock: () => Date;
  private readonly createId: () => string;

  public constructor(options: GuardrailCheckOptions) {
    this.provider = options.provider;
    this.timeoutMs = Math.min(
      Math.max(options.timeoutMs ?? DEFAULT_GUARDRAIL_TIMEOUT_MS, 1),
      MAX_GUARDRAIL_TIMEOUT_MS,
    );
    this.maxChars = Math.min(
      Math.max(options.maxChars ?? DEFAULT_GUARDRAIL_MAX_CHARS, 1),
      MAX_GUARDRAIL_MAX_CHARS,
    );
    this.clock = options.clock ?? (() => new Date());
    this.createId = options.createId ?? randomUUID;
  }

  public async check(content: GuardrailContent): Promise<GuardrailSignal> {
    const text = content.text;
    if (text.trim().length === 0) {
      return this.signal(content, { outcome: "NOT_APPLICABLE", reason: "NO_CONTENT" }, null);
    }
    if (text.length > this.maxChars) {
      return this.signal(content, { outcome: "UNAVAILABLE", reason: "OVERSIZE" }, null);
    }
    const controller = new AbortController();
    let timedOut = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
        reject(new Error("GUARDRAIL_TIMEOUT"));
      }, this.timeoutMs);
      timer.unref?.();
    });
    try {
      const assessment = await Promise.race([
        this.provider.inspect({ source: content.source, text }, controller.signal),
        deadline,
      ]);
      return this.signal(content, assessment, text);
    } catch {
      return this.signal(
        content,
        { outcome: "UNAVAILABLE", reason: timedOut ? "TIMEOUT" : "PROVIDER_ERROR" },
        text,
      );
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  private signal(
    content: GuardrailContent,
    assessment: GuardrailAssessment,
    inspected: string | null,
  ): GuardrailSignal {
    return guardrailSignal({
      assessment,
      source: content.source,
      producer: { provider: this.provider.id, detectorVersion: this.provider.detectorVersion },
      signalId: this.createId(),
      observedAt: this.clock(),
      inspected,
    });
  }
}
