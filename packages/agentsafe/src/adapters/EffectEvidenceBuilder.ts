import { createHash } from "node:crypto";
import { providerReferenceOf } from "@decionis/agent-safe-pipeline";
import type { AuthorityEffectEvidence, JsonObject } from "@decionis/agent-safe-pipeline";
import { jcsDigest, type Sha256 } from "./JcsDigest.js";
import {
  compareEffect,
  compareReceipt,
  receiptStatement,
  type Comparison,
  type ReceiptComparison,
} from "./EffectComparison.js";
import type { PreparedAction, ProviderResult } from "./EffectAdapter.js";
import type { RegisteredEffect } from "./EffectEvidenceRegister.js";

/**
 * The profile whose effect-evidence record this builder writes. It is named
 * here rather than imported from the banking family, because this layer is
 * family-agnostic and the family imports it, not the reverse; the family's
 * own `BEAP_PROFILE` is held equal to it by test.
 */
export const EFFECT_EVIDENCE_PROFILE = "decionis.beap/v1.0";

export type ConfirmationStatus = "PENDING" | "CONFIRMED" | "NOT_EFFECTED" | "REVERSED" | "UNKNOWN";
export type EffectOutcome = "COMMITTED" | "FAILED" | "INDETERMINATE";

/**
 * The claim an attempt was made under, as the effect record names it
 * (BEAP v1.0 §22.2: the dossier, the evaluation, the execution binding and
 * the claimed authority). A `VerifiedAuthorization` is one. The last three
 * fields are what the authority stated about the claim; an authority that
 * stated none of them still yields a record, marked `INCOMPLETE`.
 */
export interface EvidenceAuthority {
  readonly decisionId: string;
  readonly dossierId: string;
  readonly grantId: string;
  readonly intentHash: string;
  readonly claimedAt?: string;
  readonly bindingDigest?: string;
  readonly nonceDigest?: string;
}

export interface EvidenceInput {
  readonly prepared: PreparedAction;
  readonly result: ProviderResult | null;
  /** Set when the provider neither committed nor refused. */
  readonly indeterminate?: {
    readonly reason: string;
    readonly providerStatus: string | null;
    /** The provider's reference, when its answer could be read far enough to carry one. */
    readonly providerReference?: string | null;
  };
  readonly observer: { readonly id: string; readonly version: string };
  readonly correlationId: string;
  readonly idempotencyKey: string;
  readonly observedAt: string;
  /** The claim the attempt was made under. */
  readonly authority: EvidenceAuthority;
  /** The downstream target the intent binds, as `system:operation`. */
  readonly target: string;
  /** When the attempt began: the dispatch, or for a reconciliation the claim when known. */
  readonly startedAt: string;
  /** When the provider's answer arrived; null when nobody knows, as after a lost outcome. */
  readonly completedAt: string | null;
}

/**
 * The digest a record carries where the schema requires one and the
 * authority stated nothing to digest: all zeroes, which no SHA-256 output
 * is in practice, so a reader can never mistake it for a real nonce or
 * binding. A record that carries it is `INCOMPLETE`.
 */
export const UNSTATED_DIGEST = `sha256:${"0".repeat(64)}` as const;

/** BEAP v1.0's identifier: upper snake case, two to sixty-four characters. */
const IDENTIFIER = /^[A-Z][A-Z0-9_]{1,63}$/;
const SHA256 = /^sha256:[0-9a-f]{64}$/;

/**
 * A name in the profile's identifier form: upper case, anything else an
 * underscore, so `card.purchase` is `CARD_PURCHASE`. A name that cannot be
 * one is the fallback, because the schema requires an identifier and an
 * invented one would be worse than a stated unknown.
 */
export function profileIdentifier<T extends string | null>(value: string, fallback: T): string | T {
  const words = value.toUpperCase().replace(/[^A-Z0-9_]+/g, "_");
  // Trimmed by index rather than by an anchored pattern, whose backtracking
  // on a long run of underscores would be quadratic.
  let first = 0;
  let last = words.length;
  while (first < last && words[first] === "_") first += 1;
  while (last > first && words[last - 1] === "_") last -= 1;
  const candidate = words.slice(first, last).slice(0, 64);
  return IDENTIFIER.test(candidate) ? candidate : fallback;
}

/** A bounded string verbatim, or null when it is empty or longer than the field allows. */
function bounded(value: string | null | undefined, max: number): string | null {
  return typeof value === "string" && value.length > 0 && value.length <= max ? value : null;
}

/**
 * What confirmation an observation actually supports. An acknowledgement is
 * never a confirmation: a provider saying "accepted" has told you it took
 * the request, not that the effect exists, so the confirmation stays
 * `PENDING` until something read the effect back and it matched. A
 * mismatch is `UNKNOWN`, not `NOT_EFFECTED`: something happened, and what
 * it was is exactly what nobody can yet say. A receipt that contradicts this
 * account is the same unknown from the other side: two witnesses disagree,
 * and neither confirms anything until someone reconciles them.
 */
export function confirmationFor(
  outcome: EffectOutcome,
  comparison: Comparison,
  method: string,
  receipt: ReceiptComparison = "ABSENT",
): ConfirmationStatus {
  if (outcome === "INDETERMINATE") return "UNKNOWN";
  if (receipt === "MISMATCH") return "UNKNOWN";
  if (outcome === "FAILED") return "NOT_EFFECTED";
  if (comparison === "MISMATCH") return "UNKNOWN";
  if (comparison === "PENDING") return "PENDING";
  return method === "DOWNSTREAM_ACK" ? "PENDING" : "CONFIRMED";
}

/**
 * The effect record for one attempt, built to the BEAP v1.0
 * `effect-evidence.schema.json`: the claim it was made under, what was
 * expected, what was observed, whether they agree, and what that supports.
 * It carries digests, identifiers, statuses and codes; no provider body, no
 * parameter, no credential. The record is digested over its own canonical
 * form, so a later reader can tell that the record they hold is the record
 * that was made.
 *
 * The claim is named by what the executor holds of it. The grant id is the
 * only identifier of both the binding the grant carries and its single-use
 * claim, so it is `binding_id` and `claim_id`; the binding's digest, the
 * nonce's digest and the claim time are the authority's, when it stated
 * them. One it did not state is `UNSTATED_DIGEST` (the binding falls back to
 * the intent hash the grant binds), or the start of the attempt for the
 * claim time, and the record is `INCOMPLETE`: it cannot be represented as
 * fully evidenced (BEAP-L3-EFF-42).
 *
 * A provider receipt is weighed against this account but is not part of
 * the profile's object, which admits no field the profile does not define:
 * its comparison and statement ride beside the record, outside the signed
 * object (BEAP-L3-EFF-07), and the record commits to which receipt it was
 * weighed against by `confirmation.evidence_digest`, the receipt's SHA-256.
 */
export function buildEffectRecord(input: EvidenceInput): RegisteredEffect {
  const { prepared, result, indeterminate, authority } = input;
  const outcome: EffectOutcome =
    indeterminate !== undefined ? "INDETERMINATE" : (result?.status ?? "INDETERMINATE");
  const observed = outcome === "COMMITTED" ? (result?.observed ?? null) : null;
  const { comparison, mismatched } = compareEffect(prepared.expectedEffect, observed);
  const observationMethod = result?.observationMethod ?? "DOWNSTREAM_ACK";
  const observedEffectDigest: Sha256 | null = observed === null ? null : jcsDigest(observed);
  // The provider's own statement of the effect, when its answer carried a
  // receipt, against the outcome, the authorised effect and the observation.
  const statement = receiptStatement(result?.receipt);
  const receipt = {
    comparison: compareReceipt(
      outcome,
      prepared.expectedEffectDigest,
      observedEffectDigest,
      statement,
    ),
    status: statement?.status ?? null,
    digest: statement?.digest ?? null,
  };
  const confirmation = confirmationFor(outcome, comparison, observationMethod, receipt.comparison);
  const reasonCodes = [
    ...(indeterminate === undefined ? [] : ["INDETERMINATE_OUTCOME"]),
    ...(comparison === "MISMATCH" || receipt.comparison === "MISMATCH" ? ["EFFECT_MISMATCH"] : []),
    ...(result?.failureReason === null || result?.failureReason === undefined
      ? []
      : [result.failureReason]),
  ];
  const providerReference = providerReferenceOf(
    result?.providerReference ?? indeterminate?.providerReference ?? null,
  );
  const failureReason = result?.failureReason ?? indeterminate?.reason ?? null;
  const bindingDigest =
    authority.bindingDigest !== undefined && SHA256.test(authority.bindingDigest)
      ? authority.bindingDigest
      : null;
  const nonceDigest =
    authority.nonceDigest !== undefined && SHA256.test(authority.nonceDigest)
      ? authority.nonceDigest
      : null;
  const claimedAt = authority.claimedAt ?? null;
  const claimStated = bindingDigest !== null && nonceDigest !== null && claimedAt !== null;
  const signedReceipt = typeof result?.receipt === "string" ? result.receipt : null;
  const evidence: JsonObject = {
    profile: EFFECT_EVIDENCE_PROFILE,
    type: "EFFECT_EVIDENCE",
    dossier_id: authority.dossierId,
    evaluation_id: authority.decisionId,
    intent_digest: prepared.intentDigest,
    execution_binding: {
      binding_id: authority.grantId,
      binding_digest:
        bindingDigest ??
        (SHA256.test(authority.intentHash) ? authority.intentHash : UNSTATED_DIGEST),
    },
    authority_claim: {
      claim_id: authority.grantId,
      nonce_digest: nonceDigest ?? UNSTATED_DIGEST,
      claimed_at: claimedAt ?? input.startedAt,
    },
    domain: profileIdentifier(prepared.domain, "UNNAMED_DOMAIN"),
    action: profileIdentifier(prepared.actionType, "UNNAMED_ACTION"),
    execution: {
      adapter: input.observer.id,
      target: input.target,
      correlation_id: input.correlationId,
      idempotency_key: input.idempotencyKey,
      // One grant, one claim, one dispatch: a retry is a new attempt under a
      // new grant (BEAP-L3-EFF-33), so every record here is attempt one.
      attempt: 1,
      started_at: input.startedAt,
      completed_at: input.completedAt,
    },
    outcome: {
      status: outcome,
      provider_status: bounded(result?.providerStatus ?? indeterminate?.providerStatus, 200),
      provider_reference: providerReference,
      response_digest: result?.responseDigest ?? null,
      failure_reason:
        failureReason === null
          ? null
          : profileIdentifier(
              failureReason,
              outcome === "INDETERMINATE" ? "INDETERMINATE_OUTCOME" : "PROVIDER_REFUSED",
            ),
    },
    effect: {
      effect_type: profileIdentifier(prepared.effectType, "UNNAMED_EFFECT"),
      resource_ref: prepared.resourceRef,
      expected_effect_digest: prepared.expectedEffectDigest,
      observed_effect_digest: observedEffectDigest,
      observation_method: observationMethod,
      comparison,
      ...(mismatched.length === 0
        ? {}
        : {
            mismatched_fields: mismatched
              .filter((field) => field.length > 0 && field.length <= 120)
              .slice(0, 64),
          }),
    },
    confirmation: {
      status: confirmation,
      confirmed_at: confirmation === "CONFIRMED" ? input.observedAt : null,
      evidence_digest:
        receipt.comparison === "ABSENT" || signedReceipt === null
          ? null
          : `sha256:${createHash("sha256").update(signedReceipt, "utf8").digest("hex")}`,
    },
    provenance: {
      source: profileIdentifier(result?.source ?? "ADAPTER_OBSERVATION", "ADAPTER_OBSERVATION"),
      provider_generated: result?.providerGenerated ?? false,
      observer: { id: input.observer.id, version: input.observer.version },
    },
    evidence_status: observed !== null && claimStated ? "COMPLETE" : "INCOMPLETE",
    observed_at: input.observedAt,
  };
  return {
    evidence,
    outcome,
    comparison,
    mismatched,
    confirmation,
    observedEffectDigest,
    expectedEffectDigest: prepared.expectedEffectDigest,
    responseDigest: result?.responseDigest ?? null,
    providerReference,
    observationMethod,
    evidenceDigest: jcsDigest(evidence),
    reasonCodes,
    receipt,
  };
}

/**
 * The same observation in the authority's own Protocol 1.1 shape. The
 * authority binds it to the grant by the expected-effect digest and the
 * commit correlation id, and refuses a whole finalization whose evidence it
 * cannot bind, so nothing is invented here: the digests and the correlation
 * id are the ones the attempt actually used, and a `MISMATCH` is reported as
 * `UNCONFIRMED` with the digest that was observed rather than hidden.
 */
export function authorityEffectEvidence(
  effect: RegisteredEffect,
  correlationId: string,
  observer: { readonly id: string; readonly version: string },
): AuthorityEffectEvidence {
  return {
    version: "1.0",
    status: effect.confirmation === "CONFIRMED" ? "CONFIRMED" : "UNCONFIRMED",
    observation_method: effect.observationMethod as AuthorityEffectEvidence["observation_method"],
    observer: { id: observer.id, version: observer.version },
    expected_effect_digest: effect.expectedEffectDigest,
    observed_effect_digest: effect.observedEffectDigest,
    observed_at: String((effect.evidence as { observed_at?: unknown }).observed_at ?? null),
    evidence_digest: effect.evidenceDigest,
    evidence_reference: null,
    execution_correlation_id: correlationId,
  };
}
