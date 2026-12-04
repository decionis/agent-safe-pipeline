import { createHash } from "node:crypto";
import { z } from "zod";
import { AuthorityBaseUrl } from "../http/AuthorityBaseUrl.js";
import { AuthorityPaths } from "../http/AuthorityPaths.js";
import { credentialReader, type Credential } from "../http/Credential.js";
import { BoundedResponseBody } from "../http/BoundedResponseBody.js";
import { CanonicalIntentHasher } from "../intent/CanonicalIntentHasher.js";
import type { CapturedIntent } from "../intent/ExecutionIntent.js";
import type { JsonObject, JsonValue } from "../intent/JsonValue.js";
import { Rfc8785 } from "../intent/Rfc8785.js";
import type { DecisionGate } from "../decision/DecisionAuthority.js";

export interface VerifiedAuthorization {
  readonly decisionId: string;
  readonly dossierId: string;
  readonly grantId: string;
  readonly intentHash: string;
  readonly expiresAt: string;
  /**
   * When the authority stops accepting a commit for this claim, if it said.
   * A lease is shorter than the grant's own expiry and is the real window a
   * side effect has to finish inside: a commit the authority will no longer
   * record leaves an outcome nobody can reconcile from the record, however
   * successful the dispatch was.
   *
   * Absent when the authority did not return one, which is how a deployment
   * whose issuer predates the field behaves. A consumer that ignores this
   * field is exactly as correct as it was before the field existed.
   */
  readonly leaseExpiresAt?: string;
  /**
   * The digest the authority bound over the canonical action parameters, when
   * it exposed one. It has already been checked against this package's own
   * digest of the same parameters before this object exists: a claim whose
   * digest disagreed was refused, not returned. It is carried so a handler
   * can show a downstream what the authority bound, not so anyone re-checks it.
   */
  readonly payloadDigest?: string;
  /**
   * Proof of this claim a system of record can verify without trusting this
   * process: a compact JWS the authority signed over the grant, the decision,
   * the binding and the lease. A handler forwards it downstream, and a
   * downstream that requires it can refuse an instruction the authority never
   * claimed. Absent when the authority predates it.
   */
  readonly claimAttestation?: string;
  /**
   * When the authority validated the claim, as it stated it
   * (`claim_validated_at`). Evidence only: absent when the authority did not
   * say, and nothing is decided by it.
   */
  readonly claimedAt?: string;
  /**
   * The digest of the execution binding the grant carries
   * (`execution_binding_digest`), when the grant names one. Evidence only:
   * an effect record names the binding its attempt was made under with it.
   */
  readonly bindingDigest?: string;
  /**
   * SHA-256 over the grant's single-use execution nonce, when the grant
   * carries one: the nonce itself never leaves the verifier, and an effect
   * record names the claim it belongs to by this digest (BEAP v1.0
   * `authority_claim.nonce_digest`). Evidence only.
   */
  readonly nonceDigest?: string;
}

/** Outcome of the downstream attempt reported to the authority after a claimed grant. */
export type ExecutionCommitOutcome = "COMMITTED" | "FAILED" | "INDETERMINATE";

/**
 * `RECORDED`: the authority accepted the commit evidence. `PENDING`: it could
 * not be delivered and the authority's lease recovery owns it. `UNSUPPORTED`:
 * the verifier has no finalization contract.
 */
export type ExecutionFinalization = "RECORDED" | "PENDING" | "UNSUPPORTED";

/**
 * Exact wire shape of the Decionis Protocol 1.1 `EffectEvidence` contract: an
 * observation of what happened downstream, supplied by the trusted runtime that
 * observed it. This package never constructs, interprets, upgrades, or
 * downgrades an observation; it forwards a bounded, validated copy of the one
 * it was handed, and drops anything outside the contract's own shape rather
 * than serialising a caller-controlled object onto an authenticated request.
 */
export interface AuthorityEffectEvidence {
  readonly version: "1.0";
  readonly status: "CONFIRMED" | "UNCONFIRMED";
  readonly observation_method:
    | "DOWNSTREAM_ACK"
    | "READ_AFTER_WRITE"
    | "EVENT_CONFIRMATION"
    | "STATE_RECONCILIATION"
    | "SIGNED_RECEIPT"
    | "EXTERNAL_ATTESTATION"
    | "HUMAN_VALIDATION";
  readonly observer: { readonly id: string; readonly version: string | null } | null;
  readonly expected_effect_digest: string;
  readonly observed_effect_digest: string | null;
  readonly observed_at: string | null;
  readonly evidence_digest: string | null;
  readonly evidence_reference: string | null;
  readonly execution_correlation_id: string;
}

/**
 * What the authority itself said about an observation it was sent, narrowed by
 * what this executor knows it sent. `effectEvidenceRecorded` and
 * `effectConfirmation` are the authority's statement, but they are only ever
 * reported for a finalization that actually carried the observation: an
 * authority claiming to have recorded evidence it was not sent is not evidence.
 */
export interface AuthorityEffectReport {
  /** The finalization that was recorded carried the observation. */
  readonly effectEvidenceSent: boolean;
  /**
   * An earlier finalization attempt carried the observation and the authority
   * refused it, so this commit record was recovered without it. Distinguishes a
   * refused observation from one that was dropped or never supplied.
   */
  readonly effectEvidenceRefused: boolean;
  readonly effectEvidenceRecorded: boolean;
  readonly effectConfirmation: "CONFIRMED" | "UNCONFIRMED";
  /** The finalization that was recorded carried the provider's effect receipt. */
  readonly effectReceiptSent: boolean;
  /**
   * The authority verified the receipt it was sent: the provider's signature
   * under a key the organisation registered, describing this grant and this
   * claim. Only ever true for a finalization that carried one.
   */
  readonly effectReceiptVerified: boolean;
  /** The authority's code for what it found in the receipt, when it was sent one. */
  readonly effectReceiptVerification: string | null;
}

export interface AuthorizationFinalizationInput {
  readonly captured: CapturedIntent;
  readonly decision: DecisionGate;
  readonly authorization: VerifiedAuthorization;
  readonly outcome: ExecutionCommitOutcome;
  /**
   * Optional observation of the downstream effect, forwarded verbatim. It is
   * sent only when the signed grant committed to an expected-effect digest, the
   * evidence names that same digest, and its `execution_correlation_id` equals
   * the commit correlation id this grant was claimed with. Otherwise it is
   * dropped, because the authority refuses the entire finalization for evidence
   * it cannot bind and the commit outcome would be lost with it. It is also
   * dropped when it does not conform to the contract's own bounded shape.
   */
  readonly effectEvidence?: AuthorityEffectEvidence;
  /**
   * The provider's signed effect receipt, as it returned it with its answer:
   * a compact JWS the authority verifies against the keys the organisation
   * registered and records with the commit evidence. Forwarded verbatim when
   * it has the shape of a compact JWS and is no longer than the contract
   * allows; otherwise dropped, because the authority refuses a malformed
   * body and the commit outcome would be lost with it. It is never a reason
   * for the authority to refuse a finalization it would otherwise record.
   */
  readonly effectReceipt?: string;
  /**
   * True on a `COMMITTED` finalization whose evidence is still to come: the
   * runner will report how the platform's later evidence settled it through
   * `reconcile`, so a verifier that holds claims keeps this one for it, as it
   * keeps an `INDETERMINATE` one. Absent everywhere else.
   */
  readonly confirmationPending?: boolean;
}

export interface AuthorizationVerifier {
  verifyAndConsume(
    captured: CapturedIntent,
    decision: DecisionGate,
  ): Promise<VerifiedAuthorization | null>;
  /**
   * Reports the downstream attempt outcome for an authorization returned by
   * this verifier's `verifyAndConsume`. Finalization is evidence, never
   * authority: it must not retry a side effect, and it must not throw.
   */
  finalize?(input: AuthorizationFinalizationInput): Promise<"RECORDED" | "PENDING">;
  /**
   * What another process needs to finalize a claim this verifier made, for
   * a store the replicas share to keep sealed; it is claim material, which
   * this verifier exposes nowhere else. Absent on a verifier whose claims
   * cannot leave the process; null for an authorization it did not claim.
   */
  claimMaterial?(authorization: VerifiedAuthorization): JsonObject | null;
  /**
   * Registers claim material read back from such a store against an
   * authorization rebuilt from it, so `finalize` can proceed in this
   * process. False when the material is not this verifier's.
   */
  adoptClaim?(authorization: VerifiedAuthorization, material: JsonObject): boolean;
  /**
   * Reports how an attempt finalized `INDETERMINATE` resolved, once a
   * reconciliation proved it, or how the platform's later evidence settled a
   * commit finalized while its evidence was still to come. Like finalization it is evidence, never
   * authority: it must not retry a side effect, must not throw, and never
   * reopens the grant. Absent on a verifier with no reconciliation contract.
   */
  reconcile?(input: AuthorizationReconciliationInput): Promise<"RECORDED" | "PENDING">;
}

/**
 * What a proven reconciliation reports for an authorization finalized
 * `INDETERMINATE`, or a settled confirmation for one finalized `COMMITTED`
 * with its evidence still to come.
 */
export interface AuthorizationReconciliationInput {
  readonly captured: CapturedIntent;
  readonly authorization: VerifiedAuthorization;
  /** `COMMITTED` when the provider effected it, `FAILED` when it proved nothing happened. */
  readonly outcome: Exclude<ExecutionCommitOutcome, "INDETERMINATE">;
  /** The observation that proved it, when the executor made one. */
  readonly effectEvidence?: AuthorityEffectEvidence;
}

const boundedIdentifier = z
  .string()
  .min(1)
  .max(200)
  .refine(hasNoControlCharacters, { message: "IDENTIFIER_INVALID" });
const sha256Digest = z.string().regex(/^sha256:[0-9a-f]{64}$/);
const intentHash = sha256Digest;
const CLAIM_TOKEN_PATTERN = /^[\w-]{43,128}$/;
/** Claim material as a shared store hands it back: the claim's two tokens and its correlation. */
const ClaimMaterialSchema = z.object({
  kind: z.literal("decionis"),
  execution_token: z.string().min(1).max(8_192),
  claim_token: z.string().regex(CLAIM_TOKEN_PATTERN),
  commit_correlation_id: z.string().min(1).max(200),
  expected_effect_digest: sha256Digest.optional(),
});
const COMPACT_JWS_PATTERN = /^[\w-]+\.[\w-]+\.[\w-]+$/;
/** `boundedIdentifier` from the Decionis `EffectEvidence` contract, verbatim. */
const effectIdentifier = z.string().trim().min(1).max(500);

/**
 * The Decionis Protocol 1.1 `EffectEvidence` contract, mirrored so an
 * observation is bounded before it is serialised onto an authenticated
 * request. Parsing also takes the snapshot the drop rule then checks, so the
 * values that are verified are exactly the values that are sent. The
 * `CONFIRMED` refinements are deliberately not mirrored: whether an
 * observation qualifies as confirmed is the authority's judgement, not this
 * package's, and a refusal is recoverable by the evidence-free retry.
 */
const EffectEvidenceSchema = z.strictObject({
  version: z.literal("1.0"),
  status: z.enum(["CONFIRMED", "UNCONFIRMED"]),
  observation_method: z.enum([
    "DOWNSTREAM_ACK",
    "READ_AFTER_WRITE",
    "EVENT_CONFIRMATION",
    "STATE_RECONCILIATION",
    "SIGNED_RECEIPT",
    "EXTERNAL_ATTESTATION",
    "HUMAN_VALIDATION",
  ]),
  observer: z
    .strictObject({ id: effectIdentifier, version: effectIdentifier.nullable() })
    .nullable(),
  expected_effect_digest: sha256Digest,
  observed_effect_digest: sha256Digest.nullable(),
  observed_at: z.string().datetime().nullable(),
  evidence_digest: sha256Digest.nullable(),
  evidence_reference: effectIdentifier.nullable(),
  execution_correlation_id: effectIdentifier,
});

/**
 * Mirrors `ExecutionTokenResponse` and `ExecutionTokenClaims` in the Decionis
 * OpenAPI contract. Claims are declared `additionalProperties: true`, and the
 * live response carries revalidation fields beyond the documented envelope, so
 * unknown fields are tolerated; authority is established only by the positive
 * assertions checked below, never by an extra field.
 */
const ClaimResponseSchema = z.looseObject({
  valid: z.literal(true),
  reason_codes: z.array(boundedIdentifier).max(50).optional(),
  should_execute: z.boolean().optional(),
  claims: z.looseObject({
    iss: boundedIdentifier,
    sub: boundedIdentifier.optional(),
    aud: z.string().min(1).max(500).optional(),
    org_id: z.string().uuid(),
    dossier_id: boundedIdentifier,
    decision_id: boundedIdentifier,
    action: boundedIdentifier,
    decision: z.literal("allow"),
    scope: z.literal("execute"),
    binding: z.looseObject({
      intent_hash: intentHash,
      // An authority that stores no commitment may omit the property, serialise
      // its nullable column as `null`, or emit something this package does not
      // recognise. All three mean "no commitment this executor can read", and
      // all three must behave exactly as they did before this property existed,
      // when the loose envelope passed the value through untouched. Reading an
      // unrecognised value as absent keeps that promise and stays fail-closed:
      // an intent that committed a digest still finds no match and is refused.
      expected_effect_digest: sha256Digest.nullish().catch(undefined),
      // The same rule for the payload digest and its profile: unreadable is
      // absent, and absent means no comparison, which is what an authority
      // that never bound one has always meant.
      execution_payload_digest: sha256Digest.nullish().catch(undefined),
      execution_payload_canonicalization_profile: z
        .string()
        .min(1)
        .max(200)
        .nullish()
        .catch(undefined),
      // Evidence the effect record names the binding and the claim by. Like
      // the digests above, unreadable is absent: none of it authorizes.
      execution_binding_digest: sha256Digest.nullish().catch(undefined),
      execution_nonce: z.string().min(1).max(500).nullish().catch(undefined),
    }),
    jti: boundedIdentifier,
    iat: z.number().int(),
    nbf: z.number().int(),
    exp: z.number().int().positive(),
  }),
  claim_token: z.string().regex(CLAIM_TOKEN_PATTERN).nullable().optional(),
  claim_lease_expires_at: z.string().datetime().nullable().optional(),
  claim_validated_at: z.string().datetime().nullish().catch(undefined),
  // A compact JWS or nothing. This package never verifies it: it is not the
  // audience, the downstream is. An unreadable value is treated as absent
  // rather than refused, because the grant it rides with is what authorizes.
  claim_attestation: z.string().regex(COMPACT_JWS_PATTERN).max(8_192).nullish().catch(undefined),
});

/** The canonicalization this package can reproduce, named the way the authority names it. */
const JCS_PROFILE = "RFC8785/JCS";

/**
 * The response envelope is deliberately loose, and the two effect fields are
 * reporting-only: a value outside their contract must never turn a recorded
 * finalization into `PENDING` for a consumer using none of this. Anything
 * unrecognised reads as absent, which reports closed.
 */
const FinalizeResponseSchema = z.looseObject({
  finalized: z.boolean(),
  reason_codes: z.array(boundedIdentifier).max(50).optional(),
  effect_evidence_recorded: z.boolean().optional().catch(undefined),
  effect_confirmation: z.enum(["CONFIRMED", "UNCONFIRMED"]).optional().catch(undefined),
  effect_receipt: z
    .looseObject({
      verified: z.boolean(),
      verification_code: boundedIdentifier.nullable().optional().catch(undefined),
    })
    .optional()
    .catch(undefined),
});

/** The contract's bound on a forwarded receipt: three base64url segments, at most this long. */
const MAX_RECEIPT_LENGTH = 20_000;

const MAX_RESPONSE_BYTES = 100 * 1024;
/**
 * How many claims a verifier keeps for a later report: those finalized
 * `INDETERMINATE`, and those finalized `COMMITTED` with their evidence still
 * to come.
 */
const MAX_INDETERMINATE_CLAIMS = 1_000;

interface ClaimRecord {
  readonly executionToken: string;
  readonly claimToken: string;
  readonly commitCorrelationId: string;
  /** The expected-effect digest the authority committed into this grant's binding, if any. */
  readonly expectedEffectDigest: string | undefined;
}

export interface DecionisGrantVerifierOptions {
  readonly baseUrl: string;
  /** The Decionis credential, as a value or as a function read at each request. */
  readonly apiKey: Credential;
  readonly timeoutMs?: number;
  readonly fetch?: typeof fetch;
  readonly allowInsecureLoopback?: boolean;
}

/**
 * Claims a Decionis execution grant through its claims resource
 * (`POST /v1/authority/grants/{grantId}/claims`) immediately before dispatch,
 * records the attempt through its receipts resource afterwards, and reports a
 * proven reconciliation through its reconciliations resource, so commit
 * evidence joins the Decision Dossier chain. A token whose grant id cannot be
 * read falls back to the deprecated verb routes (`AuthorityPaths.LEGACY`).
 */
export class DecionisGrantVerifier implements AuthorizationVerifier {
  private readonly baseUrl: string;
  private readonly apiKey: () => string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  /** Claim material is keyed by the frozen authorization it belongs to and never exposed. */
  private readonly claims = new WeakMap<VerifiedAuthorization, ClaimRecord>();
  /** The authority's own answer about an observation, keyed by the frozen authorization. */
  private readonly reports = new WeakMap<VerifiedAuthorization, AuthorityEffectReport>();
  /**
   * Claims finalized `INDETERMINATE`, or `COMMITTED` with evidence still to
   * come, by grant id, for the report that later resolves them.
   */
  private readonly indeterminate = new Map<string, ClaimRecord>();

  /**
   * The digest the authority binds over the action parameters: SHA-256 of
   * their RFC 8785 canonical form, the same canonicalization the intent hash
   * uses. Exposed so a test, or an authority implementation, can produce the
   * value this verifier will accept.
   */
  /**
   * The authority's `execution_payload_digest` over the parameters: RFC 8785, not the intent's
   * canonical form, which orders array-index keys differently (spec/intent/v1 §4).
   */
  public static parametersDigest(parameters: JsonObject): `sha256:${string}` {
    const canonical = Rfc8785.stringify(parameters as JsonValue);
    return `sha256:${createHash("sha256").update(canonical, "utf8").digest("hex")}`;
  }

  public constructor(options: DecionisGrantVerifierOptions) {
    this.baseUrl = AuthorityBaseUrl.normalize(
      options.baseUrl,
      options.allowInsecureLoopback === true,
    );
    this.apiKey = credentialReader(options.apiKey);
    this.timeoutMs = Math.min(Math.max(options.timeoutMs ?? 4_000, 1), 15_000);
    this.fetchImpl = options.fetch ?? fetch;
  }

  public async verifyAndConsume(
    captured: CapturedIntent,
    decision: DecisionGate,
  ): Promise<VerifiedAuthorization | null> {
    if (
      decision.verdict !== "ALLOW" ||
      decision.failClosed ||
      decision.authorization === null ||
      decision.dossierId === null ||
      decision.intentHash !== captured.intentHash
    ) {
      return null;
    }
    const commitCorrelationId = captured.intent.intentId;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await this.fetchImpl(
        `${this.baseUrl}${AuthorityPaths.claimFor(decision.authorization.token)}`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${this.apiKey()}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            execution_token: decision.authorization.token,
            intent_hash: captured.intentHash,
            intent: CanonicalIntentHasher.bindingOf(captured.intent),
            // A Presence-bound decision is re-verified by the authority at claim
            // time, so the same evidence must accompany the claim. A presence
            // attestation is verified once, at evaluation, where the authority
            // records it with the grant; the claim contract carries Presence
            // evidence only, so an attestation is not sent again here.
            ...(decision.evidence?.humanApproval?.provider === "presence"
              ? { evidence: decision.evidence }
              : {}),
            consumed_by: captured.intent.actor.id,
            commit_correlation_id: commitCorrelationId,
          }),
          signal: controller.signal,
        },
      );
      if (!response.ok) return null;
      const text = await BoundedResponseBody.read(response, MAX_RESPONSE_BYTES);
      if (text === null) return null;
      const parsed = ClaimResponseSchema.parse(JSON.parse(text));
      const claims = parsed.claims;
      /** A `null` commitment is no commitment, exactly as an absent one is. */
      const committedEffectDigest = claims.binding.expected_effect_digest ?? undefined;
      const claimExpiryMs = claims.exp * 1_000;
      const decisionExpirySeconds = Math.floor(
        Date.parse(decision.authorization.expiresAt) / 1_000,
      );
      const audience = `${captured.intent.downstreamTarget.system}:${captured.intent.downstreamTarget.operation}`;
      // When the authority says which digest it bound over the parameters,
      // it must be the digest of the parameters this process captured, under
      // a canonicalization this process can reproduce. A digest under a
      // profile this package cannot compute is not "probably fine": it is a
      // claim about the payload that cannot be checked, and is refused.
      const payloadDigest = claims.binding.execution_payload_digest ?? undefined;
      const payloadDigestDisagrees =
        payloadDigest !== undefined &&
        (claims.binding.execution_payload_canonicalization_profile !== JCS_PROFILE ||
          payloadDigest !== DecionisGrantVerifier.parametersDigest(captured.intent.parameters));
      if (
        parsed.should_execute === false ||
        typeof parsed.claim_token !== "string" ||
        claims.binding.intent_hash !== captured.intentHash ||
        committedEffectDigest !== captured.intent.expectedEffectDigest ||
        payloadDigestDisagrees ||
        claims.decision_id !== decision.decisionId ||
        claims.dossier_id !== decision.dossierId ||
        claims.org_id !== captured.intent.tenantId ||
        claims.sub !== captured.intent.actor.id ||
        claims.action !== captured.intent.action ||
        (claims.aud !== undefined && claims.aud !== audience) ||
        claims.exp !== decisionExpirySeconds ||
        claimExpiryMs <= Date.now() ||
        claimExpiryMs > Date.parse(captured.intent.expiresAt)
      ) {
        return null;
      }
      // The lease the authority named for this claim, when it named one. It
      // is reported rather than enforced here: what a caller does with a
      // window is the caller's decision, and the grant's own expiry is
      // already the outer bound this verifier checked above.
      const lease = parsed.claim_lease_expires_at;
      const attestation = parsed.claim_attestation ?? undefined;
      // What an effect record names the claim by, when the authority said:
      // the binding's digest, a digest of its nonce (never the nonce), and
      // when the claim was validated.
      const claimedAt = parsed.claim_validated_at ?? undefined;
      const bindingDigest = claims.binding.execution_binding_digest ?? undefined;
      const nonce = claims.binding.execution_nonce ?? undefined;
      const authorization: VerifiedAuthorization = Object.freeze({
        decisionId: claims.decision_id,
        dossierId: claims.dossier_id,
        grantId: claims.jti,
        intentHash: claims.binding.intent_hash,
        expiresAt: new Date(claims.exp * 1_000).toISOString(),
        ...(typeof lease === "string" ? { leaseExpiresAt: lease } : {}),
        ...(payloadDigest === undefined ? {} : { payloadDigest }),
        ...(attestation === undefined ? {} : { claimAttestation: attestation }),
        ...(claimedAt === undefined ? {} : { claimedAt }),
        ...(bindingDigest === undefined ? {} : { bindingDigest }),
        ...(nonce === undefined
          ? {}
          : {
              nonceDigest: `sha256:${createHash("sha256").update(nonce, "utf8").digest("hex")}`,
            }),
      });
      this.claims.set(authorization, {
        executionToken: decision.authorization.token,
        claimToken: parsed.claim_token,
        commitCorrelationId,
        expectedEffectDigest: committedEffectDigest,
      });
      return authorization;
    } catch {
      return null;
    } finally {
      clearTimeout(timeout);
    }
  }

  public claimMaterial(authorization: VerifiedAuthorization): JsonObject | null {
    const claim = this.claims.get(authorization);
    if (claim === undefined) return null;
    return {
      kind: "decionis",
      execution_token: claim.executionToken,
      claim_token: claim.claimToken,
      commit_correlation_id: claim.commitCorrelationId,
      ...(claim.expectedEffectDigest === undefined
        ? {}
        : { expected_effect_digest: claim.expectedEffectDigest }),
    };
  }

  public adoptClaim(authorization: VerifiedAuthorization, material: JsonObject): boolean {
    const parsed = ClaimMaterialSchema.safeParse(material);
    if (!parsed.success) return false;
    this.claims.set(authorization, {
      executionToken: parsed.data.execution_token,
      claimToken: parsed.data.claim_token,
      commitCorrelationId: parsed.data.commit_correlation_id,
      expectedEffectDigest: parsed.data.expected_effect_digest,
    });
    return true;
  }

  public async finalize(input: AuthorizationFinalizationInput): Promise<"RECORDED" | "PENDING"> {
    const claim = this.claims.get(input.authorization);
    if (claim === undefined) return "PENDING";
    const evidence = DecionisGrantVerifier.bindableEffectEvidence(input.effectEvidence, claim);
    const receipt = DecionisGrantVerifier.bindableEffectReceipt(input);
    const first = await this.post(input, claim, evidence, receipt, false);
    if (first === "RECORDED") return "RECORDED";
    if (first === "PENDING" || evidence === undefined) return "PENDING";
    // The authority answered with the one status an effect refusal uses, and
    // every effect rejection precedes the commit transition, so the commit
    // record is still recoverable by reporting the same outcome without the
    // observation. This retries no side effect and sends nothing it has not
    // already sent: the second body is the first without the observation.
    // The receipt stays, because the authority never refuses for a receipt.
    const second = await this.post(input, claim, undefined, receipt, true);
    return second === "RECORDED" ? "RECORDED" : "PENDING";
  }

  /**
   * Reports a proven reconciliation of an attempt this verifier finalized
   * `INDETERMINATE`, to the grant's reconciliations resource. Evidence, never
   * authority: nothing is retried, a transport failure or refusal is
   * `PENDING`, and an attempt whose claim this process no longer holds (a
   * restart, an eviction) is `PENDING` without a request.
   */
  public async reconcile(input: AuthorizationReconciliationInput): Promise<"RECORDED" | "PENDING"> {
    const claim = this.indeterminate.get(input.authorization.grantId);
    const grantId = AuthorityPaths.grantIdOf(claim?.executionToken ?? "");
    if (claim === undefined || grantId === null || grantId !== input.authorization.grantId) {
      return "PENDING";
    }
    const evidence = DecionisGrantVerifier.bindableEffectEvidence(input.effectEvidence, claim);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await this.fetchImpl(
        `${this.baseUrl}${AuthorityPaths.reconciliations(grantId)}`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${this.apiKey()}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            execution_token: claim.executionToken,
            claim_token: claim.claimToken,
            commit_correlation_id: claim.commitCorrelationId,
            outcome: input.outcome,
            ...(evidence === undefined ? {} : { effect_evidence: evidence }),
          }),
          signal: controller.signal,
        },
      );
      if (!response.ok) return "PENDING";
      this.indeterminate.delete(grantId);
      return "RECORDED";
    } catch {
      return "PENDING";
    } finally {
      clearTimeout(timeout);
    }
  }

  private rememberIndeterminate(authorization: VerifiedAuthorization, claim: ClaimRecord): void {
    if (this.indeterminate.size >= MAX_INDETERMINATE_CLAIMS) {
      const oldest = this.indeterminate.keys().next().value as string;
      this.indeterminate.delete(oldest);
    }
    this.indeterminate.set(authorization.grantId, claim);
  }

  /**
   * What the authority reported about effect evidence for an authorization this
   * verifier finalized. `null` until a finalization was recorded. This is the
   * authority's statement, never this package's inference.
   */
  public effectReport(authorization: VerifiedAuthorization): AuthorityEffectReport | null {
    return this.reports.get(authorization) ?? null;
  }

  /**
   * `REFUSED` only for the one status a finalization refusal uses (409); every
   * other non-ok status, a throw, a timeout, or an oversize body is `PENDING`,
   * exactly as it was before effect evidence existed. A rate-limited or
   * unauthenticated authority must never be re-posted to.
   */
  private async post(
    input: AuthorizationFinalizationInput,
    claim: ClaimRecord,
    evidence: AuthorityEffectEvidence | undefined,
    receipt: string | undefined,
    evidenceRefused: boolean,
  ): Promise<"RECORDED" | "PENDING" | "REFUSED"> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await this.fetchImpl(
        `${this.baseUrl}${AuthorityPaths.receiptFor(claim.executionToken)}`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${this.apiKey()}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            execution_token: claim.executionToken,
            claim_token: claim.claimToken,
            outcome: input.outcome,
            commit_correlation_id: claim.commitCorrelationId,
            ...(evidence === undefined ? {} : { effect_evidence: evidence }),
            ...(receipt === undefined ? {} : { effect_receipt: receipt }),
          }),
          signal: controller.signal,
        },
      );
      if (!response.ok) return response.status === 409 ? "REFUSED" : "PENDING";
      const text = await BoundedResponseBody.read(response, MAX_RESPONSE_BYTES);
      if (text === null) return "PENDING";
      const parsed = FinalizeResponseSchema.parse(JSON.parse(text));
      if (!parsed.finalized) return "PENDING";
      // The authority's answer about an observation is only meaningful for a
      // finalization that carried one. What was not sent cannot have been
      // recorded, whatever the response says.
      const sent = evidence !== undefined;
      const receiptSent = receipt !== undefined;
      this.reports.set(input.authorization, {
        effectEvidenceSent: sent,
        effectEvidenceRefused: evidenceRefused,
        effectEvidenceRecorded: sent && parsed.effect_evidence_recorded === true,
        effectConfirmation:
          sent && parsed.effect_confirmation === "CONFIRMED" ? "CONFIRMED" : "UNCONFIRMED",
        effectReceiptSent: receiptSent,
        effectReceiptVerified: receiptSent && parsed.effect_receipt?.verified === true,
        effectReceiptVerification: receiptSent
          ? (parsed.effect_receipt?.verification_code ?? null)
          : null,
      });
      this.claims.delete(input.authorization);
      // An attempt nobody can yet account for keeps its claim, by grant, so
      // the reconciliation that later proves it can be reported against the
      // same claim; so does a commit whose evidence is still to come, for the
      // confirmation that settles it. Bounded: the oldest is forgotten first,
      // and a forgotten claim only means its report is pending.
      if (
        input.outcome === "INDETERMINATE" ||
        (input.outcome === "COMMITTED" && input.confirmationPending === true)
      ) {
        this.rememberIndeterminate(input.authorization, claim);
      }
      return "RECORDED";
    } catch {
      return "PENDING";
    } finally {
      clearTimeout(timeout);
    }
  }

  /**
   * Effect evidence reaches the authority only when this executor can prove the
   * authority will bind it: it must conform to the contract's bounded shape,
   * the grant the authority returned must have committed to an expected-effect
   * digest, the evidence must name that exact digest, and it must carry the
   * correlation id this claim was made with. Unbindable evidence is dropped
   * rather than sent, because the authority answers it with a 409 that aborts
   * the whole finalization rather than discarding the observation.
   *
   * The checks run against the parsed copy, which is also the copy that is
   * serialised, so a caller object with accessors cannot present one value to
   * the drop rule and another to the wire.
   */
  private static bindableEffectEvidence(
    effectEvidence: AuthorityEffectEvidence | undefined,
    claim: ClaimRecord,
  ): AuthorityEffectEvidence | undefined {
    if (effectEvidence === undefined || claim.expectedEffectDigest === undefined) {
      return undefined;
    }
    const parsed = EffectEvidenceSchema.safeParse(effectEvidence);
    if (!parsed.success) return undefined;
    const evidence: AuthorityEffectEvidence = parsed.data;
    if (evidence.expected_effect_digest !== claim.expectedEffectDigest) return undefined;
    if (evidence.execution_correlation_id !== claim.commitCorrelationId) return undefined;
    return Object.freeze(evidence);
  }

  /**
   * A receipt is forwarded as the provider returned it, and only when it has
   * the shape the contract accepts: anything else would be refused as a
   * malformed body, and the commit outcome with it. Its signature and claims
   * are the authority's to verify; this package reads nothing in it.
   */
  private static bindableEffectReceipt(input: AuthorizationFinalizationInput): string | undefined {
    const receipt = input.effectReceipt;
    if (typeof receipt !== "string" || receipt.length > MAX_RECEIPT_LENGTH) return undefined;
    return COMPACT_JWS_PATTERN.test(receipt) ? receipt : undefined;
  }
}

function hasNoControlCharacters(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const codeUnit = value.charCodeAt(index);
    if (codeUnit <= 0x1f || codeUnit === 0x7f) return false;
  }
  return true;
}
