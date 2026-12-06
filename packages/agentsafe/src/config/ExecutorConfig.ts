import { z } from "zod";
import type { PresenceVerificationRequirements } from "@decionis/agent-safe-pipeline";
import { INSPECTED_ENVIRONMENT, type PostureConfig } from "../posture/PostureChecks.js";
import type { PrivateKeyJwtAlgorithm } from "../credential/PrivateKeyJwtCredential.js";
import type { SignedRequestAlgorithm } from "../credential/SignedRequestCredential.js";
import type { TlsMinVersion } from "../http/TlsListener.js";
import { RateLimiter, type LockoutRule, type RateLimitRule } from "../identity/RateLimiter.js";
import { HardLimits, type HardLimitSettings } from "../limits/HardLimits.js";
import type { PostureMode } from "../posture/HostPosture.js";
import { SecretError, type SecretName } from "../secrets/SecretStore.js";

export type ExecutorMode = "SHADOW" | "ENFORCEMENT";
export type EscalationMode = "NONE" | "DIRECT" | "MANAGED";
export type VerificationMethod = "WEBAUTHN" | "ACTIVE_LIVENESS";
export type VerificationLevel = "STANDARD" | "HIGH_CONFIDENCE";

/**
 * How this process proves itself to the downstream. A static header value
 * from the secret store; an OAuth 2.0 client-credentials token obtained with
 * a `private_key_jwt` assertion; or an RFC 9421 signature over each request.
 * The secret each kind needs is named by the kind, never by the caller.
 */
export type DownstreamCredentialConfig =
  | { readonly kind: "STATIC_HEADER"; readonly header: string }
  | {
      readonly kind: "PRIVATE_KEY_JWT";
      readonly tokenUrl: string;
      readonly clientId: string;
      readonly keyId: string | null;
      readonly algorithm: PrivateKeyJwtAlgorithm;
      readonly audience: string | null;
      readonly scope: string | null;
    }
  | {
      readonly kind: "SIGNED_REQUEST";
      readonly algorithm: SignedRequestAlgorithm;
      readonly keyId: string;
    };

export interface DownstreamConfig {
  readonly url: string;
  /** Read-only lookup for reconciliation; `{idempotency_key}` is substituted. */
  readonly lookupUrl: string | null;
  readonly system: string;
  readonly operation: string;
  readonly environment: string;
  readonly credential: DownstreamCredentialConfig;
  /** The header names whose values the redactor treats as credentials. */
  readonly redactedHeaders: readonly string[];
  readonly timeoutMs: number;
}

/** Who may call: the principals file, or the one legacy caller the configuration names. */
export interface IdentityConfig {
  readonly principalsFile: string | null;
  readonly allowLegacyCaller: boolean;
  /** The legacy caller's tenant and actor; null when a principals file names the callers. */
  readonly legacy: {
    readonly tenantId: string;
    readonly actor: { readonly id: string; readonly type: string; readonly runtime?: string };
  } | null;
  readonly jwt: {
    readonly audience: string;
    readonly jwksFile: string;
    readonly jwksUrl: string | null;
    readonly jwksCaFile: string | null;
    readonly refreshSeconds: number;
    readonly clockToleranceSeconds: number;
  } | null;
  readonly unauthenticated: RateLimitRule;
  readonly lockout: LockoutRule | null;
}

/**
 * How an `ESCALATE` is resolved. `NONE` returns the hold and stops. `DIRECT`
 * has this process open the Presence request and hold the Presence
 * credential; the receipt goes back to the authority for a fresh decision.
 * `MANAGED` asks the authority to orchestrate Presence and polls the
 * authority only; no Presence credential exists here.
 */
export type EscalationConfig =
  | { readonly mode: "NONE" }
  | {
      readonly mode: "DIRECT";
      readonly presence: {
        readonly baseUrl: string;
        readonly organization: string;
      };
      readonly approverId: string;
      readonly requirements: PresenceVerificationRequirements;
    }
  | {
      readonly mode: "MANAGED";
      /**
       * Narrows who may approve to one person. Null leaves it to the policy:
       * the rule that escalates names its approvers, and the authority asks
       * them.
       */
      readonly approverId: string | null;
      readonly approverRole: string | null;
      readonly requirements: {
        readonly methods: readonly VerificationMethod[];
        readonly level: VerificationLevel;
      };
    };

/** What the posture verifies, and how: declared by the deployment, never defaulted to lenient. */
export interface PostureSettings extends PostureConfig {
  readonly mode: PostureMode;
  readonly intervalSeconds: number;
}

/** How the listener presents itself: TLS with the given material, or plaintext outside production only. */
export interface ListenerConfig {
  readonly tls: {
    readonly certFile: string;
    /** When set, every connection is asked for a client certificate and non-public routes require one. */
    readonly clientCaFile: string | null;
    readonly minVersion: TlsMinVersion;
  } | null;
}

/** How a destination is trusted beyond the platform's own store: a CA bundle, SPKI pins, or neither. */
export interface TrustAnchor {
  readonly caFile: string | null;
  /** `sha256/<base64>` over the DER SubjectPublicKeyInfo; empty, or at least two. */
  readonly pins: readonly string[];
}

export interface EgressConfig {
  readonly maxResponseBytes: number;
  readonly trust: {
    readonly authority: TrustAnchor;
    readonly presence: TrustAnchor;
    readonly downstream: TrustAnchor;
  };
}

/** Where the chain heads and the attempt journal are kept, and how much is kept. */
export interface EvidenceConfig {
  readonly journalDir: string | null;
  readonly checkpointLines: number;
  /**
   * Whether an attempt must be journaled before it may execute. True by
   * default: an execution nobody could reconcile afterwards is worse than a
   * refusal. `SHADOW` never executes, so it never needs one.
   */
  readonly journalRequired: boolean;
  readonly journalRetainDays: number;
  /** Whether `/ready` waits while an attempt's outcome is still unknown. */
  readonly readyRequiresNoUnknownAttempts: boolean;
  /** Where an evidence bundle is written; exporting is refused when null. */
  readonly exportDir: string | null;
  /** How many lines of each stream this process keeps for an export. */
  readonly windowLines: number;
  /**
   * The image digest this deployment believes it is running, as the platform
   * reported it. Carried into a bundle and marked as not self-verified,
   * because a process cannot read the digest of its own image.
   */
  readonly imageDigest: string | null;
}

/** When the executor stops taking work, and what it takes to let it through again. */
export interface HaltConfig {
  readonly file: string | null;
  readonly authFailures: RateLimitRule | null;
  readonly egressRefusals: RateLimitRule | null;
}

/** The host's own ceilings, above whatever the authority decides; none when null. */
export type LimitsConfig = HardLimitSettings | null;

/**
 * The banking family's settings. `onEffectMismatch` is the institution's
 * exception policy in one word: an observation that does not match what was
 * authorised either stops the executor or is recorded and alerted on.
 */
export interface BankingConfig {
  readonly adapterId: string;
  readonly adapterVersion: string;
  readonly onEffectMismatch: "HALT" | "ALERT";
  /** Where a posted effect is read back by the provider's own reference. */
  readonly lookupByReferenceUrl: string | null;
}

/** Where card holds live, and how an issuer may re-present an authorization. */
export interface CardsConfig {
  /**
   * `memory` holds within this process and is lost with it. `postgres` is
   * shared by every replica and survives a restart: the connection string
   * and the hold key come from the secret store, and what a row keeps of a
   * grant is sealed under that key.
   */
  readonly holds:
    | { readonly store: "memory" }
    | { readonly store: "postgres"; readonly table: string; readonly namespace: string };
  /**
   * `single`: one authorization spends a hold, and the same authorization id
   * re-presented for a different amount is refused. `incremental`: the same
   * authorization id may be re-presented for a higher amount, up to the
   * grant's ceiling and before its result, against the same claim.
   */
  readonly authorizations: "single" | "incremental";
  /**
   * What the hook does with an authorization that has no hold. `no_match`
   * (the default) answers `NO_MATCH` with `NO_GRANT`. `evaluate` evaluates
   * the authorization at the commit boundary as a `card.purchase` intent
   * of the commit actor: an `ALLOW` is held and claimed in the same call,
   * an `ESCALATE` is answered `PENDING` with the handoff for a platform that
   * can pend, a `BLOCK` is `NO_MATCH`.
   */
  readonly noGrant: "no_match" | "evaluate";
  /** The tenant and actor a commit-boundary evaluation is captured as; present exactly with `evaluate`. */
  readonly commit: {
    readonly tenantId: string;
    readonly actor: { readonly id: string; readonly type: string };
    /**
     * Whether the issuer hook may name the card's own actor (the employee or agent the card was
     * issued to), and of which types. Null (the default) means every evaluation is the commit
     * actor's, whatever the hook says. The hook's operator is trusted to name the card's holder
     * truthfully, as it is trusted to report the authorization; enable it only for an issuer
     * whose card records the company controls.
     */
    readonly issuerActor: { readonly types: ReadonlySet<string> } | null;
  } | null;
  readonly outcomes: CardOutcomesConfig;
}

/**
 * The card purchases' outcome evidence, for the meter Decionis keeps
 * (`decionis.outcomes.evidence/1`). `off`, the default, records and sends
 * nothing. `record` keeps what each purchase came to in `dir`, after its
 * answer was given. `publish` also states it to Decionis as the `agentsafe`
 * producer, on a timer and never on the request path. Neither changes what
 * any authorization is answered.
 */
export type CardOutcomesConfig =
  | { readonly mode: "off" }
  | { readonly mode: "record"; readonly dir: string }
  | {
      readonly mode: "publish";
      readonly dir: string;
      /** The Decionis organization the evidence is about. */
      readonly orgId: string;
      readonly intervalSeconds: number;
    };

/**
 * Who decides. `hosted` asks Decionis for every decision (`enforce-and-bind`),
 * which is how the executor has always worked. `edge` decides locally with the
 * Decionis edge evaluator, a separately licensed WebAssembly module this
 * package loads but does not contain, and still asks Decionis for every
 * escalation.
 */
export type DecisionAuthorityKind = "hosted" | "edge";

/** Edge decisions federated to Decionis as native records, or not at all. */
export type EdgeRecordsConfig =
  | { readonly mode: "off" }
  | {
      readonly mode: "federate";
      /** The native installation the records are registered under: one chain per company. */
      readonly installationId: string;
      readonly tenant: string;
      readonly company: string;
      /** The record key's kid; derived from the key when null. */
      readonly keyId: string | null;
      readonly intervalSeconds: number;
    };

/** The edge evaluator's settings; present exactly when the authority is `edge`. */
export interface EdgeConfig {
  /** The module file (ABI 3 to 12); the executor refuses to start without a valid one. */
  readonly wasmPath: string;
  /** The Decionis organisation the bundles are issued to (their audience). */
  readonly orgId: string;
  /** `url`: fetched from Decionis with the API key. `file`: placed by an operator, re-read on change. */
  readonly bundle: { readonly source: "url" } | { readonly source: "file"; readonly file: string };
  readonly refreshSeconds: number;
  /** No usable bundle, or a module fault: ask Decionis (`hosted`), or refuse (`block`). */
  readonly onUnavailable: "hosted" | "block";
  /**
   * Where single use is held. `memory` holds within this process and is
   * accepted only when the deployment says it runs one replica; `postgres`
   * is shared by every replica (connection string from the secret store).
   */
  readonly replay:
    | { readonly store: "memory"; readonly singleReplica: true }
    | { readonly store: "postgres"; readonly table: string };
  /** Monthly usage reports. Without a signing key nothing is reported, and the licence check warns. */
  readonly usage: {
    /** The installation (one evidence chain); generated and kept with the tally when null. */
    readonly installationId: string | null;
    readonly signing: boolean;
    readonly keyId: string | null;
    /** `file` source only: where a signed report is written for an operator to upload. */
    readonly reportDir: string | null;
  };
  /**
   * Each decision as a Decionis native record (`decionis.native-record/1`),
   * signed with the installation's Ed25519 key, queued in the journal and
   * sent to Decionis, which seals each into a Decision Dossier. Off unless
   * the deployment asks for it by name.
   */
  readonly records: EdgeRecordsConfig;
  /** `file` source only: the entitlement an operator placed, and the pinned Decionis JWKS. */
  readonly entitlement: {
    readonly file: string | null;
    readonly jwksFile: string | null;
  };
}

/**
 * The executor's configuration: every setting, and the names of the secrets
 * it needs, but no secret value. Values live in a `SecretStore`, read through
 * a handle at the moment of use, so a rotation is followed and nothing here
 * can be printed by mistake.
 */
export interface ExecutorConfig {
  readonly mode: ExecutorMode;
  readonly production: boolean;
  readonly bindAddress: string;
  readonly port: number;
  readonly identity: IdentityConfig;
  /** How long a proposal stays valid; a ceremony has to finish inside it. */
  readonly intentTtlSeconds: number;
  readonly escalation: EscalationConfig;
  readonly authority: {
    readonly baseUrl: string;
    readonly allowInsecureLoopback: boolean;
  };
  readonly decision: { readonly authority: DecisionAuthorityKind };
  readonly edge: EdgeConfig | null;
  readonly downstream: DownstreamConfig;
  readonly listener: ListenerConfig;
  readonly egress: EgressConfig;
  readonly evidence: EvidenceConfig;
  readonly halt: HaltConfig;
  readonly limits: LimitsConfig;
  readonly banking: BankingConfig;
  readonly cards: CardsConfig;
  /** The most the authority's clock may differ from this host's before the executor halts. */
  readonly maxClockSkewMs: number;
  readonly posture: PostureSettings;
  readonly secrets: {
    /** The secrets this configuration needs; each is given as a file or, outside production, a variable. */
    readonly required: readonly SecretName[];
  };
}

const identifier = z.string().trim().min(1).max(200);
const headerName = z
  .string()
  .trim()
  .min(1)
  .max(128)
  .regex(/^[\w!#$%&'*+.^`|~-]+$/);
const booleanFlag = z.enum(["true", "false"]);
const absolutePath = z.string().trim().min(1).max(500).regex(/^\//);
const pinList = z
  .string()
  .trim()
  .regex(/^sha256\/[\w+/]{43}=(?:,sha256\/[\w+/]{43}=)*$/);
const MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
const EDGE_KEYS = [
  "EXECUTOR_EDGE_WASM_PATH",
  "EXECUTOR_EDGE_ORG_ID",
  "EXECUTOR_EDGE_BUNDLE_SOURCE",
  "EXECUTOR_EDGE_BUNDLE_FILE",
  "EXECUTOR_EDGE_REFRESH_SECONDS",
  "EXECUTOR_EDGE_ON_UNAVAILABLE",
  "EXECUTOR_EDGE_REPLAY_STORE",
  "EXECUTOR_EDGE_SINGLE_REPLICA",
  "EXECUTOR_EDGE_REPLAY_DATABASE_URL",
  "EXECUTOR_EDGE_REPLAY_DATABASE_URL_FILE",
  "EXECUTOR_EDGE_REPLAY_TABLE",
  "EXECUTOR_EDGE_INSTALLATION_ID",
  "EXECUTOR_EDGE_USAGE_SIGNING_KEY",
  "EXECUTOR_EDGE_USAGE_SIGNING_KEY_FILE",
  "EXECUTOR_EDGE_USAGE_KEY_ID",
  "EXECUTOR_EDGE_USAGE_REPORT_DIR",
  "EXECUTOR_EDGE_RECORDS",
  "EXECUTOR_EDGE_RECORDS_TENANT",
  "EXECUTOR_EDGE_RECORDS_COMPANY",
  "EXECUTOR_EDGE_RECORDS_SIGNING_KEY",
  "EXECUTOR_EDGE_RECORDS_SIGNING_KEY_FILE",
  "EXECUTOR_EDGE_RECORDS_KEY_ID",
  "EXECUTOR_EDGE_RECORDS_INTERVAL_SECONDS",
  "EXECUTOR_EDGE_ENTITLEMENT_FILE",
  "EXECUTOR_EDGE_JWKS_FILE",
] as const;
/** Every setting of native-record federation but the switch itself. */
const EDGE_RECORDS_KEYS = [
  "EXECUTOR_EDGE_RECORDS_TENANT",
  "EXECUTOR_EDGE_RECORDS_COMPANY",
  "EXECUTOR_EDGE_RECORDS_SIGNING_KEY",
  "EXECUTOR_EDGE_RECORDS_SIGNING_KEY_FILE",
  "EXECUTOR_EDGE_RECORDS_KEY_ID",
  "EXECUTOR_EDGE_RECORDS_INTERVAL_SECONDS",
] as const;
/** A tenant or company as Decionis records it: no surrounding space, no control character. */
const nativeLabel = z
  .string()
  .min(1)
  .max(200)
  .refine(
    (value) =>
      value === value.trim() &&
      [...value].every((character) => {
        const unit = character.charCodeAt(0);
        return unit > 0x1f && unit !== 0x7f;
      }),
  );
const CARD_HOLDS_POSTGRES_KEYS = [
  "EXECUTOR_CARD_HOLDS_TABLE",
  "EXECUTOR_CARD_HOLDS_NAMESPACE",
  "EXECUTOR_CARD_HOLDS_DATABASE_URL",
  "EXECUTOR_CARD_HOLDS_DATABASE_URL_FILE",
  "EXECUTOR_CARD_HOLDS_KEY",
  "EXECUTOR_CARD_HOLDS_KEY_FILE",
] as const;
const CARD_COMMIT_KEYS = [
  "EXECUTOR_CARD_COMMIT_TENANT_ID",
  "EXECUTOR_CARD_COMMIT_ACTOR_ID",
  "EXECUTOR_CARD_COMMIT_ACTOR_TYPE",
  "EXECUTOR_CARD_ACTOR_FROM_ISSUER",
  "EXECUTOR_CARD_ISSUER_ACTOR_TYPES",
] as const;
const CARD_OUTCOMES_PUBLISH_KEYS = [
  "EXECUTOR_CARD_OUTCOMES_ORG_ID",
  "EXECUTOR_CARD_OUTCOMES_INTERVAL_SECONDS",
  "DECIONIS_PRODUCER_TOKEN",
  "DECIONIS_PRODUCER_TOKEN_FILE",
] as const;
const TLS_KEYS = [
  "EXECUTOR_TLS_CERT_FILE",
  "EXECUTOR_TLS_KEY",
  "EXECUTOR_TLS_KEY_FILE",
  "EXECUTOR_TLS_CLIENT_CA_FILE",
  "EXECUTOR_TLS_MIN_VERSION",
] as const;

const LEGACY_KEYS = [
  "EXECUTOR_TENANT_ID",
  "EXECUTOR_ACTOR_ID",
  "EXECUTOR_ACTOR_TYPE",
  "EXECUTOR_ACTOR_RUNTIME",
  "EXECUTOR_CALLER_TOKEN",
  "EXECUTOR_CALLER_TOKEN_FILE",
] as const;
const CREDENTIAL_KEYS = {
  STATIC_HEADER: [
    "DOWNSTREAM_CREDENTIAL",
    "DOWNSTREAM_CREDENTIAL_FILE",
    "DOWNSTREAM_CREDENTIAL_HEADER",
  ],
  PRIVATE_KEY_JWT: [
    "DOWNSTREAM_TOKEN_URL",
    "DOWNSTREAM_CLIENT_ID",
    "DOWNSTREAM_PRIVATE_KEY",
    "DOWNSTREAM_PRIVATE_KEY_FILE",
    "DOWNSTREAM_PRIVATE_KEY_ID",
    "DOWNSTREAM_PRIVATE_KEY_ALGORITHM",
    "DOWNSTREAM_TOKEN_AUDIENCE",
    "DOWNSTREAM_TOKEN_SCOPE",
  ],
  SIGNED_REQUEST: [
    "DOWNSTREAM_SIGNING_KEY",
    "DOWNSTREAM_SIGNING_KEY_FILE",
    "DOWNSTREAM_SIGNING_ALGORITHM",
    "DOWNSTREAM_SIGNING_KEY_ID",
  ],
} as const;

const EnvironmentSchema = z.object({
  EXECUTOR_MODE: z.enum(["SHADOW", "ENFORCEMENT"]),
  EXECUTOR_BIND_ADDRESS: z.string().trim().min(1).max(64),
  PORT: z.coerce.number().int().min(1).max(65_535),
  EXECUTOR_TENANT_ID: z.string().uuid().optional(),
  EXECUTOR_ACTOR_ID: identifier.optional(),
  EXECUTOR_ACTOR_TYPE: identifier.optional(),
  EXECUTOR_ACTOR_RUNTIME: identifier.optional(),
  EXECUTOR_PRINCIPALS_FILE: absolutePath.optional(),
  EXECUTOR_ALLOW_LEGACY_CALLER: booleanFlag.optional(),
  EXECUTOR_JWT_AUDIENCE: z.string().trim().min(1).max(200).optional(),
  EXECUTOR_JWKS_FILE: absolutePath.optional(),
  EXECUTOR_JWKS_URL: z.string().trim().min(1).max(500).optional(),
  EXECUTOR_JWKS_CA_FILE: absolutePath.optional(),
  EXECUTOR_JWKS_REFRESH_SECONDS: z.coerce.number().int().min(60).max(86_400).optional(),
  EXECUTOR_JWT_CLOCK_TOLERANCE_SECONDS: z.coerce.number().int().min(0).max(300).optional(),
  EXECUTOR_RATE_LIMIT_UNAUTHENTICATED: z.string().trim().min(1).max(20).optional(),
  EXECUTOR_AUTH_LOCKOUT: z.string().trim().min(1).max(30).optional(),
  EXECUTOR_INTENT_TTL_SECONDS: z.coerce.number().int().min(1).max(300),
  EXECUTOR_ESCALATION: z.enum(["NONE", "DIRECT", "MANAGED"]),
  EXECUTOR_POSTURE: z.enum(["ENFORCED", "DEVELOPMENT"]).optional(),
  EXECUTOR_POSTURE_INTERVAL_SECONDS: z.coerce.number().int().min(10).max(600).optional(),
  EXECUTOR_SECRETS_DIR: z.string().trim().min(1).max(500).optional(),
  EXECUTOR_TLS_CERT_FILE: absolutePath.optional(),
  EXECUTOR_TLS_CLIENT_CA_FILE: absolutePath.optional(),
  EXECUTOR_TLS_MIN_VERSION: z.enum(["1.2", "1.3"]).optional(),
  EXECUTOR_ALLOW_PLAINTEXT_LISTENER: booleanFlag.optional(),
  EXECUTOR_EGRESS_MAX_RESPONSE_BYTES: z.coerce
    .number()
    .int()
    .min(1024)
    .max(MAX_RESPONSE_BYTES)
    .optional(),
  EXECUTOR_JOURNAL_DIR: absolutePath.optional(),
  EXECUTOR_JOURNAL_REQUIRED: booleanFlag.optional(),
  EXECUTOR_JOURNAL_RETAIN_DAYS: z.coerce.number().int().min(1).max(365).optional(),
  EXECUTOR_READY_REQUIRES_NO_UNKNOWN_ATTEMPTS: booleanFlag.optional(),
  EXECUTOR_AUDIT_CHECKPOINT_LINES: z.coerce.number().int().min(1).max(10_000).optional(),
  EXECUTOR_EVIDENCE_DIR: absolutePath.optional(),
  EXECUTOR_EVIDENCE_WINDOW_LINES: z.coerce.number().int().min(100).max(200_000).optional(),
  // As the platform reports it, in the one form a registry uses.
  EXECUTOR_IMAGE_DIGEST: z
    .string()
    .trim()
    .regex(/^sha256:[0-9a-f]{64}$/)
    .optional(),
  EXECUTOR_HALT_FILE: absolutePath.optional(),
  EXECUTOR_HALT_ON_AUTH_FAILURES: z.string().trim().min(1).max(20).optional(),
  EXECUTOR_HALT_ON_EGRESS_REFUSALS: z.string().trim().min(1).max(20).optional(),
  EXECUTOR_HARD_LIMIT_SINGLE_MINOR: z.string().trim().min(5).max(500).optional(),
  EXECUTOR_HARD_LIMIT_WINDOW_COUNT: z.coerce.number().int().min(1).max(1_000_000).optional(),
  EXECUTOR_HARD_LIMIT_WINDOW_SECONDS: z.coerce.number().int().min(1).max(86_400).optional(),
  EXECUTOR_HARD_LIMIT_WINDOW_SUM_MINOR: z
    .string()
    .trim()
    .regex(/^\d{1,30}$/)
    .optional(),
  EXECUTOR_MAX_CLOCK_SKEW_MS: z.coerce.number().int().min(100).max(300_000).optional(),
  EXECUTOR_ON_EFFECT_MISMATCH: z.enum(["HALT", "ALERT"]).optional(),
  BANKING_ADAPTER_ID: identifier.optional(),
  BANKING_ADAPTER_VERSION: z.string().trim().min(1).max(100).optional(),
  EXECUTOR_DECISION_AUTHORITY: z.enum(["hosted", "edge"]).optional(),
  EXECUTOR_EDGE_WASM_PATH: absolutePath.optional(),
  EXECUTOR_EDGE_ORG_ID: identifier.optional(),
  EXECUTOR_EDGE_BUNDLE_SOURCE: z.enum(["url", "file"]).optional(),
  EXECUTOR_EDGE_BUNDLE_FILE: absolutePath.optional(),
  EXECUTOR_EDGE_REFRESH_SECONDS: z.coerce.number().int().min(60).max(86_400).optional(),
  EXECUTOR_EDGE_ON_UNAVAILABLE: z.enum(["hosted", "block"]).optional(),
  EXECUTOR_EDGE_REPLAY_STORE: z.enum(["memory", "postgres"]).optional(),
  EXECUTOR_EDGE_SINGLE_REPLICA: booleanFlag.optional(),
  EXECUTOR_EDGE_REPLAY_TABLE: z
    .string()
    .regex(/^[a-z_][a-z0-9_]{0,62}(?:\.[a-z_][a-z0-9_]{0,62})?$/)
    .optional(),
  EXECUTOR_EDGE_INSTALLATION_ID: z
    .string()
    .regex(/^[\w.:-]{1,200}$/)
    .optional(),
  EXECUTOR_EDGE_USAGE_KEY_ID: identifier.optional(),
  EXECUTOR_EDGE_USAGE_REPORT_DIR: absolutePath.optional(),
  EXECUTOR_EDGE_RECORDS: z.enum(["off", "federate"]).optional(),
  EXECUTOR_EDGE_RECORDS_TENANT: nativeLabel.optional(),
  EXECUTOR_EDGE_RECORDS_COMPANY: nativeLabel.optional(),
  EXECUTOR_EDGE_RECORDS_KEY_ID: z
    .string()
    .regex(/^[A-Z0-9][\w.:-]{0,127}$/i)
    .optional(),
  EXECUTOR_EDGE_RECORDS_INTERVAL_SECONDS: z.coerce.number().int().min(10).max(3_600).optional(),
  EXECUTOR_EDGE_ENTITLEMENT_FILE: absolutePath.optional(),
  EXECUTOR_EDGE_JWKS_FILE: absolutePath.optional(),
  EXECUTOR_CARD_HOLDS_STORE: z.enum(["memory", "postgres"]).optional(),
  EXECUTOR_CARD_HOLDS_TABLE: z
    .string()
    .regex(/^[a-z_][a-z0-9_]{0,53}(?:\.[a-z_][a-z0-9_]{0,53})?$/)
    .optional(),
  EXECUTOR_CARD_HOLDS_NAMESPACE: z
    .string()
    .regex(/^[\w.:-]{1,200}$/)
    .optional(),
  EXECUTOR_CARD_AUTHORIZATIONS: z.enum(["single", "incremental"]).optional(),
  EXECUTOR_CARD_NO_GRANT: z.enum(["no_match", "evaluate"]).optional(),
  EXECUTOR_CARD_COMMIT_TENANT_ID: z.string().uuid().optional(),
  EXECUTOR_CARD_COMMIT_ACTOR_ID: identifier.optional(),
  EXECUTOR_CARD_COMMIT_ACTOR_TYPE: identifier.optional(),
  EXECUTOR_CARD_ACTOR_FROM_ISSUER: z.enum(["on", "off"]).optional(),
  EXECUTOR_CARD_ISSUER_ACTOR_TYPES: z
    .string()
    .regex(/^[a-z][\w.-]{0,39}(?:,[a-z][\w.-]{0,39}){0,7}$/i)
    .optional(),
  EXECUTOR_CARD_OUTCOMES: z.enum(["off", "record", "publish"]).optional(),
  EXECUTOR_CARD_OUTCOMES_DIR: absolutePath.optional(),
  EXECUTOR_CARD_OUTCOMES_ORG_ID: z.string().uuid().optional(),
  EXECUTOR_CARD_OUTCOMES_INTERVAL_SECONDS: z.coerce.number().int().min(60).max(86_400).optional(),
  DECIONIS_API_URL: z.string().trim().min(1).max(500),
  DECIONIS_ALLOW_INSECURE_LOOPBACK: booleanFlag.optional(),
  DECIONIS_CA_FILE: absolutePath.optional(),
  DECIONIS_SPKI_PINS: pinList.optional(),
  PRESENCE_API_URL: z.string().trim().min(1).max(500).optional(),
  PRESENCE_CA_FILE: absolutePath.optional(),
  PRESENCE_ORGANIZATION: z.string().trim().min(1).max(200).optional(),
  PRESENCE_APPROVER_ID: identifier.optional(),
  PRESENCE_APPROVER_ROLE: identifier.optional(),
  PRESENCE_VERIFICATION_LEVEL: z.enum(["STANDARD", "HIGH_CONFIDENCE"]).optional(),
  PRESENCE_VERIFICATION_METHODS: z
    .string()
    .trim()
    .regex(/^[A-Z_]+(?:,[A-Z_]+)*$/)
    .optional(),
  PRESENCE_HARDWARE_PKI_REQUIRED: booleanFlag.optional(),
  PRESENCE_DISALLOW_VIRTUAL_CAMERAS: booleanFlag.optional(),
  DOWNSTREAM_URL: z.string().trim().min(1).max(500),
  DOWNSTREAM_LOOKUP_URL: z.string().trim().min(1).max(500).optional(),
  DOWNSTREAM_LOOKUP_BY_REFERENCE_URL: z.string().trim().min(1).max(500).optional(),
  DOWNSTREAM_SYSTEM: identifier,
  DOWNSTREAM_OPERATION: identifier,
  DOWNSTREAM_ENVIRONMENT: identifier,
  DOWNSTREAM_CREDENTIAL_KIND: z
    .enum(["STATIC_HEADER", "PRIVATE_KEY_JWT", "SIGNED_REQUEST"])
    .optional(),
  DOWNSTREAM_CREDENTIAL_HEADER: headerName.optional(),
  DOWNSTREAM_TOKEN_URL: z.string().trim().min(1).max(500).optional(),
  DOWNSTREAM_CLIENT_ID: identifier.optional(),
  DOWNSTREAM_PRIVATE_KEY_ID: identifier.optional(),
  DOWNSTREAM_PRIVATE_KEY_ALGORITHM: z.enum(["ES256", "PS256"]).optional(),
  DOWNSTREAM_TOKEN_AUDIENCE: z.string().trim().min(1).max(500).optional(),
  DOWNSTREAM_TOKEN_SCOPE: z.string().trim().min(1).max(500).optional(),
  DOWNSTREAM_SIGNING_ALGORITHM: z.enum(["ed25519", "hmac-sha256"]).optional(),
  DOWNSTREAM_SIGNING_KEY_ID: identifier.optional(),
  DOWNSTREAM_CA_FILE: absolutePath.optional(),
  DOWNSTREAM_SPKI_PINS: pinList.optional(),
  DOWNSTREAM_TIMEOUT_MS: z.coerce.number().int().min(1).max(15_000),
});

type Environment = z.infer<typeof EnvironmentSchema>;
type EnvironmentMap = Readonly<Record<string, string | undefined>>;

const DIRECT_KEYS = [
  "PRESENCE_API_URL",
  "PRESENCE_ORGANIZATION",
  "PRESENCE_APPROVER_ID",
  "PRESENCE_VERIFICATION_LEVEL",
  "PRESENCE_VERIFICATION_METHODS",
  "PRESENCE_HARDWARE_PKI_REQUIRED",
  "PRESENCE_DISALLOW_VIRTUAL_CAMERAS",
] as const;

const MANAGED_KEYS = [
  "PRESENCE_APPROVER_ID",
  "PRESENCE_VERIFICATION_LEVEL",
  "PRESENCE_VERIFICATION_METHODS",
] as const;

/**
 * Reads the executor's configuration from an environment map. Every failure
 * is a refusal to start that names the variable, never its value. There is
 * no default for anything that identifies a tenant, a system, a person, or
 * a network path: a deployment states all of it. Secrets are located here
 * (which variable, which file) and read elsewhere.
 */
export class ExecutorConfigLoader {
  public static load(env: EnvironmentMap): ExecutorConfig {
    const production = env["NODE_ENV"] === "production";
    const present: Record<string, string> = {};
    for (const key of Object.keys(EnvironmentSchema.shape)) {
      const value = env[key];
      if (value !== undefined) present[key] = value;
    }
    const parsed = EnvironmentSchema.safeParse(present);
    if (!parsed.success) {
      const keys = [...new Set(parsed.error.issues.map((issue) => String(issue.path[0] ?? "")))];
      throw new Error(`CONFIG_INVALID: ${keys.sort().join(", ")}`);
    }
    const values = parsed.data;
    const allowInsecureLoopback = values.DECIONIS_ALLOW_INSECURE_LOOPBACK === "true";
    if (allowInsecureLoopback && production) {
      throw new Error("CONFIG_INVALID: DECIONIS_ALLOW_INSECURE_LOOPBACK (forbidden in production)");
    }
    const postureMode = values.EXECUTOR_POSTURE ?? "ENFORCED";
    if (postureMode === "DEVELOPMENT" && production) {
      throw new Error("CONFIG_INVALID: EXECUTOR_POSTURE (forbidden in production)");
    }
    const lookupUrl = values.DOWNSTREAM_LOOKUP_URL;
    if (lookupUrl !== undefined && !lookupUrl.includes("{idempotency_key}")) {
      throw new Error("CONFIG_INVALID: DOWNSTREAM_LOOKUP_URL (must contain {idempotency_key})");
    }
    const byReference = values.DOWNSTREAM_LOOKUP_BY_REFERENCE_URL;
    if (byReference !== undefined && !byReference.includes("{provider_reference}")) {
      throw new Error(
        "CONFIG_INVALID: DOWNSTREAM_LOOKUP_BY_REFERENCE_URL (must contain {provider_reference})",
      );
    }
    const escalation = ExecutorConfigLoader.escalation(values, allowInsecureLoopback);
    const edge = ExecutorConfigLoader.edge(values, env);
    const cards = ExecutorConfigLoader.cards(values, env);
    const listener = ExecutorConfigLoader.listener(values, env, production);
    const authorityUrl = ExecutorConfigLoader.serviceUrl(
      values.DECIONIS_API_URL,
      "DECIONIS_API_URL",
      allowInsecureLoopback,
    );
    const downstreamUrl = ExecutorConfigLoader.serviceUrl(
      values.DOWNSTREAM_URL,
      "DOWNSTREAM_URL",
      allowInsecureLoopback,
    );
    const downstreamLookupUrl =
      lookupUrl === undefined
        ? null
        : ExecutorConfigLoader.serviceUrl(
            lookupUrl,
            "DOWNSTREAM_LOOKUP_URL",
            allowInsecureLoopback,
          );
    const byReferenceUrl =
      byReference === undefined
        ? null
        : ExecutorConfigLoader.serviceUrl(
            byReference,
            "DOWNSTREAM_LOOKUP_BY_REFERENCE_URL",
            allowInsecureLoopback,
          );
    const identity = ExecutorConfigLoader.identity(values, env, production, allowInsecureLoopback);
    const credential = ExecutorConfigLoader.credential(values, env, allowInsecureLoopback);
    const egress = ExecutorConfigLoader.egress(
      values,
      escalation.mode,
      authorityUrl,
      downstreamUrl,
    );
    const required: SecretName[] = [];
    if (identity.legacy !== null) required.push("EXECUTOR_CALLER_TOKEN");
    required.push("DECIONIS_API_KEY");
    if (credential.kind === "STATIC_HEADER") required.push("DOWNSTREAM_CREDENTIAL");
    if (credential.kind === "PRIVATE_KEY_JWT") required.push("DOWNSTREAM_PRIVATE_KEY");
    if (credential.kind === "SIGNED_REQUEST") required.push("DOWNSTREAM_SIGNING_KEY");
    if (escalation.mode === "DIRECT") required.push("PRESENCE_API_KEY");
    if (listener.tls !== null) required.push("EXECUTOR_TLS_KEY");
    if (edge?.replay.store === "postgres") required.push("EXECUTOR_EDGE_REPLAY_DATABASE_URL");
    if (edge?.usage.signing === true) required.push("EXECUTOR_EDGE_USAGE_SIGNING_KEY");
    if (edge?.records.mode === "federate") required.push("EXECUTOR_EDGE_RECORDS_SIGNING_KEY");
    if (cards.holds.store === "postgres") {
      required.push("EXECUTOR_CARD_HOLDS_DATABASE_URL", "EXECUTOR_CARD_HOLDS_KEY");
    }
    if (cards.outcomes.mode === "publish") required.push("DECIONIS_PRODUCER_TOKEN");
    // A signing key for the bundle manifest is optional: without it a bundle
    // proves its own internal consistency and nothing about who made it, and
    // the verifier says which of the two it is holding.
    const evidenceSigning =
      env["EXECUTOR_EVIDENCE_SIGNING_KEY"] !== undefined ||
      env["EXECUTOR_EVIDENCE_SIGNING_KEY_FILE"] !== undefined;
    if (evidenceSigning) {
      if (values.EXECUTOR_EVIDENCE_DIR === undefined) {
        throw new Error("CONFIG_INVALID: EXECUTOR_EVIDENCE_DIR (required to sign a bundle)");
      }
      required.push("EXECUTOR_EVIDENCE_SIGNING_KEY");
    }
    if (
      escalation.mode !== "NONE" &&
      identity.legacy !== null &&
      escalation.approverId === identity.legacy.actor.id
    ) {
      throw new Error(
        "CONFIG_INVALID: PRESENCE_APPROVER_ID (separation of duties: also the actor)",
      );
    }
    const located = ExecutorConfigLoader.locateSecrets(env, required, production);
    const secretsDir = values.EXECUTOR_SECRETS_DIR ?? null;
    if (secretsDir !== null && !secretsDir.startsWith("/")) {
      throw new Error("CONFIG_INVALID: EXECUTOR_SECRETS_DIR (absolute path)");
    }
    if (production && secretsDir === null && Object.keys(located.files).length > 0) {
      throw new Error("CONFIG_INVALID: EXECUTOR_SECRETS_DIR (required in production)");
    }
    const journalRequired = values.EXECUTOR_JOURNAL_REQUIRED !== "false";
    if (
      values.EXECUTOR_MODE === "ENFORCEMENT" &&
      journalRequired &&
      values.EXECUTOR_JOURNAL_DIR === undefined
    ) {
      throw new Error(
        "CONFIG_INVALID: EXECUTOR_JOURNAL_DIR (required in enforcement unless EXECUTOR_JOURNAL_REQUIRED=false)",
      );
    }
    if (!journalRequired && production) {
      throw new Error("CONFIG_INVALID: EXECUTOR_JOURNAL_REQUIRED (forbidden in production)");
    }
    const environment: Record<string, string> = {};
    for (const key of INSPECTED_ENVIRONMENT) {
      const value = env[key];
      if (value !== undefined) environment[key] = value;
    }
    return {
      mode: values.EXECUTOR_MODE,
      production,
      bindAddress: values.EXECUTOR_BIND_ADDRESS,
      port: values.PORT,
      identity,
      intentTtlSeconds: values.EXECUTOR_INTENT_TTL_SECONDS,
      escalation,
      authority: { baseUrl: authorityUrl, allowInsecureLoopback },
      decision: { authority: edge === null ? "hosted" : "edge" },
      edge,
      downstream: {
        url: downstreamUrl,
        lookupUrl: downstreamLookupUrl,
        system: values.DOWNSTREAM_SYSTEM,
        operation: values.DOWNSTREAM_OPERATION,
        environment: values.DOWNSTREAM_ENVIRONMENT,
        credential,
        redactedHeaders:
          credential.kind === "STATIC_HEADER"
            ? [credential.header]
            : credential.kind === "PRIVATE_KEY_JWT"
              ? ["authorization"]
              : ["signature"],
        timeoutMs: values.DOWNSTREAM_TIMEOUT_MS,
      },
      listener,
      egress,
      evidence: {
        journalDir: values.EXECUTOR_JOURNAL_DIR ?? null,
        checkpointLines: values.EXECUTOR_AUDIT_CHECKPOINT_LINES ?? 100,
        journalRequired: values.EXECUTOR_JOURNAL_REQUIRED !== "false",
        journalRetainDays: values.EXECUTOR_JOURNAL_RETAIN_DAYS ?? 7,
        readyRequiresNoUnknownAttempts:
          values.EXECUTOR_READY_REQUIRES_NO_UNKNOWN_ATTEMPTS === "true",
        exportDir: values.EXECUTOR_EVIDENCE_DIR ?? null,
        windowLines: values.EXECUTOR_EVIDENCE_WINDOW_LINES ?? 5_000,
        imageDigest: values.EXECUTOR_IMAGE_DIGEST ?? null,
      },
      halt: {
        file: values.EXECUTOR_HALT_FILE ?? null,
        authFailures: RateLimiter.parseRule(
          values.EXECUTOR_HALT_ON_AUTH_FAILURES ?? "50/60",
          "EXECUTOR_HALT_ON_AUTH_FAILURES",
        ),
        egressRefusals: RateLimiter.parseRule(
          values.EXECUTOR_HALT_ON_EGRESS_REFUSALS ?? "5/60",
          "EXECUTOR_HALT_ON_EGRESS_REFUSALS",
        ),
      },
      limits: ExecutorConfigLoader.limits(values),
      banking: {
        adapterId: values.BANKING_ADAPTER_ID ?? "AGENTSAFE_CORE_BANKING",
        adapterVersion: values.BANKING_ADAPTER_VERSION ?? "0.1.0",
        onEffectMismatch: values.EXECUTOR_ON_EFFECT_MISMATCH ?? "HALT",
        lookupByReferenceUrl: byReferenceUrl,
      },
      cards,
      maxClockSkewMs: values.EXECUTOR_MAX_CLOCK_SKEW_MS ?? 2_000,
      posture: {
        mode: postureMode,
        intervalSeconds: values.EXECUTOR_POSTURE_INTERVAL_SECONDS ?? 60,
        production,
        environment,
        secretsInEnvironment: located.fromEnvironment,
        secretFiles: located.files,
        secretsDir,
        principalsFile: identity.principalsFile,
      },
      secrets: { required },
    };
  }

  /**
   * Who may call. A principals file names every caller and excludes the
   * legacy variables; without one, the legacy caller is synthesised from
   * them, which production refuses unless asked for by name.
   */
  private static identity(
    values: Environment,
    env: EnvironmentMap,
    production: boolean,
    allowInsecureLoopback: boolean,
  ): IdentityConfig {
    const principalsFile = values.EXECUTOR_PRINCIPALS_FILE ?? null;
    const allowLegacyCaller = values.EXECUTOR_ALLOW_LEGACY_CALLER === "true";
    let legacy: IdentityConfig["legacy"] = null;
    if (principalsFile !== null) {
      const given = LEGACY_KEYS.filter((key) => env[key] !== undefined);
      if (given.length > 0) {
        throw new Error(
          `CONFIG_INVALID: EXECUTOR_PRINCIPALS_FILE (principals file with ${given.join(", ")})`,
        );
      }
    } else {
      if (production && !allowLegacyCaller) {
        throw new Error(
          "CONFIG_INVALID: EXECUTOR_PRINCIPALS_FILE (required in production unless EXECUTOR_ALLOW_LEGACY_CALLER=true)",
        );
      }
      const missing = (
        ["EXECUTOR_TENANT_ID", "EXECUTOR_ACTOR_ID", "EXECUTOR_ACTOR_TYPE"] as const
      ).filter((key) => values[key] === undefined);
      if (missing.length > 0) throw new Error(`CONFIG_INVALID: ${missing.join(", ")}`);
      legacy = {
        tenantId: values.EXECUTOR_TENANT_ID ?? "",
        actor: {
          id: values.EXECUTOR_ACTOR_ID ?? "",
          type: values.EXECUTOR_ACTOR_TYPE ?? "",
          ...(values.EXECUTOR_ACTOR_RUNTIME === undefined
            ? {}
            : { runtime: values.EXECUTOR_ACTOR_RUNTIME }),
        },
      };
    }
    const audience = values.EXECUTOR_JWT_AUDIENCE;
    const jwksFile = values.EXECUTOR_JWKS_FILE;
    if ((audience === undefined) !== (jwksFile === undefined)) {
      throw new Error(
        "CONFIG_INVALID: EXECUTOR_JWT_AUDIENCE, EXECUTOR_JWKS_FILE (given together or not at all)",
      );
    }
    if (audience === undefined && values.EXECUTOR_JWKS_URL !== undefined) {
      throw new Error("CONFIG_INVALID: EXECUTOR_JWKS_URL (without EXECUTOR_JWKS_FILE)");
    }
    if (values.EXECUTOR_JWKS_URL === undefined && values.EXECUTOR_JWKS_CA_FILE !== undefined) {
      throw new Error("CONFIG_INVALID: EXECUTOR_JWKS_CA_FILE (without EXECUTOR_JWKS_URL)");
    }
    const jwt =
      audience === undefined || jwksFile === undefined
        ? null
        : {
            audience,
            jwksFile,
            jwksUrl:
              values.EXECUTOR_JWKS_URL === undefined
                ? null
                : ExecutorConfigLoader.serviceUrl(
                    values.EXECUTOR_JWKS_URL,
                    "EXECUTOR_JWKS_URL",
                    allowInsecureLoopback,
                  ),
            jwksCaFile: values.EXECUTOR_JWKS_CA_FILE ?? null,
            refreshSeconds: values.EXECUTOR_JWKS_REFRESH_SECONDS ?? 300,
            clockToleranceSeconds: values.EXECUTOR_JWT_CLOCK_TOLERANCE_SECONDS ?? 30,
          };
    return {
      principalsFile,
      allowLegacyCaller,
      legacy,
      jwt,
      unauthenticated: RateLimiter.parseRule(
        values.EXECUTOR_RATE_LIMIT_UNAUTHENTICATED ?? "20/60",
        "EXECUTOR_RATE_LIMIT_UNAUTHENTICATED",
      ),
      lockout: RateLimiter.parseLockout(
        values.EXECUTOR_AUTH_LOCKOUT ?? "10/60/300",
        "EXECUTOR_AUTH_LOCKOUT",
      ),
    };
  }

  /**
   * Where card holds live. The shared store needs its namespace by name, so
   * two deployments on one database can never read each other's holds by
   * accident, and its settings without it are a contradiction, refused.
   */
  private static cards(values: Environment, env: EnvironmentMap): CardsConfig {
    const authorizations = values.EXECUTOR_CARD_AUTHORIZATIONS ?? "single";
    const { noGrant, commit } = ExecutorConfigLoader.cardCommit(values, env);
    const outcomes = ExecutorConfigLoader.cardOutcomes(values, env);
    const store = values.EXECUTOR_CARD_HOLDS_STORE ?? "memory";
    if (store === "memory") {
      const given = CARD_HOLDS_POSTGRES_KEYS.filter((key) => env[key] !== undefined);
      if (given.length > 0) {
        throw new Error(
          `CONFIG_INVALID: EXECUTOR_CARD_HOLDS_STORE (memory with ${given.join(", ")})`,
        );
      }
      return { holds: { store: "memory" }, authorizations, noGrant, commit, outcomes };
    }
    const namespace = values.EXECUTOR_CARD_HOLDS_NAMESPACE;
    if (namespace === undefined) {
      throw new Error(
        "CONFIG_INVALID: EXECUTOR_CARD_HOLDS_NAMESPACE (required with the postgres store)",
      );
    }
    return {
      holds: { store, table: values.EXECUTOR_CARD_HOLDS_TABLE ?? "agentsafe_card", namespace },
      authorizations,
      noGrant,
      commit,
      outcomes,
    };
  }

  /**
   * The outcome evidence is off unless the deployment names a mode. Recording
   * needs the directory the facts are kept in; publishing also needs the
   * organization the evidence is about and the producer token Decionis
   * registered for this deployment. A setting a mode does not use is a
   * contradiction, refused rather than ignored.
   */
  private static cardOutcomes(values: Environment, env: EnvironmentMap): CardOutcomesConfig {
    const mode = values.EXECUTOR_CARD_OUTCOMES ?? "off";
    if (mode === "off") {
      const given = ["EXECUTOR_CARD_OUTCOMES_DIR", ...CARD_OUTCOMES_PUBLISH_KEYS].filter(
        (key) => env[key] !== undefined,
      );
      if (given.length > 0) {
        throw new Error(`CONFIG_INVALID: EXECUTOR_CARD_OUTCOMES (off with ${given.join(", ")})`);
      }
      return { mode };
    }
    const dir = values.EXECUTOR_CARD_OUTCOMES_DIR;
    if (dir === undefined) {
      throw new Error(
        `CONFIG_INVALID: EXECUTOR_CARD_OUTCOMES_DIR (required to ${mode} card outcomes)`,
      );
    }
    if (mode === "record") {
      const given = CARD_OUTCOMES_PUBLISH_KEYS.filter((key) => env[key] !== undefined);
      if (given.length > 0) {
        throw new Error(`CONFIG_INVALID: EXECUTOR_CARD_OUTCOMES (record with ${given.join(", ")})`);
      }
      return { mode, dir };
    }
    const orgId = values.EXECUTOR_CARD_OUTCOMES_ORG_ID;
    if (orgId === undefined) {
      throw new Error(
        "CONFIG_INVALID: EXECUTOR_CARD_OUTCOMES_ORG_ID (required to publish card outcomes)",
      );
    }
    return {
      mode,
      dir,
      orgId,
      intervalSeconds: values.EXECUTOR_CARD_OUTCOMES_INTERVAL_SECONDS ?? 3_600,
    };
  }

  /**
   * The commit-boundary evaluation needs an identity to capture the
   * authorization as, named by the deployment: the hook's own principal is
   * an operator, which carries none. Its settings without it are refused.
   */
  private static cardCommit(
    values: Environment,
    env: EnvironmentMap,
  ): Pick<CardsConfig, "noGrant" | "commit"> {
    const noGrant = values.EXECUTOR_CARD_NO_GRANT ?? "no_match";
    if (noGrant === "no_match") {
      const given = CARD_COMMIT_KEYS.filter((key) => env[key] !== undefined);
      if (given.length > 0) {
        throw new Error(
          `CONFIG_INVALID: EXECUTOR_CARD_NO_GRANT (no_match with ${given.join(", ")})`,
        );
      }
      return { noGrant, commit: null };
    }
    const missing = (
      ["EXECUTOR_CARD_COMMIT_TENANT_ID", "EXECUTOR_CARD_COMMIT_ACTOR_ID"] as const
    ).filter((key) => values[key] === undefined);
    if (missing.length > 0) {
      throw new Error(
        `CONFIG_INVALID: ${missing.join(", ")} (required to evaluate at the commit boundary)`,
      );
    }
    const fromIssuer = (values.EXECUTOR_CARD_ACTOR_FROM_ISSUER ?? "off") === "on";
    if (!fromIssuer && values.EXECUTOR_CARD_ISSUER_ACTOR_TYPES !== undefined) {
      throw new Error(
        "CONFIG_INVALID: EXECUTOR_CARD_ISSUER_ACTOR_TYPES (without EXECUTOR_CARD_ACTOR_FROM_ISSUER=on)",
      );
    }
    return {
      noGrant,
      commit: {
        tenantId: values.EXECUTOR_CARD_COMMIT_TENANT_ID ?? "",
        actor: {
          id: values.EXECUTOR_CARD_COMMIT_ACTOR_ID ?? "",
          type: values.EXECUTOR_CARD_COMMIT_ACTOR_TYPE ?? "SYSTEM",
        },
        issuerActor: fromIssuer
          ? {
              types: new Set((values.EXECUTOR_CARD_ISSUER_ACTOR_TYPES ?? "human,agent").split(",")),
            }
          : null,
      },
    };
  }

  /**
   * The edge evaluator, when the deployment asks for it by name. Its settings
   * without it are a contradiction and are refused rather than ignored, and
   * with it the module and the organisation are required: there is no
   * default for either. The bundle comes from Decionis unless a file is named.
   */
  private static edge(values: Environment, env: EnvironmentMap): EdgeConfig | null {
    if ((values.EXECUTOR_DECISION_AUTHORITY ?? "hosted") === "hosted") {
      const given = EDGE_KEYS.filter((key) => env[key] !== undefined);
      if (given.length > 0) {
        throw new Error(
          `CONFIG_INVALID: EXECUTOR_DECISION_AUTHORITY (hosted with ${given.join(", ")})`,
        );
      }
      return null;
    }
    const missing = (["EXECUTOR_EDGE_WASM_PATH", "EXECUTOR_EDGE_ORG_ID"] as const).filter(
      (key) => values[key] === undefined,
    );
    if (missing.length > 0) throw new Error(`CONFIG_INVALID: ${missing.join(", ")}`);
    const source = values.EXECUTOR_EDGE_BUNDLE_SOURCE ?? "url";
    const file = values.EXECUTOR_EDGE_BUNDLE_FILE;
    if (source === "file" && file === undefined) {
      throw new Error("CONFIG_INVALID: EXECUTOR_EDGE_BUNDLE_FILE (required with the file source)");
    }
    if (source === "url" && file !== undefined) {
      throw new Error("CONFIG_INVALID: EXECUTOR_EDGE_BUNDLE_FILE (only with the file source)");
    }
    const given = (key: string): boolean => env[key] !== undefined;
    // Single use across replicas needs a store they share; one in memory is
    // accepted only when the deployment says, by name, that it runs one.
    const store = values.EXECUTOR_EDGE_REPLAY_STORE ?? "memory";
    if (store === "memory" && values.EXECUTOR_EDGE_SINGLE_REPLICA !== "true") {
      throw new Error(
        "CONFIG_INVALID: EXECUTOR_EDGE_REPLAY_STORE (memory holds single use in one process: set EXECUTOR_EDGE_SINGLE_REPLICA=true, or use postgres for several replicas)",
      );
    }
    const postgresOnly = ["EXECUTOR_EDGE_REPLAY_TABLE"].filter(given);
    if (store === "memory" && postgresOnly.length > 0) {
      throw new Error(`CONFIG_INVALID: ${postgresOnly.join(", ")} (only with the postgres store)`);
    }
    const signing =
      given("EXECUTOR_EDGE_USAGE_SIGNING_KEY") || given("EXECUTOR_EDGE_USAGE_SIGNING_KEY_FILE");
    if (!signing && given("EXECUTOR_EDGE_USAGE_KEY_ID")) {
      throw new Error("CONFIG_INVALID: EXECUTOR_EDGE_USAGE_KEY_ID (without a usage signing key)");
    }
    const reportDir = values.EXECUTOR_EDGE_USAGE_REPORT_DIR ?? null;
    if (source === "url" && reportDir !== null) {
      throw new Error("CONFIG_INVALID: EXECUTOR_EDGE_USAGE_REPORT_DIR (only with the file source)");
    }
    if (source === "file" && signing && reportDir === null) {
      throw new Error(
        "CONFIG_INVALID: EXECUTOR_EDGE_USAGE_REPORT_DIR (required to report usage with the file source)",
      );
    }
    const fileOnly = ["EXECUTOR_EDGE_ENTITLEMENT_FILE", "EXECUTOR_EDGE_JWKS_FILE"].filter(given);
    if (source === "url" && fileOnly.length > 0) {
      throw new Error(`CONFIG_INVALID: ${fileOnly.join(", ")} (only with the file source)`);
    }
    if (
      (values.EXECUTOR_EDGE_ENTITLEMENT_FILE === undefined) !==
      (values.EXECUTOR_EDGE_JWKS_FILE === undefined)
    ) {
      throw new Error(
        "CONFIG_INVALID: EXECUTOR_EDGE_ENTITLEMENT_FILE, EXECUTOR_EDGE_JWKS_FILE (given together or not at all)",
      );
    }
    const records = ExecutorConfigLoader.edgeRecords(values, env, source);
    return {
      wasmPath: values.EXECUTOR_EDGE_WASM_PATH ?? "",
      orgId: values.EXECUTOR_EDGE_ORG_ID ?? "",
      bundle: file === undefined ? { source: "url" } : { source: "file", file },
      refreshSeconds: values.EXECUTOR_EDGE_REFRESH_SECONDS ?? 3_600,
      onUnavailable: values.EXECUTOR_EDGE_ON_UNAVAILABLE ?? "hosted",
      replay:
        store === "memory"
          ? { store, singleReplica: true }
          : { store, table: values.EXECUTOR_EDGE_REPLAY_TABLE ?? "agentsafe_edge_replay" },
      usage: {
        installationId: values.EXECUTOR_EDGE_INSTALLATION_ID ?? null,
        signing,
        keyId: values.EXECUTOR_EDGE_USAGE_KEY_ID ?? null,
        reportDir,
      },
      records,
      entitlement: {
        file: values.EXECUTOR_EDGE_ENTITLEMENT_FILE ?? null,
        jwksFile: values.EXECUTOR_EDGE_JWKS_FILE ?? null,
      },
    };
  }

  /**
   * Native-record federation. Off by default, and its settings without it
   * are refused rather than ignored. On, everything a record needs is
   * required: an installation id Decionis accepts, the tenant and company
   * the installation is registered with, a signing key (Decionis refuses an
   * unsigned edge record), a journal to queue in, and Decionis to send to.
   */
  private static edgeRecords(
    values: Environment,
    env: EnvironmentMap,
    source: "url" | "file",
  ): EdgeRecordsConfig {
    if ((values.EXECUTOR_EDGE_RECORDS ?? "off") === "off") {
      const given = EDGE_RECORDS_KEYS.filter((key) => env[key] !== undefined);
      if (given.length > 0) {
        throw new Error(
          `CONFIG_INVALID: ${given.join(", ")} (only with EXECUTOR_EDGE_RECORDS=federate)`,
        );
      }
      return { mode: "off" };
    }
    if (source === "file") {
      throw new Error(
        "CONFIG_INVALID: EXECUTOR_EDGE_RECORDS (federate sends to Decionis: the url source only)",
      );
    }
    const missing: string[] = [];
    if (values.EXECUTOR_EDGE_INSTALLATION_ID === undefined)
      missing.push("EXECUTOR_EDGE_INSTALLATION_ID");
    if (values.EXECUTOR_EDGE_RECORDS_TENANT === undefined)
      missing.push("EXECUTOR_EDGE_RECORDS_TENANT");
    if (values.EXECUTOR_EDGE_RECORDS_COMPANY === undefined)
      missing.push("EXECUTOR_EDGE_RECORDS_COMPANY");
    if (
      env["EXECUTOR_EDGE_RECORDS_SIGNING_KEY"] === undefined &&
      env["EXECUTOR_EDGE_RECORDS_SIGNING_KEY_FILE"] === undefined
    ) {
      missing.push("EXECUTOR_EDGE_RECORDS_SIGNING_KEY");
    }
    if (values.EXECUTOR_JOURNAL_DIR === undefined) missing.push("EXECUTOR_JOURNAL_DIR");
    if (missing.length > 0) {
      throw new Error(
        `CONFIG_INVALID: ${missing.join(", ")} (required with EXECUTOR_EDGE_RECORDS=federate)`,
      );
    }
    const installationId = values.EXECUTOR_EDGE_INSTALLATION_ID ?? "";
    if (!/^[A-Z0-9][\w.-]{0,99}$/i.test(installationId)) {
      throw new Error(
        "CONFIG_INVALID: EXECUTOR_EDGE_INSTALLATION_ID (a native installation id: letters, digits, '.', '_' and '-', at most 100)",
      );
    }
    return {
      mode: "federate",
      installationId,
      tenant: values.EXECUTOR_EDGE_RECORDS_TENANT ?? "",
      company: values.EXECUTOR_EDGE_RECORDS_COMPANY ?? "",
      keyId: values.EXECUTOR_EDGE_RECORDS_KEY_ID ?? null,
      intervalSeconds: values.EXECUTOR_EDGE_RECORDS_INTERVAL_SECONDS ?? 60,
    };
  }

  /**
   * The host's own ceilings. A window needs a length, and a sum without a
   * per-currency ceiling would be a ceiling on nothing, so the parts are
   * refused apart rather than silently ignored.
   */
  private static limits(values: Environment): LimitsConfig {
    const ceilings = values.EXECUTOR_HARD_LIMIT_SINGLE_MINOR;
    const count = values.EXECUTOR_HARD_LIMIT_WINDOW_COUNT ?? null;
    const sum = values.EXECUTOR_HARD_LIMIT_WINDOW_SUM_MINOR ?? null;
    const seconds = values.EXECUTOR_HARD_LIMIT_WINDOW_SECONDS ?? null;
    if (ceilings === undefined) {
      const given = (
        [
          "EXECUTOR_HARD_LIMIT_WINDOW_COUNT",
          "EXECUTOR_HARD_LIMIT_WINDOW_SECONDS",
          "EXECUTOR_HARD_LIMIT_WINDOW_SUM_MINOR",
        ] as const
      ).filter((key) => values[key] !== undefined);
      if (given.length > 0) {
        throw new Error(
          `CONFIG_INVALID: EXECUTOR_HARD_LIMIT_SINGLE_MINOR (required with ${given.join(", ")})`,
        );
      }
      return null;
    }
    if ((count !== null || sum !== null) && seconds === null) {
      throw new Error(
        "CONFIG_INVALID: EXECUTOR_HARD_LIMIT_WINDOW_SECONDS (required with a window)",
      );
    }
    return {
      singleMinor: HardLimits.parseCeilings(ceilings, "EXECUTOR_HARD_LIMIT_SINGLE_MINOR"),
      windowSeconds: seconds ?? 60,
      windowCount: count,
      windowSumMinor: sum === null ? null : BigInt(sum),
    };
  }

  /** The downstream credential kind, with the keys of the other kinds refused by name. */
  private static credential(
    values: Environment,
    env: EnvironmentMap,
    allowInsecureLoopback: boolean,
  ): DownstreamCredentialConfig {
    const kind = values.DOWNSTREAM_CREDENTIAL_KIND ?? "STATIC_HEADER";
    const foreign = (Object.keys(CREDENTIAL_KEYS) as (keyof typeof CREDENTIAL_KEYS)[])
      .filter((other) => other !== kind)
      .flatMap((other) => CREDENTIAL_KEYS[other].filter((key) => env[key] !== undefined));
    if (foreign.length > 0) {
      throw new Error(
        `CONFIG_INVALID: DOWNSTREAM_CREDENTIAL_KIND (${kind} with ${foreign.join(", ")})`,
      );
    }
    if (kind === "STATIC_HEADER") {
      if (values.DOWNSTREAM_CREDENTIAL_HEADER === undefined) {
        throw new Error("CONFIG_INVALID: DOWNSTREAM_CREDENTIAL_HEADER");
      }
      return { kind, header: values.DOWNSTREAM_CREDENTIAL_HEADER.toLowerCase() };
    }
    if (kind === "PRIVATE_KEY_JWT") {
      const missing = (["DOWNSTREAM_TOKEN_URL", "DOWNSTREAM_CLIENT_ID"] as const).filter(
        (key) => values[key] === undefined,
      );
      if (missing.length > 0) throw new Error(`CONFIG_INVALID: ${missing.join(", ")}`);
      return {
        kind,
        tokenUrl: ExecutorConfigLoader.serviceUrl(
          values.DOWNSTREAM_TOKEN_URL ?? "",
          "DOWNSTREAM_TOKEN_URL",
          allowInsecureLoopback,
        ),
        clientId: values.DOWNSTREAM_CLIENT_ID ?? "",
        keyId: values.DOWNSTREAM_PRIVATE_KEY_ID ?? null,
        algorithm: values.DOWNSTREAM_PRIVATE_KEY_ALGORITHM ?? "ES256",
        audience: values.DOWNSTREAM_TOKEN_AUDIENCE ?? null,
        scope: values.DOWNSTREAM_TOKEN_SCOPE ?? null,
      };
    }
    if (values.DOWNSTREAM_SIGNING_KEY_ID === undefined) {
      throw new Error("CONFIG_INVALID: DOWNSTREAM_SIGNING_KEY_ID");
    }
    return {
      kind,
      algorithm: values.DOWNSTREAM_SIGNING_ALGORITHM ?? "ed25519",
      keyId: values.DOWNSTREAM_SIGNING_KEY_ID,
    };
  }

  /**
   * TLS unless plaintext is asked for by name, which production refuses.
   * A plaintext listener with TLS material beside it is a contradiction
   * and is refused too, naming what was given.
   */
  private static listener(
    values: Environment,
    env: EnvironmentMap,
    production: boolean,
  ): ListenerConfig {
    const plaintext = values.EXECUTOR_ALLOW_PLAINTEXT_LISTENER === "true";
    if (plaintext) {
      if (production) {
        throw new Error(
          "CONFIG_INVALID: EXECUTOR_ALLOW_PLAINTEXT_LISTENER (forbidden in production)",
        );
      }
      const given = TLS_KEYS.filter((key) => env[key] !== undefined);
      if (given.length > 0) {
        throw new Error(
          `CONFIG_INVALID: EXECUTOR_ALLOW_PLAINTEXT_LISTENER (plaintext listener with ${given.join(", ")})`,
        );
      }
      return { tls: null };
    }
    const certFile = values.EXECUTOR_TLS_CERT_FILE;
    if (certFile === undefined) {
      throw new Error(
        "CONFIG_INVALID: EXECUTOR_TLS_CERT_FILE (required unless EXECUTOR_ALLOW_PLAINTEXT_LISTENER=true)",
      );
    }
    return {
      tls: {
        certFile,
        clientCaFile: values.EXECUTOR_TLS_CLIENT_CA_FILE ?? null,
        minVersion: values.EXECUTOR_TLS_MIN_VERSION === "1.2" ? "TLSv1.2" : "TLSv1.3",
      },
    };
  }

  /** The trust anchors per destination; one origin has one anchor, and a pin set is two or more. */
  private static egress(
    values: Environment,
    escalation: EscalationMode,
    authorityUrl: string,
    downstreamUrl: string,
  ): EgressConfig {
    const pins = (value: string | undefined, key: string): readonly string[] => {
      if (value === undefined) return [];
      const distinct = [...new Set(value.split(","))];
      if (distinct.length < 2)
        throw new Error(`CONFIG_INVALID: ${key} (at least two distinct pins)`);
      return distinct;
    };
    if (values.PRESENCE_CA_FILE !== undefined && escalation !== "DIRECT") {
      throw new Error("CONFIG_INVALID: PRESENCE_CA_FILE (DIRECT escalation only)");
    }
    const authority: TrustAnchor = {
      caFile: values.DECIONIS_CA_FILE ?? null,
      pins: pins(values.DECIONIS_SPKI_PINS, "DECIONIS_SPKI_PINS"),
    };
    const downstream: TrustAnchor = {
      caFile: values.DOWNSTREAM_CA_FILE ?? null,
      pins: pins(values.DOWNSTREAM_SPKI_PINS, "DOWNSTREAM_SPKI_PINS"),
    };
    const sameOrigin = new URL(authorityUrl).origin === new URL(downstreamUrl).origin;
    const sameAnchor =
      authority.caFile === downstream.caFile &&
      authority.pins.join(",") === downstream.pins.join(",");
    if (sameOrigin && !sameAnchor) {
      throw new Error(
        "CONFIG_INVALID: DOWNSTREAM_CA_FILE, DOWNSTREAM_SPKI_PINS (one origin, one trust anchor)",
      );
    }
    return {
      maxResponseBytes: values.EXECUTOR_EGRESS_MAX_RESPONSE_BYTES ?? 1024 * 1024,
      trust: {
        authority,
        presence: { caFile: values.PRESENCE_CA_FILE ?? null, pins: [] },
        downstream,
      },
    };
  }

  /**
   * Where each required secret is: a file (`<NAME>_FILE`) or, outside
   * production, the variable itself. Given both ways, neither way, or in the
   * environment under production is a refusal that names the variable.
   */
  private static locateSecrets(
    env: EnvironmentMap,
    required: readonly SecretName[],
    production: boolean,
  ): {
    readonly files: Readonly<Partial<Record<SecretName, string>>>;
    readonly fromEnvironment: readonly SecretName[];
  } {
    const files: Partial<Record<SecretName, string>> = {};
    const fromEnvironment: SecretName[] = [];
    for (const name of required) {
      const direct = env[name];
      const path = env[`${name}_FILE`];
      if (direct !== undefined && path !== undefined) {
        throw new SecretError("CONFIG_SECRET_AMBIGUOUS", name);
      }
      if (path !== undefined) files[name] = path;
      else if (direct !== undefined) {
        if (production) throw new SecretError("CONFIG_SECRET_IN_ENV", name);
        fromEnvironment.push(name);
      } else throw new SecretError("CONFIG_SECRET_MISSING", name);
    }
    return { files, fromEnvironment };
  }

  private static escalation(values: Environment, allowInsecureLoopback: boolean): EscalationConfig {
    const mode = values.EXECUTOR_ESCALATION;
    if (mode === "NONE") return { mode };
    // Shadow observes; it never escalates, and a managed escalation in shadow
    // is refused by the gate anyway. Saying so at start-up is clearer.
    if (values.EXECUTOR_MODE === "SHADOW") {
      throw new Error("CONFIG_INVALID: EXECUTOR_ESCALATION (shadow never escalates)");
    }
    const required = mode === "DIRECT" ? DIRECT_KEYS : MANAGED_KEYS;
    const missing = required.filter((key) => values[key] === undefined);
    if (missing.length > 0) throw new Error(`CONFIG_INVALID: ${missing.join(", ")}`);
    const methods = ExecutorConfigLoader.methods(values.PRESENCE_VERIFICATION_METHODS ?? "");
    const level = values.PRESENCE_VERIFICATION_LEVEL ?? "STANDARD";
    const approverId = values.PRESENCE_APPROVER_ID ?? "";
    if (mode === "MANAGED") {
      return {
        mode,
        approverId,
        approverRole: values.PRESENCE_APPROVER_ROLE ?? null,
        requirements: { methods, level },
      };
    }
    return {
      mode,
      presence: {
        baseUrl: ExecutorConfigLoader.serviceUrl(
          values.PRESENCE_API_URL ?? "",
          "PRESENCE_API_URL",
          allowInsecureLoopback,
        ),
        organization: values.PRESENCE_ORGANIZATION ?? "",
      },
      approverId,
      requirements: {
        level,
        methods: [...methods],
        hardware_pki_required: values.PRESENCE_HARDWARE_PKI_REQUIRED === "true",
        disallow_virtual_cameras: values.PRESENCE_DISALLOW_VIRTUAL_CAMERAS === "true",
      },
    };
  }

  /** The ceremony methods both shapes accept, as a comma-separated list. */
  private static methods(value: string): readonly VerificationMethod[] {
    const methods = value.split(",").map((method) => method.trim());
    const valid = methods.every(
      (method): method is VerificationMethod =>
        method === "WEBAUTHN" || method === "ACTIVE_LIVENESS",
    );
    if (!valid || methods.length === 0 || new Set(methods).size !== methods.length) {
      throw new Error("CONFIG_INVALID: PRESENCE_VERIFICATION_METHODS");
    }
    return methods as VerificationMethod[];
  }

  /**
   * The same rule the gate applies to the authority address: HTTPS, no
   * credentials in the URL, no query or fragment. Plain HTTP is accepted for
   * loopback only, only when asked for, and never in production.
   */
  /** An https URL, or a loopback http one when that is allowed by name; the gateway's loader shares it. */
  public static serviceUrl(value: string, key: string, allowInsecureLoopback: boolean): string {
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      throw new Error(`CONFIG_INVALID: ${key} (not a URL)`);
    }
    if (url.username !== "" || url.password !== "") {
      throw new Error(`CONFIG_INVALID: ${key} (credentials in URL)`);
    }
    if (url.search !== "" || url.hash !== "") {
      throw new Error(`CONFIG_INVALID: ${key} (query or fragment)`);
    }
    const loopback =
      url.hostname === "127.0.0.1" || url.hostname === "localhost" || url.hostname === "[::1]";
    if (url.protocol !== "https:" && !(allowInsecureLoopback && loopback)) {
      throw new Error(`CONFIG_INVALID: ${key} (https required)`);
    }
    return value;
  }
}
