import { createHash, createPrivateKey, createPublicKey, sign, type KeyObject } from "node:crypto";
import type { EdgeDecisionRecord, JsonValue } from "@decionis/agent-safe-pipeline";
import { jcsCanonical, jcsDigest } from "../adapters/JcsDigest.js";

/** The record format Decionis seals into a Decision Dossier (`POST /v1/native/records`). */
export const NATIVE_RECORD_SCHEMA = "decionis.native-record/1";

/** The platform an AgentSafe executor's records are registered under. */
export const EDGE_PLATFORM = "edge";

/** A native installation id, as Decionis accepts it. */
export const NATIVE_INSTALLATION_PATTERN = /^[A-Z0-9][\w.-]{0,99}$/i;

/** A native signing key's kid, as Decionis accepts it. */
export const NATIVE_KID_PATTERN = /^[A-Z0-9][\w.:-]{0,127}$/i;

/** What Decionis seals at most, as the canonical form of one record. */
export const NATIVE_RECORD_MAX_BYTES = 16 * 1024;

type EdgeVerdict = "ALLOW" | "ESCALATE" | "BLOCK";
type KernelDecision = "PROCEED" | "ESCALATE" | "BLOCK";

/**
 * The edge verdict in the policy kernel's words, as Decionis projects it
 * (`kernelDecide` in its verdict projections). Decionis refuses a record
 * whose `kernel_output.decision` is not this projection of its `verdict`, so
 * the table is the contract: one entry per verdict, frozen, and pinned by a
 * test. HOLD never comes from an edge `decide`.
 */
export const EDGE_KERNEL_DECISION: Readonly<Record<EdgeVerdict, KernelDecision>> = Object.freeze({
  ALLOW: "PROCEED",
  ESCALATE: "ESCALATE",
  BLOCK: "BLOCK",
});

export type EdgeDecision = Extract<EdgeDecisionRecord, { readonly event: "EDGE_DECISION" }>;

/** One native decision record, signed, exactly as it is queued and sent. */
export interface NativeRecordDocument {
  readonly schema: typeof NATIVE_RECORD_SCHEMA;
  readonly record_id: string;
  readonly platform: typeof EDGE_PLATFORM;
  readonly tenant: string;
  readonly company: string;
  readonly action_type: string;
  readonly subject_digest: string;
  readonly facts_digest: string;
  readonly kernel_output: {
    readonly decision: KernelDecision;
    readonly checks: readonly [];
    readonly profile: "decide";
    readonly verdict: EdgeVerdict;
    readonly reason_codes: readonly string[];
    readonly evaluation_digest: string;
  };
  readonly bundle: { readonly id: string; readonly version: string; readonly digest: string };
  readonly decided_at: string;
  readonly mode: "enforce" | "shadow";
  readonly prev_record_digest: string | null;
  readonly signature: { readonly alg: "EdDSA"; readonly kid: string; readonly value: string };
}

/** A record that cannot be made; the decision it would record is not made either. */
export class NativeRecordError extends Error {
  public constructor(
    public readonly code:
      | "EDGE_RECORD_BUNDLE_DIGEST_MISSING"
      | "EDGE_RECORD_ACTION_TYPE_INVALID"
      | "EDGE_RECORD_TOO_LARGE",
  ) {
    super(code);
    this.name = "NativeRecordError";
  }
}

/** An installation's native-record key: Ed25519, with the kid it is registered under. */
export interface NativeRecordKey {
  readonly kid: string;
  readonly privateKey: KeyObject;
  /** The public half, as `POST /v1/native/installations/{id}/keys` takes it. */
  readonly publicJwk: {
    readonly kty: "OKP";
    readonly crv: "Ed25519";
    readonly x: string;
    readonly kid: string;
    readonly use: "sig";
    readonly alg: "EdDSA";
  };
}

/**
 * Reads a PKCS#8 PEM Ed25519 key. The kid is the one configured, or `edge-`
 * and the first 32 hex digits of the key's RFC 7638 thumbprint, so the same
 * key always has the same id and the id is one Decionis accepts.
 */
export function nativeRecordKey(pem: string, kid?: string | null): NativeRecordKey {
  const privateKey = createPrivateKey(pem);
  if (privateKey.asymmetricKeyType !== "ed25519") throw new Error("RECORD_KEY_NOT_ED25519");
  const x = String(createPublicKey(privateKey).export({ format: "jwk" }).x);
  const thumbprint = createHash("sha256")
    .update(JSON.stringify({ crv: "Ed25519", kty: "OKP", x }))
    .digest("hex");
  const id = kid ?? `edge-${thumbprint.slice(0, 32)}`;
  if (!NATIVE_KID_PATTERN.test(id)) throw new Error("RECORD_KEY_ID_INVALID");
  return {
    kid: id,
    privateKey,
    publicJwk: { kty: "OKP", crv: "Ed25519", x, kid: id, use: "sig", alg: "EdDSA" },
  };
}

/** The canonical form a record's digest and signature cover: RFC 8785, without `signature`. */
export function nativeRecordCanonical(record: Readonly<Record<string, unknown>>): string {
  const unsigned = Object.fromEntries(
    Object.entries(record).filter(([name]) => name !== "signature"),
  );
  return jcsCanonical(unsigned as JsonValue);
}

/** `sha256:` over the canonical form; the next record's `prev_record_digest`. */
export function nativeRecordDigest(record: Readonly<Record<string, unknown>>): string {
  return `sha256:${createHash("sha256").update(nativeRecordCanonical(record), "utf8").digest("hex")}`;
}

/**
 * The native record of one edge decision. Every field is an identifier, a
 * code or a digest: the subject is the intent's id and hash, the facts are
 * the intent's hash and the evaluation's digest, so no parameter, amount or
 * party reaches Decionis by this path, only commitments to them.
 */
export function buildNativeRecord(input: {
  readonly decision: EdgeDecision;
  /** When the decision's evidence line was written. */
  readonly decidedAt: string;
  readonly tenant: string;
  readonly company: string;
  readonly prev: string | null;
  readonly key: NativeRecordKey;
  readonly recordId: string;
}): { readonly record: NativeRecordDocument; readonly digest: string } {
  const { decision } = input;
  if (decision.bundle_digest === null) {
    throw new NativeRecordError("EDGE_RECORD_BUNDLE_DIGEST_MISSING");
  }
  const action = decision.action_type;
  if (action.length === 0 || action.length > 100 || action !== action.trim()) {
    throw new NativeRecordError("EDGE_RECORD_ACTION_TYPE_INVALID");
  }
  const unsigned = {
    schema: NATIVE_RECORD_SCHEMA,
    record_id: input.recordId,
    platform: EDGE_PLATFORM,
    tenant: input.tenant,
    company: input.company,
    action_type: action,
    subject_digest: jcsDigest({ intent_id: decision.intent_id, intent_hash: decision.intent_hash }),
    facts_digest: jcsDigest({
      intent_hash: decision.intent_hash,
      evaluation_digest: decision.evaluation_digest,
    }),
    kernel_output: {
      decision: EDGE_KERNEL_DECISION[decision.verdict],
      checks: [] as const,
      profile: "decide" as const,
      verdict: decision.verdict,
      reason_codes: [...decision.reason_codes],
      evaluation_digest: decision.evaluation_digest,
    },
    bundle: {
      id: decision.bundle_id,
      version: decision.policy_version,
      digest: decision.bundle_digest,
    },
    decided_at: input.decidedAt,
    mode: decision.mode === "SHADOW" ? ("shadow" as const) : ("enforce" as const),
    prev_record_digest: input.prev,
  } as const;
  const canonical = nativeRecordCanonical(unsigned);
  if (Buffer.byteLength(canonical, "utf8") > NATIVE_RECORD_MAX_BYTES) {
    throw new NativeRecordError("EDGE_RECORD_TOO_LARGE");
  }
  const value = sign(null, Buffer.from(canonical, "utf8"), input.key.privateKey).toString(
    "base64url",
  );
  const record: NativeRecordDocument = {
    ...unsigned,
    signature: { alg: "EdDSA", kid: input.key.kid, value },
  };
  return {
    record,
    digest: `sha256:${createHash("sha256").update(canonical, "utf8").digest("hex")}`,
  };
}
