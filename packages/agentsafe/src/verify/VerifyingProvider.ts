import { createPublicKey, verify as verifySignature } from "node:crypto";
import type { JsonValue } from "@decionis/agent-safe-pipeline";
import { z } from "zod";
import { jcsDigest } from "../adapters/JcsDigest.js";
import {
  BASE_COMPONENTS,
  SIGNED_COMPONENTS,
  SignedRequestCredential,
} from "../credential/SignedRequestCredential.js";

/**
 * The Verifying Provider Profile (`docs/authority/verifying-provider.md`), as
 * a provider runs it: the reference for VP-1 and VP-2. Everything the profile
 * numbers is a step here, in the profile's order, and the first failing step
 * names the refusal. The signature half is `SignedRequestCredential.verify`,
 * unchanged; this adds what a provider does around it: the freshness window,
 * the key registry, the attestation, the canonical body digest, the single
 * presentation of a grant, the delegation a vendor's agent acted under, and
 * the target's state version the grant was decided against. It is held to
 * the same mutation gate,
 * because a mutant that accepts what it should refuse is a provider that
 * effects what the authority never claimed.
 */
export type ProviderRefusalCode =
  | "SIGNATURE_INVALID_OR_INCOMPLETE"
  | "ATTESTATION_INVALID"
  | "ATTESTATION_DOES_NOT_DESCRIBE_THIS_REQUEST"
  | "DELEGATION_INVALID"
  | "DELEGATION_OUT_OF_SCOPE"
  | "DELEGATION_NOT_ACCEPTED"
  | "GRANT_REPLAYED"
  | "TARGET_STATE_CHANGED";

export const ATTESTATION_TYPE = "decionis-claim-attestation+jwt";
export const JCS_PROFILE = "RFC8785/JCS";
/** The RFC 9396 `authorization_details` type of one link of a delegation chain. */
export const DELEGATION_DETAILS_TYPE = "https://decionis.com/authorization/execution-delegation";
/** The most links a chain has: the delegation the customer granted and three below it. */
export const DELEGATION_MAX_LINKS = 4;

/** A key the provider issued to, or registered for, the executor, by the `keyid` a signature names. */
export type ExecutorKey =
  | { readonly keyId: string; readonly algorithm: "ed25519"; readonly publicKeyPem: string }
  | { readonly keyId: string; readonly algorithm: "hmac-sha256"; readonly secret: Uint8Array };

/**
 * The delegation a grant was claimed under, when a vendor's agent acted for
 * the customer: the action the grant names, the agent that acted, and every
 * link from the delegation it acted under up to the one the customer granted.
 */
export interface AttestedDelegation {
  readonly action: string;
  /** The delegation acted under, the first of `chain`. */
  readonly delegationId: string;
  /** The agent that acted, `agent:{id}`. */
  readonly agent: string;
  /** The organisation that agent belongs to. */
  readonly agentOrgId: string;
  /** Every delegation id, the one acted under first. */
  readonly chain: readonly string[];
}

/**
 * The claims of an attestation, as far as the provider reads them; the
 * authority's schema has more. The dossier, the claim-token digest and the
 * attestation's own id are what a receipt (VP-3) is built from, so a
 * provider that effects has them in hand.
 */
export interface ClaimAttestationClaims {
  readonly iss: string;
  readonly sub: string;
  readonly decision_id: string;
  readonly dossier_id: string;
  readonly binding: {
    readonly intent_hash: string;
    readonly execution_payload_digest: string;
    readonly execution_payload_canonicalization_profile: string;
    /**
     * The target's version the grant was decided against, when it names one:
     * the precondition of the write, compared as a strong `If-Match` is.
     */
    readonly expected_state_version?: string;
  };
  readonly claim_token_digest: string;
  readonly jti: string;
  readonly exp: number;
  /** Present only when the grant was claimed under a delegation; step 7a held it. */
  readonly delegation?: AttestedDelegation;
}

/**
 * The target a request would change, as the provider reads it under the lock
 * its effect takes: its version now, or null when it no longer exists. A
 * provider that cannot read it before effecting passes none, and applies the
 * attestation's `expected_state_version` as its write's own precondition.
 */
export interface ProviderTarget {
  /** For step 9; absent, the step is the provider's own, at its write. */
  readonly version?: string | null;
  /**
   * The resource the request would change, as the provider names it, for step
   * 7a: checked against every link's `locations`. Absent, the step leaves the
   * resource to the authority, which checked it when the grant was decided.
   */
  readonly resource?: string;
}

/**
 * Where a provider keeps the grants it accepted, until their attestation
 * expires. `record` answers true when the grant was not there and is now,
 * false when it was: the second presentation. Shared by every instance that
 * can effect; the profile's step 8.
 */
export interface ReplayStore {
  record(grantId: string, expiresAtMs: number): boolean;
}

export interface VerifyingProviderOptions {
  /** Whether this endpoint effects anything. An effecting provider requires all eight components. */
  readonly effects: boolean;
  /** Unique by `keyId`; the first match is the key. */
  readonly executorKeys: readonly ExecutorKey[];
  /** The authority's execution-grant JWKS, as its well-known path serves it. */
  readonly authorityJwks: { readonly keys: readonly Readonly<Record<string, unknown>>[] };
  /** The `iss` the provider trusts: `https://decionis.com` for Decionis. */
  readonly authorityIssuer: string;
  /** How far `created` may lie from `now`, each way. */
  readonly clockWindowSeconds: number;
  /**
   * Whether this provider effects what a vendor's agent was delegated to do
   * for the customer (`"accept"`, the default) or only what the customer's
   * own agents do (`"refuse"`). Step 7a.
   */
  readonly delegation?: "accept" | "refuse";
  /**
   * The environment this provider runs in, as delegations name one
   * (`production`, `staging`), when it states one: a link that lists
   * environments must list it. Step 7a.
   */
  readonly environment?: string;
  readonly replay: ReplayStore;
  readonly now?: () => number;
}

export interface ReceivedRequest {
  readonly method: string;
  /** The request path, without its query. */
  readonly path: string;
  readonly body: string | null;
  /** Header names in lower case. A covered header received more than once is a refusal; do not collapse it here. */
  readonly headers: Readonly<Record<string, string>>;
}

export type ProviderVerdict =
  | {
      readonly accepted: true;
      readonly reasonCode: null;
      readonly attestation: ClaimAttestationClaims | null;
    }
  | {
      readonly accepted: false;
      readonly reasonCode: Exclude<ProviderRefusalCode, "TARGET_STATE_CHANGED">;
      readonly attestation: null;
    }
  | {
      /**
       * The provider's own refusal of a genuine, now spent, attestation: the
       * target moved on. The claims are handed back, since a provider at VP-3
       * signs its refusal as a receipt built from them.
       */
      readonly accepted: false;
      readonly reasonCode: "TARGET_STATE_CHANGED";
      readonly attestation: ClaimAttestationClaims;
    };

// The executor writes its parameters in one order, `created`, `keyid`, `alg`
// last; the label and the components are the credential's to check.
const SIGNATURE_CREATED = /;created=(\d{1,12});/;
const SIGNATURE_KEY_ID = /;keyid="([^"]*)";/;

const ProtectedHeader = z.looseObject({
  alg: z.literal("EdDSA"),
  typ: z.literal(ATTESTATION_TYPE),
  kid: z.string(),
});
// The claims an attestation must carry to be one at all: what step 7 compares
// and what a receipt (section 7) is built from. Their values are step 7's.
const Claims = z.looseObject({
  iss: z.string(),
  sub: z.string(),
  decision_id: z.string(),
  dossier_id: z.string(),
  binding: z.looseObject({
    intent_hash: z.string(),
    execution_payload_digest: z.string(),
    execution_payload_canonicalization_profile: z.string(),
    expected_state_version: z.string().optional(),
  }),
  claim_token_digest: z.string(),
  jti: z.string(),
  exp: z.number(),
});
type ParsedClaims = z.infer<typeof Claims>;

const REFUSE = (
  reasonCode: Exclude<ProviderRefusalCode, "TARGET_STATE_CHANGED">,
): ProviderVerdict => ({
  accepted: false,
  reasonCode,
  attestation: null,
});

/**
 * Steps 0 to 5: the signature the executor made, under a key the provider
 * knows, fresh, covering what this provider requires. Null on success.
 */
function signatureRefusal(
  received: ReceivedRequest,
  options: VerifyingProviderOptions,
  nowSeconds: number,
): "SIGNATURE_INVALID_OR_INCOMPLETE" | null {
  const input = String(received.headers["signature-input"]);
  const keyId = SIGNATURE_KEY_ID.exec(input)?.[1];
  const key = options.executorKeys.find((candidate) => candidate.keyId === keyId);
  if (key === undefined) return "SIGNATURE_INVALID_OR_INCOMPLETE";
  const created = Number(SIGNATURE_CREATED.exec(input)?.[1]);
  if (!(Math.abs(nowSeconds - created) <= options.clockWindowSeconds)) {
    return "SIGNATURE_INVALID_OR_INCOMPLETE";
  }
  const verified = SignedRequestCredential.verify(
    SignedRequestCredential.materialFrom(received),
    received.headers,
    key.algorithm === "ed25519" ? { publicKeyPem: key.publicKeyPem } : { secret: key.secret },
    { require: options.effects ? SIGNED_COMPONENTS : BASE_COMPONENTS },
  );
  return verified ? null : "SIGNATURE_INVALID_OR_INCOMPLETE";
}

/**
 * Step 6: the authority's attestation, by form, key, signature and issuer;
 * its claims, or null when it is not one. Whatever throws on the way, a part
 * that is not JSON, a kid that names no key, a key that is not one, is the
 * same refusal, and the caller makes it so.
 */
function attestationOf(compact: string, options: VerifyingProviderOptions): ParsedClaims | null {
  const parts = compact.split(".");
  if (parts.length !== 3) return null;
  const [header, payload, signature] = parts as [string, string, string];
  const decode = (part: string): unknown =>
    JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
  const head = ProtectedHeader.parse(decode(header));
  const jwk = options.authorityJwks.keys.find((candidate) => candidate["kid"] === head.kid);
  const signed = verifySignature(
    null,
    Buffer.from(`${header}.${payload}`),
    createPublicKey({ key: jwk as never, format: "jwk" }),
    Buffer.from(signature, "base64url"),
  );
  if (!signed) return null;
  const claims = Claims.parse(decode(payload));
  return claims.iss === options.authorityIssuer ? claims : null;
}

const DELIMITER = /[{}[\]:,"\s]/g;

/**
 * The tokens of a JSON text that `JSON.parse` accepted, in order: strings
 * with their escapes, punctuation, and a scalar as its first character,
 * since nothing reads a scalar's text; whitespace is nothing. One pass over
 * the text, no backtracking. The generator is pulled only as far as the
 * top-level value reaches, which for valid JSON is the end of the text, so
 * it needs no end of its own.
 */
function* tokensOf(json: string): Generator<string> {
  let index = 0;
  for (;;) {
    const char = json[index] as string;
    if (char === '"') {
      const start = index;
      index += 1;
      while (json[index] !== '"') index += json[index] === "\\" ? 2 : 1;
      index += 1;
      yield json.slice(start, index);
    } else if ("{}[]:,".includes(char)) {
      index += 1;
      yield char;
    } else if (" \n\r\t".includes(char)) {
      index += 1;
    } else {
      DELIMITER.lastIndex = index;
      const delimiter = DELIMITER.exec(json);
      index = delimiter === null ? json.length : delimiter.index;
      yield char;
    }
  }
}

/**
 * True when some object in a syntactically valid JSON text repeats a name.
 * `JSON.parse` keeps the last of a repeated name, which is exactly the
 * disagreement between parsers that makes such a body unsafe to digest, so
 * the tokens are walked once more, after the grammar is known to hold, and
 * each object's names are collected.
 */
function hasRepeatedName(json: string): boolean {
  const tokens = tokensOf(json);
  const next = (): string => tokens.next().value as string;
  const value = (first: string): boolean => {
    if (first === "{") {
      const names = new Set<string>();
      let token = next();
      while (token !== "}") {
        const name = JSON.parse(token) as string;
        if (names.has(name)) return true;
        names.add(name);
        next();
        if (value(next())) return true;
        token = next();
        if (token === ",") token = next();
      }
      return false;
    }
    if (first === "[") {
      // A comma between values is read as a value with nothing inside.
      let token = next();
      while (token !== "]") {
        if (value(token)) return true;
        token = next();
      }
    }
    return false;
  };
  return value(next());
}

interface ChainLink {
  readonly id: string;
  readonly actions: readonly string[];
  readonly locations: readonly string[];
  readonly environments: readonly string[];
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const isText = (value: unknown): value is string => typeof value === "string" && value !== "";
/** A list of strings, or an absent one as none; null for anything else. */
const textsOf = (value: unknown, required: boolean): readonly string[] | null => {
  if (value === undefined && !required) return [];
  if (!Array.isArray(value) || !value.every(isText)) return null;
  return required && value.length === 0 ? null : (value as string[]);
};

/**
 * Step 7a's form: the chain the attestation carries, read back into its
 * links and the agent that acted, or null when it is not one the authority
 * issues. `act` nests one level per link, the agent acting under the
 * narrowest first; `authorization_details` lists the same links in the same
 * order, each naming the one above it as its `parent`, the last naming none.
 * `dlg_id`, when present, is the identifier of the first link.
 */
function chainOf(claims: Record<string, unknown>): {
  readonly delegation: AttestedDelegation;
  readonly links: readonly ChainLink[];
} | null {
  const { action, act, authorization_details: details } = claims;
  if (!isText(action) || !Array.isArray(details) || !details.every(isRecord)) return null;
  if (details.length > DELEGATION_MAX_LINKS) return null;
  const links: ChainLink[] = [];
  let actor: unknown = act;
  let leaf: { sub: string; org_id: string } | null = null;
  for (const [index, entry] of (details as Record<string, unknown>[]).entries()) {
    if (!isRecord(actor)) return null;
    const { sub, org_id, delegation_id } = actor;
    if (!isText(sub) || !sub.startsWith("agent:") || !isText(org_id)) return null;
    const actions = textsOf(entry["actions"], true);
    const locations = textsOf(entry["locations"], false);
    const environments = textsOf(entry["environments"], false);
    const above = details[index + 1] as Record<string, unknown> | undefined;
    const parent = entry["parent"];
    if (
      entry["type"] !== DELEGATION_DETAILS_TYPE ||
      !isText(entry["identifier"]) ||
      delegation_id !== entry["identifier"] ||
      actions === null ||
      locations === null ||
      environments === null ||
      (above === undefined ? parent !== undefined : parent !== above["identifier"])
    ) {
      return null;
    }
    leaf ??= { sub, org_id };
    links.push({ id: entry["identifier"], actions, locations, environments });
    actor = actor["act"];
  }
  // One actor for each link, and no more; and at least one link.
  if (actor !== undefined || leaf === null) return null;
  // `dlg_id`, when present, names the link acted under: the first.
  const dlgId = claims["dlg_id"];
  if (dlgId !== undefined && dlgId !== (links[0] as ChainLink).id) return null;
  return {
    delegation: {
      action,
      delegationId: (links[0] as ChainLink).id,
      agent: leaf.sub,
      agentOrgId: leaf.org_id,
      chain: links.map((link) => link.id),
    },
    links,
  };
}

/** Exact, or under a `prefix.*`; case-insensitive, as the authority matches a decision type. */
function actionWithin(actions: readonly string[], action: string): boolean {
  const wanted = action.toLowerCase();
  return actions.some((entry) => {
    const pattern = entry.toLowerCase();
    return pattern.endsWith(".*") ? wanted.startsWith(pattern.slice(0, -1)) : wanted === pattern;
  });
}

/** Exact, or under one ending in `*`; a link that names none allows any. */
function resourceWithin(locations: readonly string[], resource: string): boolean {
  return (
    locations.length === 0 ||
    locations.some((entry) =>
      entry.endsWith("*") ? resource.startsWith(entry.slice(0, -1)) : resource === entry,
    )
  );
}

/** A link that names no environment allows any; case-insensitive. */
function environmentWithin(environments: readonly string[], environment: string): boolean {
  const wanted = environment.toLowerCase();
  return environments.length === 0 || environments.some((entry) => entry.toLowerCase() === wanted);
}

/**
 * Step 7a: the delegation, when the attestation carries one. The authority
 * re-checked the whole chain when it attested the claim (every link active,
 * inside its validity and hours, none wider than the one above), so a chain
 * revoked before the claim has no attestation; what is left is the
 * provider's: that it effects delegated work at all, that the chain is one
 * the authority issues, and that the action, this resource and this
 * environment are inside every link. Null when it holds, or when there is no
 * chain.
 */
function delegationRefusal(
  claims: Record<string, unknown>,
  options: VerifyingProviderOptions,
  target: ProviderTarget | undefined,
):
  | { readonly code: "DELEGATION_INVALID" | "DELEGATION_OUT_OF_SCOPE" | "DELEGATION_NOT_ACCEPTED" }
  | { readonly code: null; readonly delegation: AttestedDelegation | undefined } {
  if (
    claims["act"] === undefined &&
    claims["authorization_details"] === undefined &&
    claims["action"] === undefined &&
    claims["dlg_id"] === undefined
  ) {
    return { code: null, delegation: undefined };
  }
  if (options.delegation === "refuse") return { code: "DELEGATION_NOT_ACCEPTED" };
  const chain = chainOf(claims);
  if (chain === null) return { code: "DELEGATION_INVALID" };
  const { delegation, links } = chain;
  const resource = target?.resource;
  const environment = options.environment;
  for (const link of links) {
    if (
      !actionWithin(link.actions, delegation.action) ||
      (resource !== undefined && !resourceWithin(link.locations, resource)) ||
      (environment !== undefined && !environmentWithin(link.environments, environment))
    ) {
      return { code: "DELEGATION_OUT_OF_SCOPE" };
    }
  }
  return { code: null, delegation };
}

/** The body as I-JSON, or null: not JSON, or a name repeated within one object. Lone surrogates are the canonicaliser's to refuse. */
export function parseIJson(body: string): JsonValue | null {
  let value: unknown;
  try {
    value = JSON.parse(body);
  } catch {
    return null;
  }
  return hasRepeatedName(body) ? null : (value as JsonValue);
}

/**
 * Step 7: whether the attestation describes this request; the claims when it
 * does. A body that is not I-JSON throws, and the caller refuses.
 */
function described(
  claims: ParsedClaims,
  received: ReceivedRequest,
  nowSeconds: number,
): ClaimAttestationClaims | null {
  const { iss, sub, decision_id, dossier_id, binding, claim_token_digest, jti, exp } = claims;
  // No body reads as the text `null`, which describes no parameters; nor
  // does anything that is not an object, since parameters are one.
  const value = parseIJson(String(received.body));
  if (value === null || typeof value !== "object" || Array.isArray(value)) return null;
  const digest = jcsDigest(value);
  if (
    sub !== received.headers["x-agent-safe-grant-id"] ||
    decision_id !== received.headers["x-agent-safe-decision-id"] ||
    binding.intent_hash !== received.headers["x-agent-safe-intent-hash"] ||
    binding.execution_payload_canonicalization_profile !== JCS_PROFILE ||
    binding.execution_payload_digest !== digest ||
    exp <= nowSeconds
  ) {
    return null;
  }
  return {
    iss,
    sub,
    decision_id,
    dossier_id,
    binding: {
      intent_hash: binding.intent_hash,
      execution_payload_digest: binding.execution_payload_digest,
      execution_payload_canonicalization_profile:
        binding.execution_payload_canonicalization_profile,
      ...(binding.expected_state_version === undefined
        ? {}
        : { expected_state_version: binding.expected_state_version }),
    },
    claim_token_digest,
    jti,
    exp,
  };
}

/**
 * The whole procedure for one received request. An accepted verdict carries
 * the attestation's claims for the provider's own record, or null for a read
 * a non-effecting provider verified at VP-1 alone; a refusal carries the code
 * the response body names. `target` is the provider's own read of what the
 * request would change: its resource, for step 7a, and its version, for step
 * 9; without a version the step is the provider's, at its write, with the
 * accepted claims' `expected_state_version`.
 */
export function verifyProviderRequest(
  received: ReceivedRequest,
  options: VerifyingProviderOptions,
  target?: ProviderTarget,
): ProviderVerdict {
  const nowSeconds = Math.floor((options.now ?? Date.now)() / 1_000);
  const refusal = signatureRefusal(received, options, nowSeconds);
  if (refusal !== null) return REFUSE(refusal);
  if (!options.effects) return { accepted: true, reasonCode: null, attestation: null };
  // An effecting provider required the attestation covered, and a covered
  // header is present: the signature step proved it.
  const compact = received.headers["x-agent-safe-claim-attestation"] as string;
  let claims: ParsedClaims | null;
  try {
    claims = attestationOf(compact, options);
  } catch {
    claims = null;
  }
  if (claims === null) return REFUSE("ATTESTATION_INVALID");
  let attestation: ClaimAttestationClaims | null;
  try {
    attestation = described(claims, received, nowSeconds);
  } catch {
    attestation = null;
  }
  if (attestation === null) return REFUSE("ATTESTATION_DOES_NOT_DESCRIBE_THIS_REQUEST");
  // Step 7a, before the presentation is recorded: a delegation this provider
  // will not effect leaves the grant unspent here.
  const delegated = delegationRefusal(claims, options, target);
  if (delegated.code !== null) return REFUSE(delegated.code);
  if (delegated.delegation !== undefined) {
    attestation = { ...attestation, delegation: delegated.delegation };
  }
  if (!options.replay.record(attestation.sub, attestation.exp * 1_000)) {
    return REFUSE("GRANT_REPLAYED");
  }
  // Step 9, after the presentation is recorded: the attestation is genuine
  // and now spent, and what refuses is the provider's own state, compared
  // byte for byte as a strong If-Match compares. A target that no longer
  // exists is at no version.
  const expected = attestation.binding.expected_state_version;
  if (expected !== undefined && target?.version !== undefined && target.version !== expected) {
    return { accepted: false, reasonCode: "TARGET_STATE_CHANGED", attestation };
  }
  return { accepted: true, reasonCode: null, attestation };
}

/** The refusal body the profile names; the status is the provider's, 409 in the references. */
export function refusalBody(reasonCode: ProviderRefusalCode): string {
  return JSON.stringify({ status: "REJECTED", reason_code: reasonCode });
}

/**
 * A replay store for one process: enough for a single instance, and for the
 * vectors. A provider with more than one instance that can effect shares one
 * instead, keyed the same way. Expired grants are forgotten on the next
 * record, which is why the store needs no life beyond the lease.
 */
export class MemoryReplayStore implements ReplayStore {
  private readonly seen = new Map<string, number>();

  public constructor(private readonly clock: () => number = () => Date.now()) {}

  public record(grantId: string, expiresAtMs: number): boolean {
    const now = this.clock();
    for (const [grant, expiry] of this.seen) if (expiry <= now) this.seen.delete(grant);
    if (this.seen.has(grantId)) return false;
    this.seen.set(grantId, expiresAtMs);
    return true;
  }

  public get size(): number {
    return this.seen.size;
  }
}
