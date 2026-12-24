import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomUUID,
  sign,
  type KeyObject,
} from "node:crypto";
import { CanonicalIntentHasher, type JsonValue } from "@decionis/agent-safe-pipeline";
import { parse as parseYaml } from "yaml";
import { z } from "zod";

/**
 * Your own policy, signed for the policy kernel: the rules a policy file
 * holds, as a bundle in the format Decionis issues (format 3, the protocol
 * `rules` hosted evaluation and the kernel share), signed with an Ed25519 key
 * of yours. The kernel loads it only when the JWKS you name as its trust
 * anchors holds that key, so the trust is exactly the file you give it.
 *
 * The bundle format names its issuer `decionis` (`iss`), as the kernel
 * requires of every bundle; what makes it yours is the key, by `kid`.
 */

/** What a rule does when it matches: the protocol's actions, as the kernel reads them. */
export const POLICY_ACTIONS = ["AUTO_APPROVE", "ESCALATE", "AUTO_REJECT"] as const;

/** The operators the policy core evaluates; any other is refused before a bundle is signed. */
export const POLICY_OPERATORS = [
  "EQ",
  "NEQ",
  "STRICT_EQ",
  "STRICT_NEQ",
  "GT",
  "GTE",
  "LT",
  "LTE",
  "IN",
  "NOT_IN",
  "EXISTS",
  "CONTAINS",
  "MATCHES",
  "EQ_FACT",
  "NEQ_FACT",
] as const;

/** Why a policy file or key was refused: a reason naming a rule or a path, never a value. */
export class PolicyFileInvalid extends Error {
  public constructor(public readonly reason: string) {
    super(reason);
    this.name = "PolicyFileInvalid";
  }
}

type Condition =
  | {
      readonly field: string;
      readonly operator: (typeof POLICY_OPERATORS)[number];
      readonly value?: unknown;
      readonly values?: readonly unknown[] | undefined;
    }
  | {
      readonly all?: readonly Condition[] | undefined;
      readonly any?: readonly Condition[] | undefined;
    };

const ConditionSchema: z.ZodType<Condition> = z.lazy(() =>
  z.union([
    z
      .object({
        field: z.string().trim().min(1),
        operator: z.enum(POLICY_OPERATORS),
        value: z.unknown().optional(),
        values: z.array(z.unknown()).optional(),
      })
      .strict(),
    z
      .object({
        all: z.array(ConditionSchema).optional(),
        any: z.array(ConditionSchema).optional(),
      })
      .strict()
      .refine((group) => group.all !== undefined || group.any !== undefined, {
        message: "a condition names field and operator, or all or any",
      }),
  ]),
);

const RuleSchema = z
  .object({
    rule_id: z.string().trim().min(1).max(200),
    name: z.string().trim().min(1).max(200),
    decision_domain: z.string().trim().min(1).default("*"),
    when: ConditionSchema,
    then: z.object({ action: z.enum(POLICY_ACTIONS) }).passthrough(),
    enabled: z.boolean().default(true),
    priority: z.number().int(),
  })
  .passthrough();

const PolicyFileSchema = z
  .object({
    version: z.string().trim().min(1).max(200).optional(),
    rules: z.array(RuleSchema).min(1).max(1_000),
  })
  .strict();

/** A policy file, checked: its rules exactly as they will be signed. */
export interface PolicyFile {
  readonly version: string | null;
  readonly rules: readonly Record<string, JsonValue>[];
}

/** Reads a policy file's YAML (JSON is YAML): `version`, optional, and `rules`. */
export function readPolicyFile(text: string): PolicyFile {
  let document: unknown;
  try {
    document = parseYaml(text, { maxAliasCount: 10, uniqueKeys: true });
  } catch {
    throw new PolicyFileInvalid("not YAML");
  }
  const parsed = PolicyFileSchema.safeParse(document);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const path = issue === undefined ? "" : issue.path.map(String).join(".");
    throw new PolicyFileInvalid(
      `${path === "" ? "the file" : path}: ${issue?.message ?? "invalid"}`,
    );
  }
  const ids = new Set<string>();
  for (const rule of parsed.data.rules) {
    if (ids.has(rule.rule_id))
      throw new PolicyFileInvalid(`rule ${rule.rule_id}: duplicate rule_id`);
    ids.add(rule.rule_id);
  }
  return {
    version: parsed.data.version ?? null,
    rules: parsed.data.rules as unknown as Record<string, JsonValue>[],
  };
}

/** A policy-signing key: Ed25519, with its RFC 7638 thumbprint as its `kid`. */
export interface PolicySigningKey {
  readonly kid: string;
  readonly privateKey: KeyObject;
  readonly publicJwk: {
    readonly kty: "OKP";
    readonly crv: "Ed25519";
    readonly x: string;
    readonly kid: string;
    readonly use: "sig";
    readonly alg: "EdDSA";
  };
}

/** A new Ed25519 key, as PKCS#8 PEM, for an operator to keep. */
export function newPolicyKeyPem(): string {
  return generateKeyPairSync("ed25519")
    .privateKey.export({ format: "pem", type: "pkcs8" })
    .toString();
}

/** Reads a PKCS#8 PEM Ed25519 key; refuses any other key. */
export function policySigningKey(pem: string): PolicySigningKey {
  let privateKey: KeyObject;
  try {
    privateKey = createPrivateKey(pem);
  } catch {
    throw new PolicyFileInvalid("the key is not a PKCS#8 PEM private key");
  }
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new PolicyFileInvalid("the key is not an Ed25519 key");
  }
  const x = String(createPublicKey(privateKey).export({ format: "jwk" }).x);
  const kid = createHash("sha256")
    .update(JSON.stringify({ crv: "Ed25519", kty: "OKP", x }))
    .digest("base64url");
  return {
    kid,
    privateKey,
    publicJwk: { kty: "OKP", crv: "Ed25519", x, kid, use: "sig", alg: "EdDSA" },
  };
}

/** The JWKS a gateway trusts the key through (`--trust-jwks`): the public half only. */
export function policyJwks(key: PolicySigningKey): { readonly keys: readonly unknown[] } {
  return { keys: [key.publicJwk] };
}

/**
 * The oldest edge ABI that reads `rules` and `payload`, as issuance records
 * it in `core_abi` (the policy core's `PolicyCoreAbi.requiredFor`).
 */
export function coreAbiFor(rules: unknown, payload: unknown): number {
  const uses = (value: unknown, operators: readonly string[]): boolean => {
    if (Array.isArray(value)) return value.some((item) => uses(item, operators));
    if (value === null || typeof value !== "object") return false;
    const operator = (value as { operator?: unknown }).operator;
    return (
      (typeof operator === "string" && operators.includes(operator.trim())) ||
      Object.values(value).some((item) => uses(item, operators))
    );
  };
  if (uses(rules, ["STRICT_EQ", "STRICT_NEQ"])) return 12;
  const transitions = (payload as { allowed_transitions?: unknown } | null)?.allowed_transitions;
  if (transitions !== undefined && transitions !== null) {
    if (!(Array.isArray(transitions) && transitions.length === 0)) return 8;
  }
  return uses(rules, ["EQ_FACT", "NEQ_FACT"]) ? 7 : 3;
}

export interface SignPolicyInput {
  readonly policy: PolicyFile;
  readonly key: PolicySigningKey;
  /** The organisation every intent names: the bundle's audience. */
  readonly orgId: string;
  /** Seconds since the epoch. */
  readonly issuedAt: number;
  readonly days: number;
  /** The bundle's id; a new UUID when absent. */
  readonly bundleId?: string;
}

export interface SignedPolicy {
  readonly token: string;
  readonly bundleId: string;
  readonly version: string;
  readonly kid: string;
  readonly expiresAt: string;
  readonly digest: string;
}

/** The longest a bundle may be valid: a year, so a forgotten key does not sign forever. */
export const MAX_POLICY_DAYS = 366;

/**
 * Signs `policy` as the kernel loads a bundle: a compact JWS, `alg` EdDSA,
 * `typ` `decionis-policy-bundle+jwt`, the key's `kid`; format 3's claims with
 * no vertical pack and enforcement allowed; `bundle_digest` over the
 * intent-hash canonicalization of the bundle.
 */
export function signPolicy(input: SignPolicyInput): SignedPolicy {
  if (!Number.isInteger(input.days) || input.days < 1 || input.days > MAX_POLICY_DAYS) {
    throw new PolicyFileInvalid(`days: a whole number from 1 to ${String(MAX_POLICY_DAYS)}`);
  }
  const iat = Math.floor(input.issuedAt);
  const exp = iat + input.days * 86_400;
  const bundleId = input.bundleId ?? randomUUID();
  const version = input.policy.version ?? `local-${new Date(iat * 1_000).toISOString()}`;
  const bundle = { bundle_id: bundleId, version, rules: input.policy.rules, payload: {} };
  const digest = `sha256:${createHash("sha256")
    .update(CanonicalIntentHasher.stringify(bundle as unknown as JsonValue), "utf8")
    .digest("hex")}`;
  const claims = {
    iss: "decionis",
    aud: input.orgId,
    iat,
    nbf: iat,
    exp,
    jti: randomUUID(),
    bundle_id: bundleId,
    policy_version: version,
    bundle_digest: digest,
    core_abi: coreAbiFor(bundle.rules, bundle.payload),
    vertical_pack: null,
    max_mode: "ENFORCEMENT",
    max_mode_reason: null,
    bundle,
  };
  const header = { alg: "EdDSA", typ: "decionis-policy-bundle+jwt", kid: input.key.kid };
  const b64 = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString("base64url");
  const signingInput = `${b64(header)}.${b64(claims)}`;
  const signature = sign(null, Buffer.from(signingInput, "ascii"), input.key.privateKey);
  return {
    token: `${signingInput}.${signature.toString("base64url")}`,
    bundleId,
    version,
    kid: input.key.kid,
    expiresAt: new Date(exp * 1_000).toISOString(),
    digest,
  };
}

/** The amount paths a starter rule reads: an HTTP body's, and an MCP tool's arguments. */
const AMOUNT_FIELDS = [
  "context.agent_safe.action.parameters.body.amount_minor",
  "context.agent_safe.action.parameters.body.amountMinor",
  "context.agent_safe.action.parameters.amount_minor",
  "context.agent_safe.action.parameters.amountMinor",
] as const;

/**
 * The starter policy `agentsafe policy init` writes: the demo's thresholds, in
 * minor units, as rules. Over 100,000 is refused, over 10,000 waits for a
 * person, a `DELETE` waits for a person, and anything else is allowed. The
 * policy core escalates an action no rule matches, so the last rule allows
 * the rest by name.
 */
export function starterPolicy(): string {
  const over = (limit: number): string =>
    AMOUNT_FIELDS.map(
      (field) => `        - { field: ${field}, operator: GT, value: ${String(limit)} }`,
    ).join("\n");
  return `# Your AgentSafe policy. The policy core decides with it, in your process:
#   agentsafe policy sign policy.yaml
#   agentsafe proxy --upstream <url> --policy-bundle policy.jws --trust-jwks policy.jwks.json
#
# Rules are tried from the highest priority down; the first that matches decides.
# An action no rule matches waits for a person (ESCALATE), so the last rule allows the rest.
# Amounts are in minor units (cents): 10000 is USD 100.00.
# Fields: context.agent_safe.action.type is the action, .parameters its parameters.
# An HTTP request's parameters are method, path, query and body; an MCP tool's are its arguments.
# Operators: ${POLICY_OPERATORS.join(", ")}.
# Actions: AUTO_APPROVE (ALLOW), ESCALATE, AUTO_REJECT (BLOCK).
version: starter-1
rules:
  - rule_id: block-over-human-limit
    name: Refuse amounts over 100000
    when:
      any:
${over(100_000)}
    then: { action: AUTO_REJECT }
    priority: 400
  - rule_id: escalate-over-autonomous-limit
    name: A person approves amounts over 10000
    when:
      any:
${over(10_000)}
    then: { action: ESCALATE }
    priority: 300
  - rule_id: escalate-delete
    name: A person approves a DELETE
    when: { field: context.agent_safe.action.parameters.method, operator: EQ, value: DELETE }
    then: { action: ESCALATE }
    priority: 200
  - rule_id: allow-the-rest
    name: Allow everything else
    when: { all: [] }
    then: { action: AUTO_APPROVE }
    priority: 100
`;
}
