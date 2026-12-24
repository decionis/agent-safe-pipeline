import { ApiProfiles } from "@decionis/agent-safe-pipeline";
import { isAbsolute } from "node:path";
import { z } from "zod";
import {
  ExecutorConfigLoader,
  type EscalationConfig,
  type VerificationMethod,
} from "../config/ExecutorConfig.js";
import { parseTarget, type ContainmentTarget } from "../containment/ContainmentProbe.js";
import { EgressPolicy } from "../egress/EgressPolicy.js";
import { GUARDRAIL_ID, GUARDRAIL_VERSION } from "../guardrail/BedrockGuardrailProvider.js";
import {
  DEFAULT_GUARDRAIL_MAX_CHARS,
  DEFAULT_GUARDRAIL_TIMEOUT_MS,
  MAX_GUARDRAIL_MAX_CHARS,
  MAX_GUARDRAIL_TIMEOUT_MS,
} from "../guardrail/GuardrailCheck.js";
import {
  exposureDeclaration,
  RouteExposureSchema,
  type ExposureDeclaration,
} from "../exposure/ExposureDeclaration.js";
import { EdgeConfigLoader, type EdgeConfig } from "../config/EdgeConfigLoader.js";
import type { SecretName } from "../secrets/SecretStore.js";
import { HOSTED_DEFAULT_RATE_LIMIT, type RateLimit } from "./RateLimit.js";
import { PolicyIdSchema, PolicyVersionSchema } from "./PolicySelector.js";
import { namespaceNamesProblem } from "../xml/XmlProjection.js";

export type GatewayMode = "SHADOW" | "ENFORCEMENT";
export type FailurePolicy = "FAIL_CLOSED" | "FAIL_OPEN";
/**
 * Who decides. `LOCAL` is the demo authority on loopback; `DECIONIS` asks
 * Decionis for every decision; `EDGE` decides inside the deployment with the
 * Decionis edge module and asks Decionis only for what the module hands on
 * (an escalation, or an intent it cannot decide) (docs/gateway/edge-authority.md).
 */
export type AuthorityKind = "LOCAL" | "DECIONIS" | "EDGE";
export type UnmatchedPolicy = "GOVERN" | "PASSTHROUGH";
/**
 * What of a governed request the authority receives. `FULL` is the method,
 * path, query and, within the embedding bound, the body. `FACTS` is the API
 * profile's operation id and path template and the facts it names, and never
 * a raw path, query, header or body byte.
 */
export type PrivacyMode = "FULL" | "FACTS";
export type OutputFormat = "HUMAN" | "JSON";

/** The methods a route governs unless it names its own; a safe method is never consequential. */
export const CONSEQUENTIAL_METHODS = ["POST", "PUT", "PATCH", "DELETE"] as const;
export type ConsequentialMethod = (typeof CONSEQUENTIAL_METHODS)[number];

/** The intent contract's action name: what a route may call the action it governs. */
export const ACTION_NAME = /^[a-z][a-z0-9._:-]*$/;

/** The header a tenant presents its ingress key in; never the URL, never forwarded. */
export const TENANT_KEY_HEADER = "agentsafe-tenant-key";
/** The header a caller presents a subject session in, from the gateway's token exchange; never forwarded. */
export const SESSION_HEADER = "agentsafe-session";
/** The header a caller presents the identity provider's subject token in, per request; never forwarded. */
export const SUBJECT_TOKEN_HEADER = "agentsafe-subject-token";
/**
 * The header the gateway presents its own token to the upstream in, so the
 * upstream can tell a request came through it; a caller's value is never forwarded.
 */
export const GATEWAY_TOKEN_HEADER = "agentsafe-gateway-token";
/** The secret the gateway token is opened as, from the file its configuration names. */
export const GATEWAY_TOKEN_SECRET = "AGENTSAFE_GATEWAY_TOKEN" satisfies SecretName;
/** The secret an acceptance report is signed with, opened from `acceptance.key.file`. */
export const ACCEPTANCE_KEY_SECRET = "AGENTSAFE_ACCEPTANCE_KEY" satisfies SecretName;
/** The bearer of `/_agentsafe/v1/acceptance`, opened from `acceptance.operatorToken.file`. */
export const ACCEPTANCE_TOKEN_SECRET = "AGENTSAFE_ACCEPTANCE_TOKEN" satisfies SecretName;
const TENANT_KEY_DIGEST = /^sha256:[0-9a-f]{64}$/;
/** A tenant's registry id: the DNS label it is served under. */
const HOSTED_TENANT = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** A header name as RFC 9110 spells a token, lower-cased. */
const HEADER_TOKEN = /^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/;
/**
 * Headers an upstream credential may not be carried in: those that describe
 * the hop or frame the request, which the gateway sets or drops itself, and
 * those the authority reads (the intent binds Content-Type and
 * Idempotency-Key), so a credential never reaches the intent.
 */
const CREDENTIAL_HEADERS_REFUSED: ReadonlySet<string> = new Set([
  "host",
  "content-length",
  "content-type",
  "content-encoding",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "upgrade",
  "te",
  "trailer",
  "expect",
  "accept-encoding",
  "idempotency-key",
  "proxy-authorization",
  "proxy-authenticate",
  "proxy-connection",
  TENANT_KEY_HEADER,
]);
const CREDENTIAL_PREFIXES_REFUSED = ["agentsafe-", "x-agent-safe-", "x-forwarded-"] as const;

/**
 * Whether a header, lower-cased, may carry an upstream credential: a token,
 * not one the gateway sets or drops itself, not one the authority reads, and
 * not the one naming the calling principal. The gateway's upstream and an
 * MCP upstream (`agentsafe mcp --upstream-credential`, the `mcp` section)
 * share the rule.
 */
export function credentialHeaderAllowed(name: string, principalHeader: string | null): boolean {
  return (
    HEADER_TOKEN.test(name) &&
    !CREDENTIAL_HEADERS_REFUSED.has(name) &&
    !CREDENTIAL_PREFIXES_REFUSED.some((prefix) => name.startsWith(prefix)) &&
    name !== principalHeader?.toLowerCase()
  );
}

/**
 * An upstream URL as the gateway accepts one, without a trailing slash: an
 * absolute http(s) URL with no credentials in it, over TLS unless it is on
 * loopback or `insecure` says the network protects the hop. The gateway's
 * upstream and an MCP upstream share the rule; `setting` names which.
 */
export function checkedUpstreamUrl(raw: string, insecure: boolean, setting: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new GatewayConfigError("CONFIG_INVALID", setting, "an absolute http(s) URL");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new GatewayConfigError("CONFIG_INVALID", setting, "credentials in a URL are refused");
  }
  if (parsed.protocol === "https:") return parsed.href.replace(/\/$/, "");
  if (parsed.protocol !== "http:") {
    throw new GatewayConfigError("CONFIG_INVALID", setting, "http or https");
  }
  const loopback =
    parsed.hostname === "localhost" ||
    parsed.hostname === "127.0.0.1" ||
    parsed.hostname === "[::1]";
  if (!loopback && !insecure) {
    throw new GatewayConfigError(
      "CONFIG_INVALID",
      setting,
      setting === "upstream"
        ? "plain http off loopback needs gateway.upstreamInsecure: true"
        : "plain http off loopback is refused; use https",
    );
  }
  return parsed.href.replace(/\/$/, "");
}

/**
 * Whether an upstream URL names this machine: `localhost`, an address in
 * 127.0.0.0/8, or `::1`. The URL is one the configuration already accepted.
 */
export function loopbackUpstream(url: string): boolean {
  const { hostname } = new URL(url);
  return hostname === "localhost" || hostname === "[::1]" || /^127(?:\.\d+){3}$/.test(hostname);
}

/** The tenant the demo authority evaluates under; a reserved fixture identifier, never an organization. */
export const LOCAL_TENANT_ID = "00000000-0000-4000-8000-000000000009";
export const DEFAULT_AUTHORITY_ENDPOINT = "https://api.decionis.com";
export const DEFAULT_LISTEN = { host: "127.0.0.1", port: 8080 } as const;
/** How long after a refusal its target is read again, by default, and at most. */
export const DEFAULT_REFUSAL_WINDOW_MS = 1_000;
export const MAX_REFUSAL_WINDOW_MS = 30_000;
const DEFAULT_TIMEOUT_MS = 4_000;
const DEFAULT_UPSTREAM_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;
const DEFAULT_MAX_EMBEDDED_BODY_BYTES = 64 * 1024;
const DEFAULT_INTENT_TTL_SECONDS = 120;
/** The longest a shadow answer may wait for its observation: well under any caller's timeout. */
export const MAX_SHADOW_VERDICT_WAIT_MS = 2_000;
/** The longest intent a short-lived action may have: the authority's own limit. */
const MAX_INTENT_TTL_SECONDS = 300;
/**
 * The longest a hold may last: the authority lets an intent live this long
 * only when it asks the policy for its approvers (a managed escalation that
 * names no approver), and still mints its grant only after the approval.
 */
export const MAX_HOLD_TTL_SECONDS = 7 * 24 * 60 * 60;
const DEFAULT_SESSION_TTL_SECONDS = 900;
/** The most a body may be, so the bound is a bound and not a suggestion. */
const MAX_BODY_BYTES = 16 * 1024 * 1024;

/**
 * Who a session is for: the identity provider whose short-lived token names
 * the subject (the customer in context), and where in the token the subject
 * is. The gateway pins that subject for the session.
 */
export interface SubjectConfig {
  readonly issuer: string;
  readonly audience: string;
  /** A JWKS document on disk; the first key set, and the one kept when a refresh fails. */
  readonly jwksFile: string | null;
  /** Where the key set is refreshed from, through the guarded egress; fetched at start without a file. */
  readonly jwksUrl: string | null;
  /** The claim naming the subject; `sub` by default. */
  readonly claim: string;
  /** The longest a session from the token exchange lasts; never past the token's own expiry. */
  readonly sessionTtlSeconds: number;
}

export interface RouteConfig {
  readonly path: string;
  readonly action: string;
  readonly methods: readonly ConsequentialMethod[];
  /** A published immutable policy bundle UUID, not a workspace policy head or rule ID. */
  readonly policyId?: string;
  /** An exact published policy version; when both selectors are set, both must match. */
  readonly policyVersion?: string;
  /**
   * The route releases money: where its amount, currency and subjects are,
   * so each payment is reserved against the organisation's cumulative limits
   * before it is forwarded (docs/gateway/exposure.md). Absent, the route is
   * governed exactly as before.
   */
  readonly exposure?: ExposureDeclaration;
  /**
   * What this route does when the authority cannot be asked, over the
   * gateway's `authority.failurePolicy`. Absent, the gateway's applies. A
   * route that releases money always fails closed, and the loader refuses
   * `FAIL_OPEN` on one.
   */
  readonly failurePolicy?: FailurePolicy;
  /**
   * The route reads XML bodies (docs/gateway/xml.md): an XML body is
   * embedded for policy as its `agent-safe.xml-projection/1` projection, with
   * these prefixes, the operator's, naming the namespaces policy may see.
   * Absent, an XML body is bound by digest only, as before.
   */
  readonly xml?: { readonly namespaces: Readonly<Record<string, string>> };
}

/**
 * Everything the gateway runs on, resolved from flags, environment, file and
 * defaults in that order, with no secret value in it: the names of the
 * secrets it needs are in `secrets.required`, and the values are opened by a
 * store at start, the way the executor's are.
 */
/** A content guardrail, as the gateway is configured to ask it. */
export interface GuardrailConfig {
  readonly provider: "aws-bedrock";
  readonly guardrailId: string;
  readonly guardrailVersion: string;
  readonly region: string | null;
  /**
   * The AWS role the gateway assumes to ask the guardrail, with the token its
   * platform projects for it (an AKS workload-identity token, for example):
   * no AWS secret is stored. Null uses the SDK's default credential chain.
   */
  readonly webIdentity: { readonly roleArn: string; readonly tokenFile: string } | null;
  readonly timeoutMs: number;
  readonly maxChars: number;
}

/** The `mcp` section: the upstream MCP server, its profile and reads, and the endpoint's bounds. */
export interface McpGatewayConfig {
  /** The upstream server's streamable-HTTP endpoint. */
  readonly upstream: string;
  /** The `agent-safe.profile.mcp/1` file of the governed tools: an absolute path. */
  readonly profile: string;
  /** The tools forwarded without a decision. */
  readonly reads: readonly string[];
  /** The header the gateway, never the agent, presents to the upstream server, and the file holding its value. */
  readonly credential: { readonly header: string; readonly file: string } | null;
  /** The browser origins a request may name; a request naming any other is refused. */
  readonly allowedOrigins: readonly string[];
  readonly maxSessions: number;
  readonly sessionIdleMs: number;
  /**
   * The file of the key session ids are sealed with, so every process that
   * holds it serves every session: the replicas of a hosted gateway. Null
   * keeps sessions in this process.
   */
  readonly sessionKeyFile: string | null;
  /** How long after it was opened a sealed session can be continued. */
  readonly sessionMaxAgeMs: number;
  /** In shadow, the caller's header passed on to the MCP server; null passes none. */
  readonly forwardHeader: string | null;
  /** The SHA-256 the profile file must have; null checks none. */
  readonly profileSha256: string | null;
}

export interface GatewayConfig {
  readonly listen: { readonly host: string; readonly port: number };
  /**
   * Run for a tenant by someone else, as Decionis runs hosted shadow: the
   * upstream is public-only, the mode is shadow, the gateway's own status and
   * metrics answer only the operator, a relayed cookie is host-only, and a
   * relayed response is sandboxed (no script runs in it).
   */
  readonly hosted: boolean;
  /**
   * The tenant a hosted gateway runs for, as its registry id: written into the
   * envelope of every chained line, so the tenant is covered by the hash.
   */
  readonly hostedTenant: string | null;
  /**
   * A hosted gateway that is the only gateway its process serves: a host
   * started for one tenant (`agentsafe host --tenant`), or a single hosted
   * gateway. A hosted gateway enforces nowhere else, so no other tenant's
   * process ever holds its credentials or its held requests.
   */
  readonly hostedDedicated: boolean;
  /**
   * The tenant's ingress keys, as `sha256:` digests: one, or two while a
   * rotation overlaps. When there are any, a request that is not the
   * gateway's own must carry a key in `AgentSafe-Tenant-Key` that hashes to
   * one of them. The key itself is never in the configuration.
   */
  readonly tenantKeys: readonly string[];
  /**
   * The rate this gateway admits its traffic at, after the tenant key: a
   * sustained rate and a burst, per process. A hosted gateway without one
   * gets HOSTED_DEFAULT_RATE_LIMIT; otherwise null is no limit.
   */
  readonly rateLimit: RateLimit | null;
  readonly upstream: {
    readonly url: string;
    /** A plain-HTTP upstream off loopback is refused unless this says the network protects the hop. */
    readonly insecure: boolean;
    /**
     * Connect to the upstream only at public addresses, through the guarded
     * egress. For a gateway whose upstream someone else chose, as a hosted
     * tenant does: a name that resolves to a private, shared, platform or
     * loopback address is refused before a socket exists.
     */
    readonly publicOnly: boolean;
    /**
     * Forward nothing until the upstream's origin serves a token bound to this
     * tenant, its organization and that origin, and keep checking that it
     * does (gateway/UpstreamProof.ts). Hosted only: the binding is the
     * hosted tenant and the Decionis organization it runs under.
     */
    readonly proofRequired: boolean;
    /**
     * The credential the gateway, and not its caller, presents to the
     * upstream: one header it sets on every request it forwards, whose value
     * is the secret in `file` (opened as `DOWNSTREAM_CREDENTIAL`, and followed
     * when the file is rotated). A caller's own value of that header is
     * dropped. Null forwards the caller's headers as they are.
     */
    readonly credential: { readonly header: string; readonly file: string } | null;
    /**
     * The gateway's own token: the secret in `file` (opened as
     * `AGENTSAFE_GATEWAY_TOKEN`, and followed when the file is rotated), sent
     * as `AgentSafe-Gateway-Token` on every request it forwards, so the
     * upstream can tell the request came through this gateway. It is apart
     * from `credential`, which stands in for the caller. Null sends none; a
     * caller's own value of that header is dropped either way.
     */
    readonly gatewayToken: { readonly file: string } | null;
    readonly system: string;
    readonly environment: string;
    readonly timeoutMs: number;
    readonly maxResponseBytes: number;
  };
  readonly authority: {
    readonly kind: AuthorityKind;
    readonly endpoint: string;
    readonly mode: GatewayMode;
    readonly failurePolicy: FailurePolicy;
    readonly tenantId: string;
    readonly timeoutMs: number;
    readonly allowInsecureLoopback: boolean;
    /**
     * The key is a workspace an example provisioned without an account, which
     * the authority evaluates in shadow only; enforcement needs an owned key.
     */
    readonly provisional: boolean;
    /** The edge module's settings (`AGENTSAFE_EDGE_*`); present exactly when the kind is `EDGE`. */
    readonly edge: EdgeConfig | null;
    /**
     * Your own policy, with no Decionis key: the policy kernel decides on a
     * bundle you signed and trust through your own JWKS, and nothing is sent to
     * Decionis. An `ESCALATE` has no one to resolve it and is refused.
     */
    readonly ownPolicy: boolean;
    /**
     * With your own policy, the settings that named its bundle and its JWKS as
     * you gave them (`--policy-bundle`, `authority.policyBundle` or the
     * variable), so a refusal names what you set; null otherwise.
     */
    readonly ownPolicySettings: OwnPolicySettings | null;
  };
  readonly interception: {
    readonly http: boolean;
    readonly routes: readonly RouteConfig[];
    readonly unmatched: UnmatchedPolicy;
    readonly maxBodyBytes: number;
    /** The largest JSON body embedded in the intent for policy to read; 0 embeds none. */
    readonly maxEmbeddedBodyBytes: number;
    /** A request header whose value names the calling principal; carried, never verified. */
    readonly principalHeader: string | null;
    /**
     * The API intent profile (`agent-safe.profile.api/1`) the gateway governs by, after any
     * explicit route: its operations name the action and the facts. Null governs by routes only.
     */
    readonly profile: string | null;
    /** `FACTS`: the authority receives the profile's operation and facts, never the request. */
    readonly privacy: PrivacyMode;
    /**
     * Facts-only privacy: a file in the tenant's custody holding the key its
     * keyed digests (`request_hmac_sha256`, the keyed idempotency key) are
     * derived from, so every replica states the same values. Null keys them
     * with a secret each gateway process makes for itself.
     */
    readonly digestKeyFile: string | null;
    /**
     * Refuse a call the profile cannot check: a read no profile operation
     * names, a path beneath one, and a write neither a route nor an operation
     * names (a batch included), whatever `unmatched` says. On by default when
     * the gateway pins subjects with a profile.
     */
    readonly refuseUnknownReads: boolean;
    /**
     * After a BLOCK, a held ESCALATE or a fail-closed refusal of a write whose
     * profile operation names a read, read the target again and record what
     * it showed (`REFUSAL_OBSERVATION`): one more `GET` per refusal. On by
     * default; enforcement only.
     */
    readonly observeRefusals: boolean;
    /** How long after the refusal that read is made, so the window it covers is not empty. */
    readonly refusalWindowMs: number;
  };
  /** Subject-bound sessions: null when the gateway pins no subject. */
  readonly subject: SubjectConfig | null;
  /**
   * `/mcp` on this gateway (ADR 0013): an MCP server to the agent, in front
   * of one streamable-HTTP MCP server, in the gateway's own mode, its calls
   * decided by the gateway's own authority. Null serves no `/mcp`.
   */
  readonly mcp: McpGatewayConfig | null;
  /**
   * The systems of record the agent zone must not reach except through this
   * gateway, as the operator declares them. Nothing here dials them: they are
   * part of what the deployment says it is (its fingerprint), and what
   * `agentsafe probe-containment` is pointed at.
   */
  readonly containment: { readonly targets: readonly ContainmentTarget[] };
  /**
   * An acceptance run's two secrets, or null when the gateway serves no run
   * (ADR 0009): the key that signs its reports and nothing else, and the
   * bearer the operator's tool presents on `/_agentsafe/v1/acceptance`. Each
   * is a file, opened as a secret; `kid` names the key in a report's header,
   * its RFC 7638 thumbprint when null.
   */
  readonly acceptance: {
    readonly key: { readonly file: string };
    readonly operatorToken: { readonly file: string };
    readonly kid: string | null;
  } | null;
  readonly actor: { readonly id: string; readonly type: string; readonly runtime: string };
  /**
   * What the operator calls this enforcement boundary. Null leaves it to be
   * derived from the configuration, which is stable across restarts; see
   * `boundary/BoundaryIdentity.ts`.
   */
  readonly boundary: { readonly id: string | null };
  /**
   * The content guardrail the gateway asks about every governed request
   * before the authority, its verdict bound into the intent at
   * `signals.guardrail`; null when none is configured. See `guardrail/`.
   */
  readonly guardrail: GuardrailConfig | null;
  readonly intentTtlSeconds: number;
  /**
   * In shadow, how long a forwarded answer may wait, after the upstream has
   * answered, for the observation to settle so `AgentSafe-Shadow-Verdict`
   * can name it. 0, the default, never waits: the header says what had
   * settled by then, or `PENDING`.
   */
  readonly shadowVerdictWaitMs: number;
  /**
   * Where held requests are kept: a directory every replica mounts, each hold
   * sealed under the key in `keyFile`. Null keeps them in this process's
   * memory, where a restart loses them and only this replica can resume them.
   */
  readonly holds: { readonly dir: string; readonly keyFile: string } | null;
  readonly escalation: EscalationConfig;
  readonly evidence: {
    readonly enabled: boolean;
    readonly journalDir: string | null;
    /**
     * Who the gateway's effect evidence names as its observer: the identity
     * the authority's trusted-observer allowlist must list for a read-back to
     * be recorded `CONFIRMED`. Null names the boundary.
     */
    readonly observer: string | null;
  };
  readonly output: { readonly format: OutputFormat; readonly verbose: boolean };
  readonly production: boolean;
  readonly secrets: { readonly required: readonly SecretName[] };
  /** Where the value of each setting came from, for `agentsafe config`. */
  readonly sources: Readonly<Record<string, ConfigSource>>;
}

export type ConfigSource = "flag" | "environment" | "file" | "credentials" | "default";

/** An AWS region name, such as `eu-west-1`. */
const AWS_REGION = /^[a-z]{2}(?:-[a-z]+)+-\d$/;
/** An IAM role ARN in any partition. */
const AWS_ROLE_ARN = /^arn:aws[a-z-]*:iam::\d{12}:role\/[\w+=,.@/-]{1,512}$/;
const lowerEnum = <T extends readonly [string, ...string[]]>(values: T) =>
  z.preprocess(
    (value) => (typeof value === "string" ? value.trim().toLowerCase() : value),
    z.enum(values),
  );
const routePath = z.string().trim().min(1).max(500).regex(/^\//, "a route path starts with /");
const actionName = z.string().trim().min(1).max(120).regex(ACTION_NAME);
const method = z.preprocess(
  (value) => (typeof value === "string" ? value.trim().toUpperCase() : value),
  z.enum(CONSEQUENTIAL_METHODS),
);
const positiveInt = z.number().int().positive();
/** The most agent sessions one gateway's `/mcp` holds, and the longest one lives unused. */
const MAX_MCP_SESSIONS = 10_000;
const MAX_MCP_SESSION_IDLE_SECONDS = 86_400;
const DEFAULT_MCP_SESSIONS = 256;
const DEFAULT_MCP_SESSION_IDLE_SECONDS = 1_800;
/** The secret an MCP upstream's credential is opened as, from `mcp.upstreamCredential.file`. */
export const MCP_UPSTREAM_CREDENTIAL_SECRET =
  "AGENTSAFE_MCP_UPSTREAM_CREDENTIAL" satisfies SecretName;
/** The secret `/mcp` seals its session ids with, from `mcp.sessionKeyFile`. */
export const MCP_SESSION_KEY_SECRET = "AGENTSAFE_MCP_SESSION_KEY" satisfies SecretName;
/** The longest a sealed `/mcp` session can be continued: a week. */
const MAX_MCP_SESSION_MAX_AGE_SECONDS = 604_800;
const DEFAULT_MCP_SESSION_MAX_AGE_SECONDS = 86_400;
const url = z.string().trim().min(1).max(500);

const RouteSchema = z.strictObject({
  path: routePath,
  action: actionName,
  methods: z.array(method).min(1).max(4).optional(),
  policyId: z.string().trim().toLowerCase().pipe(PolicyIdSchema).optional(),
  policyVersion: z.string().trim().pipe(PolicyVersionSchema).optional(),
  exposure: RouteExposureSchema.optional(),
  failurePolicy: lowerEnum(["failclosed", "failopen"]).optional(),
  xml: z
    .strictObject({
      namespaces: z
        .record(z.string().trim().min(1).max(64), z.string().trim().min(1).max(500))
        .refine((names) => Object.keys(names).length <= 32, "at most 32 namespaces")
        .optional(),
    })
    .optional(),
});

const AuthoritySchema = z.strictObject({
  kind: lowerEnum(["local", "decionis", "edge"]).optional(),
  endpoint: z.union([z.literal("local"), url]).optional(),
  mode: lowerEnum(["shadow", "enforcement"]).optional(),
  failurePolicy: lowerEnum(["failclosed", "failopen"]).optional(),
  tenantId: z.string().uuid().optional(),
  timeoutMs: positiveInt.max(15_000).optional(),
  allowInsecureLoopback: z.boolean().optional(),
  /** Your own signed policy and the JWKS that trusts its key: absolute paths. */
  policyBundle: z.string().trim().regex(/^\//, "an absolute path").optional(),
  trustJwks: z.string().trim().regex(/^\//, "an absolute path").optional(),
});

const PresenceSchema = z.strictObject({
  managed: z.boolean().optional(),
  approverId: z.string().trim().min(1).max(200).optional(),
  approverRole: z.string().trim().min(1).max(200).optional(),
  level: lowerEnum(["standard", "high_confidence"]).optional(),
  methods: z
    .array(lowerEnum(["webauthn", "active_liveness"]))
    .min(1)
    .max(2)
    .optional(),
});

/** The file, `agentsafe.yaml`: `version: 1` and any of these sections; an unknown key is refused by name. */
export const GatewayFileSchema = z.strictObject({
  version: z.literal(1),
  gateway: z
    .strictObject({
      listen: z.string().trim().min(1).max(64).optional(),
      upstream: url.optional(),
      upstreamInsecure: z.boolean().optional(),
      upstreamPublicOnly: z.boolean().optional(),
      upstreamCredential: z
        .strictObject({
          header: z.string().trim().min(1).max(64),
          file: z.string().trim().min(1).max(500),
        })
        .optional(),
      gatewayToken: z.strictObject({ file: z.string().trim().min(1).max(500) }).optional(),
      hosted: z.boolean().optional(),
      tenantKeyDigests: z.array(z.string()).optional(),
      rateLimit: z
        .strictObject({
          requestsPerSecond: z.number().positive().max(10_000),
          burst: z.number().int().min(1).max(100_000),
        })
        .optional(),
      upstreamTimeoutMs: positiveInt.max(120_000).optional(),
      system: z.string().trim().min(1).max(200).optional(),
      environment: z.string().trim().min(1).max(200).optional(),
    })
    .optional(),
  authority: AuthoritySchema.optional(),
  /** The same section under the name the first quickstart used. */
  decionis: AuthoritySchema.optional(),
  interception: z
    .strictObject({
      http: z.boolean().optional(),
      routes: z.array(RouteSchema).max(200).optional(),
      unmatched: lowerEnum(["govern", "passthrough"]).optional(),
      maxBodyBytes: positiveInt.max(MAX_BODY_BYTES).optional(),
      // 0 embeds no body at all: the authority sees its digest, size and type only.
      maxEmbeddedBodyBytes: z.number().int().min(0).max(MAX_BODY_BYTES).optional(),
      principalHeader: z
        .string()
        .trim()
        .min(1)
        .max(128)
        .regex(/^[\w!#$%&'*+.^`|~-]+$/)
        .optional(),
      profile: z.string().trim().min(1).max(120).optional(),
      // facts: the authority receives the profile's operation and facts, never the request.
      privacy: lowerEnum(["full", "facts"]).optional(),
      // facts only: the custody file the keyed digests are derived from, the same on every replica.
      digestKeyFile: z.string().trim().min(1).max(500).optional(),
      // true: a read no profile operation names is refused; needs subject and a profile.
      refuseUnknownReads: z.boolean().optional(),
      // false: a refused write's target is not read again; on by default.
      observeRefusals: z.boolean().optional(),
      refusalWindowMs: z.number().int().min(0).max(MAX_REFUSAL_WINDOW_MS).optional(),
    })
    .optional(),
  mcp: z
    .strictObject({
      upstream: url,
      upstreamInsecure: z.boolean().optional(),
      profile: z.string().trim().min(1).max(500),
      read: z.array(z.string().trim().min(1).max(128)).max(500).optional(),
      upstreamCredential: z
        .strictObject({
          header: z.string().trim().min(1).max(64),
          file: z.string().trim().min(1).max(500),
        })
        .optional(),
      allowedOrigins: z.array(z.string().trim().min(1).max(200)).max(50).optional(),
      maxSessions: positiveInt.max(MAX_MCP_SESSIONS).optional(),
      sessionIdleSeconds: positiveInt.max(MAX_MCP_SESSION_IDLE_SECONDS).optional(),
      sessionKeyFile: z.string().trim().min(1).max(500).optional(),
      sessionMaxAgeSeconds: positiveInt.max(MAX_MCP_SESSION_MAX_AGE_SECONDS).optional(),
      forwardHeader: z.string().trim().min(1).max(64).optional(),
      profileSha256: z
        .string()
        .regex(/^[0-9a-f]{64}$/)
        .optional(),
    })
    .optional(),
  subject: z
    .strictObject({
      issuer: z.string().trim().min(1).max(500),
      audience: z.string().trim().min(1).max(500),
      jwksFile: z.string().trim().min(1).max(500).optional(),
      jwksUrl: url.optional(),
      claim: z
        .string()
        .trim()
        .min(1)
        .max(200)
        .regex(/^[^\s"\\]+$/)
        .optional(),
      sessionTtlSeconds: z.number().int().min(60).max(3_600).optional(),
    })
    .optional(),
  containment: z
    .strictObject({
      // `name=host:port`, as probe-containment takes them.
      targets: z.array(z.string().trim().min(1).max(300)).max(64).optional(),
    })
    .optional(),
  acceptance: z
    .strictObject({
      key: z.strictObject({ file: z.string().trim().min(1).max(500) }).optional(),
      operatorToken: z.strictObject({ file: z.string().trim().min(1).max(500) }).optional(),
      kid: z
        .string()
        .trim()
        .regex(/^[\w.-]{1,128}$/)
        .optional(),
    })
    .optional(),
  actor: z
    .strictObject({
      id: z.string().trim().min(1).max(200).optional(),
      type: z.string().trim().min(1).max(200).optional(),
    })
    .optional(),
  boundary: z
    .strictObject({
      id: z
        .string()
        .trim()
        .min(1)
        .max(200)
        .regex(/^[a-z0-9][\w.:/-]*$/i)
        .optional(),
    })
    .optional(),
  intentTtlSeconds: positiveInt.max(300).optional(),
  guardrail: z
    .strictObject({
      provider: lowerEnum(["aws-bedrock"]),
      guardrailId: z.string().trim().min(1).max(2048),
      guardrailVersion: z.string().trim().min(1).max(20),
      region: z.string().trim().regex(AWS_REGION).optional(),
      webIdentity: z
        .strictObject({
          roleArn: z.string().trim().min(1).max(2048),
          tokenFile: z.string().trim().min(1).max(500),
        })
        .optional(),
      timeoutMs: positiveInt.max(MAX_GUARDRAIL_TIMEOUT_MS).optional(),
      maxChars: positiveInt.max(MAX_GUARDRAIL_MAX_CHARS).optional(),
    })
    .optional(),
  shadow: z
    .strictObject({
      verdictWaitMs: z.number().int().min(0).max(MAX_SHADOW_VERDICT_WAIT_MS).optional(),
    })
    .optional(),
  holds: z
    .strictObject({
      dir: z.string().trim().min(1).max(500),
      keyFile: z.string().trim().min(1).max(500),
      /** How long a captured intent, and so a hold, lives; over 300 only for a hold the policy routes. */
      ttlSeconds: positiveInt.max(MAX_HOLD_TTL_SECONDS).optional(),
    })
    .optional(),
  presence: PresenceSchema.optional(),
  evidence: z
    .strictObject({
      enabled: z.boolean().optional(),
      journalDir: z.string().trim().min(1).max(500).optional(),
      observer: z.string().trim().min(1).max(500).optional(),
    })
    .optional(),
  output: z
    .strictObject({
      format: lowerEnum(["human", "json"]).optional(),
      verbose: z.boolean().optional(),
    })
    .optional(),
});

export type GatewayFile = z.infer<typeof GatewayFileSchema>;

/** What the command line may override; every field is optional and wins over everything else. */
/** The settings your own policy's bundle and JWKS were named by, for a refusal to name. */
export interface OwnPolicySettings {
  readonly bundle: string;
  readonly jwks: string;
}

export interface GatewayFlags {
  readonly upstream?: string;
  readonly port?: number;
  readonly listen?: string;
  readonly mode?: string;
  readonly failurePolicy?: string;
  readonly authority?: string;
  /** `--policy-bundle`: your own signed policy, an absolute path (the CLI resolves it). */
  readonly policyBundle?: string;
  /** `--trust-jwks`: the JWKS your policy's key is trusted through, an absolute path. */
  readonly trustJwks?: string;
  readonly verbose?: boolean;
  readonly json?: boolean;
}

/** A stored login: the key, and the organization and endpoint it belongs to. */
export interface StoredCredentials {
  readonly apiKey: string;
  readonly tenantId: string | null;
  readonly endpoint: string | null;
  /** True for a workspace an example provisioned without an account; absent for a login. */
  readonly provisional?: boolean;
}

export interface GatewayConfigInput {
  readonly flags?: GatewayFlags;
  readonly env: Readonly<Record<string, string | undefined>>;
  /** The parsed file, or null when there is none. */
  readonly file?: unknown;
  /** What `agentsafe login` stored, read by the command outside production; null when absent. */
  readonly credentials?: StoredCredentials | null;
  /** This package's version, for the actor's runtime. */
  readonly version: string;
}

/** A refusal to start that names the setting and never its value. */
export class GatewayConfigError extends Error {
  public constructor(
    public readonly code: string,
    public readonly setting: string,
    detail: string | null = null,
  ) {
    super(`${code}: ${setting}${detail === null ? "" : ` (${detail})`}`);
    this.name = "GatewayConfigError";
  }
}

const ENVIRONMENT = {
  listen: "AGENTSAFE_LISTEN",
  port: "PORT",
  upstream: "AGENTSAFE_UPSTREAM",
  upstreamInsecure: "AGENTSAFE_UPSTREAM_INSECURE",
  upstreamPublicOnly: "AGENTSAFE_UPSTREAM_PUBLIC_ONLY",
  upstreamProofRequired: "AGENTSAFE_UPSTREAM_PROOF_REQUIRED",
  hosted: "AGENTSAFE_HOSTED_GATEWAY",
  hostedTenant: "AGENTSAFE_HOSTED_TENANT",
  hostedDedicated: "AGENTSAFE_HOSTED_DEDICATED",
  upstreamCredentialHeader: "AGENTSAFE_UPSTREAM_CREDENTIAL_HEADER",
  upstreamCredentialFile: "AGENTSAFE_UPSTREAM_CREDENTIAL_FILE",
  gatewayTokenFile: "AGENTSAFE_GATEWAY_TOKEN_FILE",
  mcpSessionKeyFile: "AGENTSAFE_MCP_SESSION_KEY_FILE",
  tenantKeyDigests: "AGENTSAFE_TENANT_KEY_DIGESTS",
  rateLimitRps: "AGENTSAFE_RATE_LIMIT_RPS",
  rateLimitBurst: "AGENTSAFE_RATE_LIMIT_BURST",
  upstreamTimeoutMs: "AGENTSAFE_UPSTREAM_TIMEOUT_MS",
  system: "AGENTSAFE_UPSTREAM_SYSTEM",
  environment: "AGENTSAFE_ENVIRONMENT",
  authority: "AGENTSAFE_AUTHORITY",
  mode: "AGENTSAFE_MODE",
  legacyMode: "DECIONIS_MODE",
  failurePolicy: "AGENTSAFE_FAILURE_POLICY",
  unmatched: "AGENTSAFE_UNMATCHED",
  endpoint: "DECIONIS_API_URL",
  tenantId: "DECIONIS_TENANT_ID",
  timeoutMs: "DECIONIS_TIMEOUT_MS",
  allowInsecureLoopback: "DECIONIS_ALLOW_INSECURE_LOOPBACK",
  apiKey: "DECIONIS_API_KEY",
  logLevel: "AGENTSAFE_LOG_LEVEL",
  logFormat: "AGENTSAFE_LOG_FORMAT",
  evidenceDir: "AGENTSAFE_EVIDENCE_DIR",
  shadowVerdictWaitMs: "AGENTSAFE_SHADOW_VERDICT_WAIT_MS",
  actorId: "AGENTSAFE_ACTOR_ID",
  actorType: "AGENTSAFE_ACTOR_TYPE",
  boundaryId: "AGENTSAFE_BOUNDARY_ID",
  guardrailProvider: "AGENTSAFE_GUARDRAIL_PROVIDER",
  guardrailId: "AGENTSAFE_GUARDRAIL_ID",
  guardrailVersion: "AGENTSAFE_GUARDRAIL_VERSION",
  guardrailRegion: "AGENTSAFE_GUARDRAIL_REGION",
  principalHeader: "AGENTSAFE_PRINCIPAL_HEADER",
  profile: "AGENTSAFE_PROFILE",
  privacy: "AGENTSAFE_PRIVACY",
  containmentTargets: "AGENTSAFE_CONTAINMENT_TARGETS",
  acceptanceKeyFile: "AGENTSAFE_ACCEPTANCE_KEY_FILE",
  acceptanceTokenFile: "AGENTSAFE_ACCEPTANCE_TOKEN_FILE",
  presenceApproverId: "PRESENCE_APPROVER_ID",
  presenceApproverRole: "PRESENCE_APPROVER_ROLE",
  presenceLevel: "PRESENCE_VERIFICATION_LEVEL",
  presenceMethods: "PRESENCE_VERIFICATION_METHODS",
  presenceManaged: "AGENTSAFE_PRESENCE_MANAGED",
} as const;

/** Variables the commands read outside the loader: the file, the login directory, the metrics token. */
const COMMAND_ENVIRONMENT = [
  "AGENTSAFE_CONFIG",
  "AGENTSAFE_HOME",
  "AGENTSAFE_METRICS_TOKEN",
  "AGENTSAFE_TENANT_REGISTRY",
  "AGENTSAFE_HOST_TENANT",
  "AGENTSAFE_TLS_CERT_FILE",
  "AGENTSAFE_TLS_KEY_FILE",
  "AGENTSAFE_REDIRECT_LISTEN",
  "AGENTSAFE_APEX_PAGE",
] as const;

/** Every variable the gateway and its commands read, for the reference page. */
export const GATEWAY_ENVIRONMENT: readonly string[] = [
  ...Object.values(ENVIRONMENT),
  ...COMMAND_ENVIRONMENT,
  "DECIONIS_API_KEY_FILE",
  ...EdgeConfigLoader.keys("AGENTSAFE_EDGE"),
  "NODE_ENV",
  "NO_COLOR",
];

/**
 * One value with where it came from. The layers are consulted highest first
 * and the first one that has the setting wins; a layer that has it but
 * cannot parse it is a refusal, not a fall-through, so a typo never lands on
 * a default silently.
 */
interface Resolved<T> {
  readonly value: T;
  readonly source: ConfigSource;
}

type Layer<T> = { readonly source: ConfigSource; readonly raw: T | undefined };

function pick<T>(layers: readonly Layer<T>[], fallback: T): Resolved<T> {
  for (const layer of layers) {
    if (layer.raw !== undefined) return { value: layer.raw, source: layer.source };
  }
  return { value: fallback, source: "default" };
}

/** `host:port`, `:port` (every interface) or a bare port; anything else is refused by setting. */
export function parseListen(value: string, setting: string): { host: string; port: number } {
  const trimmed = value.trim();
  const separator = trimmed.lastIndexOf(":");
  const host = separator === -1 ? "" : trimmed.slice(0, separator).replace(/^\[|\]$/g, "");
  const port = Number(separator === -1 ? trimmed : trimmed.slice(separator + 1));
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new GatewayConfigError("CONFIG_INVALID", setting, "host:port");
  }
  return { host: host === "" ? "0.0.0.0" : host, port };
}

/** A boolean setting as every variable is read: true, 1 or yes; false, 0 or no; anything else refused. */
export function parseBoolean(value: string | undefined, setting: string): boolean | undefined {
  if (value === undefined) return undefined;
  const lower = value.trim().toLowerCase();
  if (lower === "true" || lower === "1" || lower === "yes") return true;
  if (lower === "false" || lower === "0" || lower === "no") return false;
  throw new GatewayConfigError("CONFIG_INVALID", setting, "true or false");
}

function parseInteger(value: string | undefined, setting: string, max: number): number | undefined {
  if (value === undefined) return undefined;
  if (!/^\d{1,9}$/.test(value.trim())) {
    throw new GatewayConfigError("CONFIG_INVALID", setting, `an integer up to ${max}`);
  }
  const parsed = Number(value.trim());
  if (parsed < 1 || parsed > max) {
    throw new GatewayConfigError("CONFIG_INVALID", setting, `an integer up to ${max}`);
  }
  return parsed;
}

function parseMode(value: string | undefined, setting: string): GatewayMode | undefined {
  if (value === undefined) return undefined;
  const upper = value.trim().toUpperCase();
  if (upper === "SHADOW") return "SHADOW";
  if (upper === "ENFORCE" || upper === "ENFORCEMENT") return "ENFORCEMENT";
  throw new GatewayConfigError("CONFIG_INVALID", setting, "shadow or enforcement");
}

function parseFailurePolicy(value: string | undefined, setting: string): FailurePolicy | undefined {
  if (value === undefined) return undefined;
  const lower = value.trim().toLowerCase().replace(/[_-]/g, "");
  if (lower === "failclosed") return "FAIL_CLOSED";
  if (lower === "failopen") return "FAIL_OPEN";
  throw new GatewayConfigError("CONFIG_INVALID", setting, "failClosed or failOpen");
}

function parseAuthority(value: string | undefined, setting: string): AuthorityKind | undefined {
  if (value === undefined) return undefined;
  const lower = value.trim().toLowerCase();
  if (lower === "local" || lower === "demo") return "LOCAL";
  if (lower === "decionis" || lower === "hosted") return "DECIONIS";
  if (lower === "edge") return "EDGE";
  throw new GatewayConfigError("CONFIG_INVALID", setting, "local, decionis or edge");
}

function parseUnmatched(value: string | undefined, setting: string): UnmatchedPolicy | undefined {
  if (value === undefined) return undefined;
  const lower = value.trim().toLowerCase();
  if (lower === "govern") return "GOVERN";
  if (lower === "passthrough") return "PASSTHROUGH";
  throw new GatewayConfigError("CONFIG_INVALID", setting, "govern or passthrough");
}

function parsePrivacy(value: string | undefined, setting: string): PrivacyMode | undefined {
  if (value === undefined) return undefined;
  const lower = value.trim().toLowerCase();
  if (lower === "full") return "FULL";
  if (lower === "facts") return "FACTS";
  throw new GatewayConfigError("CONFIG_INVALID", setting, "full or facts");
}

function parseMethods(
  value: string | undefined,
  setting: string,
): readonly VerificationMethod[] | undefined {
  if (value === undefined) return undefined;
  const methods = value
    .split(",")
    .map((entry) => entry.trim().toUpperCase())
    .filter((entry) => entry !== "");
  for (const entry of methods) {
    if (entry !== "WEBAUTHN" && entry !== "ACTIVE_LIVENESS") {
      throw new GatewayConfigError("CONFIG_INVALID", setting, "WEBAUTHN, ACTIVE_LIVENESS");
    }
  }
  if (methods.length === 0) throw new GatewayConfigError("CONFIG_INVALID", setting);
  return methods as VerificationMethod[];
}

/**
 * Resolves the gateway's configuration. Precedence is the command line,
 * then the environment, then the file, then the stored login for the
 * credential alone, then the defaults; each setting says which layer it
 * came from. Every refusal names the setting and never a value.
 */
export class GatewayConfigLoader {
  public static load(input: GatewayConfigInput): GatewayConfig {
    const flags = input.flags ?? {};
    const env = input.env;
    const production = env["NODE_ENV"] === "production";
    const file = GatewayConfigLoader.file(input.file);
    const credentials = production ? null : (input.credentials ?? null);
    const sources: Record<string, ConfigSource> = {};
    const authoritySection = file?.authority ?? file?.decionis;
    if (file?.authority !== undefined && file.decionis !== undefined) {
      throw new GatewayConfigError("CONFIG_INVALID", "authority", "given twice, as decionis too");
    }
    const resolve = <T>(name: string, layers: readonly Layer<T>[], fallback: T): T => {
      const picked = pick(layers, fallback);
      sources[name] = picked.source;
      return picked.value;
    };

    // The listener: a flag names a port, a variable or the file a host:port.
    const listenFromFlag =
      flags.listen !== undefined
        ? parseListen(flags.listen, "--listen")
        : flags.port !== undefined
          ? { host: DEFAULT_LISTEN.host, port: flags.port }
          : undefined;
    const listenFromEnv =
      env[ENVIRONMENT.listen] !== undefined
        ? parseListen(env[ENVIRONMENT.listen] ?? "", ENVIRONMENT.listen)
        : env[ENVIRONMENT.port] !== undefined
          ? {
              host: DEFAULT_LISTEN.host,
              port: parseInteger(env[ENVIRONMENT.port], ENVIRONMENT.port, 65_535) ?? 0,
            }
          : undefined;
    const listen = resolve<{ host: string; port: number }>(
      "listen",
      [
        { source: "flag", raw: listenFromFlag },
        { source: "environment", raw: listenFromEnv },
        {
          source: "file",
          raw:
            file?.gateway?.listen === undefined
              ? undefined
              : parseListen(file.gateway.listen, "gateway.listen"),
        },
      ],
      { ...DEFAULT_LISTEN },
    );

    const upstreamRaw = resolve<string | null>(
      "upstream",
      [
        { source: "flag", raw: flags.upstream },
        { source: "environment", raw: env[ENVIRONMENT.upstream] },
        { source: "file", raw: file?.gateway?.upstream },
      ],
      null,
    );
    if (upstreamRaw === null) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        "upstream",
        "--upstream, AGENTSAFE_UPSTREAM or gateway.upstream",
      );
    }
    const upstreamInsecure = resolve(
      "upstream.insecure",
      [
        {
          source: "environment",
          raw: parseBoolean(env[ENVIRONMENT.upstreamInsecure], ENVIRONMENT.upstreamInsecure),
        },
        { source: "file", raw: file?.gateway?.upstreamInsecure },
      ],
      false,
    );
    const upstreamUrl = GatewayConfigLoader.upstreamUrl(upstreamRaw, upstreamInsecure);
    const hosted = resolve(
      "hosted",
      [
        {
          source: "environment",
          raw: parseBoolean(env[ENVIRONMENT.hosted], ENVIRONMENT.hosted),
        },
        { source: "file", raw: file?.gateway?.hosted },
      ],
      false,
    );
    // A hosted gateway's upstream is its tenant's choice, so it is public-only
    // whatever else says; the setting is still read, so a bad value is named.
    const upstreamPublicOnly =
      resolve(
        "upstream.publicOnly",
        [
          {
            source: "environment",
            raw: parseBoolean(env[ENVIRONMENT.upstreamPublicOnly], ENVIRONMENT.upstreamPublicOnly),
          },
          { source: "file", raw: file?.gateway?.upstreamPublicOnly },
        ],
        false,
      ) || hosted;
    // A public-only upstream is reached over TLS at a public name, or not at
    // all. An address written as the host is checked here, because connecting
    // to one resolves nothing, so the guarded egress's address check never runs.
    if (upstreamPublicOnly) {
      const host = new URL(upstreamUrl).hostname;
      if (!upstreamUrl.startsWith("https:")) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "upstream",
          "a public-only upstream must be https",
        );
      }
      if (EgressPolicy.isLoopbackHost(host) || EgressPolicy.hostAddressRefused(host, true)) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "upstream",
          "a public-only upstream must name a public host",
        );
      }
    }

    // Your own policy (`--policy-bundle` and `--trust-jwks`, or the file's
    // `authority.policyBundle` and `authority.trustJwks`) is the edge
    // authority on the kernel with a file bundle and your keys as its trust
    // anchors. A flag outranks the environment; the file fills what the
    // environment leaves unset.
    const policyFromFlags = flags.policyBundle !== undefined || flags.trustJwks !== undefined;
    const policyFromFile =
      authoritySection?.policyBundle !== undefined || authoritySection?.trustJwks !== undefined;
    const policyLayer = policyFromFlags
      ? { bundle: flags.policyBundle, jwks: flags.trustJwks, flag: true }
      : policyFromFile
        ? { bundle: authoritySection?.policyBundle, jwks: authoritySection?.trustJwks, flag: false }
        : null;
    if (
      policyLayer !== null &&
      (policyLayer.bundle === undefined || policyLayer.jwks === undefined)
    ) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        policyLayer.bundle === undefined
          ? policyLayer.flag
            ? "--policy-bundle"
            : "authority.policyBundle"
          : policyLayer.flag
            ? "--trust-jwks"
            : "authority.trustJwks",
        "your own policy needs its signed bundle and the JWKS that trusts its key",
      );
    }
    const edgeEnv: Record<string, string | undefined> = { ...env };
    if (policyLayer !== null) {
      const set = (name: string, value: string): void => {
        if (policyLayer.flag || edgeEnv[name] === undefined) edgeEnv[name] = value;
      };
      set("AGENTSAFE_EDGE_BUNDLE_SOURCE", "file");
      set("AGENTSAFE_EDGE_BUNDLE_FILE", policyLayer.bundle as string);
      set("AGENTSAFE_EDGE_BUNDLE_JWKS_PATH", policyLayer.jwks as string);
      if (edgeEnv["AGENTSAFE_EDGE_ENGINE"] === undefined)
        edgeEnv["AGENTSAFE_EDGE_ENGINE"] = "kernel";
      if (
        (edgeEnv["AGENTSAFE_EDGE_REPLAY_STORE"] ?? "memory") === "memory" &&
        edgeEnv["AGENTSAFE_EDGE_SINGLE_REPLICA"] === undefined
      ) {
        edgeEnv["AGENTSAFE_EDGE_SINGLE_REPLICA"] = "true";
      }
    }
    const keyInEnvironment =
      env[ENVIRONMENT.apiKey] !== undefined || env[`${ENVIRONMENT.apiKey}_FILE`] !== undefined;
    const keyFromCredentials = credentials !== null && !keyInEnvironment;
    const apiKeyPresent = keyInEnvironment || credentials !== null;
    const endpointGiven =
      authoritySection?.endpoint !== undefined && authoritySection.endpoint !== "local";
    const kind = resolve<AuthorityKind>(
      "authority.kind",
      [
        {
          source: "flag",
          raw:
            parseAuthority(flags.authority, "--authority") ??
            (policyFromFlags ? "EDGE" : undefined),
        },
        {
          source: "environment",
          raw: parseAuthority(env[ENVIRONMENT.authority], ENVIRONMENT.authority),
        },
        {
          source: "file",
          raw:
            parseAuthority(authoritySection?.kind, "authority.kind") ??
            (policyFromFile ? "EDGE" : undefined) ??
            (authoritySection?.endpoint === "local" ? "LOCAL" : undefined),
        },
        {
          source: apiKeyPresent ? (keyFromCredentials ? "credentials" : "environment") : "file",
          raw: apiKeyPresent || endpointGiven ? "DECIONIS" : undefined,
        },
      ],
      "LOCAL",
    );
    if (policyLayer !== null && kind !== "EDGE") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        policyLayer.flag ? "--policy-bundle" : "authority.policyBundle",
        "your own policy is decided by the edge authority: authority.kind edge, or no kind",
      );
    }
    // Your own policy with no key of the environment's: a stored login does
    // not turn it into a Decionis deployment, and nothing goes to Decionis.
    const ownPolicy =
      kind === "EDGE" &&
      !keyInEnvironment &&
      edgeEnv["AGENTSAFE_EDGE_BUNDLE_SOURCE"] === "file" &&
      edgeEnv["AGENTSAFE_EDGE_BUNDLE_JWKS_PATH"] !== undefined;
    const login = ownPolicy ? null : credentials;
    // What named each file: a flag, the file's key when the environment left
    // the variable unset, or the variable itself.
    const named = (flag: string, key: string, variable: string): string =>
      policyLayer?.flag === true
        ? flag
        : policyLayer !== null && env[variable] === undefined
          ? key
          : variable;
    const ownPolicySettings: OwnPolicySettings | null = ownPolicy
      ? {
          bundle: named("--policy-bundle", "authority.policyBundle", "AGENTSAFE_EDGE_BUNDLE_FILE"),
          jwks: named("--trust-jwks", "authority.trustJwks", "AGENTSAFE_EDGE_BUNDLE_JWKS_PATH"),
        }
      : null;
    if (kind === "LOCAL" && production) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "authority",
        "the local demo authority is refused in production; set DECIONIS_API_KEY",
      );
    }
    // Shadow is the default beside a real authority, because it changes
    // nothing downstream; the demo authority governs nothing real, so it
    // enforces by default and the terminal shows a refusal on the first try.
    const mode = resolve<GatewayMode>(
      "authority.mode",
      [
        { source: "flag", raw: parseMode(flags.mode, "--mode") },
        { source: "environment", raw: parseMode(env[ENVIRONMENT.mode], ENVIRONMENT.mode) },
        {
          source: "environment",
          raw: parseMode(env[ENVIRONMENT.legacyMode], ENVIRONMENT.legacyMode),
        },
        { source: "file", raw: parseMode(authoritySection?.mode, "authority.mode") },
      ],
      kind === "LOCAL" ? "ENFORCEMENT" : "SHADOW",
    );
    // A workspace an example provisioned without an account holds a key the
    // authority accepts in shadow only; starting it in enforcement would fail
    // every action closed, so the refusal is at start, by name.
    const provisional =
      kind !== "LOCAL" && keyFromCredentials && login !== null && login.provisional === true;
    if (provisional && mode === "ENFORCEMENT") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "authority.mode",
        "the stored login is a provisional workspace, which evaluates in shadow only; run agentsafe login with a key from your Decionis organization to enforce",
      );
    }
    const failurePolicy = resolve<FailurePolicy>(
      "authority.failurePolicy",
      [
        { source: "flag", raw: parseFailurePolicy(flags.failurePolicy, "--failure-policy") },
        {
          source: "environment",
          raw: parseFailurePolicy(env[ENVIRONMENT.failurePolicy], ENVIRONMENT.failurePolicy),
        },
        {
          source: "file",
          raw: parseFailurePolicy(authoritySection?.failurePolicy, "authority.failurePolicy"),
        },
      ],
      "FAIL_CLOSED",
    );
    const endpointRaw = resolve<string>(
      "authority.endpoint",
      [
        { source: "environment", raw: env[ENVIRONMENT.endpoint] },
        { source: "file", raw: endpointGiven ? authoritySection?.endpoint : undefined },
        { source: "credentials", raw: login?.endpoint ?? undefined },
      ],
      DEFAULT_AUTHORITY_ENDPOINT,
    );
    const allowInsecureLoopback = resolve(
      "authority.allowInsecureLoopback",
      [
        {
          source: "environment",
          raw: parseBoolean(
            env[ENVIRONMENT.allowInsecureLoopback],
            ENVIRONMENT.allowInsecureLoopback,
          ),
        },
        { source: "file", raw: authoritySection?.allowInsecureLoopback },
      ],
      false,
    );
    if (allowInsecureLoopback && production) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        ENVIRONMENT.allowInsecureLoopback,
        "forbidden in production",
      );
    }
    const endpoint =
      kind === "LOCAL" || ownPolicy
        ? "local"
        : GatewayConfigLoader.authorityUrl(
            endpointRaw,
            "authority.endpoint",
            allowInsecureLoopback,
          );
    const tenantRaw = resolve<string | null>(
      "authority.tenantId",
      [
        { source: "environment", raw: env[ENVIRONMENT.tenantId]?.trim() },
        { source: "file", raw: authoritySection?.tenantId },
        { source: "credentials", raw: login?.tenantId ?? undefined },
      ],
      null,
    );
    // The edge authority hands escalations, and what it cannot decide, to
    // Decionis, and fetches its bundles there: it needs the same key and organization.
    if (kind !== "LOCAL" && !ownPolicy && !apiKeyPresent) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        ENVIRONMENT.apiKey,
        "a Decionis key, or run agentsafe login",
      );
    }
    if (kind !== "LOCAL" && !ownPolicy && tenantRaw === null) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        ENVIRONMENT.tenantId,
        "the key's organization id",
      );
    }
    if (kind !== "LOCAL" && tenantRaw !== null && !z.string().uuid().safeParse(tenantRaw).success) {
      throw new GatewayConfigError("CONFIG_INVALID", ENVIRONMENT.tenantId, "a UUID");
    }
    const tenantId = kind === "LOCAL" ? LOCAL_TENANT_ID : (tenantRaw ?? LOCAL_TENANT_ID);
    const loadedEdge = EdgeConfigLoader.load({
      prefix: "AGENTSAFE_EDGE",
      env: edgeEnv,
      enabled: kind === "EDGE",
      selector: "authority.kind",
      selected: kind.toLowerCase(),
      // The bundles are issued to the organization the key belongs to.
      defaultOrgId: tenantId,
      // Native records are queued on disk beside the evidence chain.
      journal: {
        setting: ENVIRONMENT.evidenceDir,
        given:
          (env[ENVIRONMENT.evidenceDir]?.trim() ?? "") !== "" ||
          file?.evidence?.journalDir !== undefined,
      },
      fail: (setting, detail) => {
        throw new GatewayConfigError("CONFIG_INVALID", setting, detail);
      },
    });
    const edge = ownPolicy ? GatewayConfigLoader.ownPolicyEdge(loadedEdge, edgeEnv) : loadedEdge;
    // Every intent this gateway captures names the key's organization, and the
    // module refuses a decision about another organization's intent: a bundle
    // issued to anyone else would hand every decision to Decionis, or block it.
    if (edge !== null && edge.orgId !== tenantId) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "AGENTSAFE_EDGE_ORG_ID",
        `the bundles must be issued to ${ENVIRONMENT.tenantId}, the organization every intent names`,
      );
    }
    const timeoutMs = resolve(
      "authority.timeoutMs",
      [
        {
          source: "environment",
          raw: parseInteger(env[ENVIRONMENT.timeoutMs], ENVIRONMENT.timeoutMs, 15_000),
        },
        { source: "file", raw: authoritySection?.timeoutMs },
      ],
      DEFAULT_TIMEOUT_MS,
    );

    const routes = (file?.interception?.routes ?? []).map((route, index): RouteConfig => {
      const routeFailure = parseFailurePolicy(
        route.failurePolicy,
        `interception.routes[${index}].failurePolicy`,
      );
      // Money out fails closed on every path: a route that releases money is
      // never forwarded ungoverned, so failing it open is refused by name.
      if (route.exposure !== undefined && routeFailure === "FAIL_OPEN") {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          `interception.routes[${index}].failurePolicy`,
          "a route that releases money (exposure) always fails closed",
        );
      }
      const namespaces = route.xml?.namespaces ?? {};
      const namespaceProblem = namespaceNamesProblem(namespaces);
      if (route.xml !== undefined && namespaceProblem !== null) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          `interception.routes[${index}].xml.namespaces`,
          namespaceProblem,
        );
      }
      // The exposure reader takes amounts from JSON bodies only; a route that
      // releases money and is written in XML would be refused on every call.
      if (route.xml !== undefined && route.exposure !== undefined) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          `interception.routes[${index}].xml`,
          "a route that releases money (exposure) reads JSON bodies only",
        );
      }
      return {
        path: route.path,
        action: route.action,
        methods: route.methods ?? [...CONSEQUENTIAL_METHODS],
        ...(route.policyId === undefined ? {} : { policyId: route.policyId }),
        ...(route.policyVersion === undefined ? {} : { policyVersion: route.policyVersion }),
        ...(route.exposure === undefined ? {} : { exposure: exposureDeclaration(route.exposure) }),
        ...(routeFailure === undefined ? {} : { failurePolicy: routeFailure }),
        ...(route.xml === undefined ? {} : { xml: { namespaces } }),
      };
    });
    sources["interception.routes"] = file?.interception?.routes === undefined ? "default" : "file";
    const unmatched = resolve<UnmatchedPolicy>(
      "interception.unmatched",
      [
        {
          source: "environment",
          raw: parseUnmatched(env[ENVIRONMENT.unmatched], ENVIRONMENT.unmatched),
        },
        {
          source: "file",
          raw: parseUnmatched(file?.interception?.unmatched, "interception.unmatched"),
        },
      ],
      "GOVERN",
    );
    const maxBodyBytes = resolve(
      "interception.maxBodyBytes",
      [{ source: "file", raw: file?.interception?.maxBodyBytes }],
      DEFAULT_MAX_BODY_BYTES,
    );
    const maxEmbeddedBodyBytes = resolve(
      "interception.maxEmbeddedBodyBytes",
      [{ source: "file", raw: file?.interception?.maxEmbeddedBodyBytes }],
      Math.min(DEFAULT_MAX_EMBEDDED_BODY_BYTES, maxBodyBytes),
    );
    if (maxEmbeddedBodyBytes > maxBodyBytes) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.maxEmbeddedBodyBytes",
        "at most interception.maxBodyBytes",
      );
    }
    const principalHeader = resolve<string | null>(
      "interception.principalHeader",
      [
        { source: "environment", raw: env[ENVIRONMENT.principalHeader]?.trim() },
        { source: "file", raw: file?.interception?.principalHeader },
      ],
      null,
    );

    const profile = resolve<string | null>(
      "interception.profile",
      [
        { source: "environment", raw: env[ENVIRONMENT.profile]?.trim() || undefined },
        { source: "file", raw: file?.interception?.profile },
      ],
      null,
    );
    if (profile !== null && ApiProfiles.get(profile) === null) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.profile",
        `one of ${ApiProfiles.ids().join(", ")}`,
      );
    }

    const privacy = resolve<PrivacyMode>(
      "interception.privacy",
      [
        { source: "environment", raw: parsePrivacy(env[ENVIRONMENT.privacy], ENVIRONMENT.privacy) },
        {
          source: "file",
          raw: parsePrivacy(file?.interception?.privacy, "interception.privacy"),
        },
      ],
      "FULL",
    );
    if (privacy === "FACTS") {
      GatewayConfigLoader.factsOnly(
        profile,
        routes,
        principalHeader,
        sources["interception.unmatched"] === "default" ? null : unmatched,
      );
    }
    const digestKeyFile = file?.interception?.digestKeyFile ?? null;
    if (digestKeyFile !== null) {
      if (privacy !== "FACTS") {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "interception.digestKeyFile",
          "only with privacy: facts, whose digests it keys",
        );
      }
      if (!isAbsolute(digestKeyFile)) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "interception.digestKeyFile",
          "an absolute path",
        );
      }
    }

    const subject = GatewayConfigLoader.subject(file, allowInsecureLoopback, sources);
    const mcp = GatewayConfigLoader.mcp(file, env, sources, principalHeader, mode);
    // A hosted gateway runs as replicas behind a balancer that keeps no
    // affinity, so a session must be one any replica can continue.
    if (mcp !== null && hosted && mcp.sessionKeyFile === null) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "mcp.sessionKeyFile",
        `a hosted gateway's /mcp needs a session key every replica shares (${ENVIRONMENT.mcpSessionKeyFile})`,
      );
    }
    // A public-only gateway reaches its MCP server under the same rule as its upstream.
    if (mcp !== null && upstreamPublicOnly) {
      const host = new URL(mcp.upstream).hostname;
      if (
        !mcp.upstream.startsWith("https:") ||
        EgressPolicy.isLoopbackHost(host) ||
        EgressPolicy.hostAddressRefused(host, true)
      ) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "mcp.upstream",
          "a public-only gateway's MCP server must be https at a public host",
        );
      }
    }
    const containment = GatewayConfigLoader.containmentTargets(
      resolve<readonly string[] | null>(
        "containment.targets",
        [
          {
            source: "environment",
            raw: env[ENVIRONMENT.containmentTargets]
              ?.split(",")
              .map((value) => value.trim())
              .filter((value) => value !== ""),
          },
          { source: "file", raw: file?.containment?.targets },
        ],
        null,
      ) ?? [],
    );
    const acceptance = GatewayConfigLoader.acceptance(env, file, resolve);
    // Scoping is only as good as what it covers, so pinning subjects with a
    // profile refuses what the profile cannot check unless the file says not.
    const refuseUnknownReads = resolve(
      "interception.refuseUnknownReads",
      [{ source: "file", raw: file?.interception?.refuseUnknownReads }],
      subject !== null && profile !== null,
    );
    if (refuseUnknownReads && (subject === null || profile === null)) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.refuseUnknownReads",
        "needs subject and interception.profile: reads are checked against a session",
      );
    }

    // The tenant key and the subject session headers are the gateway's own
    // credentials: they are stripped before forwarding, and the value of a
    // principal header is sent to the authority, so none of them can be the
    // header that names a principal.
    const ownCredential = [
      TENANT_KEY_HEADER,
      SESSION_HEADER,
      SUBJECT_TOKEN_HEADER,
      GATEWAY_TOKEN_HEADER,
    ].find((header) => header === principalHeader?.toLowerCase());
    if (ownCredential !== undefined) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.principalHeader",
        `${ownCredential} is the gateway's own credential`,
      );
    }
    const tenantKeys = GatewayConfigLoader.tenantKeys(
      resolve<readonly string[] | null>(
        "tenantKeyDigests",
        [
          {
            source: "environment",
            raw: env[ENVIRONMENT.tenantKeyDigests]
              ?.split(",")
              .map((value) => value.trim())
              .filter((value) => value !== ""),
          },
          { source: "file", raw: file?.gateway?.tenantKeyDigests },
        ],
        null,
      ) ?? [],
    );
    const hostedTenant = env[ENVIRONMENT.hostedTenant]?.trim() || null;
    if (hostedTenant !== null && (!hosted || !HOSTED_TENANT.test(hostedTenant))) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        ENVIRONMENT.hostedTenant,
        "a lower-case DNS label, on a hosted gateway",
      );
    }
    GatewayConfigLoader.requireTenantKey(tenantKeys, hosted);
    const hostedDedicated = resolve(
      "hostedDedicated",
      [
        {
          source: "environment",
          raw: parseBoolean(env[ENVIRONMENT.hostedDedicated], ENVIRONMENT.hostedDedicated),
        },
      ],
      false,
    );
    if (hostedDedicated && !hosted) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        ENVIRONMENT.hostedDedicated,
        "on a hosted gateway",
      );
    }
    // The proof binds the hosted tenant and the organization its key belongs
    // to, so it means nothing on a gateway that has neither.
    const proofRequired = resolve(
      "upstream.proofRequired",
      [
        {
          source: "environment",
          raw: parseBoolean(
            env[ENVIRONMENT.upstreamProofRequired],
            ENVIRONMENT.upstreamProofRequired,
          ),
        },
      ],
      false,
    );
    if (proofRequired && (!hosted || hostedTenant === null || kind !== "DECIONIS")) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        ENVIRONMENT.upstreamProofRequired,
        `a hosted gateway with ${ENVIRONMENT.hostedTenant} and a Decionis organization in ${ENVIRONMENT.tenantId}`,
      );
    }

    const credential = GatewayConfigLoader.upstreamCredential(env, file, principalHeader, resolve);
    const gatewayToken = GatewayConfigLoader.gatewayToken(env, file, resolve);
    // A gateway that holds the upstream's credential is the agent's only way
    // in, so with subjects pinned, a call it cannot check is never let through.
    if (credential !== null && subject !== null && !refuseUnknownReads) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.refuseUnknownReads",
        "a gateway that holds the upstream credential and pins subjects refuses what it cannot check",
      );
    }
    // A hosted gateway runs on Decionis's side, so the edge module, which
    // decides inside the customer's own deployment, has no place in it.
    if (hosted && kind === "EDGE") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "authority.kind",
        "a hosted gateway decides with Decionis; the edge authority runs in your own deployment",
      );
    }
    // Hosted enforcement is the tenant's opt-in, and runs only where every
    // control its design asks for is on (design.agentsafe-hosted-shadow.md
    // §14): a process of its own, a Decionis organization, failing closed, a
    // proven upstream, a credential the gateway holds in place of the agent,
    // and evidence written before anything executes.
    if (hosted && mode === "ENFORCEMENT") {
      GatewayConfigLoader.requireHostedEnforcement({
        dedicated: hostedDedicated,
        tenant: hostedTenant,
        kind,
        failurePolicy,
        routesFailingOpen: routes.flatMap((route, index) =>
          route.failurePolicy === "FAIL_OPEN" ? [index] : [],
        ),
        proofRequired,
        credential,
        evidence: file?.evidence?.enabled ?? true,
      });
    }

    const rateLimit =
      resolve<RateLimit | null>(
        "rateLimit",
        [
          { source: "environment", raw: GatewayConfigLoader.rateLimitFromEnvironment(env) },
          { source: "file", raw: file?.gateway?.rateLimit },
        ],
        null,
      ) ?? (hosted ? HOSTED_DEFAULT_RATE_LIMIT : null);

    const escalation = GatewayConfigLoader.escalation(file, env, mode, kind, resolve);
    if (ownPolicy) {
      GatewayConfigLoader.refuseOwnPolicyNeeds({
        exposureRoutes: routes.flatMap((route, index) =>
          route.exposure === undefined ? [] : [index],
        ),
        acceptance: acceptance !== null,
        escalation,
      });
    }
    const holds = GatewayConfigLoader.holds(file, mode, escalation);
    const required: SecretName[] = [];
    if (kind !== "LOCAL" && !ownPolicy) required.push("DECIONIS_API_KEY");
    if (edge?.replay.store === "postgres") required.push("AGENTSAFE_EDGE_REPLAY_DATABASE_URL");
    if (edge?.usage.signing === true) required.push("AGENTSAFE_EDGE_USAGE_SIGNING_KEY");
    if (edge?.records.mode === "federate") required.push("AGENTSAFE_EDGE_RECORDS_SIGNING_KEY");
    if (credential !== null) required.push("DOWNSTREAM_CREDENTIAL");
    if (mcp?.credential) required.push(MCP_UPSTREAM_CREDENTIAL_SECRET);
    if (mcp?.sessionKeyFile) required.push(MCP_SESSION_KEY_SECRET);
    if (gatewayToken !== null) required.push(GATEWAY_TOKEN_SECRET);
    if (acceptance !== null) required.push(ACCEPTANCE_KEY_SECRET, ACCEPTANCE_TOKEN_SECRET);
    if (escalation.mode === "DIRECT") required.push("PRESENCE_API_KEY");

    const verbose = resolve(
      "output.verbose",
      [
        { source: "flag", raw: flags.verbose === true ? true : undefined },
        {
          source: "environment",
          raw:
            env[ENVIRONMENT.logLevel] === undefined
              ? undefined
              : env[ENVIRONMENT.logLevel]?.trim().toLowerCase() === "debug",
        },
        { source: "file", raw: file?.output?.verbose },
      ],
      false,
    );
    const format = resolve<OutputFormat>(
      "output.format",
      [
        { source: "flag", raw: flags.json === true ? "JSON" : undefined },
        {
          source: "environment",
          raw:
            env[ENVIRONMENT.logFormat] === undefined
              ? undefined
              : env[ENVIRONMENT.logFormat]?.trim().toLowerCase() === "json"
                ? "JSON"
                : "HUMAN",
        },
        {
          source: "file",
          raw:
            file?.output?.format === undefined
              ? undefined
              : file.output.format === "json"
                ? "JSON"
                : "HUMAN",
        },
      ],
      production ? "JSON" : "HUMAN",
    );

    return {
      listen,
      hosted,
      hostedTenant,
      hostedDedicated,
      tenantKeys,
      rateLimit,
      upstream: {
        url: upstreamUrl,
        insecure: upstreamInsecure,
        publicOnly: upstreamPublicOnly,
        proofRequired,
        credential,
        gatewayToken,
        system: resolve(
          "upstream.system",
          [
            { source: "environment", raw: env[ENVIRONMENT.system]?.trim() },
            { source: "file", raw: file?.gateway?.system },
          ],
          new URL(upstreamUrl).host,
        ),
        environment: resolve(
          "upstream.environment",
          [
            { source: "environment", raw: env[ENVIRONMENT.environment]?.trim() },
            { source: "file", raw: file?.gateway?.environment },
          ],
          production ? "production" : "local",
        ),
        timeoutMs: resolve(
          "upstream.timeoutMs",
          [
            {
              source: "environment",
              raw: parseInteger(
                env[ENVIRONMENT.upstreamTimeoutMs],
                ENVIRONMENT.upstreamTimeoutMs,
                120_000,
              ),
            },
            { source: "file", raw: file?.gateway?.upstreamTimeoutMs },
          ],
          DEFAULT_UPSTREAM_TIMEOUT_MS,
        ),
        maxResponseBytes: MAX_BODY_BYTES,
      },
      authority: {
        kind,
        endpoint,
        mode,
        failurePolicy,
        tenantId,
        timeoutMs,
        allowInsecureLoopback,
        provisional,
        edge,
        ownPolicy,
        ownPolicySettings,
      },
      boundary: {
        id: resolve<string | null>(
          "boundary.id",
          [
            { source: "environment", raw: env[ENVIRONMENT.boundaryId]?.trim() },
            { source: "file", raw: file?.boundary?.id },
          ],
          null,
        ),
      },
      guardrail: GatewayConfigLoader.guardrail(
        resolve<string | null>(
          "guardrail.provider",
          [
            {
              source: "environment",
              raw: env[ENVIRONMENT.guardrailProvider]?.trim().toLowerCase(),
            },
            { source: "file", raw: file?.guardrail?.provider },
          ],
          null,
        ),
        resolve<string | null>(
          "guardrail.guardrailId",
          [
            { source: "environment", raw: env[ENVIRONMENT.guardrailId]?.trim() },
            { source: "file", raw: file?.guardrail?.guardrailId },
          ],
          null,
        ),
        resolve<string | null>(
          "guardrail.guardrailVersion",
          [
            { source: "environment", raw: env[ENVIRONMENT.guardrailVersion]?.trim() },
            { source: "file", raw: file?.guardrail?.guardrailVersion },
          ],
          null,
        ),
        resolve<string | null>(
          "guardrail.region",
          [
            { source: "environment", raw: env[ENVIRONMENT.guardrailRegion]?.trim() },
            { source: "file", raw: file?.guardrail?.region },
          ],
          null,
        ),
        file?.guardrail?.webIdentity ?? null,
        file?.guardrail?.timeoutMs ?? DEFAULT_GUARDRAIL_TIMEOUT_MS,
        file?.guardrail?.maxChars ?? DEFAULT_GUARDRAIL_MAX_CHARS,
      ),
      interception: {
        http: resolve(
          "interception.http",
          [{ source: "file", raw: file?.interception?.http }],
          true,
        ),
        routes,
        unmatched,
        maxBodyBytes,
        maxEmbeddedBodyBytes,
        principalHeader: principalHeader === null ? null : principalHeader.toLowerCase(),
        profile,
        privacy,
        digestKeyFile,
        refuseUnknownReads,
        observeRefusals: resolve(
          "interception.observeRefusals",
          [{ source: "file", raw: file?.interception?.observeRefusals }],
          true,
        ),
        refusalWindowMs: resolve(
          "interception.refusalWindowMs",
          [{ source: "file", raw: file?.interception?.refusalWindowMs }],
          DEFAULT_REFUSAL_WINDOW_MS,
        ),
      },
      subject,
      mcp,
      containment: { targets: containment },
      acceptance,
      actor: {
        id: resolve(
          "actor.id",
          [
            { source: "environment", raw: env[ENVIRONMENT.actorId]?.trim() },
            { source: "file", raw: file?.actor?.id },
          ],
          "agentsafe-gateway",
        ),
        type: resolve(
          "actor.type",
          [
            { source: "environment", raw: env[ENVIRONMENT.actorType]?.trim() },
            { source: "file", raw: file?.actor?.type },
          ],
          "GATEWAY",
        ),
        runtime: `agentsafe/${input.version}`,
      },
      intentTtlSeconds: resolve(
        "intentTtlSeconds",
        [{ source: "file", raw: file?.holds?.ttlSeconds ?? file?.intentTtlSeconds }],
        DEFAULT_INTENT_TTL_SECONDS,
      ),
      holds,
      shadowVerdictWaitMs: resolve(
        "shadow.verdictWaitMs",
        [
          {
            source: "environment",
            raw: GatewayConfigLoader.verdictWait(env[ENVIRONMENT.shadowVerdictWaitMs]),
          },
          { source: "file", raw: file?.shadow?.verdictWaitMs },
        ],
        0,
      ),
      escalation,
      evidence: {
        enabled: resolve(
          "evidence.enabled",
          [{ source: "file", raw: file?.evidence?.enabled }],
          true,
        ),
        journalDir: resolve<string | null>(
          "evidence.journalDir",
          [
            { source: "environment", raw: env[ENVIRONMENT.evidenceDir]?.trim() },
            { source: "file", raw: file?.evidence?.journalDir },
          ],
          null,
        ),
        observer: resolve<string | null>(
          "evidence.observer",
          [{ source: "file", raw: file?.evidence?.observer }],
          null,
        ),
      },
      output: { format, verbose },
      production,
      secrets: { required },
      sources,
    };
  }

  /** Each declared containment target as `name=host:port`, refused by setting when it is not one. */
  private static containmentTargets(values: readonly string[]): readonly ContainmentTarget[] {
    if (values.length > 64) {
      throw new GatewayConfigError("CONFIG_INVALID", "containment.targets", "at most 64 targets");
    }
    return values.map((value) => {
      try {
        return parseTarget(value);
      } catch {
        throw new GatewayConfigError("CONFIG_INVALID", "containment.targets", "name=host:port");
      }
    });
  }

  /**
   * The subject section, when there is one: an issuer, an audience and a key
   * set, on disk or at an address the guarded egress fetches. The address is
   * https, or loopback with the authority's loopback allowance.
   */
  private static subject(
    file: GatewayFile | null,
    allowInsecureLoopback: boolean,
    sources: Record<string, ConfigSource>,
  ): SubjectConfig | null {
    const section = file?.subject;
    sources["subject"] = section === undefined ? "default" : "file";
    if (section === undefined) return null;
    if (section.jwksFile === undefined && section.jwksUrl === undefined) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        "subject.jwksFile",
        "subject.jwksFile or subject.jwksUrl: the identity provider's keys",
      );
    }
    return {
      issuer: section.issuer,
      audience: section.audience,
      jwksFile: section.jwksFile ?? null,
      jwksUrl:
        section.jwksUrl === undefined
          ? null
          : GatewayConfigLoader.authorityUrl(
              section.jwksUrl,
              "subject.jwksUrl",
              allowInsecureLoopback,
            ),
      claim: section.claim ?? "sub",
      sessionTtlSeconds: section.sessionTtlSeconds ?? DEFAULT_SESSION_TTL_SECONDS,
    };
  }

  /**
   * The `mcp` section, when there is one. Its upstream follows the gateway
   * upstream's URL rule, and its credential header the same rule as the
   * gateway's; the profile and the credential are files, named absolutely.
   */
  private static mcp(
    file: GatewayFile | null,
    env: Readonly<Record<string, string | undefined>>,
    sources: Record<string, ConfigSource>,
    principalHeader: string | null,
    mode: GatewayMode,
  ): McpGatewayConfig | null {
    const section = file?.mcp;
    sources["mcp"] = section === undefined ? "default" : "file";
    if (section === undefined) return null;
    const upstream = checkedUpstreamUrl(
      section.upstream,
      section.upstreamInsecure ?? false,
      "mcp.upstream",
    );
    if (!isAbsolute(section.profile)) {
      throw new GatewayConfigError("CONFIG_INVALID", "mcp.profile", "an absolute path");
    }
    let credential: McpGatewayConfig["credential"] = null;
    if (section.upstreamCredential !== undefined) {
      const header = section.upstreamCredential.header.toLowerCase();
      if (!credentialHeaderAllowed(header, principalHeader)) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "mcp.upstreamCredential.header",
          "a header the gateway neither sets nor sends to the authority, such as authorization or x-api-key",
        );
      }
      if (!isAbsolute(section.upstreamCredential.file)) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "mcp.upstreamCredential.file",
          "an absolute path",
        );
      }
      credential = { header, file: section.upstreamCredential.file };
    }
    const forwardHeader = GatewayConfigLoader.mcpForwardHeader(
      section.forwardHeader,
      principalHeader,
      mode,
      credential,
    );
    // The environment names the key for a host's every tenant; a file names its own.
    const sessionKeyFile =
      env[ENVIRONMENT.mcpSessionKeyFile]?.trim() || section.sessionKeyFile || null;
    if (sessionKeyFile !== null && !isAbsolute(sessionKeyFile)) {
      throw new GatewayConfigError("CONFIG_INVALID", "mcp.sessionKeyFile", "an absolute path");
    }
    const allowedOrigins = (section.allowedOrigins ?? []).map((origin) => {
      let parsed: URL | null = null;
      try {
        parsed = new URL(origin);
      } catch {
        parsed = null;
      }
      if (parsed === null || parsed.origin === "null" || parsed.origin !== origin) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "mcp.allowedOrigins",
          "origins as a browser sends them: scheme, host and port, no path",
        );
      }
      return origin;
    });
    return {
      upstream,
      profile: section.profile,
      reads: [...new Set(section.read ?? [])],
      credential,
      allowedOrigins,
      maxSessions: section.maxSessions ?? DEFAULT_MCP_SESSIONS,
      sessionIdleMs: (section.sessionIdleSeconds ?? DEFAULT_MCP_SESSION_IDLE_SECONDS) * 1_000,
      sessionKeyFile,
      sessionMaxAgeMs:
        (section.sessionMaxAgeSeconds ?? DEFAULT_MCP_SESSION_MAX_AGE_SECONDS) * 1_000,
      forwardHeader,
      profileSha256: section.profileSha256 ?? null,
    };
  }

  /**
   * The caller's header `/mcp` passes on to the MCP server, when one is
   * named: in shadow only, since in enforcement the gateway holds the
   * server's credential and the agent never does; never beside the
   * gateway's own credential, and never a header the gateway sets or sends
   * to the authority.
   */
  private static mcpForwardHeader(
    named: string | undefined,
    principalHeader: string | null,
    mode: GatewayMode,
    credential: McpGatewayConfig["credential"],
  ): string | null {
    if (named === undefined) return null;
    const header = named.toLowerCase();
    if (mode !== "SHADOW") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "mcp.forwardHeader",
        "shadow only: in enforcement the gateway holds the MCP server's credential (mcp.upstreamCredential)",
      );
    }
    if (credential !== null) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "mcp.forwardHeader",
        "the caller's credential or the gateway's, not both",
      );
    }
    if (!credentialHeaderAllowed(header, principalHeader)) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "mcp.forwardHeader",
        "a header the gateway neither sets nor sends to the authority, such as authorization or x-api-key",
      );
    }
    return header;
  }

  /**
   * Facts-only mode sends the authority a profile's operation and facts, so
   * it governs by a profile alone. Every setting that would put a raw part of
   * the request in front of the authority, or govern a call no operation
   * names, is refused by name rather than quietly overridden: a route (its
   * target is the raw path), a principal header (a raw header value), and an
   * explicit passthrough of unmatched calls (facts-only refuses them).
   */
  private static factsOnly(
    profile: string | null,
    routes: readonly RouteConfig[],
    principalHeader: string | null,
    unmatched: UnmatchedPolicy | null,
  ): void {
    if (profile === null) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        "interception.profile",
        "facts-only privacy governs by an API profile's operations",
      );
    }
    if (routes.length > 0) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.routes",
        "facts-only privacy governs by the profile alone; a route sends the raw path",
      );
    }
    if (principalHeader !== null) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.principalHeader",
        "facts-only privacy sends no header value; name the agent in actor.id",
      );
    }
    if (unmatched === "PASSTHROUGH") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.unmatched",
        "facts-only privacy refuses a call no profile operation names",
      );
    }
  }

  /** The file's shape, refused by the name of the first key that is wrong. */
  private static file(raw: unknown): GatewayFile | null {
    if (raw === null || raw === undefined) return null;
    const parsed = GatewayFileSchema.safeParse(raw);
    if (parsed.success) return parsed.data;
    const issue = parsed.error.issues[0];
    const path = issue === undefined || issue.path.length === 0 ? "version" : issue.path.join(".");
    throw new GatewayConfigError("CONFIG_INVALID", path, issue?.message ?? null);
  }

  /**
   * The upstream is where authorized requests go. TLS is the default; a
   * loopback address may be plain, and anything else may be plain only when
   * the configuration says the network protects that hop.
   */
  /** Both rate variables or neither: a rate without a burst, or the reverse, is refused by name. */
  private static rateLimitFromEnvironment(
    env: Readonly<Record<string, string | undefined>>,
  ): RateLimit | undefined {
    const rps = env[ENVIRONMENT.rateLimitRps]?.trim();
    const burst = env[ENVIRONMENT.rateLimitBurst]?.trim();
    if (rps === undefined && burst === undefined) return undefined;
    const rate = Number(rps);
    if (rps === undefined || rps === "" || !Number.isFinite(rate) || rate <= 0 || rate > 10_000) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        ENVIRONMENT.rateLimitRps,
        "requests per second, above 0 and at most 10000, with AGENTSAFE_RATE_LIMIT_BURST",
      );
    }
    if (
      burst === undefined ||
      !/^\d{1,6}$/.test(burst) ||
      Number(burst) < 1 ||
      Number(burst) > 100_000
    ) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        ENVIRONMENT.rateLimitBurst,
        "a whole number from 1 to 100000, with AGENTSAFE_RATE_LIMIT_RPS",
      );
    }
    return { requestsPerSecond: rate, burst: Number(burst) };
  }

  /**
   * The tenant keys a running gateway may be given in place of its own: held
   * to the same rule as the configuration's, one or two distinct digests,
   * and at least one when it is hosted.
   */
  public static admittedKeys(digests: readonly string[], hosted: boolean): readonly string[] {
    const keys = GatewayConfigLoader.tenantKeys(digests);
    GatewayConfigLoader.requireTenantKey(keys, hosted);
    return keys;
  }

  /**
   * The upstream credential the gateway presents, from the environment or
   * the file: a header and the file holding its value, both or neither. The
   * header is one a credential can travel in without the gateway setting or
   * dropping it, and never one whose value reaches the authority.
   */
  private static upstreamCredential(
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    principalHeader: string | null,
    resolve: <T>(name: string, layers: readonly Layer<T>[], fallback: T) => T,
  ): { readonly header: string; readonly file: string } | null {
    const header = resolve<string | null>(
      "upstream.credential.header",
      [
        {
          source: "environment",
          raw: env[ENVIRONMENT.upstreamCredentialHeader]?.trim() || undefined,
        },
        { source: "file", raw: file?.gateway?.upstreamCredential?.header },
      ],
      null,
    );
    const path = resolve<string | null>(
      "upstream.credential.file",
      [
        {
          source: "environment",
          raw: env[ENVIRONMENT.upstreamCredentialFile]?.trim() || undefined,
        },
        { source: "file", raw: file?.gateway?.upstreamCredential?.file },
      ],
      null,
    );
    if (header === null && path === null) return null;
    if (header === null || path === null) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        header === null ? ENVIRONMENT.upstreamCredentialHeader : ENVIRONMENT.upstreamCredentialFile,
        "an upstream credential needs its header and the file holding its value",
      );
    }
    const name = header.toLowerCase();
    if (!credentialHeaderAllowed(name, principalHeader)) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "upstream.credential.header",
        "a header the gateway neither sets nor sends to the authority, such as authorization or x-api-key",
      );
    }
    if (!isAbsolute(path)) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "upstream.credential.file",
        "an absolute path",
      );
    }
    return { header: name, file: path };
  }

  /**
   * An acceptance run's key and operator token, from the environment or the
   * file: both or neither, each an absolute path. One without the other is
   * refused, because a key with no way to ask for a run signs nothing, and a
   * token with nothing to sign opens runs that cannot close.
   */
  private static acceptance(
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    resolve: <T>(name: string, layers: readonly Layer<T>[], fallback: T) => T,
  ): GatewayConfig["acceptance"] {
    const path = (name: string, environment: string, fromFile: string | undefined) =>
      resolve<string | null>(
        name,
        [
          { source: "environment", raw: env[environment]?.trim() || undefined },
          { source: "file", raw: fromFile },
        ],
        null,
      );
    const key = path(
      "acceptance.key.file",
      ENVIRONMENT.acceptanceKeyFile,
      file?.acceptance?.key?.file,
    );
    const token = path(
      "acceptance.operatorToken.file",
      ENVIRONMENT.acceptanceTokenFile,
      file?.acceptance?.operatorToken?.file,
    );
    if (key === null && token === null) return null;
    for (const [name, value] of [
      ["acceptance.key.file", key],
      ["acceptance.operatorToken.file", token],
    ] as const) {
      if (value === null) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          name,
          "both acceptance.key and acceptance.operatorToken, or neither",
        );
      }
      if (!isAbsolute(value))
        throw new GatewayConfigError("CONFIG_INVALID", name, "an absolute path");
    }
    return {
      key: { file: key! },
      operatorToken: { file: token! },
      kid: resolve<string | null>(
        "acceptance.kid",
        [{ source: "file", raw: file?.acceptance?.kid }],
        null,
      ),
    };
  }

  /**
   * The file holding the gateway's own token, from the environment or the
   * file: an absolute path, or none. The header it travels in is fixed, so
   * nothing about it can collide with what the authority reads.
   */
  private static gatewayToken(
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    resolve: <T>(name: string, layers: readonly Layer<T>[], fallback: T) => T,
  ): { readonly file: string } | null {
    const path = resolve<string | null>(
      "upstream.gatewayToken.file",
      [
        { source: "environment", raw: env[ENVIRONMENT.gatewayTokenFile]?.trim() || undefined },
        { source: "file", raw: file?.gateway?.gatewayToken?.file },
      ],
      null,
    );
    if (path === null) return null;
    if (!isAbsolute(path)) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "upstream.gatewayToken.file",
        "an absolute path",
      );
    }
    return { file: path };
  }

  /** Every control hosted enforcement needs, refused by the first one missing, by name. */
  private static requireHostedEnforcement(facts: {
    readonly dedicated: boolean;
    readonly tenant: string | null;
    readonly kind: AuthorityKind;
    readonly failurePolicy: FailurePolicy;
    /** The routes whose own failure policy is `FAIL_OPEN`, by index. */
    readonly routesFailingOpen: readonly number[];
    readonly proofRequired: boolean;
    readonly credential: { readonly header: string; readonly file: string } | null;
    readonly evidence: boolean;
  }): void {
    if (!facts.dedicated) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        ENVIRONMENT.hostedDedicated,
        "a hosted gateway enforces only in a process of its own: agentsafe host --tenant",
      );
    }
    if (facts.tenant === null) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        ENVIRONMENT.hostedTenant,
        "the tenant a hosted gateway enforces for",
      );
    }
    if (facts.kind !== "DECIONIS") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "authority",
        "a hosted gateway enforces against a Decionis organization",
      );
    }
    if (facts.failurePolicy !== "FAIL_CLOSED") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "authority.failurePolicy",
        "a hosted gateway enforces fail-closed",
      );
    }
    const open = facts.routesFailingOpen[0];
    if (open !== undefined) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        `interception.routes[${open}].failurePolicy`,
        "a hosted gateway enforces fail-closed, on every route",
      );
    }
    if (!facts.proofRequired) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        ENVIRONMENT.upstreamProofRequired,
        "a hosted gateway enforces only for an upstream that proves it is the tenant's",
      );
    }
    if (facts.credential === null) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        "upstream.credential",
        "a hosted gateway that enforces holds the upstream credential, so the agent cannot go around it",
      );
    }
    if (!facts.evidence) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "evidence.enabled",
        "a hosted gateway that enforces writes evidence before execution",
      );
    }
  }

  /** Hosted, the tenant is the only caller the gateway admits, from day one. */
  private static requireTenantKey(keys: readonly string[], hosted: boolean): void {
    if (hosted && keys.length === 0) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        "tenantKeyDigests",
        `${ENVIRONMENT.tenantKeyDigests} or gateway.tenantKeyDigests: a hosted gateway admits only its tenant`,
      );
    }
  }

  /** One or two distinct `sha256:` digests, lower-case hex; anything else is refused by name. */
  private static tenantKeys(digests: readonly string[]): readonly string[] {
    if (
      digests.length > 2 ||
      new Set(digests).size !== digests.length ||
      !digests.every((digest) => TENANT_KEY_DIGEST.test(digest))
    ) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "tenantKeyDigests",
        "one or two distinct sha256:<64 hex> digests",
      );
    }
    return digests;
  }

  private static upstreamUrl(raw: string, insecure: boolean): string {
    return checkedUpstreamUrl(raw, insecure, "upstream");
  }

  private static authorityUrl(
    raw: string,
    setting: string,
    allowInsecureLoopback: boolean,
  ): string {
    let checked: string;
    try {
      checked = ExecutorConfigLoader.serviceUrl(raw.trim(), setting, allowInsecureLoopback);
    } catch (error) {
      // The executor's message is `CONFIG_INVALID: <key> (<detail>)`; the detail is kept.
      const message = error instanceof Error ? error.message : "";
      const open = message.indexOf("(");
      const detail =
        open === -1 || !message.endsWith(")") ? "an https URL" : message.slice(open + 1, -1);
      throw new GatewayConfigError("CONFIG_INVALID", setting, detail);
    }
    let end = checked.length;
    while (end > 0 && checked.charCodeAt(end - 1) === 47) end -= 1;
    return checked.slice(0, end);
  }

  /**
   * Where held requests live. A shared directory is for enforcement only
   * (shadow never holds), named by absolute paths, and the only place a hold
   * may outlive the authority's short intent window: that longer window is
   * for a managed escalation whose approvers the policy names, which is the
   * one the authority lets live up to seven days.
   */
  /**
   * The guardrail, when one is named. A provider without its guardrail, or a
   * guardrail without a provider, is refused rather than run half-configured:
   * an operator who asked for a guardrail must not get a gateway without one.
   */
  private static guardrail(
    provider: string | null,
    guardrailId: string | null,
    guardrailVersion: string | null,
    region: string | null,
    webIdentity: { readonly roleArn: string; readonly tokenFile: string } | null,
    timeoutMs: number,
    maxChars: number,
  ): GuardrailConfig | null {
    if (
      provider === null &&
      guardrailId === null &&
      guardrailVersion === null &&
      region === null &&
      webIdentity === null
    ) {
      return null;
    }
    if (provider !== "aws-bedrock") {
      throw new GatewayConfigError("CONFIG_INVALID", "guardrail.provider", "aws-bedrock");
    }
    if (guardrailId === null || !GUARDRAIL_ID.test(guardrailId)) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "guardrail.guardrailId",
        "a guardrail id or ARN",
      );
    }
    if (guardrailVersion === null || !GUARDRAIL_VERSION.test(guardrailVersion)) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "guardrail.guardrailVersion",
        "a published version number or DRAFT",
      );
    }
    if (region !== null && !AWS_REGION.test(region)) {
      throw new GatewayConfigError("CONFIG_INVALID", "guardrail.region", "an AWS region");
    }
    if (webIdentity !== null) {
      if (!AWS_ROLE_ARN.test(webIdentity.roleArn)) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "guardrail.webIdentity.roleArn",
          "an IAM role ARN",
        );
      }
      if (!isAbsolute(webIdentity.tokenFile)) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "guardrail.webIdentity.tokenFile",
          "an absolute path",
        );
      }
    }
    return {
      provider,
      guardrailId,
      guardrailVersion,
      region,
      webIdentity:
        webIdentity === null
          ? null
          : { roleArn: webIdentity.roleArn, tokenFile: webIdentity.tokenFile },
      timeoutMs,
      maxChars,
    };
  }

  private static holds(
    file: GatewayFile | null,
    mode: GatewayMode,
    escalation: EscalationConfig,
  ): { readonly dir: string; readonly keyFile: string } | null {
    const section = file?.holds;
    if (section === undefined) return null;
    if (mode === "SHADOW") {
      throw new GatewayConfigError("CONFIG_INVALID", "holds", "shadow never holds a request");
    }
    for (const [setting, path] of [
      ["holds.dir", section.dir],
      ["holds.keyFile", section.keyFile],
    ] as const) {
      if (!isAbsolute(path))
        throw new GatewayConfigError("CONFIG_INVALID", setting, "an absolute path");
    }
    if (section.ttlSeconds !== undefined && file?.intentTtlSeconds !== undefined) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "holds.ttlSeconds",
        "set it here or as intentTtlSeconds, not both",
      );
    }
    const policyRouted = escalation.mode === "MANAGED" && escalation.approverId === null;
    if ((section.ttlSeconds ?? 0) > MAX_INTENT_TTL_SECONDS && !policyRouted) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "holds.ttlSeconds",
        `over ${MAX_INTENT_TTL_SECONDS} only with presence.managed and no presence.approverId`,
      );
    }
    return { dir: section.dir, keyFile: section.keyFile };
  }

  /**
   * The edge settings of your own policy: nothing in them may reach for
   * Decionis. With no key there is no hosted authority to fall back to, so a
   * bundle that cannot be used refuses (`block`); usage reports and the
   * entitlement belong to a Decionis licence, which a policy you signed
   * yourself does not involve, so naming them is refused rather than ignored.
   */
  private static ownPolicyEdge(
    edge: EdgeConfig | null,
    env: Readonly<Record<string, string | undefined>>,
  ): EdgeConfig | null {
    if (edge === null) return null;
    const refuse = (setting: string, detail: string): never => {
      throw new GatewayConfigError("CONFIG_INVALID", setting, detail);
    };
    if (env["AGENTSAFE_EDGE_ON_UNAVAILABLE"] === "hosted") {
      refuse("AGENTSAFE_EDGE_ON_UNAVAILABLE", "your own policy has no hosted authority: block");
    }
    if (edge.usage.signing || edge.usage.reportDir !== null) {
      refuse(
        edge.usage.signing ? "AGENTSAFE_EDGE_USAGE_SIGNING_KEY" : "AGENTSAFE_EDGE_USAGE_REPORT_DIR",
        "usage reports are for a Decionis licence; your own policy reports nothing",
      );
    }
    if (edge.entitlement.file !== null) {
      refuse(
        "AGENTSAFE_EDGE_ENTITLEMENT_FILE",
        "an entitlement is for a Decionis licence; your own policy reads none",
      );
    }
    return { ...edge, onUnavailable: "block" };
  }

  /**
   * What a deployment of your own policy cannot do, because each asks
   * Decionis: a route that releases money (the exposure ledger), an
   * acceptance run (the shadow observer) and Presence escalation.
   */
  private static refuseOwnPolicyNeeds(parts: {
    readonly exposureRoutes: readonly number[];
    readonly acceptance: boolean;
    readonly escalation: EscalationConfig;
  }): void {
    const first = parts.exposureRoutes[0];
    if (first !== undefined) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        `interception.routes[${String(first)}].exposure`,
        "a route that releases money asks the Decionis ledger; your own policy has no key",
      );
    }
    if (parts.acceptance) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "acceptance",
        "an acceptance run is observed by Decionis; your own policy has no key",
      );
    }
    if (parts.escalation.mode !== "NONE") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "presence",
        "Presence escalation is resolved by Decionis; your own policy has no key",
      );
    }
  }

  /**
   * How an `ESCALATE` is resolved, in the executor's own shape. Managed is
   * the gateway's default when Presence is configured at all: Decionis
   * orchestrates the ceremony and this process holds no Presence credential.
   * Direct is available for a deployment that already holds one.
   */
  private static escalation(
    file: GatewayFile | null,
    env: Readonly<Record<string, string | undefined>>,
    mode: GatewayMode,
    kind: AuthorityKind,
    resolve: <T>(name: string, layers: readonly Layer<T>[], fallback: T) => T,
  ): EscalationConfig {
    const managed = resolve(
      "presence.managed",
      [
        {
          source: "environment",
          raw: parseBoolean(env[ENVIRONMENT.presenceManaged], ENVIRONMENT.presenceManaged),
        },
        { source: "file", raw: file?.presence?.managed },
      ],
      false,
    );
    const approverId = resolve<string | null>(
      "presence.approverId",
      [
        { source: "environment", raw: env[ENVIRONMENT.presenceApproverId]?.trim() },
        { source: "file", raw: file?.presence?.approverId },
      ],
      null,
    );
    if (!managed) {
      if (approverId !== null) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "presence.approverId",
          "without presence.managed: true",
        );
      }
      return { mode: "NONE" };
    }
    if (mode === "SHADOW") {
      throw new GatewayConfigError("CONFIG_INVALID", "presence.managed", "shadow never escalates");
    }
    if (kind === "LOCAL") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "presence.managed",
        "the demo authority holds; it orchestrates nothing",
      );
    }
    const level = resolve<"STANDARD" | "HIGH_CONFIDENCE">(
      "presence.level",
      [
        {
          source: "environment",
          raw: GatewayConfigLoader.level(env[ENVIRONMENT.presenceLevel], ENVIRONMENT.presenceLevel),
        },
        { source: "file", raw: GatewayConfigLoader.level(file?.presence?.level, "presence.level") },
      ],
      "STANDARD",
    );
    const methods = resolve<readonly VerificationMethod[]>(
      "presence.methods",
      [
        {
          source: "environment",
          raw: parseMethods(env[ENVIRONMENT.presenceMethods], ENVIRONMENT.presenceMethods),
        },
        {
          source: "file",
          raw:
            file?.presence?.methods === undefined
              ? undefined
              : file.presence.methods.map((entry) => entry.toUpperCase() as VerificationMethod),
        },
      ],
      ["WEBAUTHN"],
    );
    return {
      mode: "MANAGED",
      approverId,
      approverRole: resolve<string | null>(
        "presence.approverRole",
        [
          { source: "environment", raw: env[ENVIRONMENT.presenceApproverRole]?.trim() },
          { source: "file", raw: file?.presence?.approverRole },
        ],
        null,
      ),
      requirements: { methods, level },
    };
  }

  private static verdictWait(value: string | undefined): number | undefined {
    if (value === undefined || value.trim() === "") return undefined;
    const wait = Number(value.trim());
    if (!Number.isInteger(wait) || wait < 0 || wait > MAX_SHADOW_VERDICT_WAIT_MS) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        ENVIRONMENT.shadowVerdictWaitMs,
        `whole milliseconds, 0 to ${MAX_SHADOW_VERDICT_WAIT_MS}`,
      );
    }
    return wait;
  }

  private static level(
    value: string | undefined,
    setting: string,
  ): "STANDARD" | "HIGH_CONFIDENCE" | undefined {
    if (value === undefined) return undefined;
    const upper = value.trim().toUpperCase();
    if (upper === "STANDARD" || upper === "HIGH_CONFIDENCE") return upper;
    throw new GatewayConfigError("CONFIG_INVALID", setting, "STANDARD or HIGH_CONFIDENCE");
  }
}

/** The file `agentsafe init` writes: the smallest working configuration, commented. */
export function renderConfigFile(options: {
  readonly upstream: string;
  readonly listen: string;
  readonly mode: GatewayMode;
  readonly workspace?: { readonly endpoint: string; readonly tenantId: string };
  readonly routes: readonly RouteConfig[];
}): string {
  const routes =
    options.routes.length === 0
      ? [
          "  # Name the consequential actions. Until a route names one, every",
          "  # POST, PUT, PATCH and DELETE is governed as http.<method>.",
          "  routes: []",
          "  #  - path: /payments/**",
          "  #    action: payment.create",
          "  #    methods: [POST]",
        ]
      : [
          "  routes:",
          ...options.routes.flatMap((route) => [
            `    - path: ${route.path}`,
            `      action: ${route.action}`,
            `      methods: [${route.methods.join(", ")}]`,
            ...(route.policyId === undefined
              ? []
              : [`      policyId: ${JSON.stringify(route.policyId)}`]),
            ...(route.policyVersion === undefined
              ? []
              : [`      policyVersion: ${JSON.stringify(route.policyVersion)}`]),
          ]),
        ];
  return [
    "# AgentSafe gateway configuration. Precedence: command-line flags, then",
    "# environment variables, then this file, then the defaults.",
    "version: 1",
    "",
    "gateway:",
    `  listen: "${options.listen}"`,
    `  upstream: ${JSON.stringify(options.upstream)}`,
    "",
    "authority:",
    ...(options.workspace
      ? [
          "  kind: decionis",
          `  endpoint: ${JSON.stringify(options.workspace.endpoint)}`,
          `  tenantId: ${JSON.stringify(options.workspace.tenantId)}`,
        ]
      : [
          "  # Without DECIONIS_API_KEY the local demo authority answers, with a",
          "  # synthetic policy on loopback; it is refused in production.",
          "  # endpoint: https://api.decionis.com",
        ]),
    `  mode: ${options.mode.toLowerCase()}`,
    "  failurePolicy: failClosed",
    "",
    "interception:",
    "  http: true",
    "  # An unsafe request no route names is governed; say passthrough to narrow.",
    "  unmatched: govern",
    ...routes,
    "",
    "presence:",
    "  # Decionis orchestrates the human ceremony on an ESCALATE when this is",
    "  # true and approverId names who approves; the gateway holds otherwise.",
    "  managed: false",
    "",
    "evidence:",
    "  enabled: true",
    "",
  ].join("\n");
}
