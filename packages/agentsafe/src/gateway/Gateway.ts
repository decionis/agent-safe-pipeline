import { createHash, hkdfSync, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { Resolver } from "node:dns/promises";
import { appendFileSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  ActionRegistry,
  ApiProfiles,
  AuditRecorder,
  DecionisGate,
  DecionisGrantVerifier,
  EdgeDecisionAuthority,
  IntentCapture,
  LocalAuthorizationVerifier,
  McpProfileError,
  McpToolProfile,
  PreDispatchRefusal,
  SafeExecutor,
  ShadowPipeline,
  type ApiOperationDefinition,
  type ApiProfile,
  type ApiProfileMatch,
  type ApiRequest,
  type ApiSubjectCheck,
  type AuthorizationVerifier,
  type CapturedIntent,
  type DecisionAuthority,
  type EdgeEngine,
  type KernelJwks,
  type EdgeModule,
  type GuardrailSignal,
  type DecisionGate,
  type JsonObject,
  type JsonValue,
  type SafeExecutionResult,
  type ShadowObservation,
  type TrustedIntentContext,
  type WorkloadSignal,
} from "@decionis/agent-safe-pipeline";
import {
  boundarySignal,
  resolveBoundary,
  type EnforcementBoundary,
} from "../boundary/BoundaryIdentity.js";
import { DockerProvenanceProvider } from "../provenance/DockerProvenanceProvider.js";
import { KubernetesProvenanceProvider } from "../provenance/KubernetesProvenanceProvider.js";
import { NoneProvenanceProvider } from "../provenance/NoneProvenanceProvider.js";
import { resolveWorkload, type ProvenanceProvider } from "../provenance/ProvenanceProvider.js";
import { splitTarget, writeBody, type PlanWrite } from "../acceptance/AcceptancePlan.js";
import {
  acceptanceSigningKey,
  signAcceptanceReport,
  type AcceptanceSigningKey,
  type CaseLine,
} from "../acceptance/AcceptanceReport.js";
import {
  AcceptanceRuns,
  type AcceptanceHost,
  type Admission,
  type OutageOutcome,
  type RouteFacts,
  type RunAnswer,
  type ShadowOutcome,
} from "../acceptance/AcceptanceRun.js";
import { coverageOf } from "../acceptance/Coverage.js";
import { AUTHORITY_UNREACHABLE, recordingUpstream } from "../acceptance/OutageDoubles.js";
import { EffectAwareGrantVerifier } from "../adapters/EffectAwareGrantVerifier.js";
import { McpGuard, type McpSession } from "../adapters/mcp/McpGuard.js";
import { McpHttpClient } from "../adapters/mcp/McpHttpClient.js";
import { McpHttpFront } from "../adapters/mcp/McpHttpFront.js";
import { MAX_MESSAGE_BYTES } from "../adapters/mcp/McpJsonRpc.js";
import { McpProxy, initializeUpstream, upstreamInvoke } from "../adapters/mcp/McpProxy.js";
import {
  MIN_SESSION_KEY_BYTES,
  McpSessionSeal,
  type McpSessionState,
} from "../adapters/mcp/McpSessionSeal.js";
import type { LoadPg } from "../edge/EdgeReplay.js";
import { NoHostedAuthority } from "../edge/NoHostedAuthority.js";
import { EdgeRuntime } from "../service/EdgeRuntime.js";
import { EffectEvidenceRegister } from "../adapters/EffectEvidenceRegister.js";
import { ChainJournal } from "../audit/ChainJournal.js";
import { BedrockGuardrailProvider } from "../guardrail/BedrockGuardrailProvider.js";
import { GuardrailCheck } from "../guardrail/GuardrailCheck.js";
import { GuardrailText } from "../guardrail/GuardrailContent.js";
import { HashChain, type ChainFields } from "../audit/HashChain.js";
import { EVIDENCE_STREAM, HashChainedAuditSink } from "../audit/HashChainedAuditSink.js";
import type { LineWriter } from "../audit/LineAuditSink.js";
import { EgressPolicy } from "../egress/EgressPolicy.js";
import { DecionisExposureLedger } from "../exposure/DecionisExposureLedger.js";
import type { ExposureDeclaration } from "../exposure/ExposureDeclaration.js";
import {
  readExposureFacts,
  readSettledAmount,
  type ExposureFactsResult,
} from "../exposure/ExposureFacts.js";
import {
  ExposureGate,
  type ExposureBinding,
  type ExposureCheck,
  type Settlement,
} from "../exposure/ExposureGate.js";
import type { ExposureLedger } from "../exposure/ExposureLedger.js";
import { EgressError } from "../egress/EgressError.js";
import {
  CLIENT_CERTIFICATE_REFUSED,
  GuardedFetch,
  type AddressResolver,
} from "../egress/GuardedFetch.js";
import type { FetchLike } from "../handlers/HandlerRegistration.js";
import { RequestContext } from "../http/RequestContext.js";
import { SECURITY_STREAM, SecurityEvents } from "../incident/SecurityEvents.js";
import { LineEmitter } from "../logging/LineEmitter.js";
import { CompositeSecretStore } from "../secrets/CompositeSecretStore.js";
import { Redactor } from "../secrets/Redactor.js";
import { SecretError, type SecretStore } from "../secrets/SecretStore.js";
import { EscalationResolver, type EscalationHandoff } from "../service/EscalationResolver.js";
import { ActionSpaceDrift, type ActionSpaceStatus } from "../posture/ActionSpaceDrift.js";
import {
  deploymentFingerprint,
  type DeploymentFingerprint,
  type DeploymentFingerprintDocument,
} from "../posture/DeploymentFingerprint.js";
import { ActivationFunnel, type ActivationMilestone } from "./Activation.js";
import { startDemoAuthority, type DemoAuthorityHandle } from "./DemoAuthority.js";
import {
  httpForwardHandler,
  registerHttpActions,
  RequestHolder,
  type BeforeDispatch,
  type ForwardOutcome,
} from "./ForwardHandler.js";
import {
  ACCEPTANCE_KEY_SECRET,
  ACCEPTANCE_TOKEN_SECRET,
  GATEWAY_TOKEN_SECRET,
  GATEWAY_TOKEN_HEADER,
  GatewayConfigError,
  GatewayConfigLoader,
  MCP_UPSTREAM_CREDENTIAL_SECRET,
  MCP_SESSION_KEY_SECRET,
  SESSION_HEADER,
  SUBJECT_TOKEN_HEADER,
  TENANT_KEY_HEADER,
  type FailurePolicy,
  type GatewayConfig,
} from "./GatewayConfig.js";
import {
  FileHoldStore,
  MemoryHoldStore,
  type HeldEscalation,
  type HoldStore,
} from "./HoldStore.js";
import {
  ATTEMPT_TTL_MS,
  FileAttemptStore,
  MemoryAttemptStore,
  type AttemptStore,
  type IndeterminateAttempt,
} from "./AttemptStore.js";
import { gatewayMetrics, type GatewayMetrics } from "./GatewayMetrics.js";
import { processSurface, type InstallSurface } from "./InstallSurface.js";
import {
  renderHuman,
  renderJson,
  type ExecutionDisposition,
  type ExposureReport,
  type GatewayReport,
  type GatewayState,
  type InterceptionReport,
} from "./GatewayReport.js";
import {
  idempotencyKeyOf,
  normalizeFacts,
  normalizeRequest,
  retryDigest,
  type InterceptedRequest,
} from "./InterceptedRequest.js";
import { TokenBucket, type RateDecision } from "./RateLimit.js";
import { RefusalSampler } from "./RefusalSampler.js";
import { RouteTable, routeFailurePolicy, type PlanQuery, type RoutePlan } from "./RouteTable.js";
import type { EffectStatement, ObservedEffect } from "./TargetEffect.js";
import { TargetReader, type TargetPlan, type TargetRefusal } from "./TargetReader.js";
import {
  IssuerSubjectVerifier,
  MAX_SUBJECT_TOKEN_AGE_SECONDS,
  SubjectSessions,
  type SessionRefusal,
  type SubjectSession,
} from "./SubjectSessions.js";
import { WorkloadJwtVerifier } from "../identity/WorkloadJwtVerifier.js";
import { enforcementSwitch, ShadowLedger, type ShadowSummary } from "./ShadowLedger.js";
import {
  PROOF_PENDING_RETRY_MS,
  sameBinding,
  UpstreamProofCheck,
  UpstreamProofMonitor,
  type ProofAdmission,
  type ProofBinding,
  type ProofSnapshot,
  type TxtResolver,
} from "./UpstreamProof.js";

/**
 * When a shadow gateway prints its report unasked: as the count of settled
 * observations reaches each of these, and whenever a day has passed since
 * the last report at the moment an observation settles. A gateway that
 * observes nothing says nothing; the stop always prints one.
 */
export const SHADOW_REPORT_MILESTONES: readonly number[] = [
  10, 100, 1_000, 10_000, 100_000, 1_000_000,
];
export const SHADOW_REPORT_INTERVAL_MS = 24 * 60 * 60 * 1_000;
import { Upstream, type UpstreamResult } from "./Upstream.js";

/** Where the never-called gate of your own policy points: the discard port, on loopback. */
const NO_AUTHORITY_URL = "http://127.0.0.1:9";

/** What a request your own policy escalated is told: held, and nobody can approve it here yet. */
export const OWN_POLICY_HELD =
  "Held: your own policy escalates this action, and nobody can approve it in this mode yet. Nothing was forwarded.";

/** The secrets of your own policy when it names none: the edge runtime reads none. */
const NO_SECRETS: SecretStore = {
  has: () => false,
  get: (name) => {
    throw new SecretError("CONFIG_SECRET_MISSING", name);
  },
  onRotate: () => () => undefined,
  reload: (reason) => Promise.resolve({ reason, rotated: [], refused: [] }),
  close: () => undefined,
};

/** The gateway's own evidence stream: what it did that the pipeline's audit contract has no event for. */
export const GATEWAY_STREAM = "agent-safe.gateway-events/1";
/** Every path under it belongs to the gateway and is never forwarded. */
export const GATEWAY_PREFIX = "/_agentsafe";
/** The version of the wire shape the gateway answers with on its own responses. */
export const GATEWAY_RESPONSE_VERSION = "agent-safe.gateway/1";
const RETRY_AFTER_SECONDS = 5;
/** What the facts-only digest key is derived for, so the custody key derives nothing else alike. */
const DIGEST_KEY_INFO = "agentsafe.facts-digest/1";
/**
 * The transport codes of a send that ended before a connection to the
 * upstream existed: the name did not resolve, or the connection was refused
 * or never made. Nothing of the request left this process.
 */
const BEFORE_CONNECTION: ReadonlySet<string> = new Set([
  "ENOTFOUND",
  "EAI_AGAIN",
  "EAI_FAIL",
  "ECONNREFUSED",
  "UND_ERR_CONNECT_TIMEOUT",
]);
/**
 * A transport's codes for a handshake the upstream refused: its own
 * certificate did not verify here, or it refused the gateway's, which the
 * gateway never presents (`CLIENT_CERTIFICATE_REFUSED`: TLS 1.3's
 * `certificate_required` and the alerts other servers send for it). Either
 * way the handshake never finished and nothing of the request was accepted.
 * The guarded egress says the same with its own codes.
 */
const CERTIFICATE_UNVERIFIED = /^(?:UNABLE_TO_|SELF_SIGNED|DEPTH_ZERO|CERT_|ERR_TLS_CERT_ALTNAME)/;

/** A forward that failed: its code, and whether it can have reached the upstream. */
interface UpstreamFailure {
  readonly code: string;
  readonly execution: "NOT_FORWARDED" | "INDETERMINATE";
}

/** A hosted gateway's upstream proof: whom it binds, the check, and the state kept from it. */
interface UpstreamProof {
  readonly binding: ProofBinding;
  readonly check: UpstreamProofCheck;
  readonly monitor: UpstreamProofMonitor;
  /** Built to replace another gateway: its first look waits for the swap (`takeOver`). */
  readonly takesOver: boolean;
}

export interface GatewayResponse {
  readonly status: number;
  readonly headers: readonly (readonly [string, string])[];
  readonly body: Buffer;
}

export interface GatewayIo {
  readonly stdout: (line: string) => void;
  readonly stderr: (line: string) => void;
  readonly color: boolean;
}

/** What `/mcp` is built from, read at start: see `Gateway.mcpParts`. */
interface McpParts {
  readonly profile: McpToolProfile;
  readonly egress: GuardedFetch;
  readonly credential: { readonly header: string; readonly value: () => string } | null;
  /** What session ids are sealed with, when sessions are shared between processes. */
  readonly seal: McpSessionSeal | null;
}

export interface GatewayDependencies {
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly io?: GatewayIo;
  /** The transport under the guard for the authority and Presence; `node:https` when absent. */
  readonly authorityFetch?: FetchLike;
  /** The transport to the upstream; the global fetch when absent, or the guarded egress when public-only. */
  readonly upstreamFetch?: FetchLike;
  /** Name resolution for a public-only upstream and its proof; the system resolver when absent. */
  readonly upstreamResolve?: AddressResolver;
  /** TXT lookup for the upstream's proof; the system resolver's when absent. */
  readonly upstreamResolveTxt?: TxtResolver;
  /** The transport under the guard for the identity provider's key set; `node:https` when absent. */
  readonly subjectJwksFetch?: FetchLike;
  /** The transport under the guard to the `mcp` section's upstream server; `node:http(s)` when absent. */
  readonly mcpUpstreamFetch?: FetchLike;
  readonly secrets?: SecretStore;
  readonly demoAuthority?: () => Promise<DemoAuthorityHandle>;
  readonly clock?: () => number;
  readonly version?: string;
  /**
   * The distribution this process was installed from, carried as `surface`
   * in the `User-Agent` of hosted calls; derived from the process when
   * absent, and `null` when it is not one of the named surfaces.
   */
  readonly surface?: InstallSurface | null;
  /** The provenance providers to ask, in order; the surface picks them when unset. */
  readonly provenance?: readonly ProvenanceProvider[];
  /**
   * What a hosted call names as the example, `agentsafe-gateway@<version>`
   * when absent; `agentsafe test --hosted` names itself, so the authority's
   * record tells a test run from a gateway in service.
   */
  readonly clientExample?: string;
  /**
   * What the gateway this one replaces hands on: its chains are continued,
   * neither restored from the journal nor started again from genesis, and
   * its funnel's milestones are not reported twice. The upstream's proof is
   * not part of it: that is taken over at the swap (`takeOver`), as it
   * stands then.
   */
  readonly continues?: GatewayContinuation;
  /**
   * The exposure ledger a route that releases money reserves against; the
   * Decionis ledger, through the authority's egress and key, when absent.
   * Asked only when a route declares `exposure`.
   */
  readonly exposureLedger?: ExposureLedger;
  /**
   * The content guardrail asked about every governed request before the
   * authority; built from `config.guardrail` when absent, and none when that
   * is null. Null turns it off whatever the configuration says.
   */
  readonly guardrail?: GuardrailCheck | null;
  /** Loads the edge module for `EDGE`; the configured file unless a test hands in its own. */
  readonly loadEdgeModule?: (path: string) => EdgeModule;
  /**
   * Builds the `kernel` edge engine, with the operator's trust anchors when
   * given; `@decionis/policy-kernel` unless a test hands in its own.
   */
  readonly loadEdgeKernel?: (trustAnchors: KernelJwks | null) => EdgeEngine;
  /** Loads `pg` for the edge's Postgres replay store; the installed package when absent. */
  readonly loadPg?: LoadPg;
}

/** A money-releasing route's declaration and what the request stated for it. */
interface MoneyRelease {
  readonly declaration: ExposureDeclaration;
  readonly facts: ExposureFactsResult;
}

/**
 * A gateway's chains and adoption funnel, handed to the gateway built to
 * replace it. Linking is synchronous, so the replaced gateway, finishing
 * what it has in flight, and its replacement write one sequence per stream.
 */
export interface GatewayContinuation {
  readonly evidence: HashChain;
  readonly gateway: HashChain;
  readonly security: HashChain;
  readonly activation: ActivationFunnel;
  /** The replaced gateway's fingerprint digest: the replacement records its own only when it differs. */
  readonly fingerprint?: string;
}

/** Where a hosted gateway's configuration came from, when a host built it from a tenant registry. */
export interface RegistrySource {
  /** The registry the host last loaded, as a short digest of its text. */
  readonly revision: string;
  /** The tenant's entry this gateway was built from, as a short digest of its fingerprint. */
  readonly entry: string;
}

/** What `/_agentsafe/status` reports: identifiers and counts, never a value. */
export interface GatewayStatus {
  readonly status: "ready";
  readonly version: string;
  readonly mode: "SHADOW" | "ENFORCEMENT";
  readonly authority: string;
  readonly failure_policy: "FAIL_CLOSED" | "FAIL_OPEN";
  readonly upstream: string;
  readonly routes: number;
  readonly held: number;
  readonly counts: Readonly<Record<string, number>>;
  readonly evidence: { readonly seq: number; readonly hash: string };
  /** The adoption milestones this process has reached, with when; never a payload. */
  readonly activation: Readonly<Record<ActivationMilestone, string | null>>;
  /** The distribution this process came from, as sent on hosted calls; null when unknown. */
  readonly surface: InstallSurface | null;
  /** In shadow, what the authority would have decided so far, by verdict and action; null in enforcement. */
  readonly shadow: ShadowSummary | null;
  /** What this gateway is (`agent-safe.deployment-fingerprint/1`) and its digest; absent from an older gateway. */
  readonly fingerprint?: {
    readonly digest: string;
    readonly document: DeploymentFingerprintDocument;
  };
  /** The action space it loaded against the one the deciding release was checked against; absent from an older gateway. */
  readonly action_space?: ActionSpaceStatus;
  /** The key acceptance reports are signed with, when the gateway serves runs; null when it does not; absent from an older gateway. */
  readonly acceptance?: {
    readonly kid: string;
    readonly public_jwk: AcceptanceSigningKey["publicJwk"];
  } | null;
  /**
   * A hosted gateway's tenant, the tenant keys it admits now, each as a
   * short prefix of its digest and never the digest, and the registry it was
   * built from when a host built it; null for a gateway that is not hosted,
   * whose status may answer without the operator's token.
   */
  readonly hosted: {
    readonly tenant: string | null;
    readonly tenant_keys: readonly string[];
    readonly registry: RegistrySource | null;
    /** Where the upstream's proof stands, when the gateway requires one; never its text. */
    readonly upstream_proof: ProofSnapshot | null;
    /** Whether this gateway is the only one its process serves, as an enforcing one must be. */
    readonly dedicated: boolean;
    /** The header the gateway presents its upstream credential in; never the value. */
    readonly upstream_credential: { readonly header: string } | null;
    /** Whether the gateway sends its upstream a gateway token; never the token. */
    readonly gateway_token: boolean;
  } | null;
}

/** How much of a `sha256:` digest a readback shows: enough to tell two apart, never the digest. */
export function shortDigest(digest: string): string {
  return digest.slice(0, "sha256:".length + 12);
}

/** What a governed request's answer is checked against: its session, and the operation that names the answer's subject. */
interface AnswerScope {
  readonly session: SubjectSession;
  readonly operation: string;
  readonly action: string;
}

/**
 * A governed request's place among its idempotency key's attempts: the
 * earlier INDETERMINATE attempt it retries, if any. Null when the request
 * has no key, or when the gateway links nothing (shadow).
 */
interface RetryLink {
  readonly key: string;
  readonly digest: string;
  readonly retryOf: IndeterminateAttempt | null;
}

/** The response header that names the dossier of the INDETERMINATE attempt a request retries. */
export const RETRY_OF_HEADER = "agentsafe-retry-of";

/** Why a caller cannot see or resume a hold: nothing is held, or the token is not the holder's. */
type HoldRefusal = "ESCALATION_NOT_HELD" | "RESUME_TOKEN_INVALID";

/** Why a tenant key refuses a request: none was presented, or not one of the tenant's. */
export type TenantKeyRefusal = "TENANT_KEY_MISSING" | "TENANT_KEY_INVALID";

/**
 * The header a resume token travels in. Never the path or the query: those
 * are what proxies, access logs and this gateway's own report write down.
 */
export const RESUME_TOKEN_HEADER = "agentsafe-resume-token";

/**
 * The HTTP-interception ingress over the unchanged lifecycle. A request the
 * route table calls consequential becomes a captured intent; the authority
 * decides; on `ALLOW` the executor claims the grant and the forwarding
 * handler sends the exact bytes the intent bound; the outcome is finalized
 * and every step is chained evidence. In shadow the request goes through
 * unchanged while the authority is asked what it would have decided.
 * Nothing here decides ALLOW, BLOCK or ESCALATE; it asks, enforces and records.
 */
/** What a gateway that serves acceptance runs is given when it is assembled (ADR 0009). */
interface AcceptanceParts {
  readonly key: AcceptanceSigningKey;
  /** A client of the same authority in shadow, whatever the gateway's own mode: it forwards nothing. */
  readonly shadow: ShadowPipeline;
  /** A second gateway from this configuration, its authority unreachable and its upstream recording. */
  readonly outage: () => Promise<{ readonly gateway: Gateway; readonly writes: () => number }>;
}

export class Gateway {
  /** The requests held for a person's decision: in memory, or in a directory every replica shares. */
  private readonly holds: HoldStore;
  /** The INDETERMINATE attempts a retry with the same idempotency key is linked to: kept where the holds are. */
  private readonly attempts: AttemptStore;
  /**
   * For each governed request whose operation names where the subject sits
   * in its answer: the session and operation the answer is checked against,
   * wherever it is relayed (enforced, observed in shadow, forwarded failing
   * open, or after a resumed escalation, which holds the same request).
   */
  private readonly answerScopes = new WeakMap<InterceptedRequest, AnswerScope>();
  private readonly holder = new RequestHolder();
  /**
   * What the gateway read of each captured write's target before the
   * authority was asked, for the reads after it: once the write lands, or
   * once it is refused. Keyed by the captured intent, which a held
   * escalation keeps, so a resumed write is read back too.
   */
  private readonly plans = new WeakMap<CapturedIntent, TargetPlan>();
  /** The reads after a refusal still waiting for their window; the stop waits for them. */
  private readonly observing = new Set<Promise<void>>();
  /** A profiled write's target reads, in enforcement only; null otherwise. */
  private readonly reader: TargetReader | null;
  /**
   * The key of the facts-only request digest, so the digest an authority
   * receives confirms nothing about the request to anyone without it:
   * derived from the tenant's key in custody (`interception.digestKeyFile`),
   * the same on every replica; otherwise made here and held only here, so a
   * held escalation is resumed by this same gateway.
   */
  private readonly digestKey: Buffer;
  private readonly capture: IntentCapture;
  /** The content guardrail, when one is configured; see `GatewayDependencies.guardrail`. */
  private guardrail: GuardrailCheck | null = null;
  private readonly executor: SafeExecutor;
  private readonly shadow: ShadowPipeline | null;
  private readonly resolver: EscalationResolver | null;
  private readonly stopFollowing: (() => void)[];
  private readonly counts: Record<string, number> = {};
  private readonly activation: ActivationFunnel;
  private readonly ledger = new ShadowLedger();
  private readonly bucket: TokenBucket | null;
  /** The tenant key's refusals on the security stream, bounded per window. */
  private readonly refusals: RefusalSampler<TenantKeyRefusal>;
  private lastShadowReportAt: number;
  /** The tenant keys admitted now: the configuration's, until a host replaces them in place. */
  private admitted: readonly string[];
  private registry: RegistrySource | null = null;
  /** What this gateway is: computed once, since nothing it is built from changes while it runs. */
  public readonly fingerprint: DeploymentFingerprint;
  private readonly actionSpace: ActionSpaceDrift;
  /** Acceptance runs, when the configuration names their key and token; null otherwise. */
  private readonly runs: AcceptanceRuns | null;
  /** The plan write each request a run sent is, by request. */
  private readonly acceptanceWrites = new WeakMap<InterceptedRequest, string>();
  /** The cumulative-limit check, when a route releases money; null otherwise. */
  private readonly exposure: ExposureGate | null;
  /** `/mcp`, when the configuration has an `mcp` section; null otherwise. */
  public readonly mcp: McpHttpFront | null;
  private readonly mcpEgress: GuardedFetch | null;

  private constructor(
    public readonly config: GatewayConfig,
    private readonly upstream: Upstream,
    private readonly routes: RouteTable,
    audit: AuditRecorder,
    gate: DecionisGate,
    /** What makes the first decision: the gate, or the edge authority in front of it. */
    decider: DecisionAuthority,
    verifier: AuthorizationVerifier,
    /** The edge module's runtime, for `EDGE`; stopped when the gateway closes. */
    private readonly edge: EdgeRuntime | null,
    private readonly metrics: GatewayMetrics,
    private readonly emitLine: LineWriter,
    private readonly io: GatewayIo,
    private readonly security: SecurityEvents,
    private readonly secrets: SecretStore | null,
    private readonly demo: DemoAuthorityHandle | null,
    journal: ChainJournal | null,
    private readonly evidence: HashChain,
    private readonly chain: HashChain,
    private readonly clock: () => number,
    private readonly version: string,
    private readonly surface: InstallSurface | null,
    public readonly boundary: EnforcementBoundary,
    public readonly workload: WorkloadSignal | null,
    activation: ActivationFunnel | null,
    private readonly proof: UpstreamProof | null,
    private readonly sessions: SubjectSessions | null,
    private readonly jwks: WorkloadJwtVerifier | null,
    private readonly effects: EffectEvidenceRegister,
    /** The digest of the gateway this one replaces, when it replaces one. */
    private readonly replaced: string | null,
    private readonly acceptance: AcceptanceParts | null,
    exposureLedger: ExposureLedger | null,
    mcp: McpParts | null,
  ) {
    this.lastShadowReportAt = clock();
    this.digestKey = Gateway.digestKeyOf(config);
    this.exposure =
      exposureLedger === null
        ? null
        : new ExposureGate({
            ledger: exposureLedger,
            orgId: config.authority.tenantId,
            actorType: config.actor.type,
            evidence: (fields) => {
              this.link(fields);
            },
            count: (outcome) => metrics.exposure.inc({ outcome }),
          });
    this.fingerprint = deploymentFingerprint(config, {
      version,
      imageDigest: workload?.digest ?? null,
    });
    metrics.fingerprint.set(1, { digest: this.fingerprint.digest });
    this.actionSpace = new ActionSpaceDrift(
      this.fingerprint.document.action_manifest_digest,
      (release, decision) =>
        this.link({
          event: "ACTION_SPACE_DRIFT",
          fingerprint: this.fingerprint.digest,
          loaded: this.fingerprint.document.action_manifest_digest,
          release,
          decision_id: decision.decisionId,
        }),
    );
    // Every first decision, observed or enforced, passes the action-space
    // check before it is used; the check only reports.
    const decides = this.actionSpace.observing(decider);
    this.admitted = config.tenantKeys;
    // The loader allows an intent over five minutes only for a hold the
    // policy routes; the capture takes the window it was given.
    this.capture = new IntentCapture({
      audit,
      ttlSeconds: config.intentTtlSeconds,
      maxTtlSeconds: config.intentTtlSeconds,
    });
    this.holds =
      config.holds === null
        ? new MemoryHoldStore(clock)
        : new FileHoldStore(
            config.holds.dir,
            config.holds.keyFile,
            config.authority.tenantId,
            clock,
          );
    this.attempts =
      config.holds === null
        ? new MemoryAttemptStore(clock)
        : new FileAttemptStore(
            config.holds.dir,
            config.holds.keyFile,
            config.authority.tenantId,
            clock,
          );
    this.bucket = config.rateLimit === null ? null : new TokenBucket(config.rateLimit, clock);
    this.refusals = new RefusalSampler(
      (code) => security.emit({ event: "AUTH_FAILED", method: "tenant_key", code }),
      (code, count) =>
        security.emit({ event: "AUTH_FAILED_SUPPRESSED", method: "tenant_key", code, count }),
    );
    // A funnel handed on keeps reporting through the gateway that made it:
    // the same tenant's output, so a milestone is still reported once.
    this.activation =
      activation ??
      new ActivationFunnel(
        (milestone, at) => this.report({ event: "ACTIVATION", milestone, at }),
        clock,
      );
    const registry = registerHttpActions(
      new ActionRegistry(),
      routes.actions(),
      httpForwardHandler(upstream, this.holder, this.digestKey),
    );
    // The executor refuses an intent captured through another boundary: an
    // authority issued at one door is not presentable at the next.
    this.executor = new SafeExecutor(registry, verifier, audit, {
      boundaryId: boundary.boundaryId,
      ...(workload?.digest === undefined ? {} : { workloadDigest: workload.digest }),
    });
    this.shadow =
      config.authority.mode === "SHADOW"
        ? new ShadowPipeline(decides, { audit, timeoutMs: config.authority.timeoutMs })
        : null;
    this.resolver =
      config.authority.mode === "ENFORCEMENT"
        ? new EscalationResolver(config.escalation, gate, audit, {}, null, decides)
        : null;
    const profile = this.profile();
    // A shadow gateway changes nothing about a call, so it reads nothing for one.
    this.reader =
      this.resolver === null || profile === null
        ? null
        : new TargetReader({
            profile,
            upstream,
            clock,
            failure: (error) => this.failureOf(error).code,
          });
    this.stopFollowing =
      journal === null
        ? []
        : [
            journal.follow(evidence, security),
            journal.follow(chain, security),
            journal.follow(security.chain, security),
          ];
    this.runs = acceptance === null ? null : new AcceptanceRuns(this.acceptanceHost(acceptance));
    this.mcpEgress = mcp?.egress ?? null;
    this.mcp =
      mcp === null || config.mcp === null
        ? null
        : this.mcpFront(config.mcp, mcp, { authority: decides, verifier, audit });
  }

  /**
   * `/mcp` (ADR 0013): one agent session per `initialize`, each over an
   * upstream session of its own, decided by this gateway's authority in its
   * one mode, with its capture, boundary and evidence, as stdio is.
   */
  private mcpFront(
    settings: NonNullable<GatewayConfig["mcp"]>,
    parts: McpParts,
    deciding: {
      readonly authority: DecisionAuthority;
      readonly verifier: AuthorizationVerifier;
      readonly audit: AuditRecorder;
    },
  ): McpHttpFront {
    const reads = new Set(settings.reads);
    /** One agent session over `client`, forwarding what `forwarded` holds, when it forwards. */
    const session = (client: McpHttpClient, forwarded: { value: string | null }) => {
      const guard = new McpGuard({
        tools: parts.profile.tools().map((tool) => ({
          tool,
          invoke: upstreamInvoke(client, tool) as (args: JsonObject) => Promise<unknown>,
        })),
        profile: parts.profile,
        authority: deciding.authority,
        verifier: deciding.verifier,
        tenantId: this.config.authority.tenantId,
        actor: this.config.actor,
        audit: deciding.audit,
        capture: this.capture,
        // The intent names this boundary, so the grant is presentable here and nowhere else.
        signals: {
          boundary: boundarySignal(this.boundary),
          ...(this.workload === null ? {} : { workload: this.workload }),
        },
        boundaryId: this.boundary.boundaryId,
        ...(this.workload?.digest === undefined ? {} : { workloadDigest: this.workload.digest }),
        // A held call is resumed, within its session, by the same call made
        // again, through the resolver that resumes the gateway's own holds;
        // only enforcement, which always has one, escalates other than NONE.
        ...(this.config.escalation.mode === "NONE"
          ? {}
          : { escalation: this.resolver as EscalationResolver }),
        link: (fields) => {
          this.link(fields);
        },
        clock: this.clock,
      });
      const proxy = new McpProxy({
        mode: this.config.authority.mode,
        upstream: client,
        guard,
        reads,
        ...(this.shadow === null ? {} : { shadow: this.shadow }),
        transport: "streamable-http",
        listChanged: false,
        serverInfo: { name: "agentsafe", version: this.version },
        onCall: (event) => {
          this.report({ ...event, at: new Date(this.clock()).toISOString() });
        },
      });
      return {
        proxy,
        state: () => client.state,
        forward: (value: string | null) => {
          forwarded.value = value;
        },
        close: async () => {
          client.close();
          await client.ended();
        },
      };
    };
    /** A client of the MCP server: a new session, or the one `resume` names. */
    const client = (forwarded: { value: string | null }, resume?: McpSessionState) => {
      const credential =
        settings.forwardHeader === null
          ? parts.credential
          : { header: settings.forwardHeader, value: () => forwarded.value };
      return new McpHttpClient({
        url: settings.upstream,
        fetch: parts.egress.fetch,
        timeoutMs: this.config.upstream.timeoutMs,
        ...(credential === null ? {} : { credential }),
        ...(resume === undefined ? {} : { resume }),
      });
    };
    return new McpHttpFront({
      allowedOrigins: new Set(settings.allowedOrigins),
      credentialHeaders: [
        TENANT_KEY_HEADER,
        SESSION_HEADER,
        SUBJECT_TOKEN_HEADER,
        ...(settings.forwardHeader === null ? [] : [settings.forwardHeader]),
      ],
      maxSessions: settings.maxSessions,
      idleMs: settings.sessionIdleMs,
      maxAgeMs: settings.sessionMaxAgeMs,
      clock: this.clock,
      ...(settings.forwardHeader === null ? {} : { forwardHeader: settings.forwardHeader }),
      ...(parts.seal === null
        ? {}
        : {
            seal: parts.seal,
            resume: (state: McpSessionState) => {
              const forwarded = { value: null };
              return session(client(forwarded, state), forwarded);
            },
          }),
      open: async (initial) => {
        const forwarded = { value: initial };
        const opened = client(forwarded);
        try {
          await initializeUpstream(opened, this.version);
        } catch (error) {
          opened.close();
          throw error;
        }
        return session(opened, forwarded);
      },
    });
  }

  /**
   * What `/mcp` needs from outside the gateway, read once at start: the
   * profile, the guarded egress sealed to the MCP server's origin, and the
   * credential presented to it. Null when the configuration has no `mcp`.
   */
  private static mcpParts(
    config: GatewayConfig,
    dependencies: GatewayDependencies,
    security: SecurityEvents,
    secrets: SecretStore | null,
  ): McpParts | null {
    const settings = config.mcp;
    if (settings === null) return null;
    let profile: McpToolProfile;
    try {
      const bytes = readFileSync(settings.profile);
      // A pinned profile is the one its digest names, or none: a registry
      // edit and the file it names reach a host apart.
      if (
        settings.profileSha256 !== null &&
        createHash("sha256").update(bytes).digest("hex") !== settings.profileSha256
      ) {
        throw new McpProfileError("MCP_PROFILE_INVALID", "not the file mcp.profileSha256 names");
      }
      profile = McpToolProfile.parse(JSON.parse(bytes.toString("utf8")));
    } catch (error) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "mcp.profile",
        error instanceof McpProfileError
          ? error.detail
          : "a readable agent-safe.profile.mcp/1 file",
      );
    }
    const governedAndRead = profile.tools().filter((tool) => settings.reads.includes(tool));
    if (governedAndRead.length > 0) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "mcp.read",
        "a tool is either governed by the profile or named as a read, not both",
      );
    }
    const egress = new GuardedFetch({
      policy: new EgressPolicy([
        { origin: new URL(settings.upstream).origin, pathPrefixes: ["/"], ca: null, pins: [] },
      ]),
      events: security,
      maxResponseBytes: 2 * MAX_MESSAGE_BYTES,
      timeoutMs: config.upstream.timeoutMs + 1_000,
      publicOnly: config.upstream.publicOnly,
      reportTls: false,
      ...(dependencies.mcpUpstreamFetch === undefined
        ? {}
        : { transport: dependencies.mcpUpstreamFetch }),
      ...(dependencies.upstreamResolve === undefined
        ? {}
        : { resolve: dependencies.upstreamResolve }),
    });
    const credential =
      settings.credential === null || secrets === null
        ? null
        : {
            header: settings.credential.header,
            // Read at the moment of use, so a rotated file takes effect at once.
            value: () =>
              secrets.get(MCP_UPSTREAM_CREDENTIAL_SECRET).use((value) => value.toString("utf8")),
          };
    // Bound to the tenant and the MCP server, so an id sealed for one opens on no other.
    const seal =
      settings.sessionKeyFile === null || secrets === null
        ? null
        : secrets
            .get(MCP_SESSION_KEY_SECRET)
            .use((key) =>
              McpSessionSeal.fromKey(key, `${config.hostedTenant ?? ""}\n${settings.upstream}`),
            );
    return { profile, egress, credential, seal };
  }

  /**
   * The caller's subject for an MCP request, as for any governed request:
   * none when the gateway pins no subjects or the request presents no
   * session, the subject when its session stands, the refusal otherwise.
   */
  public async mcpSubject(
    headers: Readonly<Record<string, string>>,
  ): Promise<McpSession | SessionRefusal> {
    const session = this.sessions === null ? null : await this.sessions.resolve(headers);
    if (session === null) return {};
    return typeof session === "string" ? session : { subject: session.subject };
  }

  /**
   * The facts-only digest key: derived from the custody file for this
   * tenant (HKDF-SHA-256, the tenant as salt), so every replica that mounts
   * the file derives the same key and no other use of the file's key shares
   * it; 32 random bytes of this process's own without one. The file's
   * contents are never logged: a refusal names the setting only.
   */
  private static digestKeyOf(config: GatewayConfig): Buffer {
    const file = config.interception.digestKeyFile;
    if (file === null) return randomBytes(32);
    let key: Buffer;
    try {
      key = FileHoldStore.readKey(file);
    } catch {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.digestKeyFile",
        "a readable file of 32 bytes, base64 or hex",
      );
    }
    return Buffer.from(
      hkdfSync("sha256", key, Buffer.from(config.authority.tenantId, "utf8"), DIGEST_KEY_INFO, 32),
    );
  }

  /**
   * Assembles the gateway: the secrets it needs opened, the demo authority
   * started when chosen, the guarded egress sealed to the authority, the
   * pipeline objects built over it, the evidence chains restored or
   * continued. Nothing listens; the listener is the caller's.
   */
  public static async create(
    config: GatewayConfig,
    dependencies: GatewayDependencies = {},
  ): Promise<Gateway> {
    const env = dependencies.env ?? process.env;
    const clock = dependencies.clock ?? (() => Date.now());
    const version = dependencies.version ?? "0.0.0";
    const surface = dependencies.surface === undefined ? processSurface(env) : dependencies.surface;
    const io: GatewayIo = dependencies.io ?? {
      stdout: (line) => {
        process.stdout.write(`${line}\n`);
      },
      stderr: (line) => {
        process.stderr.write(`${line}\n`);
      },
      color: process.stdout.isTTY === true && env["NO_COLOR"] === undefined,
    };
    let store: SecretStore | null = dependencies.secrets ?? null;
    const emitter = new LineEmitter(
      { stdout: io.stdout, stderr: io.stderr },
      new Redactor(() =>
        store === null || !(store instanceof CompositeSecretStore)
          ? []
          : store.names().map((name) => store?.get(name).digest() ?? ""),
      ),
    );
    let journal: ChainJournal | null = null;
    if (config.evidence.enabled && config.evidence.journalDir !== null) {
      mkdirSync(config.evidence.journalDir, { recursive: true });
      journal = new ChainJournal(config.evidence.journalDir, { checkpointLines: 100 });
    }
    // Each chain goes on from the gateway this one replaces, else from the
    // head the journal last persisted, else from genesis.
    const continues = dependencies.continues ?? null;
    const takeUp = (stream: string, handed: HashChain | undefined): HashChain =>
      handed ?? new HashChain(stream, journal?.restore(stream) ?? null, config.hostedTenant);
    const security = new SecurityEvents(emitter.security, {
      chain: takeUp(SECURITY_STREAM, continues?.security),
    });
    const securityHead = security.chain.head.seq;
    emitter.reportRedactions((patterns) =>
      security.emit({ event: "LEAK_SUSPECTED", patterns: [...patterns] }),
    );
    if (store === null && config.secrets.required.length > 0) {
      // The upstream credential, the gateway token and an acceptance run's key
      // and token are opened from the files the configuration names, and from
      // nowhere else: never a value in the environment.
      const { credential, gatewayToken } = config.upstream;
      const { acceptance } = config;
      const secretEnvironment = {
        ...env,
        ...(credential === null
          ? {}
          : { DOWNSTREAM_CREDENTIAL: undefined, DOWNSTREAM_CREDENTIAL_FILE: credential.file }),
        ...(config.mcp?.credential == null
          ? {}
          : {
              [MCP_UPSTREAM_CREDENTIAL_SECRET]: undefined,
              [`${MCP_UPSTREAM_CREDENTIAL_SECRET}_FILE`]: config.mcp.credential.file,
            }),
        ...(config.mcp?.sessionKeyFile == null
          ? {}
          : {
              [MCP_SESSION_KEY_SECRET]: undefined,
              [`${MCP_SESSION_KEY_SECRET}_FILE`]: config.mcp.sessionKeyFile,
            }),
        ...(gatewayToken === null
          ? {}
          : {
              [GATEWAY_TOKEN_SECRET]: undefined,
              [`${GATEWAY_TOKEN_SECRET}_FILE`]: gatewayToken.file,
            }),
        ...(acceptance === null
          ? {}
          : {
              [ACCEPTANCE_KEY_SECRET]: undefined,
              [`${ACCEPTANCE_KEY_SECRET}_FILE`]: acceptance.key.file,
              [ACCEPTANCE_TOKEN_SECRET]: undefined,
              [`${ACCEPTANCE_TOKEN_SECRET}_FILE`]: acceptance.operatorToken.file,
            }),
      };
      store = CompositeSecretStore.fromEnvironment(secretEnvironment, config.secrets.required, {
        events: security,
        production: config.production,
        enforcePermissions: config.production,
        // A hosted gateway lives as long as its host, and its tenant's
        // workspace key is rotated under it, in a mounted Secret: it watches
        // the file, so a rotation takes effect without a rebuild or a restart.
        watch: config.hosted,
      });
    }
    const secrets = store;
    if (config.upstream.credential !== null) {
      // The value travels as one header, so it is checked once here: a
      // gateway that could not send it refuses to start rather than fail
      // each request after its grant was claimed.
      if (secrets === null || !secrets.has("DOWNSTREAM_CREDENTIAL")) {
        throw new SecretError("CONFIG_SECRET_MISSING", "DOWNSTREAM_CREDENTIAL");
      }
      secrets.get("DOWNSTREAM_CREDENTIAL").use((value) => {
        if (!Upstream.isHeaderValue(value.toString("utf8"))) {
          throw new SecretError("CONFIG_SECRET_INVALID", "DOWNSTREAM_CREDENTIAL");
        }
      });
    }
    if (config.upstream.gatewayToken !== null) {
      // Likewise the gateway's own token, which the upstream may refuse every
      // request without.
      if (secrets === null || !secrets.has(GATEWAY_TOKEN_SECRET)) {
        throw new SecretError("CONFIG_SECRET_MISSING", GATEWAY_TOKEN_SECRET);
      }
      secrets.get(GATEWAY_TOKEN_SECRET).use((value) => {
        if (!Upstream.isHeaderValue(value.toString("utf8"))) {
          throw new SecretError("CONFIG_SECRET_INVALID", GATEWAY_TOKEN_SECRET);
        }
      });
    }
    if (config.mcp?.credential) {
      // The MCP server's credential, checked once here as the upstream's is.
      if (secrets === null || !secrets.has(MCP_UPSTREAM_CREDENTIAL_SECRET)) {
        throw new SecretError("CONFIG_SECRET_MISSING", MCP_UPSTREAM_CREDENTIAL_SECRET);
      }
      secrets.get(MCP_UPSTREAM_CREDENTIAL_SECRET).use((value) => {
        if (!Upstream.isHeaderValue(value.toString("utf8"))) {
          throw new SecretError("CONFIG_SECRET_INVALID", MCP_UPSTREAM_CREDENTIAL_SECRET);
        }
      });
    }
    if (config.mcp?.sessionKeyFile) {
      // The key session ids are sealed with, checked once here: long enough to be one.
      if (secrets === null || !secrets.has(MCP_SESSION_KEY_SECRET)) {
        throw new SecretError("CONFIG_SECRET_MISSING", MCP_SESSION_KEY_SECRET);
      }
      secrets.get(MCP_SESSION_KEY_SECRET).use((value) => {
        if (value.length < MIN_SESSION_KEY_BYTES) {
          throw new SecretError("CONFIG_SECRET_INVALID", MCP_SESSION_KEY_SECRET);
        }
      });
    }
    const mcp = Gateway.mcpParts(config, dependencies, security, secrets);
    const demo =
      config.authority.kind === "LOCAL"
        ? await (dependencies.demoAuthority ?? startDemoAuthority)()
        : null;
    // Your own policy asks no one: the gate it never calls points at a port
    // nothing listens on, so even a fault would not reach Decionis.
    const ownPolicy = config.authority.ownPolicy;
    const authorityUrl =
      demo !== null ? demo.baseUrl : ownPolicy ? NO_AUTHORITY_URL : config.authority.endpoint;
    const egress = new GuardedFetch({
      policy: new EgressPolicy([
        { origin: new URL(authorityUrl).origin, pathPrefixes: ["/"], ca: null, pins: [] },
      ]),
      events: security,
      maxResponseBytes: 1024 * 1024,
      ...(dependencies.authorityFetch === undefined
        ? {}
        : { transport: dependencies.authorityFetch }),
    });
    const apiKey =
      demo !== null
        ? demo.apiKey
        : ownPolicy
          ? ""
          : (): string =>
              secrets === null
                ? ""
                : secrets.get("DECIONIS_API_KEY").use((value) => value.toString("utf8"));
    const connection = {
      baseUrl: authorityUrl,
      apiKey,
      allowInsecureLoopback: demo !== null || ownPolicy || config.authority.allowInsecureLoopback,
      timeoutMs: config.authority.timeoutMs,
      fetch: egress.fetch,
    };
    // What a hosted call says about where it came from: the runtime and its
    // version, and the surface it was installed from; never the machine.
    const gate = new DecionisGate({
      ...connection,
      mode: config.authority.mode,
      source: {
        example: dependencies.clientExample ?? `agentsafe-gateway@${version}`,
        ...(surface === null ? {} : { surface }),
      },
    });
    const metrics = gatewayMetrics();
    security.subscribe((event) => metrics.observeSecurity(event));
    // The ledger is asked only for a route that releases money, through the
    // same egress and with the same key as the authority itself.
    const exposureLedger = !config.interception.routes.some((route) => route.exposure !== undefined)
      ? null
      : (dependencies.exposureLedger ??
        new DecionisExposureLedger({
          baseUrl: authorityUrl,
          apiKey: typeof apiKey === "string" ? () => apiKey : apiKey,
          fetch: egress.fetch,
          timeoutMs: config.authority.timeoutMs,
        }));
    // Evidence lines: always in JSON mode; in human mode to the terminal only
    // when asked, and to the journal directory's file whenever there is one.
    const evidenceFile =
      config.evidence.enabled && config.evidence.journalDir !== null
        ? join(config.evidence.journalDir, "evidence.jsonl")
        : null;
    const toTerminal = config.output.format === "JSON" || config.output.verbose;
    const emitLine: LineWriter = (line) => {
      if (evidenceFile !== null) appendFileSync(evidenceFile, `${line}\n`);
      if (toTerminal) emitter.audit(line);
    };
    // A public-only upstream goes through the guarded egress, sealed to its
    // one origin: every address it resolves to is checked before a socket
    // exists. Its own bounds sit just outside the upstream's, so an answer too
    // large or too slow is still reported the way it always was.
    const upstreamGuard = config.upstream.publicOnly
      ? new GuardedFetch({
          policy: new EgressPolicy([
            {
              origin: new URL(config.upstream.url).origin,
              pathPrefixes: ["/"],
              ca: null,
              pins: [],
            },
          ]),
          events: security,
          maxResponseBytes: config.upstream.maxResponseBytes + 1,
          timeoutMs: config.upstream.timeoutMs + 1_000,
          publicOnly: true,
          // A tenant's TLS is the tenant's to fix: the gateway reports a
          // refused handshake as its own event, which pages no one.
          reportTls: false,
          ...(dependencies.upstreamFetch === undefined
            ? {}
            : { transport: dependencies.upstreamFetch }),
          ...(dependencies.upstreamResolve === undefined
            ? {}
            : { resolve: dependencies.upstreamResolve }),
        })
      : null;
    const upstream = new Upstream({
      url: config.upstream.url,
      timeoutMs: config.upstream.timeoutMs,
      maxResponseBytes: config.upstream.maxResponseBytes,
      fetch: upstreamGuard?.fetch ?? dependencies.upstreamFetch ?? fetch,
      hostOnlyCookies: config.hosted,
      sandboxed: config.hosted,
      ...(config.upstream.credential === null || secrets === null
        ? {}
        : {
            credential: {
              header: config.upstream.credential.header,
              // Read at the moment of use, so a rotated file takes effect at once.
              value: () =>
                secrets.get("DOWNSTREAM_CREDENTIAL").use((value) => value.toString("utf8")),
            },
          }),
      ...(config.upstream.gatewayToken === null || secrets === null
        ? {}
        : {
            gatewayToken: () =>
              secrets.get(GATEWAY_TOKEN_SECRET).use((value) => value.toString("utf8")),
          }),
      ...(upstreamGuard === null ? {} : { close: () => upstreamGuard.close() }),
    });
    const routes = RouteTable.of(config);
    const evidence = takeUp(EVIDENCE_STREAM, continues?.evidence);
    const chain = takeUp(GATEWAY_STREAM, continues?.gateway);
    const audit = new AuditRecorder({
      sink: new HashChainedAuditSink(emitLine, evidence),
      failurePolicy: config.evidence.enabled ? "REQUIRE_BEFORE_EXECUTION" : "BEST_EFFORT",
    });
    const boundary = resolveBoundary({
      env,
      version,
      deploymentType: surface,
      environment: config.upstream.environment,
      upstreamOrigin: new URL(config.upstream.url).origin,
      configuredId: config.boundary.id,
    });
    // The providers this runtime can honestly ask, in order. A surface that
    // describes no artifact reaches `NoneProvenanceProvider` and the intent
    // carries no workload at all, which is the answer a policy needs.
    const providers: readonly ProvenanceProvider[] = [
      ...(surface === "docker" ? [new DockerProvenanceProvider()] : []),
      ...(surface === "kubernetes" ? [new KubernetesProvenanceProvider()] : []),
      new NoneProvenanceProvider(),
    ];
    const workload = resolveWorkload(dependencies.provenance ?? providers, { env });
    // What the gateway reads back of a write rides on the attempt's
    // finalization, under the verifier's own drop rule; it names the
    // configured observer, or the boundary.
    const effects = new EffectEvidenceRegister();
    const verifier = new EffectAwareGrantVerifier({
      verifier: new DecionisGrantVerifier(connection),
      register: effects,
      observer: { id: config.evidence.observer ?? boundary.boundaryId, version },
    });
    const edge = Gateway.edgeRuntime(config, dependencies, {
      secrets,
      apiKey,
      fetch: egress.fetch,
      security,
      evidence,
      emitLine,
      clock,
    });
    // At the edge, an intent is decided by the module first and handed to
    // the gate only for an escalation, or when the module cannot decide it
    // (`AGENTSAFE_EDGE_ON_UNAVAILABLE`). A local ALLOW is a single-use grant
    // this process holds and consumes once; a hosted one goes through the
    // hosted verifier, its effects included; either way the intent runs once.
    const decider: DecisionAuthority =
      edge === null
        ? gate
        : new EdgeDecisionAuthority({
            module: edge.module,
            bundles: edge.bundles,
            // Your own policy has no hosted authority: what only Decionis could
            // resolve is refused, and nothing is sent anywhere.
            hosted: ownPolicy ? new NoHostedAuthority(config.authority.mode) : gate,
            ...(ownPolicy ? { escalation: "local" as const } : {}),
            grants: edge.grants,
            replay: edge.replay,
            mode: config.authority.mode,
            onUnavailable: edge.onUnavailable,
            clock: edge.clock,
            // Edge decisions are linked on this gateway's evidence chain,
            // counted for the signed usage report and, with
            // `AGENTSAFE_EDGE_RECORDS=federate`, queued as signed native
            // records that Decionis seals into Decision Dossiers.
            record: (record) => edge.record(record),
          });
    const authorizer: AuthorizationVerifier =
      edge === null
        ? verifier
        : new LocalAuthorizationVerifier({
            grants: edge.grants,
            replay: edge.replay,
            delegate: verifier,
            clock: edge.clock,
            record: (record) => edge.record(record),
          });
    const proof = Gateway.upstreamProof(config, dependencies, security, clock, continues !== null);
    const jwks = await Gateway.subjectKeys(config, dependencies, security);
    const sessions =
      config.subject === null || jwks === null
        ? null
        : new SubjectSessions(
            new IssuerSubjectVerifier(jwks, config.subject.issuer, config.subject.claim),
            { ttlSeconds: config.subject.sessionTtlSeconds, clock },
          );
    // A chain that does not start at genesis says where it was taken up, once
    // nothing is left that can refuse the gateway.
    for (const [stream, head] of [
      [SECURITY_STREAM, securityHead],
      [EVIDENCE_STREAM, evidence.head.seq],
      [GATEWAY_STREAM, chain.head.seq],
    ] as const) {
      if (head > 0) security.emit({ event: "CHAIN_RESUMED", chain: stream, head });
    }
    // An acceptance run's parts (ADR 0009): its key, a client of the same
    // authority in shadow, which decides a plan's write without forwarding
    // it, and the second gateway its outage case runs on.
    let acceptance: AcceptanceParts | null = null;
    if (config.acceptance !== null) {
      for (const name of [ACCEPTANCE_KEY_SECRET, ACCEPTANCE_TOKEN_SECRET] as const) {
        if (secrets === null || !secrets.has(name)) {
          throw new SecretError("CONFIG_SECRET_MISSING", name);
        }
      }
      const shared = secrets as SecretStore;
      const { kid } = config.acceptance;
      let key: AcceptanceSigningKey;
      try {
        key = shared
          .get(ACCEPTANCE_KEY_SECRET)
          .use((value) => acceptanceSigningKey(value.toString("utf8"), kid));
      } catch {
        throw new SecretError("CONFIG_SECRET_INVALID", ACCEPTANCE_KEY_SECRET);
      }
      const observer = new DecionisGate({
        ...connection,
        mode: "SHADOW",
        source: {
          example: dependencies.clientExample ?? `agentsafe-gateway@${version}`,
          ...(surface === null ? {} : { surface }),
        },
      });
      acceptance = {
        key,
        shadow: new ShadowPipeline(observer, { audit, timeoutMs: config.authority.timeoutMs }),
        outage: async () => {
          const recorder = recordingUpstream(routes.profile);
          const second = await Gateway.create(Gateway.outageConfig(config), {
            env,
            io: { stdout: () => undefined, stderr: () => undefined, color: false },
            authorityFetch: AUTHORITY_UNREACHABLE,
            upstreamFetch: recorder.fetch,
            secrets: Gateway.borrowed(shared),
            demoAuthority: () =>
              Promise.resolve({
                baseUrl: "http://127.0.0.1:9",
                apiKey: "",
                stop: () => Promise.resolve(),
              }),
            clock,
            version,
            surface,
            provenance: [new NoneProvenanceProvider()],
          });
          return { gateway: second, writes: recorder.writes };
        },
      };
    }
    // Started last, once nothing else can refuse the gateway: the replay
    // store is checked, the first bundle fetched, and the hourly round begins.
    try {
      await edge?.start();
    } catch (error) {
      edge?.stop();
      throw error;
    }
    const gateway = new Gateway(
      config,
      upstream,
      routes,
      audit,
      gate,
      decider,
      authorizer,
      edge,
      metrics,
      emitLine,
      io,
      security,
      secrets,
      demo,
      journal,
      evidence,
      chain,
      clock,
      version,
      surface,
      boundary,
      workload,
      continues?.activation ?? null,
      proof,
      sessions,
      jwks,
      effects,
      continues?.fingerprint ?? null,
      acceptance,
      exposureLedger,
      mcp,
    );
    gateway.guardrail =
      dependencies.guardrail === undefined ? Gateway.guardrailOf(config) : dependencies.guardrail;
    jwks?.start();
    // The first look at the proof starts once nothing can refuse the gateway;
    // a gateway built to replace another takes the proof over at the swap.
    if (proof !== null && !proof.takesOver) proof.monitor.start();
    return gateway;
  }

  /**
   * The edge module's runtime, for `EDGE`, or null. It links its records on
   * the gateway's evidence chain and writes them through the same writer.
   * A module that cannot be loaded, or a key that cannot be read, is a
   * refusal to start that names the variable.
   */
  private static edgeRuntime(
    config: GatewayConfig,
    dependencies: GatewayDependencies,
    parts: {
      readonly secrets: SecretStore | null;
      readonly apiKey: string | (() => string);
      readonly fetch: FetchLike;
      readonly security: SecurityEvents;
      readonly evidence: HashChain;
      readonly emitLine: LineWriter;
      readonly clock: () => number;
    },
  ): EdgeRuntime | null {
    const edge = config.authority.edge;
    if (config.authority.kind !== "EDGE" || edge === null) return null;
    const ownPolicy = config.authority.ownPolicy;
    if (parts.secrets === null && !ownPolicy) {
      throw new SecretError("CONFIG_SECRET_MISSING", "DECIONIS_API_KEY");
    }
    const { apiKey } = parts;
    return EdgeRuntime.create({
      config: {
        edge,
        authority: {
          baseUrl: config.authority.endpoint,
          allowInsecureLoopback: config.authority.allowInsecureLoopback,
        },
        evidence: { journalDir: config.evidence.journalDir, checkpointLines: 100 },
      },
      prefix: "AGENTSAFE_EDGE",
      journalSetting: "AGENTSAFE_EVIDENCE_DIR",
      secrets: parts.secrets ?? NO_SECRETS,
      ...(config.authority.ownPolicySettings === null
        ? {}
        : { ownPolicy: config.authority.ownPolicySettings }),
      apiKey: typeof apiKey === "string" ? () => apiKey : apiKey,
      fetch: parts.fetch,
      events: parts.security,
      chain: parts.evidence,
      write: parts.emitLine,
      clock: parts.clock,
      ...(dependencies.loadEdgeModule === undefined
        ? {}
        : { loadModule: dependencies.loadEdgeModule }),
      ...(dependencies.loadEdgeKernel === undefined
        ? {}
        : { loadKernel: dependencies.loadEdgeKernel }),
      ...(dependencies.loadPg === undefined ? {} : { loadPg: dependencies.loadPg }),
    });
  }

  /** The guardrail the configuration names, or none. */
  private static guardrailOf(config: GatewayConfig): GuardrailCheck | null {
    const section = config.guardrail;
    if (section === null) return null;
    return new GuardrailCheck({
      provider: new BedrockGuardrailProvider({
        guardrailId: section.guardrailId,
        guardrailVersion: section.guardrailVersion,
        ...(section.region === null ? {} : { region: section.region }),
        ...(section.webIdentity === null ? {} : { webIdentity: section.webIdentity }),
      }),
      timeoutMs: section.timeoutMs,
      maxChars: section.maxChars,
    });
  }

  /**
   * The upstream's proof, when the configuration requires one: a check of its
   * own and a monitor, pending until it looks or takes over from the gateway
   * this one replaces (`takeOver`).
   */
  private static upstreamProof(
    config: GatewayConfig,
    dependencies: GatewayDependencies,
    security: SecurityEvents,
    clock: () => number,
    takesOver: boolean,
  ): UpstreamProof | null {
    if (!config.upstream.proofRequired || config.hostedTenant === null) return null;
    const binding: ProofBinding = {
      tenant: config.hostedTenant,
      org: config.authority.tenantId,
      origin: new URL(config.upstream.url).origin,
    };
    const check = new UpstreamProofCheck(binding, {
      resolveTxt: dependencies.upstreamResolveTxt ?? Gateway.systemTxt(),
      ...(dependencies.upstreamFetch === undefined
        ? {}
        : { transport: dependencies.upstreamFetch }),
      ...(dependencies.upstreamResolve === undefined
        ? {}
        : { resolve: dependencies.upstreamResolve }),
    });
    const monitor = new UpstreamProofMonitor({
      origin: binding.origin,
      check: () => check.check(),
      report: (event) => security.emit(event),
      clock,
      random: Math.random,
    });
    return { binding, check, monitor, takesOver };
  }

  /**
   * The identity provider's key set, when the gateway pins subjects: the file
   * when there is one, else one fetch from the address at start, refused by
   * name when it fails; refreshed from the address through the guarded
   * egress, sealed to its origin, with the last good set kept on a failure.
   */
  private static async subjectKeys(
    config: GatewayConfig,
    dependencies: GatewayDependencies,
    security: SecurityEvents,
  ): Promise<WorkloadJwtVerifier | null> {
    const subject = config.subject;
    if (subject === null) return null;
    const egress =
      subject.jwksUrl === null
        ? null
        : new GuardedFetch({
            policy: new EgressPolicy([
              { origin: new URL(subject.jwksUrl).origin, pathPrefixes: ["/"], ca: null, pins: [] },
            ]),
            events: security,
            maxResponseBytes: 256 * 1024,
            ...(dependencies.subjectJwksFetch === undefined
              ? {}
              : { transport: dependencies.subjectJwksFetch }),
          });
    const refresh =
      egress === null || subject.jwksUrl === null
        ? undefined
        : { url: subject.jwksUrl, fetch: egress.fetch, intervalSeconds: 300, events: security };
    let text: string | null = null;
    if (subject.jwksFile !== null) {
      try {
        text = readFileSync(subject.jwksFile, "utf8");
      } catch {
        throw new Error("JWKS_UNAVAILABLE: subject.jwksFile");
      }
    } else if (refresh !== undefined) {
      try {
        const response = await refresh.fetch(refresh.url, {
          method: "GET",
          headers: { accept: "application/json" },
          signal: AbortSignal.timeout(10_000),
        });
        text = response.status === 200 ? await response.text() : null;
      } catch {
        text = null;
      }
      if (text === null) throw new Error("JWKS_UNAVAILABLE: subject.jwksUrl");
    }
    return new WorkloadJwtVerifier({
      audiences: [subject.audience],
      keys: WorkloadJwtVerifier.parseJwks(text ?? ""),
      clockToleranceSeconds: 60,
      maxTokenAgeSeconds: MAX_SUBJECT_TOKEN_AGE_SECONDS,
      ...(refresh === undefined ? {} : { refresh }),
    });
  }

  /** TXT through the system's resolver, bounded, so a check never waits on DNS for long. */
  private static systemTxt(): TxtResolver {
    const resolver = new Resolver({ timeout: 2_000, tries: 2 });
    return (name) => resolver.resolveTxt(name);
  }

  /** The authority as an evidence line names it. */
  private get authorityName(): string {
    if (this.demo !== null) return "local/demo";
    return this.config.authority.ownPolicy ? "local/policy" : "decionis";
  }

  public get authorityLabel(): string {
    if (this.demo !== null) return "local/demo (synthetic policy on loopback; not Decionis)";
    if (this.config.authority.ownPolicy) {
      return "local/policy (your signed policy, decided here by the policy kernel; nothing sent to Decionis)";
    }
    return this.edge !== null
      ? `edge (decides here; escalations to decionis ${this.config.authority.endpoint})`
      : `decionis ${this.config.authority.endpoint}`;
  }

  public get evidenceLabel(): string {
    if (this.config.evidence.journalDir !== null) {
      return join(this.config.evidence.journalDir, "evidence.jsonl");
    }
    if (this.config.output.format === "JSON" || this.config.output.verbose) return "terminal";
    return "chained in memory only; keep it with AGENTSAFE_EVIDENCE_DIR or evidence.journalDir";
  }

  /** The banner, once the listener is bound. */
  public started(gatewayUrl: string): void {
    this.report({
      event: "GATEWAY_STARTED",
      at: new Date(this.clock()).toISOString(),
      gateway: gatewayUrl,
      upstream: this.config.upstream.url,
      mode: this.config.authority.mode,
      authority: this.authorityLabel,
      failure_policy: this.config.authority.failurePolicy,
      routes: this.config.interception.routes.length,
      evidence: this.evidenceLabel,
      version: this.version,
    });
    this.report({
      event: "BOUNDARY_IDENTIFIED",
      at: new Date(this.clock()).toISOString(),
      boundary_id: this.boundary.boundaryId,
      boundary_source: this.boundary.boundarySource,
      deployment_type: this.boundary.deploymentType,
      environment: this.boundary.environment,
      protocol_version: this.boundary.protocolVersion,
      conformance_version: this.boundary.conformanceVersion,
    });
    if (this.workload !== null) {
      this.report({
        event: "WORKLOAD_RESOLVED",
        at: new Date(this.clock()).toISOString(),
        runtime: this.workload.runtime ?? null,
        artifact_type: this.workload.artifact_type ?? null,
        image: this.workload.image ?? null,
        digest: this.workload.digest ?? null,
        publisher: this.workload.publisher ?? null,
        source: this.workload.provenance.source,
        trust_level: this.workload.provenance.trust_level,
      });
    }
    this.link({
      event: "GATEWAY_STARTED",
      mode: this.config.authority.mode,
      authority: this.authorityName,
    });
    // On start, and on a reload only when the deployment changed.
    if (this.fingerprint.digest !== this.replaced) {
      this.link({
        event: "DEPLOYMENT_FINGERPRINT",
        digest: this.fingerprint.digest,
        document: this.fingerprint.document as unknown as ChainFields,
      });
    }
    this.activation.started({
      mode: this.config.authority.mode,
      // Your own policy connects to nothing: Decionis is not reached.
      authority: this.config.authority.ownPolicy ? "LOCAL" : this.config.authority.kind,
      production: this.config.production,
    });
  }

  public stopped(signal: string): void {
    const at = new Date(this.clock()).toISOString();
    // A shadow run ends with its report: what enforcement would have changed,
    // and the one switch that turns it on for this configuration.
    if (this.shadow !== null) this.shadowReport(at);
    this.report({ event: "GATEWAY_STOPPED", at, signal });
  }

  /** The shadow report, now: the counts so far and the switch. */
  private shadowReport(at: string): void {
    this.report({
      event: "SHADOW_REPORT",
      at,
      shadow: this.ledger.summary(),
      enforce: enforcementSwitch(this.config),
    });
    this.lastShadowReportAt = this.clock();
  }

  /**
   * The report on its own cadence, so a gateway that runs for weeks is read
   * without being stopped: at each milestone in the count of observations,
   * and once a day has passed since the last report.
   */
  private shadowReportOnCadence(): void {
    const now = this.clock();
    if (
      SHADOW_REPORT_MILESTONES.includes(this.ledger.observed) ||
      now - this.lastShadowReportAt >= SHADOW_REPORT_INTERVAL_MS
    ) {
      this.shadowReport(new Date(now).toISOString());
    }
  }

  public plan(method: string, path: string, search: string = ""): RoutePlan {
    return this.routes.plan(method, path, Gateway.queryOf(search));
  }

  /** A query for planning only; a name the intent contract forbids is left out, and refused later. */
  private static queryOf(search: string): PlanQuery {
    const query: Record<string, string | string[]> = {};
    for (const [key, value] of new URLSearchParams(search)) {
      if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
      const current = query[key];
      if (current === undefined) query[key] = value;
      else query[key] = Array.isArray(current) ? [...current, value] : [current, value];
    }
    return query;
  }

  public readiness(): { readonly ready: boolean; readonly body: Record<string, unknown> } {
    return {
      ready: true,
      body: {
        ready: true,
        mode: this.config.authority.mode,
        authority: this.authorityName,
      },
    };
  }

  public status(): GatewayStatus {
    return {
      status: "ready",
      version: this.version,
      mode: this.config.authority.mode,
      authority: this.authorityName,
      failure_policy: this.config.authority.failurePolicy,
      upstream: this.config.upstream.url,
      routes: this.config.interception.routes.length,
      held: this.holds.sweep(),
      counts: { ...this.counts },
      evidence: this.evidence.head,
      activation: this.activation.snapshot(),
      surface: this.surface,
      shadow: this.shadow === null ? null : this.ledger.summary(),
      fingerprint: { digest: this.fingerprint.digest, document: this.fingerprint.document },
      action_space: this.actionSpace.status(),
      acceptance:
        this.acceptance === null
          ? null
          : { kid: this.acceptance.key.kid, public_jwk: this.acceptance.key.publicJwk },
      hosted: this.config.hosted
        ? {
            tenant: this.config.hostedTenant,
            tenant_keys: this.admitted.map(shortDigest),
            registry: this.registry,
            upstream_proof: this.proof?.monitor.snapshot() ?? null,
            dedicated: this.config.hostedDedicated,
            upstream_credential:
              this.config.upstream.credential === null
                ? null
                : { header: this.config.upstream.credential.header },
            gateway_token: this.config.upstream.gatewayToken !== null,
          }
        : null,
    };
  }

  /** The tenant keys the gateway admits now, as digests. */
  public get tenantKeys(): readonly string[] {
    return this.admitted;
  }

  /**
   * Replaces the tenant keys the gateway admits, at once and without a
   * rebuild, so a rotation or a revocation changes nothing else: not the
   * chains, the rate, the counts or what is in flight. The digests are held
   * to the configuration's rule; digests that break it are refused whole,
   * and the keys admitted stay as they were.
   */
  public admitKeys(digests: readonly string[]): void {
    this.admitted = GatewayConfigLoader.admittedKeys(digests, this.config.hosted);
  }

  /** The registry a host last loaded, and the entry this gateway was built from, for the status. */
  public builtFrom(source: RegistrySource): void {
    this.registry = source;
  }

  /** What the gateway built to replace this one takes up: its chains and its funnel. */
  public continuation(): GatewayContinuation {
    return {
      evidence: this.evidence,
      gateway: this.chain,
      security: this.security.chain,
      activation: this.activation,
      fingerprint: this.fingerprint.digest,
    };
  }

  /**
   * The swap: this gateway, built to replace `from` with its continuation,
   * takes over what `from` still did itself. `from` stops persisting the
   * chains' heads and looking at the upstream's proof, a look in flight
   * included, and only finishes what it has in flight. The proof is taken as
   * it stands now, not as it stood when this one was built: a look that ended
   * while the registry was loading counts, and is reported once, by `from`;
   * the last look and the next stay when they were. When `from` was bound to
   * another tenant, organization or origin, this one looks from the start.
   */
  public takeOver(from: Gateway): void {
    from.handedOn();
    const proof = this.proof;
    if (proof === null || !proof.takesOver) return;
    const kept = from.proof;
    if (kept !== null && sameBinding(kept.binding, proof.binding)) {
      proof.monitor.resume(kept.monitor.standing());
    } else {
      proof.monitor.start();
    }
  }

  /**
   * Hands on what the gateway that continues this one now does itself:
   * persisting the chains' heads, and looking at the upstream's proof. This
   * one goes on finishing what it has in flight. Called again, it does nothing.
   */
  public handedOn(): void {
    this.releaseJournal();
    this.proof?.monitor.stop();
  }

  /**
   * What the upstream's proof lets a tenant's request do now: forwarded,
   * forwarded and marked missing, or refused. Always forwarded when the
   * gateway requires no proof.
   */
  public upstreamProof(): ProofAdmission {
    return this.proof?.monitor.admits() ?? "FORWARD";
  }

  /** Whether the first look at the upstream's proof has ended, or there is none to take. */
  public get upstreamProofSettled(): boolean {
    return this.proof?.monitor.settled ?? true;
  }

  /**
   * The answer to an admitted request while the upstream's proof is not
   * established: nothing forwarded, and the upstream named, since the gateway
   * only observes and calling it directly loses nothing but the observation.
   */
  public unverified(): GatewayResponse {
    this.metrics.requests.inc({ kind: "upstream_unverified" });
    this.count("upstream_unverified");
    return this.own(
      503,
      {
        state: "ERROR",
        verdict: null,
        reason_codes: ["UPSTREAM_UNVERIFIED"],
        execution: "NOT_FORWARDED",
        fallback: this.config.upstream.url,
      },
      { "retry-after": String(PROOF_PENDING_RETRY_MS / 1_000) },
    );
  }

  /**
   * Stops persisting the chains' heads, once the gateway that continues them
   * persists them itself. A replaced gateway still finishing its requests
   * links on the same chains, so its last checkpoint, at the end of its
   * drain, would otherwise land after the live one's.
   */
  public releaseJournal(): void {
    for (const stop of this.stopFollowing.splice(0)) stop();
  }

  /** The switch the shadow report ends with, for whoever renders the status elsewhere. */
  public get enforcementSwitch(): string {
    return enforcementSwitch(this.config);
  }

  public metricsText(): string {
    this.metrics.actionSpaceDrift.set(this.actionSpace.state === "DRIFT" ? 1 : 0);
    return this.metrics.registry.render();
  }

  /**
   * A request that is not consequential: forwarded unchanged, counted, not
   * evaluated, and relayed as `PASSTHROUGH`, so a caller can tell an answer
   * that came through the gateway from one that never reached it.
   */
  public async passthrough(request: InterceptedRequest): Promise<GatewayResponse> {
    return await this.forwardUnchanged(request, { "agentsafe-execution": "PASSTHROUGH" });
  }

  /**
   * A consequential request, through the whole lifecycle. When the gateway
   * pins subjects, a session the request presents is resolved first: one
   * that does not stand is refused before anything else, and the subject of
   * one that does is stated to the authority as `session.subject`, so a
   * write's policy can compare a fact with it.
   */
  public async govern(request: InterceptedRequest, action: string): Promise<GatewayResponse> {
    this.metrics.requests.inc({ kind: "governed" });
    this.count("governed");
    const startedAt = this.clock();
    const session = await this.sessionOf(request);
    if (typeof session === "string")
      return this.subjectRefused(request, action, null, session, null);
    // A write whose operation names a subject is for one subject: without a
    // session there is nothing to state to policy or to check its answer by.
    const scoped = this.sessions === null ? null : this.scopedOperation(request, action);
    if (scoped !== null) {
      if (session === null) {
        return this.subjectRefused(request, action, scoped.id, "SUBJECT_SESSION_REQUIRED", null);
      }
      if (scoped.subject?.response !== undefined) {
        this.answerScopes.set(request, { session, operation: scoped.id, action });
      }
    }
    // A key that promised another operation is refused before anything,
    // the target read included, reaches the upstream.
    const retry = this.retryLink(request);
    if (retry !== null && retry.retryOf !== null && retry.retryOf.requestDigest !== retry.digest) {
      return this.keyReused(request, action, retry.retryOf);
    }
    const retryOf = retry?.retryOf ?? null;
    const target = await this.targetPlan(request, action);
    if (target !== null && "reasonCodes" in target) {
      return this.targetUnreadable(request, action, target);
    }
    // A payment whose amount, currency or subject cannot be read cannot be
    // counted, so it is refused before anyone is asked; in shadow it goes
    // through as everything does, and the observation says so.
    const money = this.moneyOf(request);
    if (money !== null && !money.facts.ok && this.shadow === null) {
      this.metrics.exposure.inc({ outcome: "UNREADABLE" });
      return this.own(400, {
        state: "ERROR",
        verdict: null,
        reason_codes: [money.facts.code],
        execution: "NOT_FORWARDED",
      });
    }
    // The guardrail is asked by the gateway, about the bytes it will forward,
    // before the intent is captured: its verdict is bound into the hash. It
    // always answers, UNAVAILABLE included, so its absence is never a pass.
    const guardrail =
      this.guardrail === null
        ? undefined
        : await this.guardrail.check({
            source: "INPUT",
            text: GuardrailText.ofBody(request.body, this.guardrail.maxChars),
          });
    let captured: CapturedIntent;
    try {
      captured = this.captureIntent(request, action, session, target, retryOf, guardrail);
    } catch (error) {
      const code = error instanceof Error ? error.message : "INTENT_INVALID";
      return this.own(code === "INTENT_TOO_LARGE" || code === "INTENT_TOO_COMPLEX" ? 413 : 400, {
        state: "ERROR",
        verdict: null,
        reason_codes: [code],
        execution: "NOT_FORWARDED",
      });
    }
    if (target !== null) this.plans.set(captured, target);
    const accepted = this.acceptanceWrites.get(request);
    if (accepted !== undefined) this.runs?.captured(accepted, captured.intent.intentId);
    this.metrics.interceptions.inc({ action });
    this.count("interceptions");
    this.activation.intercepted();
    return await RequestContext.run({ principal: this.principalOf(captured) }, async () => {
      if (this.shadow !== null) return await this.observe(request, captured, startedAt);
      const answer = await this.enforce(request, captured, startedAt);
      if (retryOf === null || retryOf.dossierId === null) return answer;
      return { ...answer, headers: [...answer.headers, [RETRY_OF_HEADER, retryOf.dossierId]] };
    });
  }

  /**
   * Where an enforced request stands among its idempotency key's attempts:
   * null without a key, or in shadow, which forwards every request as it
   * came and so links none.
   */
  private retryLink(request: InterceptedRequest): RetryLink | null {
    if (this.resolver === null) return null;
    const key = idempotencyKeyOf(request);
    if (key === null) return null;
    return { key, digest: retryDigest(request), retryOf: this.attempts.find(key) ?? null };
  }

  /**
   * The same idempotency key with another request, while the key's last
   * attempt is INDETERMINATE: the key promised one operation, which may
   * already have happened, so this one is refused and never forwarded.
   */
  private keyReused(
    request: InterceptedRequest,
    action: string,
    earlier: IndeterminateAttempt,
  ): GatewayResponse {
    this.metrics.requests.inc({ kind: "idempotency_key_reused" });
    this.count("idempotency_key_reused");
    this.link({
      event: "IDEMPOTENCY_KEY_REUSED",
      method: request.method.toUpperCase(),
      path: request.path,
      action,
      retry_of_intent_id: earlier.intentId,
      retry_of_dossier_id: earlier.dossierId,
    });
    return this.own(409, {
      state: "ERROR",
      verdict: null,
      reason_codes: ["IDEMPOTENCY_KEY_REUSED"],
      execution: "NOT_FORWARDED",
    });
  }

  /**
   * The reservation key of the INDETERMINATE attempt this request retries:
   * the same idempotency key and the same request, so the same payment.
   * Undefined when it retries none, or none that reserved.
   */
  private retriedReservation(request: InterceptedRequest): string | undefined {
    const key = idempotencyKeyOf(request);
    if (key === null) return undefined;
    const earlier = this.attempts.find(key);
    if (earlier === undefined || earlier.requestDigest !== retryDigest(request)) return undefined;
    return earlier.reservationKey;
  }

  /**
   * After an enforced execution, what its idempotency key remembers: an
   * INDETERMINATE attempt is recorded for a retry to be linked to; a
   * definite outcome (forwarded and answered, or answered with a refusal)
   * settles the key, so a later request is not linked to an attempt that
   * is no longer unknown. Anything that sent nothing leaves the record.
   */
  private settleAttempt(
    request: InterceptedRequest,
    captured: CapturedIntent,
    decision: DecisionGate,
    outcome: "INDETERMINATE" | "DEFINITE",
    reservationKey?: string,
  ): void {
    const key = idempotencyKeyOf(request);
    if (key === null) return;
    const digest = retryDigest(request);
    if (outcome === "DEFINITE") {
      this.attempts.forget(key, digest);
      return;
    }
    const now = this.clock();
    this.attempts.record(key, {
      requestDigest: digest,
      intentId: captured.intent.intentId,
      decisionId: decision.decisionId,
      dossierId: decision.dossierId,
      ...(reservationKey === undefined ? {} : { reservationKey }),
      recordedAt: new Date(now).toISOString(),
      expiresAt: now + ATTEMPT_TTL_MS,
    });
  }

  /**
   * Why a request's tenant key refuses it, or null when it admits it: always
   * admitted when the gateway has no keys; otherwise only a key that hashes
   * to one of them. Every configured digest is compared, in constant time,
   * whether or not an earlier one matched. A refusal is counted and put on
   * the security stream with its reason, never with the value presented:
   * one line each up to a bound per window, and a count of the rest, so a
   * flood without the key cannot grow the chained stream with its rate.
   */
  public keyRefusal(presented: string | undefined): TenantKeyRefusal | null {
    if (this.admitted.length === 0) return null;
    const candidate =
      presented === undefined || presented === ""
        ? null
        : createHash("sha256").update(presented, "utf8").digest();
    let admitted = false;
    for (const digest of this.admitted) {
      const expected = Buffer.from(digest.slice("sha256:".length), "hex");
      if (candidate !== null && timingSafeEqual(candidate, expected)) admitted = true;
    }
    if (admitted) return null;
    const refusal = candidate === null ? "TENANT_KEY_MISSING" : "TENANT_KEY_INVALID";
    this.metrics.requests.inc({ kind: "tenant_key_refused" });
    this.refusals.refuse(refusal);
    return refusal;
  }

  /**
   * Whether the gateway's rate admits one more request now. Taken after the
   * tenant key, so only the tenant's own traffic spends the tenant's rate; a
   * refusal is counted, and says when to try again.
   */
  public rate(): RateDecision {
    if (this.bucket === null) return { admitted: true };
    const decision = this.bucket.take();
    if (!decision.admitted) this.metrics.requests.inc({ kind: "rate_limited" });
    return decision;
  }

  /**
   * What a held escalation looks like from outside, to the caller holding its
   * resume token; otherwise why not. The intent id is a correlation id, written
   * to stdout and to evidence, so it is never enough on its own.
   */
  public escalation(
    intentId: string,
    resumeToken: string | null,
  ): Record<string, unknown> | HoldRefusal {
    const entry = this.heldFor(intentId, resumeToken);
    return typeof entry === "string" ? entry : this.holdBody(entry);
  }

  /**
   * Asks the authority again about a held intent. Only a fresh `ALLOW` with
   * a grant executes, once; anything else is still held or refused. The
   * gateway never turns the hold into permission on its own.
   */
  public async resume(intentId: string, resumeToken: string | null): Promise<GatewayResponse> {
    this.metrics.requests.inc({ kind: "control" });
    const entry = this.heldFor(intentId, resumeToken);
    if (typeof entry === "string") {
      // A wrong token leaves the hold where it is: its owner can still resume.
      return this.own(entry === "ESCALATION_NOT_HELD" ? 404 : 403, {
        state: "ERROR",
        verdict: null,
        reason_codes: [entry],
        execution: "NOT_FORWARDED",
      });
    }
    if (entry.handoff === null || this.resolver === null) {
      return this.own(409, {
        state: "ESCALATE",
        verdict: "ESCALATE",
        reason_codes: ["ESCALATION_NOT_RESUMABLE", "PRESENCE_NOT_CONFIGURED"],
        execution: "HELD",
        intent_id: intentId,
        decision_id: entry.decision.decisionId,
        dossier_id: entry.decision.dossierId,
      });
    }
    const startedAt = this.clock();
    const resolution = await this.resolver.resume(entry.captured, {
      ...entry.handoff,
      intent: entry.captured.intent,
    });
    if (resolution.kind === "PENDING") {
      return this.own(202, {
        state: "ESCALATE",
        verdict: "ESCALATE",
        reason_codes: resolution.reasonCodes,
        execution: "HELD",
        intent_id: intentId,
        decision_id: entry.decision.decisionId,
        dossier_id: entry.decision.dossierId,
        escalation: resolution.handoff,
      });
    }
    if (resolution.kind === "REFUSED") {
      this.release(intentId);
      const state: GatewayState = resolution.failClosed ? "AUTHORITY_UNAVAILABLE" : "BLOCK";
      this.link({
        event: "ESCALATION_REFUSED",
        intent_id: intentId,
        reason_codes: [...resolution.reasonCodes],
        fail_closed: resolution.failClosed,
      });
      return this.own(resolution.failClosed ? 503 : 403, {
        state,
        verdict: resolution.failClosed ? null : "BLOCK",
        reason_codes: resolution.reasonCodes,
        execution: "NOT_FORWARDED",
        intent_id: intentId,
      });
    }
    // One resume runs the request: another replica, or a second call, that
    // reaches this point for the same hold finds it already taken.
    const claimed = this.holds.claim(intentId);
    this.metrics.held.set(this.holds.sweep());
    if (claimed === undefined) {
      return this.own(409, {
        state: "ERROR",
        verdict: null,
        reason_codes: ["ESCALATION_ALREADY_RESUMED"],
        execution: "NOT_FORWARDED",
        intent_id: intentId,
      });
    }
    return await RequestContext.run({ principal: this.principalOf(claimed.captured) }, () =>
      this.execute(claimed.request, claimed.captured, resolution.decision, startedAt, null),
    );
  }

  public async close(): Promise<void> {
    // A refusal's read finishes before what it reads with is closed.
    await Promise.allSettled([...this.observing]);
    this.refusals.flush();
    this.handedOn();
    this.proof?.check.close();
    this.jwks?.stop();
    this.holds.close();
    this.attempts.close();
    if (this.demo !== null) await this.demo.stop();
    this.edge?.stop();
    await this.mcp?.close();
    this.mcpEgress?.close();
    this.secrets?.close();
    this.upstream.close();
  }

  /** Whether this gateway serves acceptance runs: its configuration names their key and token. */
  public get servesAcceptance(): boolean {
    return this.runs !== null;
  }

  /**
   * Whether a bearer is the acceptance runs' operator token: compared by
   * digest, in constant time, against the file as it is now, so a rotated
   * token takes effect at once. Never an agent's credential.
   */
  public acceptanceToken(presented: string | undefined): boolean {
    if (this.runs === null || this.secrets === null || presented === undefined) return false;
    const given = createHash("sha256").update(presented).digest();
    return this.secrets
      .get(ACCEPTANCE_TOKEN_SECRET)
      .use((value) => timingSafeEqual(given, createHash("sha256").update(value).digest()));
  }

  public openAcceptance(body: unknown): RunAnswer {
    return this.runs?.open(body) ?? { status: 404, body: { code: "NOT_FOUND" } };
  }

  public async decideAcceptance(runId: string, write: string): Promise<RunAnswer> {
    return (await this.runs?.decide(runId, write)) ?? { status: 404, body: { code: "NOT_FOUND" } };
  }

  public async closeAcceptance(runId: string, zone: unknown): Promise<RunAnswer> {
    return (await this.runs?.close(runId, zone)) ?? { status: 404, body: { code: "NOT_FOUND" } };
  }

  /**
   * Whether a request carrying the run header is a write the open run names,
   * sent as named: tracked when it is, refused when it is not. A gateway that
   * serves no run refuses every request carrying the header.
   */
  public admitAcceptance(request: InterceptedRequest, tag: string | undefined): Admission {
    if (tag === undefined) return { kind: "NONE" };
    if (this.runs === null) return { kind: "REFUSE", code: "ACCEPTANCE_RUN_UNKNOWN" };
    const admission = this.runs.admit(tag, request);
    if (admission.kind === "TRACK") this.acceptanceWrites.set(request, admission.name);
    return admission;
  }

  /** The answer to a write a run sent, for one the gateway refused before capturing it. */
  public answeredAcceptance(request: InterceptedRequest, answer: GatewayResponse): void {
    const name = this.acceptanceWrites.get(request);
    if (name === undefined) return;
    const header = (key: string): string | null =>
      answer.headers.find(([candidate]) => candidate === key)?.[1] ?? null;
    this.runs?.answered(name, header("agentsafe-state"), header("agentsafe-execution"));
  }

  /** What this gateway lends a run: its routes, its reads, its chain and its key. */
  private acceptanceHost(parts: AcceptanceParts): AcceptanceHost {
    return {
      boundaryId: this.boundary.boundaryId,
      fingerprint: this.fingerprint,
      failurePolicy: this.config.authority.failurePolicy,
      coverage: coverageOf(this.routes, this.config),
      route: (write) => this.acceptanceRoute(write),
      decide: async (write) => await this.acceptanceDecide(parts.shadow, write),
      outage: async (write) => await Gateway.acceptanceOutage(parts, write),
      settled: async () => {
        await Promise.allSettled([...this.observing]);
      },
      link: (fields) => this.link(fields),
      sign: async (report) => await signAcceptanceReport(report, parts.key),
      clock: this.clock,
    };
  }

  /** A plan's write as the listener would have handed it over. */
  private static acceptanceRequest(write: PlanWrite): InterceptedRequest {
    const { path, search } = splitTarget(write.path);
    const body = writeBody(write);
    return {
      method: write.method,
      path,
      search,
      headers: body.length === 0 ? {} : { "content-type": "application/json" },
      body,
      remoteAddress: null,
      encrypted: false,
    };
  }

  private acceptanceRoute(write: PlanWrite): RouteFacts {
    const request = Gateway.acceptanceRequest(write);
    const plan = this.plan(request.method, request.path, request.search);
    if (plan.kind !== "GOVERN") return { enforced: false, action: null, targetRead: false };
    const api = this.profileRequest(request);
    return {
      enforced: this.resolver !== null,
      action: plan.action,
      targetRead: api !== null && this.profile()?.stateRead(api) != null,
    };
  }

  /**
   * A plan's write decided in shadow: captured as its route captures it, with
   * no read of its target, asked of the authority in shadow, and forwarded
   * nowhere. The shadow pipeline records the decision on the evidence chain.
   */
  private async acceptanceDecide(shadow: ShadowPipeline, write: PlanWrite): Promise<ShadowOutcome> {
    const request = Gateway.acceptanceRequest(write);
    const plan = this.plan(request.method, request.path, request.search);
    const undecided = (code: string): ShadowOutcome => ({
      verdict: null,
      reason_codes: [code],
      decision_id: null,
      dossier_id: null,
    });
    if (plan.kind !== "GOVERN") return undecided("ACCEPTANCE_WRITE_NOT_GOVERNED");
    let captured: CapturedIntent;
    try {
      captured = this.captureIntent(request, plan.action, null, null, null);
    } catch (error) {
      return undecided(error instanceof Error ? error.message : "INTENT_INVALID");
    }
    const observation = await RequestContext.run(
      { principal: this.principalOf(captured) },
      async () => await (await shadow.observe(captured, () => Promise.resolve(null))).observation,
    );
    return {
      verdict: observation.verdict,
      reason_codes: [
        ...(observation.status === "OBSERVED" ? [] : [observation.status]),
        ...observation.reasonCodes,
      ],
      decision_id: observation.decisionId,
      dossier_id: observation.dossierId,
    };
  }

  /**
   * A plan's write through a second gateway built from this configuration,
   * its authority unreachable and its upstream recording, closed after: what
   * it answered, and how many writes reached its upstream.
   */
  private static async acceptanceOutage(
    parts: AcceptanceParts,
    write: PlanWrite,
  ): Promise<OutageOutcome> {
    let second: { readonly gateway: Gateway; readonly writes: () => number };
    try {
      second = await parts.outage();
    } catch {
      return {
        status: null,
        execution: null,
        reason_codes: ["ACCEPTANCE_OUTAGE_UNAVAILABLE"],
        upstreamWrites: 0,
      };
    }
    try {
      const request = Gateway.acceptanceRequest(write);
      const plan = second.gateway.plan(request.method, request.path, request.search);
      const answer =
        plan.kind === "GOVERN"
          ? await second.gateway.govern(request, plan.action)
          : await second.gateway.passthrough(request);
      let reasonCodes: string[] = [];
      try {
        const body = JSON.parse(answer.body.toString("utf8")) as { reason_codes?: unknown };
        if (Array.isArray(body.reason_codes)) {
          reasonCodes = body.reason_codes.filter(
            (code): code is string => typeof code === "string",
          );
        }
      } catch {
        // An answer that is not the gateway's own JSON carries no reason codes.
      }
      return {
        status: answer.status,
        execution: answer.headers.find(([name]) => name === "agentsafe-execution")?.[1] ?? null,
        reason_codes: reasonCodes,
        upstreamWrites: second.writes(),
      };
    } finally {
      await second.gateway.close();
    }
  }

  /**
   * The configuration the outage case's second gateway is built from: this
   * one, with nothing it could write to or wait on outside the process. No
   * evidence file or journal (the deployed gateway's chains are its own), no
   * upstream proof or public-only resolution, no subject keys to fetch, no
   * reads after a refusal, and no acceptance runs of its own.
   */
  private static outageConfig(config: GatewayConfig): GatewayConfig {
    return {
      ...config,
      upstream: { ...config.upstream, proofRequired: false, publicOnly: false },
      interception: { ...config.interception, observeRefusals: false },
      subject: null,
      mcp: null,
      evidence: { ...config.evidence, enabled: false, journalDir: null },
      output: { format: "JSON", verbose: false },
      acceptance: null,
      // The outage case is the hosted authority's: an edge gateway's run
      // checks that the gate it falls back to fails as configured.
      authority:
        config.authority.kind === "EDGE"
          ? { ...config.authority, kind: "DECIONIS", edge: null }
          : config.authority,
    };
  }

  /** The deployed gateway's secrets, lent: the second gateway reads them and never closes them. */
  private static borrowed(store: SecretStore): SecretStore {
    return {
      has: (name) => store.has(name),
      get: (name) => store.get(name),
      onRotate: (name, listener) => store.onRotate(name, listener),
      reload: async (reason) => await store.reload(reason),
      close: () => undefined,
    };
  }

  private captureIntent(
    request: InterceptedRequest,
    action: string,
    session: SubjectSession | null,
    target: TargetPlan | null,
    retryOf: IndeterminateAttempt | null,
    guardrail?: GuardrailSignal,
  ): CapturedIntent {
    if (this.config.interception.privacy === "FACTS") {
      return this.captureFacts(request, action, session, target, retryOf, guardrail);
    }
    const plan = this.plan(request.method, request.path, request.search);
    const route = plan.kind === "GOVERN" ? plan.route : null;
    // A caller of govern() cannot change the action to evade a route's
    // policy pin. The HTTP listener already uses the route's action.
    if (
      route !== null &&
      (route.policyId !== undefined ||
        route.policyVersion !== undefined ||
        route.exposure !== undefined) &&
      route.action !== action
    ) {
      throw new Error("ROUTE_ACTION_MISMATCH");
    }
    const normalized = normalizeRequest(request, action, {
      maxEmbeddedBodyBytes: this.config.interception.maxEmbeddedBodyBytes,
      principalHeader: this.config.interception.principalHeader,
      ...(route?.policyId === undefined ? {} : { policyId: route.policyId }),
      ...(route?.policyVersion === undefined ? {} : { policyVersion: route.policyVersion }),
      ...(route?.xml === undefined ? {} : { xmlNamespaces: route.xml.namespaces }),
    });
    const trusted: TrustedIntentContext = {
      tenantId: this.config.authority.tenantId,
      actor: this.config.actor,
      downstreamTarget: {
        system: this.config.upstream.system,
        operation: action,
        environment: this.config.upstream.environment,
        endpoint: this.config.upstream.url,
      },
      context: {
        ...normalized.context,
        ingress: "http",
        ...(normalized.principal === null ? {} : { claimed_principal: normalized.principal }),
        ...this.profileFacts(request, action),
        ...Gateway.sessionContext(session),
        ...Gateway.retryContext(retryOf),
      },
      idempotencyKey: normalized.idempotencyKey ?? randomUUID(),
      ...(normalized.correlationId === null ? {} : { correlationId: normalized.correlationId }),
      signals: {
        boundary: boundarySignal(this.boundary),
        ...(this.workload === null ? {} : { workload: this.workload }),
        ...(guardrail === undefined ? {} : { guardrail }),
      },
      ...Gateway.targetBinding(target),
    };
    return this.capture.capture(normalized.proposal, trusted);
  }

  /**
   * Facts-only privacy: the authority receives the profile operation that
   * named the call, its path template and the facts it names, and the keyed
   * digest that binds the held request. No path, query, header or body byte
   * of the request is in the intent; a call the profile does not describe
   * never reaches here, because the route table refused it.
   */
  private captureFacts(
    request: InterceptedRequest,
    action: string,
    session: SubjectSession | null,
    target: TargetPlan | null,
    retryOf: IndeterminateAttempt | null,
    guardrail?: GuardrailSignal,
  ): CapturedIntent {
    const matched = this.profileMatch(request);
    const operation =
      matched === null ? null : (this.profile()?.operation(matched.operation) ?? null);
    if (matched === null || operation === null || matched.action !== action) {
      throw new Error("PROFILE_OPERATION_UNMATCHED");
    }
    const normalized = normalizeFacts(request, action, operation, this.digestKey);
    const trusted: TrustedIntentContext = {
      tenantId: this.config.authority.tenantId,
      actor: this.config.actor,
      downstreamTarget: {
        system: this.config.upstream.system,
        operation: action,
        environment: this.config.upstream.environment,
        endpoint: this.config.upstream.url,
      },
      context: {
        ...normalized.context,
        ingress: "http",
        ...matched.facts,
        api_profile: { id: matched.profile, operation: matched.operation },
        ...Gateway.sessionContext(session),
        ...Gateway.retryContext(retryOf),
      },
      idempotencyKey: normalized.idempotencyKey ?? randomUUID(),
      signals: {
        boundary: boundarySignal(this.boundary),
        ...(this.workload === null ? {} : { workload: this.workload }),
        ...(guardrail === undefined ? {} : { guardrail }),
      },
      ...Gateway.targetBinding(target),
    };
    return this.capture.capture(normalized.proposal, trusted);
  }

  /**
   * What a captured write binds of its target, exactly as an executor binds
   * it: the version read before the authority is asked, stamped by the
   * capture into the hashed context as `agent_safe.precondition`, and the
   * digest of the effect the call asks for, which the grant then commits to.
   * Nothing for a write whose operation names no read.
   */
  private static targetBinding(
    target: TargetPlan | null,
  ): Pick<TrustedIntentContext, "precondition" | "expectedEffectDigest"> {
    if (target === null) return {};
    return {
      precondition: target.precondition,
      ...(typeof target.effect === "string" ? {} : { expectedEffectDigest: target.effect.digest }),
    };
  }

  /**
   * The read a profiled write's operation names, made before the authority
   * is asked, in enforcement only; null when there is none to make: no
   * profile, a call the profile does not name as this action, or an
   * operation that names no read.
   */
  private async targetPlan(
    request: InterceptedRequest,
    action: string,
  ): Promise<TargetPlan | TargetRefusal | null> {
    if (this.reader === null) return null;
    const call = this.profileRequest(request);
    const matched = call === null ? null : (this.profile()?.match(call) ?? null);
    if (call === null || matched === null || matched.action !== action) return null;
    return await this.reader.plan(
      matched.operation,
      call,
      this.config.interception.privacy === "FACTS",
    );
  }

  /**
   * A write whose target stated no usable version: refused before the
   * authority is asked, as an executor's is, rather than decided against no
   * version at all. A report line, a line on the evidence chain naming the
   * reason, and the gateway's own `502`, since it is the upstream's answer
   * that could not be read.
   */
  private targetUnreadable(
    request: InterceptedRequest,
    action: string,
    refusal: TargetRefusal,
  ): GatewayResponse {
    this.metrics.requests.inc({ kind: "target_state_unreadable" });
    this.count("target_state_unreadable");
    this.link({
      event: "TARGET_STATE_UNREADABLE",
      action,
      reason_codes: [...refusal.reasonCodes],
    });
    this.report({
      event: "INTERCEPTED",
      at: new Date(this.clock()).toISOString(),
      method: request.method.toUpperCase(),
      path: request.path,
      action,
      state: "ERROR",
      verdict: null,
      reason_codes: refusal.reasonCodes,
      execution: "NOT_FORWARDED",
      mode: this.config.authority.mode,
      authority: this.authorityName,
      intent_id: null,
      intent_hash: null,
      decision_id: null,
      dossier_id: null,
      upstream_status: null,
      finalization: null,
      latency_ms: 0,
      authority_ms: null,
    });
    return this.own(502, {
      state: "ERROR",
      verdict: null,
      reason_codes: refusal.reasonCodes,
      execution: "NOT_FORWARDED",
    });
  }

  /**
   * After a refusal of a write whose operation names a read: the target read
   * again once the window has passed, and a chained `REFUSAL_OBSERVATION`
   * naming the version before the decision, the version after and both
   * instants. An unchanged version says no write landed on that resource
   * between the two reads, by any route; nothing about another resource or
   * another time. The caller's answer never waits for it; the stop does.
   */
  private observeRefusal(
    captured: CapturedIntent,
    refusal: "BLOCK" | "ESCALATE" | "AUTHORITY_UNAVAILABLE",
  ): void {
    const plan = this.plans.get(captured);
    const reader = this.reader;
    if (plan === undefined || reader === null || !this.config.interception.observeRefusals) return;
    const window = this.config.interception.refusalWindowMs;
    const observation = (async () => {
      await new Promise<void>((resolve) => setTimeout(resolve, window).unref());
      const read = await reader.refusal(plan);
      this.metrics.refusalObservations.inc({ outcome: read.outcome });
      this.link({
        event: "REFUSAL_OBSERVATION",
        intent_id: captured.intent.intentId,
        intent_hash: captured.intentHash,
        refusal,
        operation: plan.operation,
        source: plan.precondition.source,
        outcome: read.outcome,
        version_before: plan.precondition.version,
        version_after: read.version,
        read_before_at: plan.precondition.read_at,
        read_after_at: read.readAt,
      });
    })();
    const settle = (): void => {
      this.observing.delete(observation);
    };
    this.observing.add(observation);
    void observation.then(settle, settle);
  }

  /**
   * The pinned subject as the authority reads it: the fact `session.subject`.
   * A verified claim of the identity provider, never a value of the request;
   * absent, never null, when the request presented no session.
   */
  /**
   * What the intent says of the INDETERMINATE attempt it retries: that
   * attempt's dossier, so policy can decide a retry of a write that may
   * already have happened, and the new dossier names the earlier one.
   */
  private static retryContext(retryOf: IndeterminateAttempt | null): JsonObject {
    return retryOf === null
      ? {}
      : { retry_of: { dossier_id: retryOf.dossierId, outcome: "INDETERMINATE" } };
  }

  private static sessionContext(session: SubjectSession | null): JsonObject {
    return session === null ? {} : { session: { subject: session.subject } };
  }

  /** The session a request presents, when the gateway pins subjects; null when it presents none. */
  private async sessionOf(
    request: InterceptedRequest,
  ): Promise<SubjectSession | SessionRefusal | null> {
    return this.sessions === null ? null : await this.sessions.resolve(request.headers);
  }

  /**
   * A read a profile operation names, checked against the session's subject
   * and never decided. Before it is sent: the request must present a session
   * that stands, and when the operation says where the subject sits in the
   * call, it must be the session's. After: when the operation says where the
   * subject sits in each item of a successful answer, every item must name
   * the session's subject, or the whole answer is refused and none of it is
   * relayed; nothing is filtered, since a partial answer would look complete.
   * An answer that is not a success is relayed as it came. Every refusal is
   * a reason code and a line on the gateway's evidence chain.
   */
  public async check(request: InterceptedRequest, operationId: string): Promise<GatewayResponse> {
    this.metrics.requests.inc({ kind: "checked" });
    this.count("checked");
    const profile = this.profile();
    const operation = profile?.operation(operationId) ?? null;
    if (profile === null || operation === null) {
      return this.subjectRefused(request, operationId, null, "READ_OPERATION_UNMATCHED", null);
    }
    const session = await this.sessionOf(request);
    if (session === null || typeof session === "string") {
      return this.subjectRefused(
        request,
        operation.action,
        operationId,
        session ?? "SUBJECT_SESSION_REQUIRED",
        null,
      );
    }
    const query = Gateway.strictQuery(request.search);
    if (query === null) {
      return this.subjectRefused(
        request,
        operation.action,
        operationId,
        "QUERY_PARAMETER_REFUSED",
        session,
      );
    }
    const matched = profile.match({ method: request.method, path: request.path, query });
    if (matched === null || matched.operation !== operationId) {
      return this.subjectRefused(
        request,
        operation.action,
        operationId,
        "READ_OPERATION_UNMATCHED",
        session,
      );
    }
    const asked = profile.checkRequest(matched, query, session.subject);
    if (asked !== "MATCH") {
      return this.subjectRefused(request, operation.action, operationId, asked, session);
    }
    let result: UpstreamResult;
    try {
      result = await this.upstream.send(
        request.method.toUpperCase(),
        request.path,
        request.search,
        this.upstream.headersFor(request),
        request.body,
        this.upstream.signal(),
      );
    } catch (error) {
      return this.failed(this.failureOf(error));
    }
    const answered = this.answerRefusal(operationId, session, result);
    if (answered !== null) {
      return this.subjectRefused(
        request,
        operation.action,
        operationId,
        answered,
        session,
        result.status,
      );
    }
    return this.relay(result, {
      "agentsafe-execution": "PASSTHROUGH",
      "agentsafe-subject": "CHECKED",
    });
  }

  /**
   * Why a successful answer may not be relayed for this session, or null when
   * it may: every item the operation's response pointer reaches must name the
   * session's subject, and beside a list only the envelope's keys may stand.
   * An answer that is not a success is relayed as it came.
   */
  private answerRefusal(
    operationId: string,
    session: SubjectSession,
    result: UpstreamResult,
  ): ApiSubjectCheck | null {
    if (result.status < 200 || result.status >= 300) return null;
    let body: JsonValue | undefined;
    try {
      body =
        result.body.length === 0
          ? undefined
          : (JSON.parse(result.body.toString("utf8")) as JsonValue);
    } catch {
      body = undefined;
    }
    const answered = this.profile()?.checkResponse(operationId, body, session.subject) ?? null;
    return answered === null || answered === "MATCH" ? null : answered;
  }

  /**
   * A forwarded answer, relayed: as it came, or, when the request's operation
   * names where the subject sits in its answer and the answer names another
   * subject, withheld. The effect, if any, has happened; the response says
   * the call reached the upstream (`WITHHELD`) and with what status, so a
   * caller never takes it for a call that was not made.
   */
  private answer(
    request: InterceptedRequest,
    result: UpstreamResult,
    extra: Readonly<Record<string, string>>,
  ): GatewayResponse {
    const scope = this.answerScopes.get(request);
    const refused =
      scope === undefined ? null : this.answerRefusal(scope.operation, scope.session, result);
    if (scope !== undefined && refused !== null) {
      return this.subjectRefused(
        request,
        scope.action,
        scope.operation,
        refused,
        scope.session,
        result.status,
      );
    }
    return this.relay(result, extra);
  }

  /** The profile operation that named a governed call, when it names a subject; else null. */
  private scopedOperation(
    request: InterceptedRequest,
    action: string,
  ): ApiOperationDefinition | null {
    const matched = this.profileMatch(request);
    if (matched === null || matched.action !== action) return null;
    const operation = this.profile()?.operation(matched.operation) ?? null;
    return operation?.subject === undefined ? null : operation;
  }

  /**
   * A checked read's query, decoded as RFC 3986 writes it: each name and
   * value percent-decoded once, and a `+` refused rather than read as a space
   * or a plus, since an upstream may read it either way and a subject check
   * must see what the upstream sees. Null when a component does not decode,
   * holds a `+`, or is a name the intent contract forbids.
   */
  private static strictQuery(search: string): PlanQuery | null {
    const query: Record<string, string | string[]> = {};
    const text = search.startsWith("?") ? search.slice(1) : search;
    for (const pair of text.split("&")) {
      if (pair === "") continue;
      if (pair.includes("+")) return null;
      const at = pair.indexOf("=");
      let name: string;
      let value: string;
      try {
        name = decodeURIComponent(at === -1 ? pair : pair.slice(0, at));
        value = at === -1 ? "" : decodeURIComponent(pair.slice(at + 1));
      } catch {
        return null;
      }
      if (name === "__proto__" || name === "constructor" || name === "prototype") return null;
      const current = query[name];
      query[name] =
        current === undefined
          ? value
          : Array.isArray(current)
            ? [...current, value]
            : [current, value];
    }
    return query;
  }

  /**
   * RFC 8693 token exchange at the gateway: the identity provider's subject
   * token in, a session token for this gateway out. The answer is the RFC's,
   * never cached; issuing and refusing are both lines on the evidence chain,
   * with the session's short digest and never a token or the subject.
   */
  public async exchange(form: URLSearchParams): Promise<GatewayResponse> {
    this.metrics.requests.inc({ kind: "control" });
    if (this.sessions === null) {
      return this.oauth(404, {
        error: "invalid_request",
        error_description: "SUBJECT_NOT_CONFIGURED",
      });
    }
    const answer = await this.sessions.exchange(form);
    if (answer.status === 200) {
      this.link({
        event: "SUBJECT_SESSION_ISSUED",
        session: answer.session.id,
        expires_at: new Date(answer.session.expiresAt).toISOString(),
      });
      return this.oauth(200, answer.body);
    }
    this.link({
      event: "SUBJECT_SESSION_REFUSED",
      reason_codes: [answer.body.error_description],
    });
    return this.oauth(answer.status, answer.body);
  }

  /** An OAuth token endpoint's answer: JSON, never stored by anything between. */
  private oauth(status: number, body: Readonly<Record<string, unknown>>): GatewayResponse {
    return {
      status,
      headers: [
        ["content-type", "application/json; charset=utf-8"],
        ["cache-control", "no-store"],
        ["pragma", "no-cache"],
        ["x-content-type-options", "nosniff"],
      ],
      body: Buffer.from(JSON.stringify(body), "utf8"),
    };
  }

  /**
   * A subject refusal: the gateway's own answer, a report line and a line on
   * the evidence chain naming the operation, the reason and the session by
   * its short digest. `WITHHELD`, with the upstream's status, when the call
   * reached the upstream and its answer was not relayed; `NOT_FORWARDED`
   * otherwise.
   */
  private subjectRefused(
    request: InterceptedRequest,
    action: string,
    operation: string | null,
    code: string,
    session: SubjectSession | null,
    upstreamStatus: number | null = null,
  ): GatewayResponse {
    const execution = upstreamStatus === null ? "NOT_FORWARDED" : "WITHHELD";
    const status =
      code === "SUBJECT_TOKEN_AMBIGUOUS"
        ? 400
        : code === "SUBJECT_SESSION_REQUIRED" ||
            code === "SUBJECT_SESSION_INVALID" ||
            code === "SUBJECT_TOKEN_INVALID"
          ? 401
          : 403;
    this.metrics.requests.inc({ kind: "subject_refused" });
    this.count("subject_refused");
    this.link({
      event: "SUBJECT_REFUSED",
      operation,
      reason_codes: [code],
      session: session?.id ?? null,
      execution,
    });
    this.report({
      event: "INTERCEPTED",
      at: new Date(this.clock()).toISOString(),
      method: request.method.toUpperCase(),
      path: request.path,
      action,
      state: "REFUSED",
      verdict: null,
      reason_codes: [code],
      execution,
      mode: this.config.authority.mode,
      authority: this.authorityName,
      intent_id: null,
      intent_hash: null,
      decision_id: null,
      dossier_id: null,
      upstream_status: upstreamStatus,
      finalization: null,
      latency_ms: 0,
      authority_ms: null,
    });
    return this.own(
      status,
      {
        state: "REFUSED",
        verdict: null,
        reason_codes: [code],
        execution,
        ...(upstreamStatus === null ? {} : { upstream_status: upstreamStatus }),
      },
      status === 401 ? { "www-authenticate": "AgentSafe-Session" } : {},
    );
  }

  /**
   * The facts the gateway's API profile names for this call, when the profile
   * named its action: each at the top level of the trusted context, beside the
   * operation, exactly as a native executor reading the same profile states
   * them. The body is read for facts whether or not it is embedded.
   */
  private profileFacts(request: InterceptedRequest, action: string): JsonObject {
    const matched = this.profileMatch(request);
    if (matched === null || matched.action !== action) return {};
    return {
      ...matched.facts,
      api_profile: { id: matched.profile, operation: matched.operation },
    };
  }

  private profile(): ApiProfile | null {
    const profileId = this.config.interception.profile;
    return profileId === null ? null : ApiProfiles.get(profileId);
  }

  /** What the gateway's API profile says about a call, its JSON body read when there is one. */
  private profileMatch(request: InterceptedRequest): ApiProfileMatch | null {
    const call = this.profileRequest(request);
    return call === null ? null : (this.profile()?.match(call) ?? null);
  }

  /** A call as the gateway's API profile reads it; null when the gateway has no profile. */
  private profileRequest(request: InterceptedRequest): ApiRequest | null {
    if (this.profile() === null) return null;
    let body: JsonValue | undefined;
    if (request.body.length > 0 && /json/i.test(request.headers["content-type"] ?? "")) {
      try {
        body = JSON.parse(request.body.toString("utf8")) as JsonValue;
      } catch {
        body = undefined;
      }
    }
    return {
      method: request.method,
      path: request.path,
      query: Gateway.queryOf(request.search),
      ...(body === undefined ? {} : { body }),
    };
  }

  /**
   * The observation, when it has settled by now or settles within `waitMs`;
   * otherwise null. With 0 it never waits: an already settled promise wins
   * the race against the resolved sentinel because it is listed first.
   */
  private static async settledWithin(
    observation: Promise<ShadowObservation>,
    waitMs: number,
  ): Promise<ShadowObservation | null> {
    const late = Symbol("late");
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline =
      waitMs <= 0
        ? Promise.resolve(late)
        : new Promise<typeof late>((resolve) => {
            timer = setTimeout(() => resolve(late), waitMs);
          });
    try {
      const winner = await Promise.race([observation, deadline]);
      return winner === late ? null : winner;
    } catch {
      return null;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  private principalOf(captured: CapturedIntent): string {
    const claimed = captured.intent.context["claimed_principal"];
    return typeof claimed === "string" ? claimed : this.config.actor.id;
  }

  private async observe(
    request: InterceptedRequest,
    captured: CapturedIntent,
    startedAt: number,
  ): Promise<GatewayResponse> {
    const shadow = this.shadow;
    if (shadow === null) throw new Error("MODE_MISMATCH");
    const forwardStarted = this.clock();
    const run = await shadow.observe(captured, () =>
      this.upstream.send(
        request.method.toUpperCase(),
        request.path,
        request.search,
        this.upstream.headersFor(request, { "x-agent-safe-intent-hash": captured.intentHash }),
        request.body,
        this.upstream.signal(),
      ),
    );
    this.metrics.observeForwardLatency(this.clock() - forwardStarted);
    const production = run.production;
    let upstreamStatus: number | null = null;
    let failure: UpstreamFailure | null = null;
    let answer: GatewayResponse;
    if (production.status === "COMPLETED") {
      upstreamStatus = production.result.status;
      // What the policy would have decided, if it is known by now (or within
      // the wait the operator allows): the caller sees it, and nothing waits
      // longer than that for it.
      const seen = await Gateway.settledWithin(run.observation, this.config.shadowVerdictWaitMs);
      answer = this.answer(request, production.result, {
        "agentsafe-mode": "SHADOW",
        "agentsafe-execution": "PASSTHROUGH",
        "agentsafe-shadow-verdict": seen === null ? "PENDING" : (seen.verdict ?? "NONE"),
        ...(seen?.decisionId ? { "agentsafe-decision-id": seen.decisionId } : {}),
      });
    } else {
      failure = this.failureOf(production.error);
      answer = this.failed(failure);
    }
    // The observation settles on its own bound and is reported when it does;
    // the client's response never waits for the authority, nor the ledger.
    const money = this.moneyOf(request);
    const settled = (observation: ShadowObservation, exposure: ExposureReport | null): void => {
      this.metrics.shadowDecisions.inc({ verdict: observation.verdict ?? "NONE" });
      if (exposure !== null) this.ledger.recordExposure(exposure.status);
      this.count("shadow");
      this.ledger.record(
        captured.intent.action,
        observation.verdict,
        new Date(this.clock()).toISOString(),
        upstreamStatus,
      );
      this.report({
        ...this.interception(request, captured, startedAt),
        state: "SHADOW",
        verdict: observation.verdict,
        // A forward that failed says so after the authority's codes, and
        // whether it can have reached the upstream.
        reason_codes: [
          ...(observation.status === "OBSERVED" ? [] : [observation.status]),
          ...observation.reasonCodes,
          ...(failure === null ? [] : [failure.code]),
        ],
        execution: failure?.execution ?? "PASSTHROUGH",
        decision_id: observation.decisionId,
        dossier_id: observation.dossierId,
        upstream_status: upstreamStatus,
        finalization: null,
        authority_ms: observation.durationMs,
        ...(exposure === null ? {} : { exposure }),
      });
      this.shadowReportOnCadence();
    };
    void run.observation.then((observation: ShadowObservation) => {
      // The ledger is asked only after an ALLOW, as it would be in enforcement.
      if (money === null || observation.verdict !== "ALLOW") {
        settled(observation, null);
        return;
      }
      const probing = this.observeExposure(money, captured).then(
        (exposure) => settled(observation, exposure),
        () => settled(observation, null),
      );
      this.observing.add(probing);
      void probing.finally(() => this.observing.delete(probing));
    });
    return answer;
  }

  private async enforce(
    request: InterceptedRequest,
    captured: CapturedIntent,
    startedAt: number,
  ): Promise<GatewayResponse> {
    const escalation = this.resolver;
    if (escalation === null) throw new Error("MODE_MISMATCH");
    const authorityStarted = this.clock();
    const decision = await escalation.evaluate(captured);
    const authorityMs = this.clock() - authorityStarted;
    this.metrics.observeAuthorityLatency(authorityMs);
    if (decision.failClosed) {
      return await this.unavailable(request, captured, decision, startedAt, authorityMs);
    }
    this.metrics.decisions.inc({ verdict: decision.verdict });
    this.activation.governed();
    if (decision.verdict === "ALLOW") {
      this.metrics.allows.inc();
      this.count("allows");
      return await this.execute(request, captured, decision, startedAt, authorityMs);
    }
    // A BLOCK or an ESCALATE goes through the executor too, so the evidence
    // chain carries the refusal in the same shape as an execution.
    await this.executor.run(captured, decision);
    if (decision.verdict === "BLOCK") {
      this.metrics.blocks.inc();
      this.count("blocks");
      this.observeRefusal(captured, "BLOCK");
      this.report({
        ...this.interception(request, captured, startedAt),
        state: "BLOCK",
        verdict: "BLOCK",
        reason_codes: decision.reasonCodes,
        execution: "NOT_FORWARDED",
        decision_id: decision.decisionId,
        dossier_id: decision.dossierId,
        upstream_status: null,
        finalization: null,
        authority_ms: authorityMs,
      });
      return this.own(403, {
        state: "BLOCK",
        verdict: "BLOCK",
        reason_codes: decision.reasonCodes,
        execution: "NOT_FORWARDED",
        intent_id: captured.intent.intentId,
        intent_hash: captured.intentHash,
        decision_id: decision.decisionId,
        dossier_id: decision.dossierId,
      });
    }
    this.metrics.escalations.inc();
    this.count("escalations");
    if (this.config.authority.ownPolicy) {
      return this.heldByOwnPolicy(request, captured, decision, startedAt, authorityMs);
    }
    const handoff = await escalation.handoff(captured, decision);
    const reasonCodes = [
      ...decision.reasonCodes,
      ...(handoff === null && this.config.escalation.mode !== "NONE"
        ? ["ESCALATION_HANDOFF_UNAVAILABLE"]
        : []),
    ];
    // The capability to see and resume this hold: handed to the caller whose
    // request it is, once, in this response, and written nowhere else.
    const resumeToken = randomBytes(32).toString("base64url");
    const entry: HeldEscalation = {
      captured,
      request: this.holdable(request),
      decision,
      handoff: handoff === null ? null : { ...handoff, intent: captured.intent },
      heldAt: new Date(this.clock()).toISOString(),
      expiresAt: Date.parse(captured.intent.expiresAt),
      resumeDigest: Gateway.resumeDigest(resumeToken),
    };
    const heldOk = this.hold(captured.intent.intentId, entry);
    this.link({
      event: "ESCALATION_HELD",
      intent_id: captured.intent.intentId,
      intent_hash: captured.intentHash,
      decision_id: decision.decisionId,
      dossier_id: decision.dossierId,
      resumable: handoff !== null,
      held: heldOk,
    });
    this.observeRefusal(captured, "ESCALATE");
    this.report({
      ...this.interception(request, captured, startedAt),
      state: "ESCALATE",
      verdict: "ESCALATE",
      reason_codes: reasonCodes,
      execution: "HELD",
      decision_id: decision.decisionId,
      dossier_id: decision.dossierId,
      upstream_status: null,
      finalization: null,
      authority_ms: authorityMs,
    });
    return this.own(202, {
      state: "ESCALATE",
      verdict: "ESCALATE",
      reason_codes: heldOk ? reasonCodes : [...reasonCodes, "HOLD_CAPACITY_EXCEEDED"],
      execution: "HELD",
      intent_id: captured.intent.intentId,
      intent_hash: captured.intentHash,
      decision_id: decision.decisionId,
      dossier_id: decision.dossierId,
      escalation: entry.handoff === null ? null : this.handoffBody(entry.handoff),
      resume: heldOk ? `${GATEWAY_PREFIX}/v1/escalations/${captured.intent.intentId}` : null,
      resume_token: heldOk ? resumeToken : null,
      expires_at: captured.intent.expiresAt,
    });
  }

  /**
   * An `ESCALATE` your own policy gave: nothing is forwarded, and nothing is
   * kept to resume, because nobody can approve it in this mode yet. The
   * answer says so, and names no resume path and no approver.
   */
  private heldByOwnPolicy(
    request: InterceptedRequest,
    captured: CapturedIntent,
    decision: DecisionGate,
    startedAt: number,
    authorityMs: number,
  ): GatewayResponse {
    this.link({
      event: "ESCALATION_HELD",
      intent_id: captured.intent.intentId,
      intent_hash: captured.intentHash,
      decision_id: decision.decisionId,
      dossier_id: decision.dossierId,
      resumable: false,
      held: false,
    });
    this.observeRefusal(captured, "ESCALATE");
    this.report({
      ...this.interception(request, captured, startedAt),
      state: "ESCALATE",
      verdict: "ESCALATE",
      reason_codes: decision.reasonCodes,
      execution: "HELD",
      decision_id: decision.decisionId,
      dossier_id: decision.dossierId,
      upstream_status: null,
      finalization: null,
      authority_ms: authorityMs,
    });
    return this.own(202, {
      state: "ESCALATE",
      verdict: "ESCALATE",
      reason_codes: decision.reasonCodes,
      execution: "HELD",
      intent_id: captured.intent.intentId,
      intent_hash: captured.intentHash,
      decision_id: decision.decisionId,
      dossier_id: decision.dossierId,
      escalation: null,
      resume: null,
      resume_token: null,
      expires_at: captured.intent.expiresAt,
      detail: OWN_POLICY_HELD,
    });
  }

  /** The authority could not be asked: its own state, and never a policy BLOCK. */
  private async unavailable(
    request: InterceptedRequest,
    captured: CapturedIntent,
    decision: DecisionGate,
    startedAt: number,
    authorityMs: number,
  ): Promise<GatewayResponse> {
    const code = decision.reasonCodes[0] ?? "AUTHORITY_UNAVAILABLE";
    this.metrics.authorityErrors.inc({ code });
    this.count("authority_errors");
    // The refusal is evidence in the executor's own shape, fail-open or not.
    await this.executor.run(captured, decision);
    // Fail-open applies only when no verdict was reached: it never overrides one.
    if (this.failurePolicyOf(request) === "FAIL_OPEN" && decision.verdictReached !== true) {
      this.metrics.ungoverned.inc();
      this.count("ungoverned");
      this.link({
        event: "EXECUTION_UNGOVERNED",
        intent_id: captured.intent.intentId,
        intent_hash: captured.intentHash,
        reason_codes: [...decision.reasonCodes],
        failure_policy: "FAIL_OPEN",
      });
      const forwarded = await this.forwardUnchanged(request, {
        "agentsafe-state": "AUTHORITY_UNAVAILABLE",
        "agentsafe-execution": "FORWARDED_UNGOVERNED",
      });
      this.report({
        ...this.interception(request, captured, startedAt),
        state: "AUTHORITY_UNAVAILABLE",
        verdict: null,
        reason_codes: decision.reasonCodes,
        execution: "FORWARDED_UNGOVERNED",
        decision_id: null,
        dossier_id: null,
        upstream_status: forwarded.status,
        finalization: null,
        authority_ms: authorityMs,
      });
      return forwarded;
    }
    this.observeRefusal(captured, "AUTHORITY_UNAVAILABLE");
    this.report({
      ...this.interception(request, captured, startedAt),
      state: "AUTHORITY_UNAVAILABLE",
      verdict: null,
      reason_codes: decision.reasonCodes,
      execution: "NOT_FORWARDED",
      decision_id: null,
      dossier_id: null,
      upstream_status: null,
      finalization: null,
      authority_ms: authorityMs,
    });
    return this.own(
      503,
      {
        state: "AUTHORITY_UNAVAILABLE",
        verdict: null,
        reason_codes: decision.reasonCodes,
        execution: "NOT_FORWARDED",
        intent_id: captured.intent.intentId,
        intent_hash: captured.intentHash,
      },
      { "retry-after": String(RETRY_AFTER_SECONDS) },
    );
  }

  /** An ALLOW: the grant claimed, the exact request sent once, the outcome finalized and relayed. */
  private async execute(
    request: InterceptedRequest,
    captured: CapturedIntent,
    decision: DecisionGate,
    startedAt: number,
    authorityMs: number | null,
  ): Promise<GatewayResponse> {
    const intentId = captured.intent.intentId;
    const plan = this.plans.get(captured) ?? null;
    // A route that releases money: its reservations, made after the claim
    // and before the send, and ended once the upstream has answered. Read
    // again from the request here, so a resumed hold is checked the same way.
    const money = this.moneyOf(request);
    const retryOf = money === null ? undefined : this.retriedReservation(request);
    const binding: ExposureBinding = {
      intentId,
      intentHash: captured.intentHash,
      capturedAt: captured.intent.capturedAt,
      ...(retryOf === undefined ? {} : { retryOf }),
    };
    const reserved: { check: ExposureCheck | null; refused: boolean } = {
      check: null,
      refused: false,
    };
    // What the read after the write said, when the upstream answered 2xx and
    // the grant committed to an effect: registered for the finalization, and
    // kept for the report. Neither the read nor the comparison throws, so
    // nothing here can make a write that landed read as an unknown one.
    let observed: ObservedEffect | null = null;
    const effect = plan === null || typeof plan.effect === "string" ? null : plan.effect;
    const reader = this.reader;
    this.holder.hold(
      intentId,
      request,
      {},
      plan === null || effect === null || reader === null
        ? null
        : async (authorization) => {
            observed = await reader.effect(plan, effect);
            this.effects.attach(authorization, observed.record);
          },
      this.beforeDispatch(money, binding, reserved),
    );
    const forwardStarted = this.clock();
    let outcome: SafeExecutionResult<UpstreamResult>;
    let forward: ForwardOutcome;
    try {
      outcome = await this.executor.run<UpstreamResult>(captured, decision);
    } finally {
      forward = this.holder.release(intentId);
    }
    this.metrics.observeForwardLatency(this.clock() - forwardStarted);
    const check = reserved.check;
    const settlement =
      check === null || this.exposure === null
        ? null
        : await this.exposure.conclude(
            check,
            outcome.outcome === "COMPLETED"
              ? "COMMITTED"
              : outcome.outcome === "UNKNOWN_AFTER_DISPATCH"
                ? "INDETERMINATE"
                : "NOT_EXECUTED",
            binding,
            outcome.outcome === "COMPLETED" && money !== null && money.facts.ok
              ? readSettledAmount(money.declaration, money.facts.facts, outcome.result)
              : null,
          );
    const exposure = Gateway.exposureReport(check, settlement);
    const base = {
      ...this.interception(request, captured, startedAt),
      verdict: "ALLOW" as const,
      decision_id: decision.decisionId,
      dossier_id: decision.dossierId,
      authority_ms: authorityMs,
      ...(exposure === null ? {} : { exposure }),
    };
    const finalization = "finalization" in outcome ? outcome.finalization : null;
    const evidenceHeaders = {
      "agentsafe-decision": "ALLOW",
      ...(decision.dossierId === null ? {} : { "agentsafe-dossier-id": decision.dossierId }),
      "agentsafe-intent-hash": captured.intentHash,
      ...(exposure === null ? {} : { "agentsafe-exposure": exposure.status }),
    };
    if (check !== null && reserved.refused) {
      return this.exposureRefused(captured, decision, base, check, finalization);
    }
    if (outcome.outcome === "COMPLETED") {
      this.settleAttempt(request, captured, decision, "DEFINITE");
      const said = this.effectOf(captured, plan, observed);
      this.metrics.effects.inc({ effect: said.confirmation });
      this.report({
        ...base,
        state: "ALLOW",
        reason_codes: decision.reasonCodes,
        execution: "FORWARDED",
        upstream_status: outcome.result.status,
        finalization,
        effect: { confirmation: said.confirmation, reason_codes: said.reasonCodes },
      });
      return this.answer(request, outcome.result, {
        ...evidenceHeaders,
        "agentsafe-execution": "FORWARDED",
      });
    }
    if (outcome.outcome === "DEFINITELY_NOT_EXECUTED" && forward.response !== null) {
      this.settleAttempt(request, captured, decision, "DEFINITE");
      this.report({
        ...base,
        state: "EXECUTION_FAILED",
        reason_codes: [outcome.reason],
        execution: "FAILED",
        upstream_status: forward.response.status,
        finalization,
      });
      return this.relay(forward.response, { ...evidenceHeaders, "agentsafe-execution": "FAILED" });
    }
    if (outcome.outcome === "UNKNOWN_AFTER_DISPATCH") {
      this.metrics.indeterminate.inc();
      this.count("indeterminate");
      this.settleAttempt(
        request,
        captured,
        decision,
        "INDETERMINATE",
        check === null ? undefined : ExposureGate.reservationKey(binding),
      );
      const codes = [outcome.reason, ...(forward.failure === null ? [] : [forward.failure])];
      this.report({
        ...base,
        state: "EXECUTION_INDETERMINATE",
        reason_codes: codes,
        execution: "INDETERMINATE",
        upstream_status: forward.response?.status ?? null,
        finalization,
      });
      if (forward.response !== null) {
        return this.relay(forward.response, {
          ...evidenceHeaders,
          "agentsafe-execution": "INDETERMINATE",
        });
      }
      return this.own(502, {
        state: "EXECUTION_INDETERMINATE",
        verdict: "ALLOW",
        reason_codes: codes,
        execution: "INDETERMINATE",
        intent_id: intentId,
        intent_hash: captured.intentHash,
        decision_id: decision.decisionId,
        dossier_id: decision.dossierId,
        finalization,
      });
    }
    // Blocked at the claim, or failed before anything was sent: nothing reached the upstream.
    const reason = "reason" in outcome ? outcome.reason : "EXECUTION_BLOCKED";
    // A handler's own refusal code follows the category (PAYLOAD_BINDING_MISMATCH).
    const reasonCodes =
      outcome.outcome === "FAILED_BEFORE_DISPATCH" && outcome.code !== undefined
        ? [reason, outcome.code]
        : [reason];
    const state: GatewayState = outcome.outcome === "BLOCKED" ? "ERROR" : "EXECUTION_FAILED";
    this.report({
      ...base,
      state,
      reason_codes: reasonCodes,
      execution: "NOT_FORWARDED",
      upstream_status: null,
      finalization,
    });
    return this.own(outcome.outcome === "BLOCKED" ? 503 : 502, {
      state,
      verdict: "ALLOW",
      reason_codes: reasonCodes,
      execution: "NOT_FORWARDED",
      intent_id: intentId,
      intent_hash: captured.intentHash,
      decision_id: decision.decisionId,
      dossier_id: decision.dossierId,
      finalization,
    });
  }

  /**
   * What a request does when the authority cannot be asked: its route's own
   * failure policy, else the gateway's. A route that releases money always
   * fails closed, whatever either says; the loader refuses a route that
   * says otherwise, and this holds even for one built without the loader.
   */
  private failurePolicyOf(request: InterceptedRequest): FailurePolicy {
    const plan = this.plan(request.method, request.path, request.search);
    const route = plan.kind === "GOVERN" ? plan.route : null;
    return routeFailurePolicy(route) ?? this.config.authority.failurePolicy;
  }

  /**
   * The route's money declaration and what the request states for it, when
   * the request is governed by a route that releases money; null otherwise,
   * and always null for a gateway with no such route.
   */
  private moneyOf(request: InterceptedRequest): MoneyRelease | null {
    if (this.exposure === null) return null;
    const plan = this.plan(request.method, request.path, request.search);
    const route = plan.kind === "GOVERN" ? plan.route : null;
    if (route?.exposure === undefined) return null;
    return {
      declaration: route.exposure,
      facts: readExposureFacts(route.exposure, request, route.path, this.config.actor.id),
    };
  }

  /**
   * The check run after the grant is claimed and before the payment is sent:
   * reserve against every covering limit, and refuse, sending nothing, when
   * one would be exceeded or, unless the route fails open, when the ledger
   * cannot be asked. What it found is left in `reserved` for the outcome.
   */
  private beforeDispatch(
    money: MoneyRelease | null,
    binding: ExposureBinding,
    reserved: { check: ExposureCheck | null; refused: boolean },
  ): BeforeDispatch | null {
    const exposure = this.exposure;
    if (money === null || exposure === null) return null;
    return async () => {
      if (!money.facts.ok) throw new PreDispatchRefusal(money.facts.code);
      const failOpen = money.declaration.failurePolicy === "FAIL_OPEN";
      const check = await exposure.reserve(money.facts.facts, binding, failOpen);
      reserved.check = check;
      reserved.refused =
        check.status === "EXCEEDED" || (check.status === "UNAVAILABLE" && !failOpen);
      if (check.status === "EXCEEDED") throw new PreDispatchRefusal(check.reasonCode);
      if (reserved.refused) throw new PreDispatchRefusal("EXPOSURE_UNAVAILABLE");
    };
  }

  /** What a report and an answer say about a payment's reservations; null for a route that releases none. */
  private static exposureReport(
    check: ExposureCheck | null,
    settlement: Settlement | null,
  ): ExposureReport | null {
    if (check === null) return null;
    switch (check.status) {
      case "WITHIN_LIMIT":
        return {
          status: check.held.length === 0 ? "NOT_APPLICABLE" : "WITHIN_LIMIT",
          reason_codes: check.unstated.length === 0 ? [] : ["EXPOSURE_SUBJECT_UNSTATED"],
          limits: check.held.map((entry) => entry.limitKey),
          unstated: [...check.unstated],
          settlement,
        };
      case "EXCEEDED":
        return {
          status: "EXCEEDED",
          reason_codes: [check.reasonCode, `EXPOSURE_ON_EXCEED_${check.onExceed}`],
          limits: [check.limitKey],
          unstated: [...check.unstated],
          settlement,
        };
      case "UNAVAILABLE":
        return {
          // Forwarded only when the route explicitly fails open.
          status: check.ungoverned ? "UNGOVERNED" : "UNAVAILABLE",
          reason_codes: ["EXPOSURE_UNAVAILABLE", check.code],
          limits: check.held.map((entry) => entry.limitKey),
          unstated: [...check.unstated],
          settlement,
        };
    }
  }

  /**
   * The gateway's answer to a payment its cumulative limits refused: the
   * authority allowed it and its grant was claimed, but nothing was sent.
   * A limit that escalates is refused as one that holds: the claimed grant
   * cannot be held for a person, so the answer names the limit and its
   * `on_exceed`, and a new request is decided afresh once the limit allows.
   */
  private exposureRefused(
    captured: CapturedIntent,
    decision: DecisionGate,
    base: Omit<
      InterceptionReport,
      "state" | "reason_codes" | "execution" | "upstream_status" | "finalization"
    >,
    check: ExposureCheck,
    finalization: string | null,
  ): GatewayResponse {
    const exceeded = check.status === "EXCEEDED";
    const state: GatewayState = exceeded ? "EXPOSURE_EXCEEDED" : "EXPOSURE_UNAVAILABLE";
    const reasonCodes =
      check.status === "EXCEEDED"
        ? [check.reasonCode, `EXPOSURE_ON_EXCEED_${check.onExceed}`]
        : ["EXPOSURE_UNAVAILABLE", check.status === "UNAVAILABLE" ? check.code : "EXPOSURE_FAILED"];
    this.report({
      ...base,
      state,
      reason_codes: reasonCodes,
      execution: "NOT_FORWARDED",
      upstream_status: null,
      finalization,
    });
    return this.own(
      exceeded ? 409 : 503,
      {
        state,
        verdict: "ALLOW",
        reason_codes: reasonCodes,
        execution: "NOT_FORWARDED",
        intent_id: captured.intent.intentId,
        intent_hash: captured.intentHash,
        decision_id: decision.decisionId,
        dossier_id: decision.dossierId,
        finalization,
        ...(check.status === "EXCEEDED"
          ? { exposure: { limit_key: check.limitKey, on_exceed: check.onExceed } }
          : {}),
      },
      exceeded ? {} : { "retry-after": String(RETRY_AFTER_SECONDS) },
    );
  }

  /**
   * In shadow, after the authority would have allowed a payment: what the
   * ledger would have said, without counting it.
   */
  private async observeExposure(
    money: MoneyRelease,
    captured: CapturedIntent,
  ): Promise<ExposureReport> {
    if (!money.facts.ok) {
      this.metrics.exposure.inc({ outcome: "SHADOW_UNREADABLE" });
      return {
        status: "UNREADABLE",
        reason_codes: [money.facts.code],
        limits: [],
        unstated: [],
        settlement: null,
      };
    }
    const check = await (this.exposure as ExposureGate).observe(money.facts.facts, {
      intentId: captured.intent.intentId,
      intentHash: captured.intentHash,
      capturedAt: captured.intent.capturedAt,
    });
    const report = Gateway.exposureReport(check, null) as ExposureReport;
    this.metrics.exposure.inc({ outcome: `SHADOW_${report.status}` });
    return report;
  }

  /**
   * What a forwarded write's report says of its effect: what the read after
   * it said, or why nothing was read. A write that names no read, or no
   * effect, holds only the upstream's acknowledgement.
   */
  private effectOf(
    captured: CapturedIntent,
    plan: TargetPlan | null,
    observed: ObservedEffect | null,
  ): EffectStatement {
    if (plan === null) return { confirmation: "PENDING", reasonCodes: ["EFFECT_UNDECLARED"] };
    if (typeof plan.effect === "string") {
      return { confirmation: "PENDING", reasonCodes: [plan.effect] };
    }
    // An effect the grant committed to and nothing read: the upstream
    // answered with a redirect, which is not a write to read back after.
    if (observed === null) return { confirmation: "PENDING", reasonCodes: ["EFFECT_NOT_READ"] };
    this.link({
      event: "EFFECT_OBSERVED",
      intent_id: captured.intent.intentId,
      intent_hash: captured.intentHash,
      operation: plan.operation,
      confirmation: observed.statement.confirmation,
      mismatched: [...observed.record.mismatched],
      expected_effect_digest: observed.record.expectedEffectDigest,
      observed_effect_digest: observed.record.observedEffectDigest,
      evidence_digest: observed.record.evidenceDigest,
    });
    return observed.statement;
  }

  private hold(intentId: string, entry: HeldEscalation): boolean {
    const held = this.holds.put(intentId, entry);
    this.metrics.held.set(this.holds.sweep());
    return held;
  }

  /**
   * The request as a hold keeps it: without the gateway's own credentials
   * (they end here, and the caller was admitted when it was held) or the
   * upstream credential, which the gateway sets again when it forwards.
   */
  private holdable(request: InterceptedRequest): InterceptedRequest {
    const dropped = new Set([
      TENANT_KEY_HEADER,
      SESSION_HEADER,
      SUBJECT_TOKEN_HEADER,
      GATEWAY_TOKEN_HEADER,
      ...(this.config.upstream.credential === null
        ? []
        : [this.config.upstream.credential.header.toLowerCase()]),
    ]);
    return {
      ...request,
      headers: Object.fromEntries(
        Object.entries(request.headers).filter(([name]) => !dropped.has(name)),
      ),
    };
  }

  /**
   * The hold under an id, for the caller presenting its token. A refusal is
   * linked to the evidence stream, because a wrong token for a live hold is
   * someone who read an intent id and is not its caller.
   */
  private heldFor(intentId: string, resumeToken: string | null): HeldEscalation | HoldRefusal {
    const entry = this.holds.get(intentId);
    if (entry === undefined) return "ESCALATION_NOT_HELD";
    if (
      resumeToken === null ||
      !timingSafeEqual(Gateway.resumeDigest(resumeToken), entry.resumeDigest)
    ) {
      this.link({
        event: "ESCALATION_RESUME_REFUSED",
        intent_id: intentId,
        reason_codes: ["RESUME_TOKEN_INVALID"],
      });
      return "RESUME_TOKEN_INVALID";
    }
    return entry;
  }

  private static resumeDigest(resumeToken: string): Buffer {
    return createHash("sha256").update(resumeToken, "utf8").digest();
  }

  private release(intentId: string): void {
    this.holds.delete(intentId);
    this.metrics.held.set(this.holds.sweep());
  }

  private holdBody(entry: HeldEscalation): Record<string, unknown> {
    return {
      version: GATEWAY_RESPONSE_VERSION,
      state: "ESCALATE",
      verdict: "ESCALATE",
      execution: "HELD",
      intent_id: entry.captured.intent.intentId,
      intent_hash: entry.captured.intentHash,
      decision_id: entry.decision.decisionId,
      dossier_id: entry.decision.dossierId,
      reason_codes: entry.decision.reasonCodes,
      held_at: entry.heldAt,
      expires_at: entry.captured.intent.expiresAt,
      resumable: entry.handoff !== null,
      escalation: entry.handoff === null ? null : this.handoffBody(entry.handoff),
    };
  }

  /** The handoff without the intent, which the gateway holds itself. */
  private handoffBody(handoff: EscalationHandoff): Record<string, unknown> {
    const { intent: _intent, ...rest } = handoff;
    void _intent;
    return rest;
  }

  private interception(
    request: InterceptedRequest,
    captured: CapturedIntent,
    startedAt: number,
  ): Omit<
    InterceptionReport,
    | "state"
    | "verdict"
    | "reason_codes"
    | "execution"
    | "decision_id"
    | "dossier_id"
    | "upstream_status"
    | "finalization"
    | "authority_ms"
  > {
    return {
      event: "INTERCEPTED",
      at: new Date(this.clock()).toISOString(),
      method: request.method.toUpperCase(),
      path: request.path,
      action: captured.intent.action,
      mode: this.config.authority.mode,
      authority: this.authorityName,
      intent_id: captured.intent.intentId,
      intent_hash: captured.intentHash,
      latency_ms: Math.max(this.clock() - startedAt, 0),
    };
  }

  /**
   * Forwards a request as it came, counted as a passthrough, and relays the
   * answer with the gateway's own headers; a failure is the gateway's own
   * response, which carries its own.
   */
  private async forwardUnchanged(
    request: InterceptedRequest,
    extra: Readonly<Record<string, string>>,
  ): Promise<GatewayResponse> {
    this.metrics.requests.inc({ kind: "passthrough" });
    this.count("passthrough");
    const startedAt = this.clock();
    try {
      const result = await this.upstream.send(
        request.method.toUpperCase(),
        request.path,
        request.search,
        this.upstream.headersFor(request),
        request.body,
        this.upstream.signal(),
      );
      this.metrics.observeForwardLatency(this.clock() - startedAt);
      return this.answer(request, result, extra);
    } catch (error) {
      return this.failed(this.failureOf(error));
    }
  }

  private relay(result: UpstreamResult, extra: Readonly<Record<string, string>>): GatewayResponse {
    return {
      status: result.status,
      headers: [...result.headers, ...Object.entries(extra)],
      body: result.body,
    };
  }

  /**
   * What a failed forward is. It is `NOT_FORWARDED` only when nothing of the
   * request can have been accepted: a public-only upstream resolved inward,
   * the upstream refused the handshake or its certificate did not verify,
   * or no connection was ever made. Anything else may have come after the
   * request was written, and the upstream may have acted on it, so it is
   * never a refusal a caller may retry. A timeout is one wherever the send
   * was when it ran out: the send cannot say whether it had written the
   * request. Too large is the relay's own bound or the guarded egress's just
   * outside it, whichever reader saw it first. A refused handshake is the
   * tenant's configuration, reported once as `UPSTREAM_TLS_REFUSED`.
   */
  private failureOf(error: unknown): UpstreamFailure {
    if (error instanceof EgressError && error.code === "EGRESS_ADDRESS_REFUSED") {
      return { code: "UPSTREAM_ADDRESS_REFUSED", execution: "NOT_FORWARDED" };
    }
    const transport = Gateway.transportCode(error);
    const tls =
      transport === "EGRESS_TLS_CLIENT_CERT_REFUSED" || CLIENT_CERTIFICATE_REFUSED.test(transport)
        ? "UPSTREAM_CLIENT_CERT_REFUSED"
        : transport === "EGRESS_TLS_REJECTED" || CERTIFICATE_UNVERIFIED.test(transport)
          ? "UPSTREAM_TLS_REJECTED"
          : null;
    if (tls !== null) {
      this.security.emit({
        event: "UPSTREAM_TLS_REFUSED",
        origin: new URL(this.config.upstream.url).origin,
        code: tls,
      });
      return { code: tls, execution: "NOT_FORWARDED" };
    }
    if (BEFORE_CONNECTION.has(transport)) {
      return { code: "UPSTREAM_UNREACHABLE", execution: "NOT_FORWARDED" };
    }
    const tooLarge =
      (error instanceof Error && error.name === "UpstreamResponseTooLarge") ||
      transport === "EGRESS_BODY_TOO_LARGE";
    const timedOut =
      (error instanceof Error && error.name === "TimeoutError") || transport === "EGRESS_TIMEOUT";
    return {
      code: tooLarge
        ? "UPSTREAM_RESPONSE_TOO_LARGE"
        : timedOut
          ? "UPSTREAM_TIMEOUT"
          : "UPSTREAM_TRANSPORT_FAILED",
      execution: "INDETERMINATE",
    };
  }

  /** The gateway's own answer to a forward that failed. */
  private failed(failure: UpstreamFailure): GatewayResponse {
    return this.own(502, {
      state: "ERROR",
      verdict: null,
      reason_codes: [failure.code],
      execution: failure.execution,
    });
  }

  /** A failed send's transport code: its own, as `node:http` raises it, or its cause's, as `fetch` wraps it. */
  private static transportCode(error: unknown): string {
    const own = (error as { code?: unknown } | null)?.code;
    if (typeof own === "string") return own;
    const cause = (error as { cause?: { code?: unknown } | null } | null)?.cause?.code;
    return typeof cause === "string" ? cause : "";
  }

  /** A response the gateway itself makes: JSON, protective headers, the wire version. */
  private own(
    status: number,
    body: Record<string, unknown> & {
      readonly state: GatewayState;
      readonly verdict: "ALLOW" | "ESCALATE" | "BLOCK" | null;
      readonly reason_codes: readonly string[];
      readonly execution: ExecutionDisposition;
    },
    headers: Readonly<Record<string, string>> = {},
  ): GatewayResponse {
    return {
      status,
      headers: [
        ["content-type", "application/json; charset=utf-8"],
        ["cache-control", "no-store"],
        ["x-content-type-options", "nosniff"],
        ["content-security-policy", "default-src 'none'; frame-ancestors 'none'"],
        ["x-frame-options", "DENY"],
        ["agentsafe-state", body.state],
        ["agentsafe-execution", body.execution],
        ...Object.entries(headers),
      ],
      body: Buffer.from(JSON.stringify({ version: GATEWAY_RESPONSE_VERSION, ...body }), "utf8"),
    };
  }

  private report(report: GatewayReport): void {
    if (this.config.output.format === "JSON") this.io.stdout(renderJson(report));
    else {
      this.io.stdout(
        renderHuman(report, { color: this.io.color, demoAuthority: this.demo !== null }),
      );
    }
    if (report.event === "INTERCEPTED") this.runs?.intercepted(report);
  }

  /** One chained line on the gateway's own stream, and where it went. */
  private link(fields: ChainFields): CaseLine {
    const record = this.chain.link(
      { at: new Date(this.clock()).toISOString(), ...fields },
      this.emitLine,
    );
    const line = {
      stream: GATEWAY_STREAM,
      seq: record.seq,
      hash: record.hash,
      event: String(fields["event"]),
    };
    // Assigned last in the constructor: a line linked before then has no run to belong to.
    this.runs?.linked(fields, line);
    return line;
  }

  private count(name: string): void {
    this.counts[name] = (this.counts[name] ?? 0) + 1;
  }
}
