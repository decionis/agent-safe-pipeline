import type {
  AgentProposal,
  CapturedIntent,
  DownstreamTarget,
  PolicyProjection,
} from "../intent/ExecutionIntent.js";
import type { JsonObject } from "../intent/JsonValue.js";
import type { TargetPrecondition } from "../intent/TargetPrecondition.js";
import type { ProviderDispatch } from "./ActionRegistry.js";
import type { AuthorityEffectEvidence, VerifiedAuthorization } from "./AuthorizationVerifier.js";
import type { MonotonicDeadline } from "./ExecutionDeadline.js";
import type { ExecutionRecoveryReference } from "./ExecutionOutcome.js";

/**
 * `agent-safe.executors.native/1`: the one contract every native executor
 * implements, whatever system of record it writes to. It generalizes the
 * banking execution profile's adapter (BEAP v1.0 §20) beyond banking, adds
 * `capabilities` from Commerce's executor seam, and distinguishes the two
 * ways a write reaches a system of record:
 *
 * - **dispatch**: the executor performs the write itself, once, inside the
 *   dispatch the runner opened (a core banking transfer, a Walmart price
 *   feed).
 * - **permit**: the platform performs the write and must present the permit
 *   it was issued (a Business Central posting, a card issuer's
 *   authorization). A later receipt settles it.
 *
 * An executor never calls the authority, signs anything, maps a verdict,
 * retries, or decides an outcome: `GovernedExecutionRunner` does all of that,
 * once, for every executor. What an executor knows is its platform: how to
 * describe an action to the authority, how to write it, and how to read what
 * the platform said back.
 */
export const NATIVE_EXECUTOR_CONTRACT = "agent-safe.executors.native/1";

export type ExecutionStyle = "dispatch" | "permit";

/** The platforms the contract names today; any other identifier is a platform too. */
export type KnownPlatformId =
  "business-central" | "walmart-marketplace" | "aws-agentcore" | "card-issuer" | "core-banking";

export type PlatformId = KnownPlatformId | (string & Record<never, never>);

/** An action type as the intent names it (`agent-safe.intent/1` `action.type`). */
export type ActionType = string;

/** A digest in the one form every wire field in this contract uses. */
export type Sha256Digest = `sha256:${string}`;

/**
 * The connection an action is executed under. Resolved by the server from
 * the authenticated connection; never supplied by the client, because a
 * scope a caller could name is a scope a caller could borrow.
 */
export interface ExecutorScope {
  readonly orgId: string;
  readonly workspaceId: string;
  readonly connectionId: string;
  readonly connectionRevision: string;
  readonly company?: string;
  readonly store?: string;
  readonly environment: "sandbox" | "production";
}

/**
 * What one executor can write for one action type, and what is still needed
 * when it cannot. Field for field the capability Commerce's executor seam
 * reports (`core/contracts/src/executor/CommerceExecutor.ts`), so one
 * capability matrix reads both.
 */
export interface ExecutionCapability {
  readonly platform: PlatformId;
  readonly actionType: ActionType;
  /** True only when connected, scope-granted and switched on for this connection. */
  readonly enabled: boolean;
  readonly scopeGranted: boolean;
  readonly connected: boolean;
  /** Plain words: what is still needed before the write path is live; empty when nothing is. */
  readonly requirement: string;
}

/**
 * What `prepare` worked out before anything left the process: the action as
 * the authority will bind it, and the platform facts it decides with.
 * Everything here is either bound into the intent's hash or evidence beside
 * it; none of it is a secret, a credential or a response body.
 */
export interface PreparedAction {
  /** One of the executor's `actionTypes`; the intent's action type. */
  readonly actionType: ActionType;
  /** The proposal as `agent-safe.intent/1` binds it: action, resource and parameters. */
  readonly proposal: AgentProposal;
  /** The system of record and the operation, as the binding's `downstream_target` names them. */
  readonly downstreamTarget: DownstreamTarget;
  /** The retry identity bound into the intent and handed to the platform's own idempotency. */
  readonly idempotencyKey: string;
  /** The digest of the effect the action asks for, bound as `expected_effect_digest` when known. */
  readonly expectedEffectDigest: Sha256Digest | null;
  /** The digest of what will be sent, so a later reader can tell what was asked. */
  readonly requestDigest: Sha256Digest;
  /** Platform facts the authority evaluates, carried in the intent's trusted context. */
  readonly facts: JsonObject;
  /**
   * The policy path the authority decides the action under, bound into the
   * intent as `policy_projection`, when the policy names the write other than
   * by its action type. Absent, the authority evaluates the action type.
   */
  readonly policyProjection?: PolicyProjection;
}

/**
 * The permit a native boundary presents with its write. It stands for one
 * single-use grant bound to one intent hash, and it is void after
 * `expiresAt`. It carries no token: the grant stays with the runner, and the
 * boundary is told only what identifies it.
 */
export interface ExecutionPermit {
  /** The grant the permit stands for (the authority's grant id), when the grant names one. */
  readonly permitId: string | null;
  readonly intentHash: Sha256Digest;
  readonly expiresAt: string;
  /**
   * Proof of the claim the boundary can verify without trusting this process,
   * once the permit was presented and claimed; absent before that.
   */
  readonly claimAttestation?: string;
}

/**
 * One execution the runner admitted and, for dispatch style, claimed. The
 * executor writes with it, once; it never sees the execution token, and the
 * idempotency key is the one bound into the intent.
 */
export interface ClaimedExecution<TAction> {
  readonly action: TAction;
  readonly prepared: PreparedAction;
  readonly intent: CapturedIntent;
  readonly scope: ExecutorScope | null;
  /** The claimed grant. */
  readonly authorization: VerifiedAuthorization;
  readonly idempotencyKey: string;
  /** What is left of the smallest of the configured timeout, the grant and the claim lease. */
  readonly deadline: MonotonicDeadline;
  /**
   * The dispatch boundary. A dispatch-style executor puts the platform write
   * inside `dispatch.run`; an error before it is a failure before dispatch,
   * one after it is an outcome nobody knows until a reconciliation says.
   */
  readonly dispatch: ProviderDispatch;
}

/**
 * What `execute` returns, before anything interprets it.
 *
 * - `DISPATCHED`: the write left the process and the platform answered (or
 *   did not); `receipt` is the platform's native answer as the executor read
 *   it, which `observe` turns into an outcome.
 * - `NOT_DISPATCHED`: nothing was sent; `code` says why, in upper snake case.
 * - `PERMIT`: permit style; the boundary performs the write with `permit`,
 *   and a receipt arrives later.
 *
 * A signed effect receipt the platform returned (a compact JWS) rides in
 * `signedReceipt`, verbatim, for the authority to verify.
 */
export type ExecutionEffect<TReceipt = JsonObject> =
  | {
      readonly kind: "DISPATCHED";
      readonly receipt: TReceipt | null;
      readonly signedReceipt?: string | null;
    }
  | { readonly kind: "NOT_DISPATCHED"; readonly code?: string | undefined }
  | { readonly kind: "PERMIT"; readonly permit: ExecutionPermit }
  | {
      /** A permit-style receipt reported by the boundary after its write. */
      readonly kind: "RECEIPT";
      readonly receipt: TReceipt;
      readonly signedReceipt?: string | null;
    };

/** The commit outcomes the authority records, as `observe` reads them from a receipt. */
export type ObservedStatus = "COMMITTED" | "FAILED" | "INDETERMINATE";

/**
 * What the platform's native receipt means. `observe` is pure: it reads the
 * receipt it was given, never asks the platform again, and never reads
 * silence as success. A receipt it cannot read is `INDETERMINATE`.
 */
export interface EffectObservation<TResult = unknown> {
  readonly status: ObservedStatus;
  /** The platform's reason code when it refused (`FAILED`); null otherwise. */
  readonly reason: string | null;
  /** What the caller is handed on `COMMITTED`: the platform's result as the executor reads it. */
  readonly result: TResult | null;
  /** The platform's signed effect receipt, verbatim, when it gave one. */
  readonly signedReceipt?: string | null;
  /** An observation of the effect for the authority (Protocol 1.1 `EffectEvidence`), when the executor made one. */
  readonly evidence?: AuthorityEffectEvidence;
  /**
   * The platform's own reference for the attempt (a transaction id, a feed
   * id, an issuer's authorization id), when its answer carried one, whatever
   * the status. It is an identifier, never a body: the runner journals it
   * with the attempt and hands it back to `reconcile`, because a lookup by
   * the platform's own reference is the authoritative one (BEAP-L3-EFF-24).
   * Absent or null when the platform gave none; a value that is not a
   * non-empty string of at most 500 characters is treated as none.
   */
  readonly providerReference?: string | null;
  /**
   * `PENDING` when the platform took the write and its evidence of the effect
   * is still to come (a control-plane event delivered minutes later, a feed
   * processed after it was accepted). Read only on `COMMITTED`, and only from
   * an executor that declares `confirmation` and implements `confirm`: the
   * runner then asks `confirm` until the evidence arrives or the declared
   * deadline passes (§3.3). Anything else, and any other executor, is a
   * commit as it always was.
   */
  readonly confirmation?: "PENDING";
  /**
   * One outcome per item, when the action made several platform calls (§3.4).
   * Read only from an executor that declares `batch`; the runner then derives
   * the action's outcome from the items and ignores `status`. A list it
   * cannot read (empty, too long, a repeated key, an unknown status) is an
   * answer nobody can read: `INDETERMINATE`.
   */
  readonly items?: readonly BatchItemOutcome[];
}

/**
 * How one item of a batch ended, at commit:
 *
 * - `COMMITTED`: the platform took the item;
 * - `FAILED`: the platform refused the item, deterministically;
 * - `INDETERMINATE`: the item's call left and nobody can say what happened;
 * - `SKIPPED`: the item was never sent, because the executor stopped first
 *   (an earlier call made the rest pointless or unsafe). Nothing was sent
 *   for it, so nothing about it is unknown.
 */
export type BatchItemStatus = "COMMITTED" | "FAILED" | "INDETERMINATE" | "SKIPPED";

/**
 * What an item's evidence is, as a journal and an evidence line may carry it:
 * how it was observed, when, and the digest of what the executor holds, never
 * the body itself.
 */
export interface BatchItemEvidence {
  readonly method: AuthorityEffectEvidence["observation_method"];
  readonly observedAt: string;
  readonly digest: Sha256Digest | null;
}

/** One item of a governed action that made several platform calls. */
export interface BatchItemOutcome {
  /** The item's key, unique within the action: 1 to 200 characters. */
  readonly key: string;
  readonly status: BatchItemStatus;
  /** The platform's own reference for the item's call, when its answer carried one. */
  readonly providerReference?: string | null;
  /** The platform's code for a `FAILED` item, or the executor's for a `SKIPPED` one, in upper snake case. */
  readonly reason?: string | null;
  readonly evidence?: BatchItemEvidence | null;
  /** `PENDING` on a `COMMITTED` item whose evidence is still to come; `confirm` settles it. */
  readonly confirmation?: "PENDING";
}

/**
 * What an executor declares when it can confirm a commit after the fact
 * (§3.3). `deadlineMs` is the longest after the commit the platform's
 * evidence may take, at most seven days: past it, the runner stops asking and
 * the confirmation is `INDETERMINATE`. `intervalMs` is how long the runner
 * waits before a check the executor did not schedule itself: the first one,
 * and the one after an answer it could not read.
 */
export interface ConfirmationCapability {
  readonly deadlineMs: number;
  readonly intervalMs: number;
}

/** What an executor declares when one action may report several items (§3.4). */
export interface BatchCapability {
  /** The most items one action reports: 1 to 1,000. */
  readonly maxItems: number;
}

/** An item `confirm` is asked about: its key and the platform's reference for its call. */
export interface PendingItem {
  readonly key: string;
  readonly providerReference: string | null;
}

/**
 * What `confirm` is asked about: a commit whose evidence was still to come.
 * Everything here is the runner's own record of the attempt, read back from
 * its journal, so a confirmation after a restart is told exactly what one
 * before it would have been.
 */
export interface ConfirmContext {
  readonly intent: CapturedIntent;
  readonly prepared: PreparedAction;
  readonly idempotencyKey: string;
  readonly scope: ExecutorScope | null;
  /** The attempt as it was dispatched: its `agent-safe.recovery/1` binding. */
  readonly dispatch: ExecutionRecoveryReference;
  /** The platform's reference for the attempt, when its answer carried one. */
  readonly providerReference: string | null;
  /**
   * The grant the commit was made under, with the claim the authority stated
   * (binding digest, nonce digest, claim time) when it stated them, so an
   * effect record of the answer names the claim it belongs to.
   */
  readonly authorization: VerifiedAuthorization;
  /** The items still waiting for evidence; empty when the action is not a batch. */
  readonly items: readonly PendingItem[];
  /** Which check this is, from 1. */
  readonly attempt: number;
  readonly committedAt: string;
  /** After this the runner asks no more, and the confirmation is `INDETERMINATE`. */
  readonly deadlineAt: string;
}

/** What `confirm` says about one item it was asked about. */
export interface ConfirmedItem {
  readonly key: string;
  readonly status: "CONFIRMED" | "FAILED" | "PENDING";
  /** The platform's reference for the item, when this answer carried one it lacked. */
  readonly providerReference?: string | null;
}

/**
 * What the platform's later evidence says about a commit.
 *
 * - `CONFIRMED`: the evidence arrived and shows the effect.
 * - `FAILED`: the evidence arrived and shows the effect did not happen (a
 *   feed accepted and then rejected).
 * - `PENDING`: no evidence yet; `nextCheckAt`, when given, is when to ask
 *   again, and the runner holds it to the declared deadline.
 *
 * For a batch, `items` answers item by item; an item it does not name stays
 * pending. Without `items`, a `CONFIRMED` or `FAILED` answer is about every
 * pending item. `evidence` is the observation for the authority, and
 * `result` whatever record the executor keeps of it (an effect record).
 */
export type ConfirmResult<TResult = unknown> =
  | {
      readonly status: "CONFIRMED";
      readonly evidence?: AuthorityEffectEvidence;
      readonly result?: TResult;
      readonly items?: readonly ConfirmedItem[];
    }
  | {
      readonly status: "FAILED";
      readonly reason?: string | null;
      readonly evidence?: AuthorityEffectEvidence;
      readonly result?: TResult;
      readonly items?: readonly ConfirmedItem[];
    }
  | {
      readonly status: "PENDING";
      readonly nextCheckAt?: string | null;
      readonly items?: readonly ConfirmedItem[];
    };

/** The longest provider reference carried: BEAP v1.0 `outcome.provider_reference`'s bound. */
export const PROVIDER_REFERENCE_MAX_LENGTH = 500;

/**
 * A provider reference as the contract carries it: a non-empty string of at
 * most 500 characters, verbatim, or null. Anything else is no reference,
 * rather than a refusal, because a reference is evidence for a later lookup
 * and never decides an outcome.
 */
export function providerReferenceOf(value: unknown): string | null {
  return typeof value === "string" &&
    value.length > 0 &&
    value.length <= PROVIDER_REFERENCE_MAX_LENGTH
    ? value
    : null;
}

/** What a reconciliation is asked about: the attempt, by the identifiers it was bound to. */
export interface ReconcileContext {
  /** Cancels the read-only provider lookup. */
  readonly signal?: AbortSignal;
  readonly intent: CapturedIntent;
  readonly prepared: PreparedAction;
  readonly idempotencyKey: string;
  readonly scope: ExecutorScope | null;
  /**
   * The platform's reference for the attempt, when an earlier answer carried
   * one: the observation's `providerReference`, as the runner's journal
   * recorded it when the attempt closed. Null when the platform gave none,
   * or when the runner has no journal to remember it in.
   */
  readonly providerReference: string | null;
  /**
   * The grant the attempt was dispatched under, as the runner's own record
   * confirms it, so an executor that records evidence of the reconciliation
   * can name the claim it belongs to (BEAP-L3-EFF-03). Absent when the
   * caller did not say.
   */
  readonly authorization?: VerifiedAuthorization;
}

/**
 * What the platform says it did with an attempt whose outcome was lost.
 * `COMPLETED` carries the result as a commit would have; `NOT_EXECUTED` is
 * proof that nothing happened; `UNKNOWN` is the honest default.
 */
export type ReconcileResult<TResult = unknown> =
  | {
      readonly status: "COMPLETED";
      readonly result: TResult;
      readonly evidence?: AuthorityEffectEvidence;
    }
  | { readonly status: "NOT_EXECUTED"; readonly evidence?: AuthorityEffectEvidence }
  | { readonly status: "UNKNOWN" };

/**
 * The interface every native executor implements. The runner calls it in one
 * order: `capabilities` and `prepare` at admission, `execute` once after the
 * claim (dispatch) or at presentation (permit), `observe` on the platform's
 * answer, `reconcile` only after an indeterminate observation or a missing
 * receipt, and `confirm`, when the executor declares it, only after a commit
 * whose evidence was still to come.
 */
export interface NativeExecutor<TAction = unknown, TReceipt = JsonObject, TResult = unknown> {
  readonly platform: PlatformId;
  readonly version: string;
  readonly style: ExecutionStyle;
  readonly actionTypes: readonly ActionType[];
  /** What can be executed now, and what is missing when it cannot (scope, switch, connection). */
  capabilities(scope: ExecutorScope): Promise<readonly ExecutionCapability[]>;
  /** Platform facts + `agent-safe.intent/1` binding + idempotency identity. No I/O side effects. */
  prepare(action: TAction, scope: ExecutorScope | null): Promise<PreparedAction>;
  /**
   * Optional: the target's state version, read once, read-only, after
   * `prepare` and before the authority is asked. The runner binds it into the
   * intent as `agent_safe.precondition`; the authority carries it to a
   * verifying provider, which refuses the write once the target moved on, and
   * an executor whose platform takes a conditional write sends it as the
   * write's precondition (`If-Match`) itself. Null when the action names no
   * existing target, a create. It is the only I/O before a decision, and a
   * read that fails is a refusal: nothing is decided without the version the
   * executor said it would bind.
   */
  readState?(
    action: TAction,
    prepared: PreparedAction,
    scope: ExecutorScope | null,
  ): Promise<TargetPrecondition | null>;
  /** dispatch: write once with the claimed grant. permit: return the permit the native boundary must present. */
  execute(run: ClaimedExecution<TAction>): Promise<ExecutionEffect<TReceipt>>;
  /** Map the native receipt (posting entry, feed ID, HTTP status) to COMMITTED | FAILED | INDETERMINATE. */
  observe(
    effect: ExecutionEffect<TReceipt>,
    prepared: PreparedAction,
  ): Promise<EffectObservation<TResult>>;
  /** Called only after INDETERMINATE or a missing receipt: COMPLETED | NOT_EXECUTED | UNKNOWN. */
  reconcile(context: ReconcileContext): Promise<ReconcileResult<TResult>>;
  /**
   * Optional, with `confirmation`: how long the platform's evidence of a
   * commit may take, and how often to ask. An executor that declares it and
   * implements `confirm` is asked after a commit its `observe` marked
   * `PENDING` (§3.3).
   */
  readonly confirmation?: ConfirmationCapability | undefined;
  /**
   * Optional: what the platform's later evidence says about a commit,
   * read-only. Like `reconcile` it MUST NOT initiate or retry anything; it
   * reads (a control-plane event, a feed's status) and says CONFIRMED, FAILED
   * or PENDING.
   */
  confirm?(context: ConfirmContext): Promise<ConfirmResult<TResult>>;
  /** Optional: one action may report an outcome per item (§3.4). */
  readonly batch?: BatchCapability | undefined;
}
