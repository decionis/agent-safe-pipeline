import {
  MonotonicDeadline,
  dispatchBudgetMs,
  type ClaimedExecution,
  type EffectObservation,
  type ExecutionCapability,
  type ExecutionEffect,
  type ExecutorScope,
  type NativeExecutor,
  type PlatformId,
  type PreparedAction,
  type ReconcileContext,
  type ReconcileResult,
} from "@decionis/agent-safe-pipeline";
import { preparedOf, type RegistryAction } from "../DispatchActionHandler.js";

/**
 * One HTTP write as the registry hands it over: the intent the authority
 * decided, and its parameters as the action's schema admitted them. The
 * action is the captured intent itself, so what is prepared is exactly what
 * was decided and there is no second description of the request that could
 * drift from the one the authority bound.
 */
export type HttpForwardAction<TParameters> = RegistryAction<TParameters>;

/**
 * What `stage` built: everything the one send needs, resolved after the claim
 * and before the point of no return. It lives only for this attempt and is
 * never written anywhere, because it may carry a credential.
 */
export interface StagedHttpRequest<TStaged> {
  readonly request: TStaged;
}

/** What the upstream answered with, as the transport read it. Never a credential. */
export interface HttpAnswer<TResponse> {
  readonly status: number;
  /** The upstream's signed effect receipt (`x-agent-safe-effect-receipt`), verbatim, when it sent one. */
  readonly receipt: string | null;
  readonly response: TResponse;
}

/**
 * What a dispatch left for `observe`: the upstream's answer, or the code of
 * the transport failure that took it, after the request left. Either way the
 * request was sent; only `observe` says what that means.
 */
export type HttpForwardReceipt<TResponse> =
  | { readonly answered: true; readonly answer: HttpAnswer<TResponse> }
  | { readonly answered: false; readonly failure: string };

/**
 * The outcome table every HTTP write is read through (docs/execution-outcomes.md):
 * a `2xx` commits; a `4xx` is the upstream's own refusal, except a `408`,
 * which is a timeout; a `5xx`, a `408` and anything else is unknown, because
 * the upstream may have acted before it failed. A `3xx` commits only for a
 * family that relays redirects to its caller (the gateway); one that expects
 * a final answer reads it as unknown.
 */
export function httpOutcomeOf(
  status: number,
  redirectsCommit: boolean,
): "COMMITTED" | "FAILED" | "INDETERMINATE" {
  if (status >= 200 && status < 300) return "COMMITTED";
  if (status >= 300 && status < 400 && redirectsCommit) return "COMMITTED";
  if (status >= 400 && status < 500 && status !== 408) return "FAILED";
  return "INDETERMINATE";
}

/** A transport failure's code: the error's own when it is a code, else one that says only "transport". */
const CODE = /^[A-Z][A-Z0-9_]{2,63}$/;

export interface HttpForwardExecutorOptions<TParameters, TStaged, TResponse, TResult> {
  readonly platform: PlatformId;
  /** The action names this family answers for; empty when the route table names them at runtime. */
  readonly actionTypes?: readonly string[];
  /** The upstream's own budget; the dispatch never gets more than the smaller of it and the grant. */
  readonly timeoutMs: number;
  /** Whether a `3xx` commits (a relaying gateway) or is unknown (a caller that expects a final answer). */
  readonly redirectsCommit: boolean;
  /**
   * After the claim, before the point of no return: check the bytes against
   * what was bound, run any last check of the family's own, and resolve the
   * credential. A `PreDispatchRefusal` thrown here keeps its code; any throw
   * here is a failure before dispatch, because nothing has been sent.
   */
  stage(run: ClaimedExecution<HttpForwardAction<TParameters>>): Promise<StagedHttpRequest<TStaged>>;
  /** The one side effect: send the staged request, once, within the deadline. */
  send(
    staged: StagedHttpRequest<TStaged>,
    deadline: MonotonicDeadline,
  ): Promise<HttpAnswer<TResponse>>;
  /** What the caller is handed on a commit. */
  resultOf(answer: HttpAnswer<TResponse>): TResult;
  /**
   * Told about every answer and every transport failure, inside the dispatch,
   * before anything interprets it: a relay keeps what it must hand back to
   * its caller whichever way the attempt ends. It never throws.
   */
  answered?(
    run: ClaimedExecution<HttpForwardAction<TParameters>>,
    receipt: HttpForwardReceipt<TResponse>,
  ): void;
  /**
   * Past the point of no return, on a `2xx` only: whatever must ride on the
   * finalization (an exposure ledger's settlement). It observes the write and
   * can change neither its outcome nor whether it happened.
   */
  landed?(run: ClaimedExecution<HttpForwardAction<TParameters>>): Promise<void>;
  /**
   * Read-only: what the upstream did with this attempt's idempotency key.
   * Absent, every reconciliation is `UNKNOWN`. It must never send the write
   * again.
   */
  lookup?(context: ReconcileContext): Promise<ReconcileResult<TResult>>;
}

/**
 * The HTTP family of `agent-safe.executors.native/1`, dispatch style: the one
 * executor every forwarded HTTP write runs through, whether the reference
 * runtime's `forward_request` or the gateway's exact forward of an
 * intercepted request (`GatewayForwardExecutor` in the outcome-infrastructure
 * plan, §3.3). It is the adapter contract's six steps in the native
 * contract's terms:
 *
 * - **bind/prepare** (`prepare`): pure; the captured intent, read back as the
 *   contract's preparation.
 * - **stage** (`execute`, before `dispatch.run`): the family's own staging,
 *   after the claim; a `PreDispatchRefusal(code)` keeps its code.
 * - **dispatch** (`execute`, inside `dispatch.run`): the one send, bounded by
 *   the smaller of the upstream's timeout and what is left of the grant.
 * - **observe**: pure; the outcome table above, nothing else.
 * - **reconcile**: the family's read-only lookup, given the attempt's
 *   identifiers and the provider's reference when one is known.
 */
export class HttpForwardExecutor<
  TParameters,
  TStaged,
  TResponse,
  TResult,
> implements NativeExecutor<
  HttpForwardAction<TParameters>,
  HttpForwardReceipt<TResponse>,
  TResult
> {
  public readonly platform: PlatformId;
  public readonly version = "http-forward/1";
  public readonly style = "dispatch" as const;
  public readonly actionTypes: readonly string[];

  public constructor(
    private readonly options: HttpForwardExecutorOptions<TParameters, TStaged, TResponse, TResult>,
  ) {
    this.platform = options.platform;
    this.actionTypes = [...(options.actionTypes ?? [])];
  }

  /** Every declared action is live: the family has no connection of its own to check. */
  public async capabilities(scope: ExecutorScope): Promise<readonly ExecutionCapability[]> {
    void scope;
    return await Promise.resolve(
      this.actionTypes.map((actionType) => ({
        platform: this.platform,
        actionType,
        enabled: true,
        scopeGranted: true,
        connected: true,
        requirement: "",
      })),
    );
  }

  /** The intent the authority decided, read back as the contract's preparation. Reaches nothing. */
  public async prepare(action: HttpForwardAction<TParameters>): Promise<PreparedAction> {
    return await Promise.resolve(this.prepareNow(action));
  }

  /** `prepare`, synchronously, for a caller that already holds the action. */
  public prepareNow(action: HttpForwardAction<TParameters>): PreparedAction {
    return preparedOf(action);
  }

  /**
   * Stage, then send once inside the dispatch. A transport failure after the
   * request left is not thrown but returned, as a receipt with no answer, so
   * `observe` alone says it is unknown.
   */
  public async execute(
    run: ClaimedExecution<HttpForwardAction<TParameters>>,
  ): Promise<ExecutionEffect<HttpForwardReceipt<TResponse>>> {
    const staged = await this.options.stage(run);
    // The budget is taken after staging, so a family's last check does not
    // spend the upstream's time, and never exceeds what is left of the grant
    // and the claim the runner handed over.
    const deadline = MonotonicDeadline.after(
      Math.min(
        dispatchBudgetMs(this.options.timeoutMs, run.authorization),
        run.deadline.remainingMs,
      ),
    );
    const receipt = await run.dispatch.run(async (): Promise<HttpForwardReceipt<TResponse>> => {
      // Everything after this line is the point of no return.
      let answered: HttpForwardReceipt<TResponse>;
      try {
        answered = { answered: true, answer: await this.options.send(staged, deadline) };
      } catch (error) {
        const code = error instanceof Error && CODE.test(error.message) ? error.message : null;
        answered = { answered: false, failure: code ?? "UPSTREAM_TRANSPORT" };
      }
      // A verifying upstream signs its receipt whichever way it answered: a
      // refusal it signed is evidence too, so it rides on the attempt unread.
      if (answered.answered && answered.answer.receipt !== null) {
        run.dispatch.receipt(answered.answer.receipt);
      }
      this.options.answered?.(run, answered);
      return answered;
    });
    if (receipt.answered && receipt.answer.status >= 200 && receipt.answer.status < 300) {
      await this.options.landed?.(run);
    }
    return {
      kind: "DISPATCHED",
      receipt,
      signedReceipt: receipt.answered ? receipt.answer.receipt : null,
    };
  }

  /** The outcome table, and nothing else: no second call, no reading silence as success. */
  public async observe(
    effect: ExecutionEffect<HttpForwardReceipt<TResponse>>,
  ): Promise<EffectObservation<TResult>> {
    const receipt = effect.kind === "DISPATCHED" ? effect.receipt : null;
    if (receipt === null) {
      return await Promise.resolve({
        status: "INDETERMINATE",
        reason: "UPSTREAM_ANSWER_MISSING",
        result: null,
      });
    }
    if (!receipt.answered) {
      return { status: "INDETERMINATE", reason: receipt.failure, result: null };
    }
    const { answer } = receipt;
    const signed = answer.receipt === null ? {} : { signedReceipt: answer.receipt };
    switch (httpOutcomeOf(answer.status, this.options.redirectsCommit)) {
      case "COMMITTED":
        return {
          status: "COMMITTED",
          reason: null,
          result: this.options.resultOf(answer),
          ...signed,
        };
      case "FAILED":
        return {
          status: "FAILED",
          reason: `UPSTREAM_STATUS_${answer.status}`,
          result: null,
          ...signed,
        };
      default:
        // The gateway's code for a server error or a timeout, kept as it was.
        return {
          status: "INDETERMINATE",
          reason:
            answer.status >= 500 || answer.status === 408
              ? "UPSTREAM_STATUS_5XX"
              : `UPSTREAM_STATUS_${answer.status}`,
          result: null,
          ...signed,
        };
    }
  }

  public async reconcile(context: ReconcileContext): Promise<ReconcileResult<TResult>> {
    if (this.options.lookup === undefined) return await Promise.resolve({ status: "UNKNOWN" });
    return await this.options.lookup(context);
  }

  /** Whether this family can say what an attempt did; a registry registers no reconciliation without one. */
  public get reconciles(): boolean {
    return this.options.lookup !== undefined;
  }
}
