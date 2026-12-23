import type { z } from "zod";
import type { CapturedIntent } from "../intent/ExecutionIntent.js";
import type { VerifiedAuthorization } from "./AuthorizationVerifier.js";
import { ProviderLookup } from "./ProviderLookup.js";
import { providerReferenceOf } from "./NativeExecutor.js";

export interface ActionExecutionContext<TParameters> {
  readonly intent: CapturedIntent;
  readonly parameters: TParameters;
  readonly authorization: VerifiedAuthorization;
  /**
   * Trusted handlers must place the provider side effect inside `dispatch.run`.
   * This records the point after which a transport error has an unknown outcome
   * and exposes only the intent-bound idempotency key, never an execution token.
   */
  readonly dispatch: ProviderDispatch;
}

export interface ProviderDispatch {
  readonly idempotencyKey: string;
  run<TResult>(operation: (idempotencyKey: string) => Promise<TResult> | TResult): Promise<TResult>;
  /**
   * The provider's signed effect receipt, when it returned one with its
   * answer, verbatim. It is carried on the attempt to the finalization, where
   * the verifier forwards it to the authority to verify and record; this
   * package never reads it. Only meaningful inside `run`: a receipt before
   * the dispatch describes nothing.
   */
  receipt(token: string): void;
  /**
   * The provider's own reference for the attempt, when its answer carried
   * one, whatever it said: kept with the attempt so a later reconciliation
   * can look the attempt up by it (BEAP-L3-EFF-24). Like `receipt`, only
   * meaningful inside `run`; a value that is not a non-empty string of at
   * most 500 characters is ignored. Optional, so a dispatch built before it
   * existed is still one.
   */
  reference?(providerReference: string): void;
}

export interface ActionReconciliationContext<TParameters> {
  /** Aborted when the lookup expires or all callers leave. */
  readonly signal?: AbortSignal;
  readonly intent: CapturedIntent;
  readonly parameters: TParameters;
  readonly idempotencyKey: string;
  /** The provider's reference for the attempt, when the attempt's answer carried one. */
  readonly providerReference?: string | null;
  /** The grant the attempt was dispatched under, when the caller's record confirms it. */
  readonly authorization?: VerifiedAuthorization;
}

/** What a reconciliation knows about the attempt beyond its intent and key. */
export interface ReconciliationHints {
  readonly signal?: AbortSignal;
  readonly providerReference?: string | null;
  readonly authorization?: VerifiedAuthorization;
}

export type ProviderReconciliation<TResult> =
  | { readonly status: "COMPLETED"; readonly result: TResult }
  | { readonly status: "NOT_EXECUTED" }
  | { readonly status: "UNKNOWN" };

export interface ActionHandler<TParameters, TResult> {
  readonly parametersSchema: z.ZodType<TParameters>;
  execute(context: ActionExecutionContext<TParameters>): Promise<TResult> | TResult;
  /** Read-only provider lookup. It must never initiate or retry a side effect. */
  reconcile?(
    context: ActionReconciliationContext<TParameters>,
  ): Promise<ProviderReconciliation<TResult>> | ProviderReconciliation<TResult>;
}

interface RegisteredAction {
  readonly parametersSchema: z.ZodType<unknown>;
  execute(context: ActionExecutionContext<unknown>): Promise<unknown> | unknown;
  reconcile?(
    context: ActionReconciliationContext<unknown>,
  ): Promise<ProviderReconciliation<unknown>> | ProviderReconciliation<unknown>;
}

/** One registered action as `describe` reports it: its name and the schema admission holds it to. */
export interface RegisteredActionDescription {
  readonly action: string;
  readonly parametersSchema: z.ZodType<unknown>;
}

export type ActionExecutionAttempt =
  | {
      readonly status: "COMPLETED";
      readonly result: unknown;
      readonly receipt: string | null;
      /** The provider's reference the handler reported through `dispatch.reference`, if any. */
      readonly providerReference?: string | null;
    }
  | {
      readonly status: "FAILED_BEFORE_DISPATCH";
      /** The handler's own code, when it refused with a `PreDispatchRefusal`. */
      readonly code?: string;
    }
  | {
      readonly status: "REFUSED_AFTER_DISPATCH";
      readonly reason: string;
      readonly receipt: string | null;
      readonly providerReference?: string | null;
    }
  | {
      readonly status: "UNKNOWN_AFTER_DISPATCH";
      readonly receipt: string | null;
      readonly providerReference?: string | null;
    };

/**
 * What a handler throws when the provider refused, definitively, after the
 * dispatch boundary was crossed.
 *
 * Without this, a handler has two ways to report a refusal and neither is
 * true. Returning normally says the side effect happened. Throwing says the
 * outcome is unknown, which invites a reconciliation of something that never
 * needed one. This says the third thing: the request reached the provider,
 * the provider said no, and nothing was effected.
 *
 * Only the provider's own deterministic refusal belongs here — a 4xx with a
 * body that says which rule refused it. A timeout, a 5xx, a dropped
 * connection or an unreadable answer is not a refusal, and throwing this for
 * one of those would turn "nobody knows" into "definitely not", which is the
 * one direction this boundary must never move in.
 *
 * Thrown before the dispatch, it is a handler failure like any other: a
 * refusal cannot be claimed for a request that was never sent.
 */
export class ProviderRefusal extends Error {
  public constructor(
    /** The provider's own reason, as a code; never its response body. */
    public readonly reason: string,
  ) {
    super(reason);
    this.name = "ProviderRefusal";
  }
}

/** A pre-dispatch refusal code: upper snake case, as every reason code here is. */
const PRE_DISPATCH_CODE = /^[A-Z][A-Z0-9_]{2,63}$/;

/**
 * What a handler throws when it refuses before anything was sent: the request
 * cannot be built, a credential cannot be resolved, or the payload no longer
 * matches what the authority bound.
 *
 * Any error thrown before the dispatch already counts as a failure before
 * dispatch. This one says why: its code reaches the execution result and the
 * audit trail instead of collapsing into HANDLER_FAILED_BEFORE_DISPATCH, so a
 * payload that changed after the decision reads as PAYLOAD_BINDING_MISMATCH
 * (BEAP-L3-ADP-05: what can fail before the dispatch boundary fails before
 * it, and says so). A code that is not upper snake case is replaced with
 * HANDLER_FAILED_BEFORE_DISPATCH, so a handler cannot write free text into the
 * audit trail.
 *
 * Thrown inside the dispatch it means nothing more than any other error: the
 * request left, so the outcome is unknown.
 */
export class PreDispatchRefusal extends Error {
  public readonly code: string;

  public constructor(code: string) {
    const safe = PRE_DISPATCH_CODE.test(code) ? code : "HANDLER_FAILED_BEFORE_DISPATCH";
    super(safe);
    this.name = "PreDispatchRefusal";
    this.code = safe;
  }
}

/** The provider's reference as an attempt names it: present only when there is one. */
function referenced(providerReference: string | null): { readonly providerReference?: string } {
  return providerReference === null ? {} : { providerReference };
}

export class ActionRegistry {
  private readonly actions = new Map<string, RegisteredAction>();
  private readonly pendingReconciliations = new Map<
    string,
    ProviderLookup<ProviderReconciliation<unknown>>
  >();
  /** Explicit override, shared with the facade's native runner. */
  public readonly reconciliationTimeoutMs?: number;

  public constructor(options: { readonly reconciliationTimeoutMs?: number } = {}) {
    if (options.reconciliationTimeoutMs !== undefined) {
      this.reconciliationTimeoutMs = ProviderLookup.timeout(options.reconciliationTimeoutMs);
    }
  }
  private sealed = false;

  public register<TParameters, TResult>(
    action: string,
    handler: ActionHandler<TParameters, TResult>,
  ): this {
    if (this.sealed) throw new Error("ACTION_REGISTRY_SEALED");
    if (this.actions.has(action)) throw new Error("ACTION_ALREADY_REGISTERED");
    this.actions.set(action, handler as RegisteredAction);
    return this;
  }

  public seal(): this {
    this.sealed = true;
    return this;
  }

  public has(action: string): boolean {
    return this.actions.has(action);
  }

  /**
   * Every registered action with the schema its parameters are admitted
   * against, in registration order: the action space this registry can run.
   * Only a sealed registry describes itself, because only a sealed one cannot
   * grow after the description was taken.
   */
  public describe(): readonly RegisteredActionDescription[] {
    if (!this.sealed) throw new Error("ACTION_REGISTRY_NOT_SEALED");
    return [...this.actions].map(([action, handler]) => ({
      action,
      parametersSchema: handler.parametersSchema,
    }));
  }

  public validate(captured: CapturedIntent): void {
    if (!this.sealed) throw new Error("ACTION_REGISTRY_NOT_SEALED");
    const handler = this.actions.get(captured.intent.action);
    if (!handler) throw new Error("ACTION_NOT_REGISTERED");
    if (!handler.parametersSchema.safeParse(captured.intent.parameters).success) {
      throw new Error("ACTION_PARAMETERS_INVALID");
    }
  }

  public async execute(
    captured: CapturedIntent,
    authorization: VerifiedAuthorization,
  ): Promise<unknown> {
    const attempt = await this.executeTracked(captured, authorization);
    if (attempt.status === "COMPLETED") return attempt.result;
    throw new Error(attempt.status);
  }

  public async executeTracked(
    captured: CapturedIntent,
    authorization: VerifiedAuthorization,
  ): Promise<ActionExecutionAttempt> {
    if (!this.sealed) throw new Error("ACTION_REGISTRY_NOT_SEALED");
    const handler = this.actions.get(captured.intent.action);
    if (!handler) throw new Error("ACTION_NOT_REGISTERED");
    const result = handler.parametersSchema.safeParse(captured.intent.parameters);
    if (!result.success) throw new Error("ACTION_PARAMETERS_INVALID");
    let dispatched = false;
    let receipt: string | null = null;
    let providerReference: string | null = null;
    const dispatch: ProviderDispatch = Object.freeze({
      idempotencyKey: captured.intent.idempotencyKey,
      run: async <TResult>(
        operation: (idempotencyKey: string) => Promise<TResult> | TResult,
      ): Promise<TResult> => {
        if (dispatched) throw new Error("PROVIDER_DISPATCH_ALREADY_STARTED");
        dispatched = true;
        return await operation(captured.intent.idempotencyKey);
      },
      receipt: (token: string): void => {
        if (!dispatched) throw new Error("PROVIDER_RECEIPT_BEFORE_DISPATCH");
        receipt = token;
      },
      reference: (reference: string): void => {
        if (!dispatched) throw new Error("PROVIDER_REFERENCE_BEFORE_DISPATCH");
        providerReference = providerReferenceOf(reference) ?? providerReference;
      },
    });

    try {
      const value = await handler.execute({
        intent: captured,
        parameters: result.data,
        authorization,
        dispatch,
      });
      // The reference is named only when the provider gave one, so an
      // attempt without one reads exactly as it did before the field.
      return { status: "COMPLETED", result: value, receipt, ...referenced(providerReference) };
    } catch (error) {
      // A refusal the provider made is only a refusal if the request reached
      // it. Before the dispatch it is a handler failure, because nothing was
      // sent for anyone to refuse. A receipt can accompany either answer
      // after the dispatch: a provider's signed refusal is evidence too, and
      // so can the provider's reference for the attempt.
      if (dispatched && error instanceof ProviderRefusal) {
        return {
          status: "REFUSED_AFTER_DISPATCH",
          reason: error.reason,
          receipt,
          ...referenced(providerReference),
        };
      }
      if (dispatched) {
        return { status: "UNKNOWN_AFTER_DISPATCH", receipt, ...referenced(providerReference) };
      }
      return error instanceof PreDispatchRefusal
        ? { status: "FAILED_BEFORE_DISPATCH", code: error.code }
        : { status: "FAILED_BEFORE_DISPATCH" };
    }
  }

  /**
   * Asks the action's handler, read-only, what became of an attempt. `hints`
   * carries what the caller's own record knows about it: the provider's
   * reference, when the attempt's answer carried one, and the grant it was
   * dispatched under. Concurrent calls for one intent and key share one
   * lookup, whichever hints they carried.
   */
  public async reconcile(
    captured: CapturedIntent,
    idempotencyKey: string,
    hints: ReconciliationHints = {},
  ): Promise<ProviderReconciliation<unknown>> {
    if (!this.sealed) throw new Error("ACTION_REGISTRY_NOT_SEALED");
    if (idempotencyKey !== captured.intent.idempotencyKey) {
      throw new Error("RECONCILIATION_BINDING_MISMATCH");
    }
    const handler = this.actions.get(captured.intent.action);
    if (!handler) throw new Error("ACTION_NOT_REGISTERED");
    const parameters = handler.parametersSchema.safeParse(captured.intent.parameters);
    if (!parameters.success) throw new Error("ACTION_PARAMETERS_INVALID");
    if (handler.reconcile === undefined) return { status: "UNKNOWN" };

    const key = `${captured.intentHash}\u0000${idempotencyKey}`;
    const pending = this.pendingReconciliations.get(key);
    if (hints.signal?.aborted) return { status: "UNKNOWN" };
    if (pending !== undefined) return await pending.wait(hints.signal);

    const reconciliation = new ProviderLookup(
      ProviderLookup.timeout(this.reconciliationTimeoutMs),
      async (signal) =>
        this.validReconciliation(
          await handler.reconcile?.({
            signal,
            intent: captured,
            parameters: parameters.data,
            idempotencyKey,
            providerReference: providerReferenceOf(hints.providerReference),
            ...(hints.authorization === undefined ? {} : { authorization: hints.authorization }),
          }),
        ),
      () => this.pendingReconciliations.delete(key),
    );
    this.pendingReconciliations.set(key, reconciliation);
    return await reconciliation.wait(hints.signal);
  }

  private validReconciliation(value: unknown): ProviderReconciliation<unknown> {
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
      return { status: "UNKNOWN" };
    }
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record);
    if (record["status"] === "COMPLETED" && keys.length === 2 && "result" in record) {
      return { status: "COMPLETED", result: record["result"] };
    }
    if (
      (record["status"] === "NOT_EXECUTED" || record["status"] === "UNKNOWN") &&
      keys.length === 1
    ) {
      return { status: record["status"] };
    }
    return { status: "UNKNOWN" };
  }
}
