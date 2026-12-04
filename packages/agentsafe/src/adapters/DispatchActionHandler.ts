import { createHash } from "node:crypto";
import {
  CanonicalIntentHasher,
  IndeterminateOutcome,
  MonotonicDeadline,
  PreDispatchRefusal,
  ProviderRefusal,
  dispatchBudgetMs,
  providerReferenceOf,
  type ActionHandler,
  type ActionReconciliationContext,
  type CapturedIntent,
  type JsonObject,
  type NativeExecutor,
  type PreparedAction,
  type ProviderReconciliation,
} from "@decionis/agent-safe-pipeline";
import type { z } from "zod";

/** The action a registry-run executor is handed: the decided intent and its admitted parameters. */
export interface RegistryAction<TParameters> {
  readonly captured: CapturedIntent;
  readonly parameters: TParameters;
}

/**
 * A registered action read back as the contract's preparation: the intent the
 * authority decided, with the parameters its schema admitted. It reaches
 * nothing, so it is the pure `prepare` of every family whose action is the
 * registered intent, and the request digest is of exactly what was bound.
 */
export function preparedOf<TParameters>(action: RegistryAction<TParameters>): PreparedAction {
  const intent = action.captured.intent;
  const parameters = action.parameters as unknown as JsonObject;
  const canonical = CanonicalIntentHasher.stringify(parameters);
  return {
    actionType: intent.action,
    proposal: { action: intent.action, target: intent.target, parameters },
    downstreamTarget: intent.downstreamTarget,
    idempotencyKey: intent.idempotencyKey,
    expectedEffectDigest:
      intent.expectedEffectDigest === undefined
        ? null
        : (intent.expectedEffectDigest as `sha256:${string}`),
    requestDigest: `sha256:${createHash("sha256").update(canonical).digest("hex")}`,
    facts: {},
  };
}

export interface DispatchHandlerOptions<TParameters> {
  readonly schema: z.ZodType<TParameters>;
  /**
   * Whether the executor can say what an attempt did. When it cannot, no
   * reconciliation is registered, and the registry answers `UNKNOWN` itself.
   */
  readonly reconciles: boolean;
}

/**
 * The largest budget a timer takes. The registry hands the executor only
 * what is left of the grant and its claim; the executor applies its own
 * upstream timeout when it dispatches.
 */
const GRANT_ONLY_BUDGET_MS = 2_147_483_647;

/**
 * The bridge from any dispatch-style `NativeExecutor` whose action is the
 * registered intent (`agent-safe.executors.native/1`) to the pipeline's
 * `ActionHandler`, so an executor family registers under an action name like
 * any handler and runs through the one `GovernedExecutionRunner` the registry
 * reaches. It says what the executor observed in the registry's terms:
 *
 * - a write that was never sent (`NOT_DISPATCHED`) is a `PreDispatchRefusal`
 *   with the executor's code, so the attempt is a failure before dispatch
 *   that says why;
 * - `COMMITTED` returns the executor's result;
 * - `FAILED` is the upstream's own refusal, a `ProviderRefusal`, which the
 *   registry reports as definitely not executed;
 * - `INDETERMINATE` is an `IndeterminateOutcome` carrying the signed receipt,
 *   which the registry reports as unknown after dispatch.
 *
 * The provider's reference the executor observed, whatever the status, goes
 * to the registry's record of the attempt through `dispatch.reference`, and a
 * reconciliation hands the reference and the grant the caller's record
 * confirms back to the executor's `reconcile`.
 *
 * Anything the executor throws is re-raised unchanged: before the dispatch it
 * is a failure before dispatch, after it an unknown outcome, exactly as the
 * registry's dispatch tracking already decides.
 */
export function dispatchActionHandler<TParameters, TReceipt, TResult>(
  executor: NativeExecutor<RegistryAction<TParameters>, TReceipt, TResult>,
  options: DispatchHandlerOptions<TParameters>,
): ActionHandler<TParameters, TResult> {
  if (executor.style !== "dispatch") throw new Error("EXECUTOR_STYLE_NOT_DISPATCH");
  const execute: ActionHandler<TParameters, TResult>["execute"] = async ({
    intent,
    parameters,
    authorization,
    dispatch,
  }) => {
    const action = { captured: intent, parameters };
    const prepared = await executor.prepare(action, null);
    const effect = await executor.execute({
      action,
      prepared,
      intent,
      scope: null,
      authorization,
      idempotencyKey: dispatch.idempotencyKey,
      deadline: MonotonicDeadline.after(dispatchBudgetMs(GRANT_ONLY_BUDGET_MS, authorization)),
      dispatch,
    });
    if (effect.kind === "NOT_DISPATCHED") {
      throw new PreDispatchRefusal(effect.code ?? "HANDLER_FAILED_BEFORE_DISPATCH");
    }
    if (effect.kind !== "DISPATCHED") throw new Error("EXECUTOR_EFFECT_NOT_DISPATCH");
    const observation = await executor.observe(effect, prepared);
    const reference = providerReferenceOf(observation.providerReference);
    if (reference !== null) dispatch.reference?.(reference);
    if (observation.status === "COMMITTED") return observation.result as TResult;
    if (observation.status === "FAILED") {
      throw new ProviderRefusal(observation.reason ?? "PROVIDER_REFUSED");
    }
    throw new IndeterminateOutcome(
      observation.reason ?? "PROVIDER_OUTCOME_UNKNOWN",
      null,
      observation.signedReceipt ?? effect.signedReceipt ?? null,
      reference,
    );
  };

  const reconcile = async ({
    intent,
    parameters,
    idempotencyKey,
    providerReference,
    authorization,
  }: ActionReconciliationContext<TParameters>): Promise<ProviderReconciliation<TResult>> => {
    const answer = await executor.reconcile({
      intent,
      prepared: await executor.prepare({ captured: intent, parameters }, null),
      idempotencyKey,
      scope: null,
      providerReference: providerReference ?? null,
      ...(authorization === undefined ? {} : { authorization }),
    });
    if (answer.status !== "COMPLETED") return { status: answer.status };
    return { status: "COMPLETED", result: answer.result };
  };

  return {
    parametersSchema: options.schema,
    execute,
    ...(options.reconciles ? { reconcile } : {}),
  };
}
