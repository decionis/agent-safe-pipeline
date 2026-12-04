import { IndeterminateOutcome, providerReferenceOf } from "@decionis/agent-safe-pipeline";
import type {
  AgentProposal,
  AuthorityEffectEvidence,
  ClaimedExecution,
  ConfirmationCapability,
  ConfirmContext,
  ConfirmResult,
  DownstreamTarget,
  EffectAdapter,
  EffectObservation,
  EffectPreparedAction,
  ExecutionCapability,
  ExecutionEffect,
  ExecutorScope,
  JsonObject,
  NativeExecutor,
  PlatformId,
  PreparedAction,
  ProviderResult,
  ReconcileContext,
  ReconcileResult,
} from "@decionis/agent-safe-pipeline";
import {
  authorityEffectEvidence,
  buildEffectRecord,
  type EvidenceAuthority,
} from "./EffectEvidenceBuilder.js";
import type { RegisteredEffect } from "./EffectEvidenceRegister.js";

/** How an adapter's action is described to the authority: what `prepare` binds beyond the effect. */
export interface ActionDescription {
  readonly proposal: AgentProposal;
  readonly downstreamTarget: DownstreamTarget;
  readonly idempotencyKey: string;
  readonly facts: JsonObject;
}

export interface EffectAdapterExecutorOptions<TAction> {
  readonly adapter: EffectAdapter<TAction>;
  readonly platform: PlatformId;
  /** How the action reads as an intent; the adapter itself only knows its effect. */
  readonly describe: (action: TAction, prepared: EffectPreparedAction) => ActionDescription;
  /** What the connection can execute; absent, every action type is stated as live. */
  readonly capabilities?: (scope: ExecutorScope) => Promise<readonly ExecutionCapability[]>;
  readonly clock?: () => Date;
}

/** What the adapter's dispatch left for `observe`: everything the effect record is built from. */
export interface AdapterDispatchReceipt {
  readonly prepared: EffectPreparedAction;
  readonly result: ProviderResult | null;
  readonly indeterminate: {
    readonly reason: string;
    readonly providerStatus: string | null;
    /** The provider's reference, when its answer could be read far enough to carry one. */
    readonly providerReference?: string | null;
  } | null;
  readonly correlationId: string;
  readonly idempotencyKey: string;
  /** The claim the dispatch was made under, as the effect record names it. */
  readonly authority: EvidenceAuthority;
  /** The downstream target the intent binds, as `system:operation`. */
  readonly target: string;
  readonly startedAt: string;
  /** When the provider answered; null when it never did. */
  readonly completedAt: string | null;
}

/** What `observe` reads a dispatch as: the effect record, and the attempt it was observed for. */
export interface AdapterObservation {
  readonly record: RegisteredEffect;
  readonly indeterminate: AdapterDispatchReceipt["indeterminate"];
  readonly correlationId: string;
}

/**
 * Any `EffectAdapter` as a dispatch-style `NativeExecutor`
 * (`agent-safe.executors.native/1`): the adapter keeps its four methods and
 * this class says them in the contract's terms. `prepare` is the adapter's,
 * plus how the action reads as an intent; `execute` is the adapter's write,
 * inside the dispatch the caller opened and within its deadline; `observe`
 * is the adapter's projection turned into the effect record, field by field
 * against what was authorised; `reconcile` is the adapter's read-only
 * lookup, complete only on a matching read-back.
 *
 * The record is evidence, so it rides on the observation for whoever
 * finalizes the grant — the runtime registers it for its verifier — and its
 * wire form rides as `evidence` for a runner that finalizes directly.
 */
export class EffectAdapterExecutor<TAction> implements NativeExecutor<
  TAction,
  AdapterDispatchReceipt,
  AdapterObservation
> {
  public readonly platform: PlatformId;
  public readonly version: string;
  public readonly style = "dispatch" as const;
  private readonly clock: () => Date;
  /** The adapter's own preparation of each prepared action, so a write never prepares twice. */
  private readonly effects = new WeakMap<PreparedAction, EffectPreparedAction>();

  public constructor(private readonly options: EffectAdapterExecutorOptions<TAction>) {
    this.platform = options.platform;
    this.version = options.adapter.version;
    this.clock = options.clock ?? ((): Date => new Date());
  }

  public get actionTypes(): readonly string[] {
    return this.options.adapter.actionTypes;
  }

  /** The adapter's observer identity, as the effect record and the authority name it. */
  public get observer(): { readonly id: string; readonly version: string } {
    return { id: this.options.adapter.id, version: this.options.adapter.version };
  }

  public async capabilities(scope: ExecutorScope): Promise<readonly ExecutionCapability[]> {
    if (this.options.capabilities !== undefined) return await this.options.capabilities(scope);
    return this.actionTypes.map((actionType) => ({
      platform: this.platform,
      actionType,
      enabled: true,
      scopeGranted: true,
      connected: true,
      requirement: "",
    }));
  }

  public async prepare(action: TAction): Promise<PreparedAction> {
    return await Promise.resolve(this.prepareNow(action));
  }

  /** `prepare`, synchronously: the adapter reaches nothing, so neither does this. */
  public prepareNow(action: TAction): PreparedAction {
    const effect = this.options.adapter.prepare(action);
    const description = this.options.describe(action, effect);
    const prepared: PreparedAction = Object.freeze({
      actionType: description.proposal.action,
      proposal: description.proposal,
      downstreamTarget: description.downstreamTarget,
      idempotencyKey: description.idempotencyKey,
      expectedEffectDigest: effect.expectedEffectDigest,
      requestDigest: effect.requestDigest,
      facts: description.facts,
    });
    this.effects.set(prepared, effect);
    return prepared;
  }

  /**
   * The adapter's write, once, inside the caller's dispatch. A provider that
   * neither committed nor refused is carried as indeterminate, with any
   * receipt it gave; any other error after the dispatch began propagates, so
   * the caller reports an outcome nobody knows.
   */
  public async execute(
    run: ClaimedExecution<TAction>,
  ): Promise<ExecutionEffect<AdapterDispatchReceipt>> {
    const prepared = this.effectOf(run.prepared, run.action);
    let result: ProviderResult | null = null;
    let indeterminate: AdapterDispatchReceipt["indeterminate"] = null;
    let indeterminateReceipt: string | null = null;
    const startedAt = this.clock().toISOString();
    try {
      result = await run.dispatch.run(
        async () =>
          await this.options.adapter.execute({
            action: run.action,
            prepared,
            authorization: run.authorization,
            idempotencyKey: run.dispatch.idempotencyKey,
            deadline: run.deadline,
          }),
      );
    } catch (error) {
      if (!(error instanceof IndeterminateOutcome)) throw error;
      indeterminate = {
        reason: error.reason,
        providerStatus: error.providerStatus,
        providerReference: providerReferenceOf(error.providerReference),
      };
      indeterminateReceipt = error.receipt;
    }
    const completedAt = indeterminate === null ? this.clock().toISOString() : null;
    const signedReceipt = result?.receipt ?? indeterminateReceipt;
    // The provider's reference for the attempt, whatever it answered, goes to
    // whoever opened the dispatch, so it is journaled with the attempt even
    // where this executor's observation is not read (a registry handler).
    const reference = providerReferenceOf(
      result?.providerReference ?? indeterminate?.providerReference ?? null,
    );
    if (reference !== null) run.dispatch.reference?.(reference);
    const downstream = run.intent.intent.downstreamTarget;
    return {
      kind: "DISPATCHED",
      receipt: {
        prepared,
        result,
        indeterminate,
        correlationId: run.intent.intent.intentId,
        idempotencyKey: run.dispatch.idempotencyKey,
        authority: run.authorization,
        target: `${downstream.system}:${downstream.operation}`,
        startedAt,
        completedAt,
      },
      signedReceipt: typeof signedReceipt === "string" ? signedReceipt : null,
    };
  }

  /**
   * The provider's answer as the effect record: the adapter's projection,
   * compared with what was authorised. An outcome nobody can determine stays
   * undetermined; a provider that was reached and said no is a refusal, not
   * a success whose effect block says otherwise.
   */
  public async observe(
    effect: ExecutionEffect<AdapterDispatchReceipt>,
  ): Promise<EffectObservation<AdapterObservation>> {
    if (effect.kind !== "DISPATCHED" || effect.receipt === null) {
      return await Promise.resolve({ status: "INDETERMINATE", reason: null, result: null });
    }
    const dispatch = effect.receipt;
    const observed =
      dispatch.result === null
        ? null
        : this.options.adapter.observeEffect(dispatch.result, dispatch.prepared);
    const record = buildEffectRecord({
      prepared: dispatch.prepared,
      result: dispatch.result === null ? null : { ...dispatch.result, observed },
      ...(dispatch.indeterminate === null ? {} : { indeterminate: dispatch.indeterminate }),
      observer: this.observer,
      correlationId: dispatch.correlationId,
      idempotencyKey: dispatch.idempotencyKey,
      observedAt: this.clock().toISOString(),
      authority: dispatch.authority,
      target: dispatch.target,
      startedAt: dispatch.startedAt,
      completedAt: dispatch.completedAt,
    });
    const observation: AdapterObservation = {
      record,
      indeterminate: dispatch.indeterminate,
      correlationId: dispatch.correlationId,
    };
    const evidence = this.evidenceOf(record, dispatch.correlationId);
    // The provider's reference rides on every observation, whatever the
    // outcome, for the runner to journal and hand back to `reconcile`.
    const providerReference = record.providerReference;
    if (dispatch.indeterminate !== null) {
      return {
        status: "INDETERMINATE",
        reason: null,
        result: observation,
        evidence,
        providerReference,
      };
    }
    if (record.outcome === "FAILED") {
      return {
        status: "FAILED",
        reason: record.reasonCodes[0] ?? "PROVIDER_REFUSED",
        result: observation,
        evidence,
        providerReference,
      };
    }
    return {
      status: "COMMITTED",
      reason: null,
      result: observation,
      evidence,
      providerReference,
      ...(dispatch.result?.confirmation === "PENDING" ? { confirmation: "PENDING" as const } : {}),
    };
  }

  /** The adapter's confirmation window, when it declares one and implements `confirm`. */
  public get confirmation(): ConfirmationCapability | undefined {
    const adapter = this.options.adapter;
    return adapter.confirm === undefined ? undefined : adapter.confirmation;
  }

  /**
   * The adapter's read-only look at the provider's later evidence of a
   * commit. An answer is the effect record again, built from the read-back
   * against what was authorised and naming the claim the commit was made
   * under (the grant as binding and claim, the nonce by its digest): only a
   * read-back whose projection matches confirms, and one that does not
   * leaves the confirmation pending, because a mismatch is not evidence the
   * effect happened. A refusal is evidence it did not.
   */
  public async confirm(context: ConfirmContext): Promise<ConfirmResult<AdapterObservation>> {
    const adapter = this.options.adapter;
    if (adapter.confirm === undefined) return { status: "PENDING" };
    const prepared = this.effectOf(
      context.prepared,
      context.prepared.proposal.parameters as unknown as TAction,
    );
    const answer = await adapter.confirm({
      idempotencyKey: context.idempotencyKey,
      providerReference: providerReferenceOf(context.providerReference),
      intentHash: context.intent.intentHash,
      prepared,
      attempt: context.attempt,
      committedAt: context.committedAt,
      deadlineAt: context.deadlineAt,
    });
    if (answer.status === "PENDING") {
      return {
        status: "PENDING",
        ...(answer.nextCheckAt === undefined ? {} : { nextCheckAt: answer.nextCheckAt }),
      };
    }
    const result = answer.result ?? null;
    const correlationId = context.intent.intent.intentId;
    if (result === null) {
      return {
        status: "FAILED",
        reason: answer.status === "FAILED" ? (answer.reason ?? null) : null,
      };
    }
    const observed = adapter.observeEffect(result, prepared);
    const downstream = context.intent.intent.downstreamTarget;
    const record = buildEffectRecord({
      prepared,
      result: { ...result, observed },
      observer: this.observer,
      correlationId,
      idempotencyKey: context.idempotencyKey,
      observedAt: this.clock().toISOString(),
      authority: context.authorization,
      target: `${downstream.system}:${downstream.operation}`,
      startedAt: context.authorization.claimedAt ?? context.committedAt,
      completedAt: context.committedAt,
    });
    const observation: AdapterObservation = { record, indeterminate: null, correlationId };
    const evidence = this.evidenceOf(record, correlationId);
    if (answer.status === "FAILED") {
      return {
        status: "FAILED",
        reason: answer.reason ?? record.reasonCodes[0] ?? null,
        evidence,
        result: observation,
      };
    }
    if (record.comparison !== "MATCH") return { status: "PENDING" };
    return { status: "CONFIRMED", evidence, result: observation };
  }

  /**
   * The adapter's read-only lookup, by the provider's own reference when the
   * attempt's answer carried one (BEAP-L3-EFF-24), else by the idempotency
   * key. Absence of an error is not success: only a read-back whose
   * projection matches what was authorised completes a reconciliation, and
   * only one whose grant the caller named, because evidence of an effect
   * must name the one claim it belongs to (BEAP-L3-EFF-03); without it the
   * answer stays `UNKNOWN`.
   */
  public async reconcile(context: ReconcileContext): Promise<ReconcileResult<AdapterObservation>> {
    const prepared = this.effectOf(
      context.prepared,
      context.prepared.proposal.parameters as unknown as TAction,
    );
    const answer = await this.options.adapter.reconcile({
      idempotencyKey: context.idempotencyKey,
      providerReference: providerReferenceOf(context.providerReference),
      intentHash: context.intent.intentHash,
      prepared,
    });
    if (answer.status !== "COMPLETED") return { status: answer.status };
    const authority = context.authorization;
    if (authority === undefined) return { status: "UNKNOWN" };
    const observed = this.options.adapter.observeEffect(answer.result, prepared);
    const correlationId = context.intent.intent.intentId;
    const observedAt = this.clock().toISOString();
    const downstream = context.intent.intent.downstreamTarget;
    const record = buildEffectRecord({
      prepared,
      result: { ...answer.result, observed },
      observer: this.observer,
      correlationId,
      idempotencyKey: context.idempotencyKey,
      observedAt,
      authority,
      target: `${downstream.system}:${downstream.operation}`,
      // The attempt began at its claim, when the record says; when the
      // provider completed it, a lookup after the fact cannot say.
      startedAt: authority.claimedAt ?? observedAt,
      completedAt: null,
    });
    if (record.comparison !== "MATCH") return { status: "UNKNOWN" };
    return {
      status: "COMPLETED",
      result: { record, indeterminate: null, correlationId },
      evidence: this.evidenceOf(record, correlationId),
    };
  }

  /** The adapter's preparation of a prepared action: remembered from `prepare`, or made again. */
  private effectOf(prepared: PreparedAction, action: TAction): EffectPreparedAction {
    return this.effects.get(prepared) ?? this.options.adapter.prepare(action);
  }

  private evidenceOf(record: RegisteredEffect, correlationId: string): AuthorityEffectEvidence {
    return authorityEffectEvidence(record, correlationId, this.observer);
  }
}
