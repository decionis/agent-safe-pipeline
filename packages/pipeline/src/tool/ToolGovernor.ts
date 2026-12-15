import { createHash } from "node:crypto";
import type { AuditRecorder } from "../audit/AuditRecorder.js";
import type {
  DecisionAuthority,
  DecisionGate,
  DecisionVerdict,
} from "../decision/DecisionAuthority.js";
import { ActionRegistry, PreDispatchRefusal } from "../execution/ActionRegistry.js";
import type { AuthorizationVerifier } from "../execution/AuthorizationVerifier.js";
import { SafeExecutor, type SafeExecutionResult } from "../execution/SafeExecutor.js";
import { CanonicalIntentHasher } from "../intent/CanonicalIntentHasher.js";
import {
  AgentProposalSchema,
  DownstreamTargetSchema,
  IntentActorSchema,
  TrustedIntentContextSchema,
  type CapturedIntent,
  type DownstreamTarget,
  type IntentActor,
} from "../intent/ExecutionIntent.js";
import type { ExecutionSignals } from "../intent/ExecutionSignals.js";
import { IntentCapture } from "../intent/IntentCapture.js";
import { JsonObjectSchema, type JsonObject } from "../intent/JsonValue.js";
import { ShadowPipeline, type ShadowObservation } from "../shadow/ShadowPipeline.js";
import { isStandardSchema, type StandardSchemaV1 } from "./StandardSchema.js";
import {
  ToolExecutorClient,
  type ExecutorActionResponse,
  type ExecutorAnswer,
  type ExecutorPlacement,
  type ExecutorProposal,
} from "./ToolExecutorClient.js";
import {
  GovernedToolRefusal,
  governedToolResult,
  type GovernedToolOutcome,
  type GovernedToolResult,
} from "./ToolOutcome.js";
import { fillToolTarget } from "./ToolTarget.js";

export type { ExecutorPlacement } from "./ToolExecutorClient.js";

export type ToolGovernorMode = "SHADOW" | "ENFORCEMENT";

/** One call of a governed tool: the framework's call id, and the run context the host handed it. */
export interface ToolCall<TContext> {
  /** The framework's, kept in the intent's context for correlation. Never the idempotency key. */
  readonly callId: string | undefined;
  /** The run context your code handed the framework. The model cannot write it. */
  readonly context: TContext;
}

/**
 * The tool runs in the agent's own process, behind a claimed grant. For
 * development, for shadow, and for agents that run no code a model wrote: in
 * enforcement it is no stronger than the process it runs in.
 */
export interface InProcessPlacement<TContext> {
  readonly authority: DecisionAuthority;
  readonly verifier: AuthorizationVerifier;
  readonly tenantId: string | ((context: TContext) => string);
  readonly actor: IntentActor | ((context: TContext) => IntentActor);
}

export type ToolGovernorPlacement<TContext> =
  { readonly inProcess: InProcessPlacement<TContext> } | { readonly executor: ExecutorPlacement };

export interface ToolGovernorOptions<TContext> {
  /** Required: a default in either direction would surprise someone. */
  readonly mode: ToolGovernorMode;
  readonly placement: ToolGovernorPlacement<TContext>;
  readonly audit?: AuditRecorder;
  readonly signals?: ExecutionSignals;
  /** Default 2000, clamped to [1, 15000], as `ShadowPipeline`. */
  readonly shadowTimeoutMs?: number;
  readonly onObservation?: (observation: ShadowObservation, call: ToolCall<TContext>) => void;
  /** Default `"result"`: a refusal is the tool's answer. `"throw"` throws a `GovernedToolRefusal`. */
  readonly onRefusal?: "result" | "throw";
}

/** Built once, in trusted startup code, and named by every tool it governs. */
export interface ToolGovernor<TContext = unknown> {
  readonly mode: ToolGovernorMode;
  readonly placement: "inProcess" | "executor";
  /** Never set: carries the run context's type from the governor to its tools. */
  readonly context?: TContext;
}

/** What a tool's call is in your terms. The model supplies none of it. */
export interface ToolGovernance<TInput, TContext> {
  readonly governor: ToolGovernor<TContext>;
  /** The operator's name for the action, never the model's. */
  readonly action: string;
  /** A template; `{name}` is filled from the validated arguments. */
  readonly target: string;
  readonly downstreamTarget: DownstreamTarget;
  readonly idempotencyKey: (input: TInput, call: ToolCall<TContext>) => string;
  /** Argument names a reviewer should read first. Narrows nothing: every argument is hashed. */
  readonly consequential?: readonly string[];
  /** The argument schema, for a framework whose definition does not carry it. */
  readonly schema?: StandardSchemaV1;
}

/** The frameworks a subpath shapes a governed tool for. */
export type ToolFramework = "vercel" | "openai" | "langchain";

/** The arguments as the model sent them, when the framework passed them on; unreadable when it sent text that was not JSON. */
export type RawToolArguments =
  { readonly readable: true; readonly value: unknown } | { readonly readable: false };

/** One call, as a subpath hands it to the governor. */
export interface GovernedToolCall<TContext> {
  readonly raw: RawToolArguments;
  /** The input the framework handed the tool's own `execute`. */
  readonly given: unknown;
  readonly call: ToolCall<TContext>;
  /** The tool's own `execute`, bound to the framework's other arguments. */
  readonly execute: (input: unknown) => unknown;
}

/** One governed tool, as its subpath holds it. */
export interface BoundTool<TContext> {
  invoke(call: GovernedToolCall<TContext>): Promise<unknown>;
}

const DEFAULT_SHADOW_TIMEOUT_MS = 2_000;
const MAX_SHADOW_TIMEOUT_MS = 15_000;
const MAX_CALL_ID_LENGTH = 200;
const SHADOW_STATUSES = new Set<ShadowObservation["status"]>([
  "OBSERVED",
  "UNAVAILABLE",
  "TIMED_OUT",
  "INVALID",
  "ABORTED",
]);

const engines = new WeakMap<ToolGovernor<never>, GovernorEngine<never>>();

/**
 * Builds the governor every governed tool names. Construction throws when
 * the mode is missing (`TOOL_GOVERNOR_MODE_REQUIRED`), when the placement is
 * not exactly one of `inProcess` and `executor`
 * (`TOOL_GOVERNOR_PLACEMENT_INVALID`), when an `inProcess` authority is an
 * enforcement authority in `SHADOW` (`SHADOW_AUTHORITY_MUST_BE_OBSERVATIONAL`),
 * and when an `executor` URL is plaintext and not loopback
 * (`TOOL_EXECUTOR_URL_MUST_USE_HTTPS`).
 */
export function createToolGovernor<TContext = unknown>(
  options: ToolGovernorOptions<TContext>,
): ToolGovernor<TContext> {
  const engine = new GovernorEngine<TContext>(options);
  const governor: ToolGovernor<TContext> = Object.freeze({
    mode: options.mode,
    placement: engine.placement,
  });
  engines.set(governor as ToolGovernor<never>, engine as unknown as GovernorEngine<never>);
  return governor;
}

/**
 * The subpaths' one way in: a tool's governance checked once, at the
 * wrapper's construction, and the bound tool every call goes through. A
 * governor this module did not build is refused, as is governance that
 * could not produce a valid intent for any call.
 */
export function bindTool<TInput, TContext>(
  governance: ToolGovernance<TInput, TContext>,
  schema: unknown,
  framework: ToolFramework,
): BoundTool<TContext> {
  const engine = engines.get(governance.governor as ToolGovernor<never>) as
    GovernorEngine<TContext> | undefined;
  if (engine === undefined) throw new Error("TOOL_GOVERNANCE_INVALID");
  if (!isStandardSchema(schema)) throw new Error("TOOL_SCHEMA_NOT_STANDARD");
  const target = AgentProposalSchema.shape.target.safeParse(governance.target);
  if (
    !AgentProposalSchema.shape.action.safeParse(governance.action).success ||
    !target.success ||
    !DownstreamTargetSchema.safeParse(governance.downstreamTarget).success ||
    typeof governance.idempotencyKey !== "function" ||
    !(
      governance.consequential === undefined ||
      (Array.isArray(governance.consequential) &&
        governance.consequential.every((name) => typeof name === "string"))
    )
  ) {
    throw new Error("TOOL_GOVERNANCE_INVALID");
  }
  return engine.bind(governance as ToolGovernance<unknown, TContext>, schema, framework);
}

type Prepared =
  | { readonly kind: "REFUSED"; readonly reason: string }
  | {
      readonly kind: "READY";
      readonly args: JsonObject;
      readonly target: string;
      readonly idempotencyKey: string;
    };

interface Held {
  readonly digest: string;
  readonly execute: (input: unknown) => unknown;
}

interface ToolBinding<TContext> {
  readonly governance: ToolGovernance<unknown, TContext>;
  readonly schema: StandardSchemaV1;
  readonly framework: ToolFramework;
}

class GovernorEngine<TContext> {
  public readonly placement: "inProcess" | "executor";
  private readonly mode: ToolGovernorMode;
  private readonly inProcess: InProcessPlacement<TContext> | null;
  private readonly executor: ToolExecutorClient | null;
  private readonly shadow: ShadowPipeline | null;
  private readonly capture: IntentCapture;
  private readonly shadowTimeoutMs: number;
  private readonly options: ToolGovernorOptions<TContext>;

  public constructor(options: ToolGovernorOptions<TContext>) {
    if (options.mode !== "SHADOW" && options.mode !== "ENFORCEMENT") {
      throw new Error("TOOL_GOVERNOR_MODE_REQUIRED");
    }
    if (
      options.onRefusal !== undefined &&
      options.onRefusal !== "result" &&
      options.onRefusal !== "throw"
    ) {
      throw new Error("TOOL_GOVERNOR_REFUSAL_INVALID");
    }
    if (options.shadowTimeoutMs !== undefined && !Number.isFinite(options.shadowTimeoutMs)) {
      throw new Error("SHADOW_TIMEOUT_INVALID");
    }
    const placement = options.placement as Partial<{
      inProcess: InProcessPlacement<TContext>;
      executor: ExecutorPlacement;
    }>;
    const inProcess = placement.inProcess;
    const executor = placement.executor;
    if ((inProcess === undefined) === (executor === undefined)) {
      throw new Error("TOOL_GOVERNOR_PLACEMENT_INVALID");
    }
    this.options = options;
    this.mode = options.mode;
    this.shadowTimeoutMs = Math.min(
      Math.max(options.shadowTimeoutMs ?? DEFAULT_SHADOW_TIMEOUT_MS, 1),
      MAX_SHADOW_TIMEOUT_MS,
    );
    this.capture = new IntentCapture({ ...(options.audit && { audit: options.audit }) });
    if (inProcess !== undefined) {
      GovernorEngine.assertContextValues(inProcess);
      this.placement = "inProcess";
      this.inProcess = inProcess;
      this.executor = null;
      this.shadow =
        options.mode === "SHADOW"
          ? new ShadowPipeline(inProcess.authority, {
              ...(options.audit && { audit: options.audit }),
              timeoutMs: this.shadowTimeoutMs,
            })
          : null;
    } else {
      this.placement = "executor";
      this.inProcess = null;
      this.executor = new ToolExecutorClient(executor as ExecutorPlacement);
      this.shadow = null;
    }
  }

  /** A tenant or actor given as a value is checked here, once; one given as a function, per call. */
  private static assertContextValues<TContext>(placement: InProcessPlacement<TContext>): void {
    if (
      (typeof placement.tenantId !== "function" &&
        !TrustedIntentContextSchema.shape.tenantId.safeParse(placement.tenantId).success) ||
      (typeof placement.actor !== "function" &&
        !IntentActorSchema.safeParse(placement.actor).success)
    ) {
      throw new Error("TOOL_GOVERNOR_CONTEXT_INVALID");
    }
  }

  public bind(
    governance: ToolGovernance<unknown, TContext>,
    schema: StandardSchemaV1,
    framework: ToolFramework,
  ): BoundTool<TContext> {
    const binding: ToolBinding<TContext> = { governance, schema, framework };
    const held = new Map<string, Held>();
    const executor =
      this.inProcess === null || this.mode === "SHADOW"
        ? null
        : GovernorEngine.executorFor(governance.action, held, this.inProcess, this.options.audit);
    return {
      invoke: async (call) => await this.invoke(binding, held, executor, call),
    };
  }

  /**
   * One registry per governed tool, holding its one action. The handler
   * hands the tool the arguments off the hash-bound intent, never a copy, and
   * checks their digest against the one held for the call immediately before
   * the point of no return: arguments that changed after the decision are a
   * refusal, and the grant is not spent on them.
   */
  private static executorFor<TContext>(
    action: string,
    held: Map<string, Held>,
    placement: InProcessPlacement<TContext>,
    audit: AuditRecorder | undefined,
  ): SafeExecutor {
    const registry = new ActionRegistry()
      .register(action, {
        parametersSchema: JsonObjectSchema,
        execute: async ({ intent, dispatch }) => {
          const call = held.get(intent.intent.intentId) as Held;
          // The deep-frozen parameters of the hash-bound intent itself, not
          // the registry's parsed copy: what runs is what was decided.
          const parameters = intent.intent.parameters;
          if (argumentsDigest(parameters) !== call.digest) {
            throw new PreDispatchRefusal("TOOL_ARGUMENTS_MISMATCH");
          }
          return await dispatch.run(async () => await call.execute(parameters));
        },
      })
      .seal();
    return new SafeExecutor(registry, placement.verifier, audit);
  }

  private async invoke(
    binding: ToolBinding<TContext>,
    held: Map<string, Held>,
    executor: SafeExecutor | null,
    call: GovernedToolCall<TContext>,
  ): Promise<unknown> {
    const prepared = await GovernorEngine.prepare(binding, call);
    if (this.mode === "SHADOW") return await this.observe(binding, prepared, call);
    if (prepared.kind === "REFUSED") {
      return this.refuse({
        verdict: null,
        executed: false,
        reason: prepared.reason,
        intentHash: null,
        dossierId: null,
        retry: "never",
      });
    }
    return executor === null
      ? await this.enforceAtExecutor(binding, prepared, call)
      : await this.enforceInProcess(binding, prepared, call, held, executor);
  }

  /**
   * Validate, fill the target and compute the key, before anything is asked.
   * An argument present in what the model sent and absent from what the
   * schema returned is a refusal: a dropped argument is one the authority
   * never saw and the tool might still act on.
   */
  private static async prepare<TContext>(
    binding: ToolBinding<TContext>,
    call: GovernedToolCall<TContext>,
  ): Promise<Prepared> {
    if (!call.raw.readable) return { kind: "REFUSED", reason: "TOOL_ARGUMENTS_INVALID" };
    const raw = call.raw.value;
    let validated: unknown;
    try {
      const result = await binding.schema["~standard"].validate(raw);
      if (result.issues !== undefined) {
        return { kind: "REFUSED", reason: "TOOL_ARGUMENTS_INVALID" };
      }
      validated = result.value;
    } catch {
      return { kind: "REFUSED", reason: "TOOL_ARGUMENTS_INVALID" };
    }
    const parsed = JsonObjectSchema.safeParse(validated);
    if (!parsed.success || !keepsEveryKey(raw, parsed.data)) {
      return { kind: "REFUSED", reason: "TOOL_ARGUMENTS_INVALID" };
    }
    const args = parsed.data;
    const target = fillToolTarget(binding.governance.target, args);
    if (target === null) return { kind: "REFUSED", reason: "TOOL_TARGET_UNRESOLVED" };
    let idempotencyKey: unknown;
    try {
      idempotencyKey = binding.governance.idempotencyKey(args, call.call);
    } catch {
      return { kind: "REFUSED", reason: "TOOL_CONTEXT_UNRESOLVED" };
    }
    if (!TrustedIntentContextSchema.shape.idempotencyKey.safeParse(idempotencyKey).success) {
      return { kind: "REFUSED", reason: "TOOL_CONTEXT_UNRESOLVED" };
    }
    return { kind: "READY", args, target, idempotencyKey: idempotencyKey as string };
  }

  /** The tenant and actor for this call, from values or from the run context; null when either did not resolve. */
  private trustedFor(
    call: ToolCall<TContext>,
  ): { readonly tenantId: string; readonly actor: IntentActor } | null {
    const placement = this.inProcess as InProcessPlacement<TContext>;
    try {
      const tenantId =
        typeof placement.tenantId === "function"
          ? placement.tenantId(call.context)
          : placement.tenantId;
      const actor =
        typeof placement.actor === "function" ? placement.actor(call.context) : placement.actor;
      const tenant = TrustedIntentContextSchema.shape.tenantId.safeParse(tenantId);
      const principal = IntentActorSchema.safeParse(actor);
      return tenant.success && principal.success
        ? { tenantId: tenant.data, actor: principal.data }
        : null;
    } catch {
      return null;
    }
  }

  /** The intent for a prepared call, or the reason there is none. */
  private async captureOf(
    binding: ToolBinding<TContext>,
    prepared: Extract<Prepared, { kind: "READY" }>,
    call: ToolCall<TContext>,
  ): Promise<CapturedIntent | string> {
    const trusted = this.trustedFor(call);
    if (trusted === null) return "TOOL_CONTEXT_UNRESOLVED";
    const { governance, framework } = binding;
    const callId = boundedCallId(call.callId);
    const consequential = governance.consequential?.filter((name) =>
      Object.hasOwn(prepared.args, name),
    );
    try {
      return await this.capture.captureAndAudit(
        { action: governance.action, target: prepared.target, parameters: prepared.args },
        {
          tenantId: trusted.tenantId,
          actor: trusted.actor,
          downstreamTarget: governance.downstreamTarget,
          context: {
            ingress: "tool",
            tool_framework: framework,
            tool_arguments_digest: argumentsDigest(prepared.args),
            ...(consequential === undefined ? {} : { tool_consequential: consequential }),
            ...(callId === undefined ? {} : { tool_call_id: callId }),
          },
          idempotencyKey: prepared.idempotencyKey,
          ...(this.options.signals === undefined ? {} : { signals: this.options.signals }),
        },
      );
    } catch {
      // The tenant, actor, action, target, downstream target and key were
      // each checked already; what is left to refuse is the arguments: too
      // deep, too many or too large for an intent.
      return "TOOL_ARGUMENTS_INVALID";
    }
  }

  private async enforceInProcess(
    binding: ToolBinding<TContext>,
    prepared: Extract<Prepared, { kind: "READY" }>,
    call: GovernedToolCall<TContext>,
    held: Map<string, Held>,
    executor: SafeExecutor,
  ): Promise<unknown> {
    const captured = await this.captureOf(binding, prepared, call.call);
    if (typeof captured === "string") {
      return this.refuse({
        verdict: null,
        executed: false,
        reason: captured,
        intentHash: null,
        dossierId: null,
        retry: "never",
      });
    }
    const intentHash = captured.intentHash;
    // Held from capture, before the authority is asked, so there is no
    // moment in which the intent exists without the digest it is held to.
    held.set(captured.intent.intentId, {
      digest: argumentsDigest(prepared.args),
      execute: call.execute,
    });
    try {
      let decision: DecisionGate;
      try {
        decision = await (this.inProcess as InProcessPlacement<TContext>).authority.evaluate(
          captured,
        );
      } catch {
        return this.refuse({
          verdict: null,
          executed: false,
          reason: "AUTHORITY_UNAVAILABLE",
          intentHash,
          dossierId: null,
          retry: "later",
        });
      }
      const execution = await executor.run(captured, decision);
      if (execution.outcome === "COMPLETED") return execution.result;
      return this.refuse(GovernorEngine.refusalOf(intentHash, decision, execution));
    } finally {
      held.delete(captured.intent.intentId);
    }
  }

  /** What a decision and an execution that did not complete come to, for the model. */
  private static refusalOf(
    intentHash: string,
    decision: DecisionGate,
    execution: Exclude<SafeExecutionResult, { outcome: "COMPLETED" }>,
  ): GovernedToolOutcome {
    const dossierId = decision.dossierId;
    if (execution.outcome === "UNKNOWN_AFTER_DISPATCH") {
      return {
        verdict: "ALLOW",
        executed: null,
        reason: execution.reason,
        intentHash,
        dossierId,
        retry: "reconcile",
      };
    }
    if (execution.outcome === "DEFINITELY_NOT_EXECUTED") {
      return {
        verdict: "ALLOW",
        executed: false,
        reason: execution.reason,
        intentHash,
        dossierId,
        retry: "never",
      };
    }
    if (execution.outcome === "FAILED_BEFORE_DISPATCH") {
      // A refusal the handler named (the digest recheck) is final; an audit
      // or journal that could not record is not about this call.
      return {
        verdict: "ALLOW",
        executed: false,
        reason: execution.code ?? execution.reason,
        intentHash,
        dossierId,
        retry: execution.code === undefined ? "later" : "never",
      };
    }
    const stated = decision.reasonCodes[0] ?? execution.reason;
    if (decision.failClosed) {
      return {
        verdict: null,
        executed: false,
        reason: stated,
        intentHash,
        dossierId,
        retry: "later",
      };
    }
    if (decision.verdict === "ALLOW") {
      // Allowed, and refused at the claim: a grant replayed, expired or
      // bound to another intent. Presenting it again changes nothing.
      return {
        verdict: "ALLOW",
        executed: false,
        reason: execution.reason,
        intentHash,
        dossierId,
        retry: "never",
      };
    }
    return {
      verdict: decision.verdict,
      executed: false,
      reason: stated,
      intentHash,
      dossierId,
      retry: decision.verdict === "ESCALATE" ? "after-approval" : "never",
    };
  }

  private async enforceAtExecutor(
    binding: ToolBinding<TContext>,
    prepared: Extract<Prepared, { kind: "READY" }>,
    call: GovernedToolCall<TContext>,
  ): Promise<unknown> {
    const answer = await (this.executor as ToolExecutorClient).propose(
      GovernorEngine.proposalOf(binding, prepared, call.call),
    );
    if (answer.kind === "UNREACHED") {
      return this.refuse({
        verdict: null,
        executed: false,
        reason: "EXECUTOR_UNAVAILABLE",
        intentHash: null,
        dossierId: null,
        retry: "later",
      });
    }
    if (answer.kind === "LOST") {
      return this.refuse({
        verdict: null,
        executed: null,
        reason: answer.code,
        intentHash: null,
        dossierId: null,
        retry: "reconcile",
      });
    }
    if (answer.kind === "REFUSED") {
      return this.refuse({
        verdict: null,
        executed: false,
        reason: answer.code,
        intentHash: null,
        dossierId: null,
        retry: answer.status === 503 ? "later" : "never",
      });
    }
    const response = answer.response;
    if (response.mode !== "ENFORCEMENT") {
      // An executor in shadow never runs its handler: nothing ran.
      return this.refuse({
        verdict: null,
        executed: false,
        reason: "GOVERNOR_MODE_MISMATCH",
        intentHash: response.intent_hash,
        dossierId: response.dossier_id,
        retry: "never",
      });
    }
    if (response.executed === true) return response.result;
    return this.refuse(GovernorEngine.executorRefusalOf(response));
  }

  private static executorRefusalOf(response: ExecutorActionResponse): GovernedToolOutcome {
    const base = { intentHash: response.intent_hash, dossierId: response.dossier_id };
    if (response.executed === null) {
      return {
        ...base,
        verdict: response.verdict,
        executed: null,
        reason: response.outcome,
        retry: "reconcile",
      };
    }
    const verdict: DecisionVerdict | null = response.fail_closed ? null : response.verdict;
    return {
      ...base,
      verdict,
      executed: false,
      reason:
        verdict === "ALLOW" ? response.outcome : (response.reason_codes[0] ?? response.outcome),
      retry: verdict === null ? "later" : verdict === "ESCALATE" ? "after-approval" : "never",
    };
  }

  private static proposalOf<TContext>(
    binding: ToolBinding<TContext>,
    prepared: Extract<Prepared, { kind: "READY" }>,
    call: ToolCall<TContext>,
  ): ExecutorProposal {
    const callId = boundedCallId(call.callId);
    return {
      proposal: {
        action: binding.governance.action,
        target: prepared.target,
        parameters: prepared.args,
      },
      idempotency_key: prepared.idempotencyKey,
      ...(callId === undefined ? {} : { correlation_id: callId }),
    };
  }

  /**
   * Shadow: the tool runs exactly as it does today, with the input the
   * framework gave it, and the authority is asked beside it. Nothing is held
   * or refused, and the observation never delays or fails the call. A call
   * that could not become an intent runs the same way and is observed by
   * nobody.
   */
  private async observe(
    binding: ToolBinding<TContext>,
    prepared: Prepared,
    call: GovernedToolCall<TContext>,
  ): Promise<unknown> {
    const production = (): unknown => call.execute(call.given);
    if (prepared.kind === "REFUSED") return await production();
    if (this.shadow === null) {
      const observation = this.observeAtExecutor(binding, prepared, call.call);
      try {
        return await production();
      } finally {
        void observation.then((settled) => this.notify(settled, call.call));
      }
    }
    const captured = await this.captureOf(binding, prepared, call.call);
    if (typeof captured === "string") return await production();
    const run = await this.shadow.observe(captured, production);
    void run.observation.then((settled) => this.notify(settled, call.call));
    if (run.production.status === "FAILED") throw run.production.error;
    return run.production.result;
  }

  /** The executor's observation, bounded at `shadowTimeoutMs`; never rejects. */
  private async observeAtExecutor(
    binding: ToolBinding<TContext>,
    prepared: Extract<Prepared, { kind: "READY" }>,
    call: ToolCall<TContext>,
  ): Promise<ShadowObservation> {
    const startedAt = Date.now();
    const signal = AbortSignal.timeout(this.shadowTimeoutMs);
    const answer = await (this.executor as ToolExecutorClient).propose(
      GovernorEngine.proposalOf(binding, prepared, call),
      signal,
    );
    const durationMs = Math.max(0, Date.now() - startedAt);
    if (answer.kind !== "ANSWERED") {
      return Object.freeze({
        mode: "SHADOW",
        authority: "OBSERVATIONAL",
        status: signal.aborted ? "TIMED_OUT" : "UNAVAILABLE",
        intentHash: "",
        verdict: null,
        decisionId: null,
        dossierId: null,
        reasonCodes: Object.freeze([codeOf(answer)]),
        grantDiscarded: false,
        durationMs,
      });
    }
    const response = answer.response;
    const matched = response.mode === "SHADOW";
    const status = response.outcome as ShadowObservation["status"];
    return Object.freeze({
      mode: "SHADOW",
      authority: "OBSERVATIONAL",
      status: matched && SHADOW_STATUSES.has(status) ? status : "INVALID",
      intentHash: response.intent_hash,
      verdict: response.verdict,
      decisionId: response.decision_id,
      dossierId: response.dossier_id,
      reasonCodes: Object.freeze(
        matched ? [...response.reason_codes] : ["GOVERNOR_MODE_MISMATCH", ...response.reason_codes],
      ),
      grantDiscarded: false,
      durationMs,
    });
  }

  private notify(observation: ShadowObservation, call: ToolCall<TContext>): void {
    try {
      this.options.onObservation?.(observation, call);
    } catch {
      // An observer that throws must not reach the call it observed.
    }
  }

  private refuse(outcome: GovernedToolOutcome): GovernedToolResult {
    if (this.options.onRefusal === "throw") throw new GovernedToolRefusal(outcome);
    return governedToolResult(outcome);
  }
}

function codeOf(answer: Exclude<ExecutorAnswer, { kind: "ANSWERED" }>): string {
  return answer.kind === "UNREACHED" ? "EXECUTOR_UNAVAILABLE" : answer.code;
}

/** The canonical digest of the arguments as bound, in the intent's own canonical form. */
function argumentsDigest(args: JsonObject): string {
  return `sha256:${createHash("sha256").update(CanonicalIntentHasher.stringify(args), "utf8").digest("hex")}`;
}

/** Whether every key the model sent is still present after validation. */
function keepsEveryKey(raw: unknown, validated: JsonObject): boolean {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return true;
  return Object.keys(raw).every((key) => Object.hasOwn(validated, key));
}

/** The framework's call id, when it is one the intent's context and the executor can carry. */
function boundedCallId(callId: string | undefined): string | undefined {
  if (typeof callId !== "string") return undefined;
  const trimmed = callId.trim();
  return trimmed.length === 0 || trimmed.length > MAX_CALL_ID_LENGTH ? undefined : trimmed;
}
