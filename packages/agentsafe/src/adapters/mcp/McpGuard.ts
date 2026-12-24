import {
  ActionRegistry,
  IntentCapture,
  SafeExecutor,
  type AuditRecorder,
  type AuthorizationVerifier,
  type CapturedIntent,
  type DecisionAuthority,
  type ExecutionSignals,
  type DecisionGate,
  type GovernedToolRetry,
  type IntentActor,
  type JsonObject,
  type JsonValue,
  type McpToolProfile,
  type SafeExecutionResult,
  type ShadowObservation,
  type ShadowPipeline,
  type ShadowProductionOutcome,
} from "@decionis/agent-safe-pipeline";
import { dispatchActionHandler } from "../DispatchActionHandler.js";
import { jcsDigest } from "../JcsDigest.js";
import { MemoryHoldStore } from "../../gateway/HoldStore.js";
import type { EscalationResolver, EscalationState } from "../../service/EscalationResolver.js";
import type { GuardrailCheck } from "../../guardrail/GuardrailCheck.js";
import { GuardrailText } from "../../guardrail/GuardrailContent.js";
import {
  McpBindingError,
  bindMcpInvocation,
  bindingFor,
  profiledBinding,
  type BoundMcpInvocation,
} from "./McpIntentBinder.js";
import type { McpInvocation, McpToolBinding } from "./McpInvocation.js";
import { McpToolExecutor } from "./McpToolExecutor.js";

/**
 * One consequential MCP tool: what an operator declared about it, and what it
 * actually does. `invoke` runs only behind a claimed single-use grant, with
 * the arguments the authority evaluated.
 */
export interface McpTool<TResult = unknown> {
  readonly binding: McpToolBinding;
  invoke(args: JsonObject): Promise<TResult>;
}

/**
 * A tool an `agent-safe.profile.mcp/1` profile declares: only its name and
 * what it does. Its action, target, subject, consequential arguments and the
 * arguments it accepts are the profile's, read as data.
 */
export interface McpProfiledTool<TResult = unknown> {
  readonly tool: string;
  invoke(args: JsonObject): Promise<TResult>;
}

/** What the host knows about the session a call belongs to, never what the model sent. */
export interface McpSession {
  /** The subject the session is pinned to, verified by the host. */
  readonly subject?: string;
}

export interface McpGuardOptions {
  /** Tools bound in code (`McpTool`), or declared by `profile` (`McpProfiledTool`). */
  readonly tools: readonly (McpTool | McpProfiledTool)[];
  /** The tool profile the profiled tools are declared in. */
  readonly profile?: McpToolProfile;
  readonly authority: DecisionAuthority;
  readonly verifier: AuthorizationVerifier;
  readonly tenantId: string;
  readonly actor: IntentActor;
  readonly audit?: AuditRecorder;
  readonly capture?: IntentCapture;
  /** The boundary and workload this process is, bound into every intent. */
  readonly signals?: ExecutionSignals;
  /**
   * The content guardrail asked about every invocation's arguments before the
   * authority; its verdict is bound into the intent at `signals.guardrail`.
   */
  readonly guardrail?: GuardrailCheck;
  readonly boundaryId?: string;
  readonly workloadDigest?: string;
  readonly createIdempotencyKey?: (invocation: McpInvocation) => string;
  /**
   * Resolves an `ESCALATE`: with it, `decide` holds an escalated call and
   * resumes it when the same call is made again. It also makes the first
   * evaluation, so a managed escalation is asked for there. Without it, an
   * escalated call cannot be resumed here, and the model is told so.
   */
  readonly escalation?: Pick<EscalationResolver, "evaluate" | "handoff" | "resume">;
  /**
   * `none`: nobody can approve an `ESCALATE` in this deployment (your own
   * policy, with no Decionis key), and the model is told exactly that, with
   * no approval or resume to wait for. Not with `escalation`.
   */
  readonly approver?: "none";
  /** Links a hold's steps (`ESCALATION_HELD`, `ESCALATION_REFUSED`) to the operator's chain. */
  readonly link?: (fields: Readonly<Record<string, JsonValue>>) => void;
  /** When holds lapse against; `Date.now` when absent. */
  readonly clock?: () => number;
}

export type McpRefusal = McpBindingError["code"] | "MCP_ARGUMENTS_MISMATCH" | string;

/**
 * What became of one invocation. `executed` follows the executor's own
 * vocabulary rather than simplifying it: `null` is a tool that was authorized
 * and dispatched and whose outcome was lost, which is not the same answer as
 * "no" and must never be reported as one. Re-invoking on `null` would be a
 * second attempt at an effect that may already exist; reconcile instead.
 */
export type McpOutcome<TResult = unknown> =
  | {
      readonly executed: true;
      readonly intentHash: string;
      readonly verdict: "ALLOW";
      readonly dossierId: string | null;
      readonly result: TResult;
    }
  | {
      readonly executed: false;
      /** Null when the invocation was refused before an intent existed. */
      readonly intentHash: string | null;
      readonly verdict: "ALLOW" | "BLOCK" | "ESCALATE" | null;
      readonly dossierId: string | null;
      readonly reason: McpRefusal;
    }
  | {
      readonly executed: null;
      readonly intentHash: string;
      readonly verdict: "ALLOW";
      readonly dossierId: string | null;
      readonly reason: "PROVIDER_OUTCOME_UNKNOWN";
    };

/**
 * A governed invocation that did not run, in the fields `governTool()` returns
 * to a model: the verdict (null when no authority decided it), that nothing
 * ran (`false`) or that nobody can say (`null`), why, and whether trying
 * again can change the answer.
 */
export interface McpRefusalOutcome {
  readonly verdict: "ALLOW" | "BLOCK" | "ESCALATE" | null;
  readonly executed: false | null;
  readonly reason: string;
  readonly intentHash: string | null;
  readonly dossierId: string | null;
  readonly retry: GovernedToolRetry;
  /** On an `ESCALATE`: whether the call is held, and what resumes it. */
  readonly hold?: McpHoldState;
  /** The call resumed a held one rather than being decided afresh. */
  readonly resumed?: true;
  /** `none`: nobody can approve this `ESCALATE` in this deployment. */
  readonly approver?: "none";
}

/**
 * What a model is told about a held call. Never authority: only a fresh
 * `ALLOW` with a grant, asked for when the same call is made again, runs it.
 */
export interface McpHoldState {
  /** Whether making the same call again, once a person approves, runs it. */
  readonly resumable: boolean;
  /** Why it is held and, when it cannot be resumed, why not. */
  readonly reasonCodes: readonly string[];
  /** When the hold lapses; after it, the same call is a new decision. Null when nothing is held. */
  readonly expiresAt: string | null;
  /** Where the person approves, when the escalation names a place. */
  readonly approvalUrl: string | null;
}

/** What `decide` comes to: the tool's result, once, or a refusal a model can read. */
export type McpDecision<TResult = unknown> =
  | {
      readonly executed: true;
      readonly verdict: "ALLOW";
      readonly intentHash: string;
      readonly dossierId: string | null;
      readonly result: TResult;
      /** The call resumed a held one rather than being decided afresh. */
      readonly resumed?: true;
    }
  | McpRefusalOutcome;

/** What `observe` comes to in shadow: the tool's own outcome, and what would have been decided. */
export type McpShadowRun<TResult = unknown> =
  | {
      /** Refused before an intent existed; the tool ran anyway, as shadow changes nothing. */
      readonly refused: string;
      readonly production: ShadowProductionOutcome<TResult>;
      readonly observation: null;
    }
  | {
      readonly refused: null;
      readonly production: ShadowProductionOutcome<TResult>;
      readonly observation: Promise<ShadowObservation>;
    };

/** An invocation bound, or the code that refused it before the authority. */
type Bound =
  | { readonly refused: string }
  | {
      readonly refused: null;
      readonly binding: McpToolBinding;
      readonly bound: BoundMcpInvocation;
    };

/** An invocation bound and captured, or the code that refused it before the authority. */
type Prepared =
  | { readonly refused: string }
  | {
      readonly refused: null;
      readonly captured: CapturedIntent;
      readonly tool: McpTool;
      readonly digest: string;
    };

/** What an intent's dispatch is held to: the tool, and the arguments as bound. */
interface Held {
  readonly tool: McpTool;
  readonly digest: string;
}

/**
 * A call held for a person: the intent the authority escalated, what its
 * dispatch is held to, and the handoff the resolver asks about. Kept until
 * it lapses, is refused, or one resume takes it.
 */
interface McpHold extends Held {
  readonly captured: CapturedIntent;
  readonly decision: DecisionGate;
  readonly handoff: EscalationState;
  /** The reason the authority gave for holding it. */
  readonly reason: string;
  readonly expiresAt: number;
}

/**
 * The authority boundary for MCP tool execution.
 *
 * MCP has already decided how the agent calls the tool. This decides whether
 * this exact invocation may run, and it is the only thing between a selected
 * tool and its effect:
 *
 *     tool selected → arguments constructed → **guard** → intent →
 *     enforce-and-bind → authority → atomic claim → the tool runs, once
 *
 * It is not itself an MCP server (`agentsafe mcp` is one, built on it), an
 * MCP registry, or a replacement for MCP's own authentication. It holds no
 * opinion about transports and depends on no MCP SDK; a server hands it an
 * invocation and gets back a verdict and, when the verdict is ALLOW and the
 * grant was claimed, a result.
 *
 * The property worth stating plainly: **arguments that change after the
 * authority is issued invalidate it.** They are inside the canonical intent
 * hash, so a changed argument is a different intent whose grant does not
 * match; and independently, the handler recomputes their canonical digest
 * immediately before the point of no return and refuses if it is not the one
 * the intent bound. A tool therefore receives the arguments a policy saw, or
 * receives nothing.
 */
export class McpGuard {
  private readonly bindings: ReadonlyMap<string, McpToolBinding>;
  private readonly tools: ReadonlyMap<string, McpTool>;
  private readonly held = new Map<string, Held>();
  /** Calls held for a person, by the call's identity; bounded in count and lifetime. */
  private readonly holds: MemoryHoldStore<McpHold>;
  private readonly capture: IntentCapture;
  private readonly executor: SafeExecutor;
  private readonly options: McpGuardOptions;

  public constructor(options: McpGuardOptions) {
    this.options = options;
    const tools = options.tools.map((tool) => McpGuard.resolve(tool, options.profile));
    if (new Set(tools.map((tool) => tool.binding.tool)).size !== tools.length) {
      throw new Error("MCP_TOOL_DUPLICATE");
    }
    this.bindings = new Map(tools.map((tool) => [tool.binding.tool, tool.binding]));
    this.tools = new Map(tools.map((tool) => [tool.binding.tool, tool]));
    this.holds = new MemoryHoldStore(options.clock ?? Date.now);
    this.capture =
      options.capture ?? new IntentCapture({ ...(options.audit && { audit: options.audit }) });
    // One executor for every governed tool (agent-safe.executors.native/1,
    // the MCP family), registered under each tool's action with that tool's
    // argument schema, so every invocation runs through the one runner.
    const executor = new McpToolExecutor(
      tools.map((tool) => tool.binding.action),
      (intentId) => {
        const held = this.held.get(intentId);
        return held === undefined
          ? undefined
          : { invoke: async (args) => await held.tool.invoke(args), digest: held.digest };
      },
    );
    let registry = new ActionRegistry();
    for (const tool of tools) {
      registry = registry.register(
        tool.binding.action,
        dispatchActionHandler(executor, {
          schema: tool.binding.argumentsSchema,
          reconciles: false,
        }),
      );
    }
    this.executor = new SafeExecutor(registry.seal(), options.verifier, options.audit, {
      ...(options.boundaryId === undefined ? {} : { boundaryId: options.boundaryId }),
      ...(options.workloadDigest === undefined ? {} : { workloadDigest: options.workloadDigest }),
    });
  }

  /**
   * A tool as the guard holds it: a code binding as given, or a profiled
   * tool's binding read from the profile. A profiled tool the profile does
   * not declare is refused at construction, never governed by a guess.
   */
  private static resolve(tool: McpTool | McpProfiledTool, profile?: McpToolProfile): McpTool {
    if ("binding" in tool) return tool;
    const binding = profile === undefined ? null : profiledBinding(profile, tool.tool);
    if (binding === null) throw new Error("MCP_TOOL_NOT_PROFILED");
    return { binding, invoke: (args) => tool.invoke(args) };
  }

  /** Every tool this guard governs, for a server publishing its tool list. */
  public governs(tool: string): boolean {
    return this.bindings.has(tool);
  }

  /**
   * One invocation, through the lifecycle. `session` is the host's: the
   * subject it verified for this conversation. A tool that names a subject
   * argument is refused without one, or for another subject, before the
   * authority is asked; any tool's intent states it as `session.subject`.
   */
  public async guard<TResult = unknown>(
    invocation: McpInvocation,
    session: McpSession = {},
  ): Promise<McpOutcome<TResult>> {
    const prepared = await this.prepare(invocation, session);
    if (prepared.refused !== null) {
      // Refused before the authority was asked: no decision, no dossier.
      return {
        executed: false,
        intentHash: null,
        verdict: null,
        dossierId: null,
        reason: prepared.refused,
      };
    }
    const { captured } = prepared;
    // Held from capture, before the authority is asked, so there is no window
    // in which an intent exists without the arguments its dispatch is held to.
    this.held.set(captured.intent.intentId, { tool: prepared.tool, digest: prepared.digest });
    let execution: SafeExecutionResult<TResult>;
    try {
      const decision = await this.options.authority.evaluate(captured);
      execution = await this.executor.run<TResult>(captured, decision);
      return this.outcomeOf(captured.intentHash, decision, execution);
    } finally {
      this.held.delete(captured.intent.intentId);
    }
  }

  /**
   * One invocation through the same lifecycle as `guard`, answered in the
   * fields `governTool()` returns to a model, so a model that reads one reads
   * the other. An authority that cannot be asked is `AUTHORITY_UNAVAILABLE`,
   * `retry: "later"`, and the tool does not run.
   *
   * With an escalation resolver, an `ESCALATE` is held, and the same call
   * made again (the same tool, the same canonical arguments, the same
   * session subject, from this guard's actor and tenant) resumes it rather
   * than being decided afresh: still pending, refused, or, on a fresh
   * `ALLOW` with a grant, run once with the arguments that were held. A
   * call with any argument changed is a new intent.
   */
  public async decide<TResult = unknown>(
    invocation: McpInvocation,
    session: McpSession = {},
  ): Promise<McpDecision<TResult>> {
    const bound = this.bind(invocation, session);
    if (bound.refused !== null) {
      return {
        verdict: null,
        executed: false,
        reason: bound.refused,
        intentHash: null,
        dossierId: null,
        retry: "never",
      };
    }
    const key = this.holdKey(invocation.tool, bound.bound.argumentsDigest, session);
    const open = this.holds.get(key);
    if (open !== undefined) return await this.resume<TResult>(key, open);
    const prepared = await this.captureBound(invocation, bound.binding, bound.bound);
    const { captured } = prepared;
    const intentHash = captured.intentHash;
    let decision: DecisionGate;
    try {
      decision = await (this.options.escalation ?? this.options.authority).evaluate(captured);
    } catch {
      return {
        verdict: null,
        executed: false,
        reason: "AUTHORITY_UNAVAILABLE",
        intentHash,
        dossierId: null,
        retry: "later",
      };
    }
    const execution = await this.dispatch<TResult>(prepared, decision);
    if (execution.outcome === "COMPLETED") {
      return {
        executed: true,
        verdict: "ALLOW",
        intentHash,
        dossierId: decision.dossierId,
        result: execution.result,
      };
    }
    if (decision.verdict === "ESCALATE" && !decision.failClosed) {
      return await this.hold(key, prepared, decision, decision.reasonCodes[0] ?? execution.reason);
    }
    return McpGuard.refusalOf(intentHash, decision, execution);
  }

  /** The executor's run of a decided intent, with its dispatch held to the tool and arguments. */
  private async dispatch<TResult>(
    held: Held & { readonly captured: CapturedIntent },
    decision: DecisionGate,
  ): Promise<SafeExecutionResult<TResult>> {
    const { intentId } = held.captured.intent;
    this.held.set(intentId, { tool: held.tool, digest: held.digest });
    try {
      return await this.executor.run<TResult>(held.captured, decision);
    } finally {
      this.held.delete(intentId);
    }
  }

  /**
   * An escalated call, held for the same call to resume once a person has
   * approved, when the resolver hands it off and the store has room;
   * otherwise said plainly to be one no approval can resume here.
   */
  private async hold(
    key: string,
    prepared: Held & { readonly captured: CapturedIntent },
    decision: DecisionGate,
    reason: string,
  ): Promise<McpRefusalOutcome> {
    const { captured } = prepared;
    if (this.options.approver === "none") {
      return {
        verdict: "ESCALATE",
        executed: false,
        intentHash: captured.intentHash,
        dossierId: decision.dossierId,
        reason: "ESCALATION_NOT_RESUMABLE",
        retry: "never",
        approver: "none",
        hold: {
          resumable: false,
          reasonCodes: [...decision.reasonCodes],
          expiresAt: null,
          approvalUrl: null,
        },
      };
    }
    const escalation = this.options.escalation;
    const handoff = escalation === undefined ? null : await escalation.handoff(captured, decision);
    const entry: McpHold | null =
      handoff === null
        ? null
        : {
            ...prepared,
            decision,
            handoff,
            reason,
            expiresAt: Math.min(Date.parse(captured.intent.expiresAt), McpGuard.lapses(handoff)),
          };
    const unheld =
      escalation === undefined
        ? "PRESENCE_NOT_CONFIGURED"
        : entry === null
          ? "ESCALATION_HANDOFF_UNAVAILABLE"
          : this.holds.put(key, entry)
            ? null
            : "HOLD_CAPACITY_EXCEEDED";
    if (escalation !== undefined) {
      this.link({
        event: "ESCALATION_HELD",
        intent_id: captured.intent.intentId,
        intent_hash: captured.intentHash,
        decision_id: decision.decisionId,
        dossier_id: decision.dossierId,
        resumable: handoff !== null,
        held: unheld === null,
      });
    }
    const outcome = {
      verdict: "ESCALATE",
      executed: false,
      intentHash: captured.intentHash,
      dossierId: decision.dossierId,
    } as const;
    if (unheld !== null) {
      return {
        ...outcome,
        reason: "ESCALATION_NOT_RESUMABLE",
        retry: "never",
        hold: {
          resumable: false,
          reasonCodes: [...decision.reasonCodes, unheld],
          expiresAt: null,
          approvalUrl: null,
        },
      };
    }
    return {
      ...outcome,
      reason,
      retry: "after-approval",
      // Held, so there was an entry to hold.
      hold: McpGuard.holdState(entry as McpHold, decision.reasonCodes),
    };
  }

  /**
   * The same call, made while its hold is open: the resolver is asked once.
   * Pending stays held; refused drops the hold; a fresh decision is run by
   * the one call that takes the hold, with the intent and arguments held.
   */
  private async resume<TResult>(key: string, open: McpHold): Promise<McpDecision<TResult>> {
    // A hold is only ever put with a resolver to resume it.
    const escalation = this.options.escalation as NonNullable<McpGuardOptions["escalation"]>;
    const { captured } = open;
    const intentHash = captured.intentHash;
    const resolution = await escalation.resume(captured, {
      ...open.handoff,
      intent: captured.intent,
    });
    if (resolution.kind === "PENDING") {
      return {
        verdict: "ESCALATE",
        executed: false,
        reason: resolution.reasonCodes[0] ?? open.reason,
        intentHash,
        dossierId: open.decision.dossierId,
        retry: "after-approval",
        hold: McpGuard.holdState(open, resolution.reasonCodes),
        resumed: true,
      };
    }
    if (resolution.kind === "REFUSED") {
      this.holds.delete(key);
      this.link({
        event: "ESCALATION_REFUSED",
        intent_id: captured.intent.intentId,
        reason_codes: [...resolution.reasonCodes],
        fail_closed: resolution.failClosed,
      });
      return {
        verdict: resolution.failClosed ? null : "BLOCK",
        executed: false,
        reason: resolution.reasonCodes[0] ?? "ESCALATION_REFUSED",
        intentHash,
        dossierId: open.decision.dossierId,
        retry: resolution.failClosed ? "later" : "never",
        resumed: true,
      };
    }
    const { decision } = resolution;
    // One resume runs the call: another identical call that reaches this
    // point finds the hold already taken.
    if (this.holds.claim(key) === undefined) {
      return {
        verdict: "ALLOW",
        executed: false,
        reason: "ESCALATION_ALREADY_RESUMED",
        intentHash,
        dossierId: decision.dossierId,
        retry: "reconcile",
        resumed: true,
      };
    }
    const execution = await this.dispatch<TResult>(open, decision);
    if (execution.outcome === "COMPLETED") {
      return {
        executed: true,
        verdict: "ALLOW",
        intentHash,
        dossierId: decision.dossierId,
        result: execution.result,
        resumed: true,
      };
    }
    return { ...McpGuard.refusalOf(intentHash, decision, execution), resumed: true };
  }

  /**
   * A call's identity while it is held: the tool, its canonical arguments,
   * the session subject, and the actor and tenant this guard decides for.
   * Never the intent's id, nonce or times, which make each capture unique.
   */
  private holdKey(tool: string, argumentsDigest: string, session: McpSession): string {
    return jcsDigest({
      tool,
      arguments: argumentsDigest,
      subject: session.subject ?? null,
      actor: this.options.actor.id,
      tenant: this.options.tenantId,
    });
  }

  /** When a handoff's escalation lapses; a direct request may name no time. */
  private static lapses(handoff: EscalationState): number {
    const at = handoff.mode === "MANAGED" ? handoff.escalation.expiresAt : handoff.expires_at;
    return at === null ? Number.POSITIVE_INFINITY : Date.parse(at);
  }

  private static holdState(hold: McpHold, reasonCodes: readonly string[]): McpHoldState {
    return {
      resumable: true,
      reasonCodes: [...reasonCodes],
      expiresAt: new Date(hold.expiresAt).toISOString(),
      approvalUrl: hold.handoff.mode === "DIRECT" ? hold.handoff.approval_url : null,
    };
  }

  private link(fields: Readonly<Record<string, JsonValue>>): void {
    this.options.link?.(fields);
  }

  /**
   * Shadow: the tool runs exactly as it would have, through `run`, while the
   * authority is asked what it would have decided. Nothing is held, claimed
   * or refused; `governs` still names only the tools a profile declares.
   */
  public async observe<TResult = unknown>(
    invocation: McpInvocation,
    session: McpSession,
    pipeline: ShadowPipeline,
    run: () => Promise<TResult>,
  ): Promise<McpShadowRun<TResult>> {
    const prepared = await this.prepare(invocation, session);
    if (prepared.refused !== null) {
      let production: ShadowProductionOutcome<TResult>;
      try {
        production = { status: "COMPLETED", result: await run() };
      } catch (error) {
        production = { status: "FAILED", error };
      }
      return { refused: prepared.refused, production, observation: null };
    }
    const observed = await pipeline.observe(prepared.captured, run);
    return { refused: null, production: observed.production, observation: observed.observation };
  }

  /**
   * Binds and captures an invocation, or names the refusal that stops it
   * before the authority is asked.
   */
  private async prepare(invocation: McpInvocation, session: McpSession): Promise<Prepared> {
    const bound = this.bind(invocation, session);
    if (bound.refused !== null) return bound;
    return await this.captureBound(invocation, bound.binding, bound.bound);
  }

  /** Binds an invocation to its tool, or names the refusal that stops it. */
  private bind(invocation: McpInvocation, session: McpSession): Bound {
    try {
      const binding = bindingFor(this.bindings, invocation.tool);
      const bound = bindMcpInvocation(invocation, binding, {
        idempotencyKey:
          this.options.createIdempotencyKey?.(invocation) ??
          `mcp-${invocation.tool}-${jcsDigest(invocation.arguments as JsonObject).slice(7, 23)}`,
        ...(session.subject === undefined ? {} : { subject: session.subject }),
      });
      return { refused: null, binding, bound };
    } catch (error) {
      return {
        refused: error instanceof McpBindingError ? error.code : "MCP_INVOCATION_INVALID",
      };
    }
  }

  /** A bound invocation, asked about by the guardrail and captured. */
  private async captureBound(
    invocation: McpInvocation,
    binding: McpToolBinding,
    bound: BoundMcpInvocation,
  ): Promise<Exclude<Prepared, { readonly refused: string }>> {
    // Asked by the host about the arguments as the model sent them, before
    // capture, so the verdict is inside the hash the dispatch is held to.
    const guardrail =
      this.options.guardrail === undefined
        ? undefined
        : await this.options.guardrail.check({
            source: "INPUT",
            text: GuardrailText.ofJson(invocation.arguments, this.options.guardrail.maxChars),
          });
    const signals =
      guardrail === undefined ? this.options.signals : { ...this.options.signals, guardrail };
    const captured = this.capture.capture(bound.proposal, {
      tenantId: this.options.tenantId,
      actor: this.options.actor,
      downstreamTarget: {
        system: binding.system,
        operation: binding.operation,
        ...(binding.environment === undefined ? {} : { environment: binding.environment }),
      },
      context: bound.context,
      idempotencyKey: bound.idempotencyKey,
      ...(bound.correlationId === undefined ? {} : { correlationId: bound.correlationId }),
      ...(signals === undefined ? {} : { signals }),
    });
    const tool = this.tools.get(invocation.tool);
    if (tool === undefined) throw new Error("MCP_TOOL_NOT_REGISTERED");
    return { refused: null, captured, tool, digest: bound.argumentsDigest };
  }

  /**
   * A decision and an execution that did not complete, for a model: the same
   * mapping `governTool()` makes, so the two surfaces never disagree.
   */
  private static refusalOf(
    intentHash: string,
    decision: DecisionGate,
    execution: Exclude<SafeExecutionResult, { outcome: "COMPLETED" }>,
  ): McpRefusalOutcome {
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
      // Allowed, and refused at the claim: presenting the grant again changes nothing.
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

  private outcomeOf<TResult>(
    intentHash: string,
    decision: DecisionGate,
    execution: SafeExecutionResult<TResult>,
  ): McpOutcome<TResult> {
    if (execution.outcome === "COMPLETED") {
      return {
        executed: true,
        intentHash,
        verdict: "ALLOW",
        dossierId: decision.dossierId,
        result: execution.result,
      };
    }
    if (execution.outcome === "UNKNOWN_AFTER_DISPATCH") {
      // The tool was reached and may have acted. Saying "not executed" here
      // would invite a second attempt at an effect that may already exist.
      return {
        executed: null,
        intentHash,
        verdict: "ALLOW",
        dossierId: decision.dossierId,
        reason: execution.reason,
      };
    }
    return {
      executed: false,
      intentHash,
      verdict: decision.verdict,
      dossierId: decision.dossierId,
      // A refusal before dispatch names itself (MCP_ARGUMENTS_MISMATCH),
      // rather than the generic HANDLER_FAILED_BEFORE_DISPATCH.
      reason:
        execution.outcome === "FAILED_BEFORE_DISPATCH" && execution.code !== undefined
          ? execution.code
          : execution.reason,
    };
  }
}
