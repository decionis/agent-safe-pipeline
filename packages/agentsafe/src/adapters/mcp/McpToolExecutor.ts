import {
  PreDispatchRefusal,
  ProviderRefusal,
  type ClaimedExecution,
  type EffectObservation,
  type ExecutionCapability,
  type ExecutionEffect,
  type ExecutorScope,
  type JsonObject,
  type NativeExecutor,
  type PreparedAction,
  type ReconcileResult,
} from "@decionis/agent-safe-pipeline";
import { preparedOf, type RegistryAction } from "../DispatchActionHandler.js";
import { jcsDigest } from "../JcsDigest.js";

/** What an intent's dispatch is held to: the tool, and the canonical digest of the arguments as bound. */
export interface HeldInvocation {
  readonly invoke: (args: JsonObject) => Promise<unknown>;
  readonly digest: string;
}

/**
 * What a tool's dispatch left for `observe`: its result, the refusal it
 * stated, or the code of the failure that took its answer. In every case the
 * tool was invoked.
 */
export type McpToolReceipt =
  | { readonly kind: "RETURNED"; readonly result: unknown }
  | { readonly kind: "REFUSED"; readonly reason: string }
  | { readonly kind: "LOST"; readonly failure: string };

/** The platform the MCP family names: a tool an MCP server exposes, invoked in this process. */
export const MCP_TOOL_PLATFORM = "mcp-tool";

/** A failure's code: the error's own when it is a code, else one that says only that the answer was lost. */
const CODE = /^[A-Z][A-Z0-9_]{2,63}$/;

/**
 * The MCP family of `agent-safe.executors.native/1`, dispatch style, and step
 * A6 of the `agent-safe.adapter/1` ladder: one executor for every
 * consequential tool an `McpGuard` governs.
 *
 * - **prepare**: pure; the decided intent read back (`preparedOf`).
 * - **stage**: after the claim, before the point of no return. The tool is
 *   handed the arguments off the hash-bound intent, never a copy something
 *   else could have edited, and their canonical digest is compared to the
 *   one binding recorded; arguments that drifted are a
 *   `PreDispatchRefusal("MCP_ARGUMENTS_MISMATCH")`.
 * - **dispatch**: the tool, invoked once inside `dispatch.run`.
 * - **observe**: pure. A tool that returned committed; one that threw a
 *   `ProviderRefusal` refused; one that threw anything else, or whose answer
 *   was lost, is unknown, because it may have acted.
 * - **reconcile**: an MCP tool states no read-only lookup, so the honest
 *   answer is `UNKNOWN`.
 */
export class McpToolExecutor implements NativeExecutor<
  RegistryAction<JsonObject>,
  McpToolReceipt,
  unknown
> {
  public readonly platform = MCP_TOOL_PLATFORM;
  public readonly version = "mcp-tool/1";
  public readonly style = "dispatch" as const;
  public readonly actionTypes: readonly string[];

  public constructor(
    actionTypes: readonly string[],
    private readonly held: (intentId: string) => HeldInvocation | undefined,
  ) {
    this.actionTypes = [...actionTypes];
  }

  /** Every governed tool is live: the guard has no connection of its own to check. */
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

  public async prepare(action: RegistryAction<JsonObject>): Promise<PreparedAction> {
    return await Promise.resolve(preparedOf(action));
  }

  public async execute(
    run: ClaimedExecution<RegistryAction<JsonObject>>,
  ): Promise<ExecutionEffect<McpToolReceipt>> {
    const held = this.held(run.intent.intent.intentId);
    if (held === undefined) throw new Error("MCP_INVOCATION_NOT_HELD");
    const { parameters } = run.action;
    // The point of no return is a few lines below. Arguments that drifted
    // between authorization and dispatch fail before the grant is spent.
    if (jcsDigest(parameters) !== held.digest) {
      throw new PreDispatchRefusal("MCP_ARGUMENTS_MISMATCH");
    }
    const receipt = await run.dispatch.run(async (): Promise<McpToolReceipt> => {
      try {
        return { kind: "RETURNED", result: await held.invoke(parameters) };
      } catch (error) {
        if (error instanceof ProviderRefusal) return { kind: "REFUSED", reason: error.reason };
        const code = error instanceof Error && CODE.test(error.message) ? error.message : null;
        return { kind: "LOST", failure: code ?? "MCP_TOOL_OUTCOME_UNKNOWN" };
      }
    });
    return { kind: "DISPATCHED", receipt };
  }

  public async observe(
    effect: ExecutionEffect<McpToolReceipt>,
  ): Promise<EffectObservation<unknown>> {
    const receipt = effect.kind === "DISPATCHED" ? effect.receipt : null;
    if (receipt === null) {
      return await Promise.resolve({
        status: "INDETERMINATE",
        reason: "MCP_TOOL_ANSWER_MISSING",
        result: null,
      });
    }
    if (receipt.kind === "RETURNED") {
      return { status: "COMMITTED", reason: null, result: receipt.result };
    }
    if (receipt.kind === "REFUSED")
      return { status: "FAILED", reason: receipt.reason, result: null };
    return { status: "INDETERMINATE", reason: receipt.failure, result: null };
  }

  /** An MCP tool states no read-only lookup; nobody can say what an attempt did. */
  public async reconcile(): Promise<ReconcileResult<unknown>> {
    return await Promise.resolve({ status: "UNKNOWN" });
  }
}
