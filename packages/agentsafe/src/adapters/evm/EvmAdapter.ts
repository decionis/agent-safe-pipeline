import type { ConfirmationCapability, JsonObject } from "@decionis/agent-safe-pipeline";
import { jcsDigest } from "../JcsDigest.js";
import type {
  AdapterConfirmation,
  AdapterExecution,
  AdapterReconciliation,
  EffectAdapter,
  PreparedAction,
  ProviderConfirmationResult,
  ProviderReconciliationResult,
  ProviderResult,
} from "../EffectAdapter.js";
import { EVM_ACTION_NAMES, EVM_PROFILE, evmTarget, type EvmAction } from "./EvmAction.js";
import { EVM_EFFECT_TYPES, EvmActionError, expectedEvmEffect } from "./EvmEffect.js";
import type { EvmTransport } from "./JsonRpcEvmTransport.js";

export interface EvmAdapterOptions {
  readonly id: string;
  readonly version: string;
  /** The chain this connection sends on; an action for any other is refused before the authority is asked. */
  readonly chainId: string;
  readonly transport: EvmTransport;
  /** How long a sent transaction may take to be mined deep enough, and how often to ask. */
  readonly confirmation?: ConfirmationCapability;
}

/** Thirty minutes to be mined and confirmed, asked every fifteen seconds. */
export const DEFAULT_EVM_CONFIRMATION: ConfirmationCapability = {
  deadlineMs: 30 * 60 * 1_000,
  intervalMs: 15_000,
};

/**
 * The EVM family's adapter: a transaction over the generic contract.
 * `prepare` is where the calldata is read and where an action that is not
 * what it says is refused, before the authority is asked:
 *
 * - the chain must be the one this connection sends on;
 * - the action type must match the calldata (a token transfer is
 *   `TRANSFER_TOKEN`, never a `CONTRACT_CALL` with the same bytes);
 * - the expected effect is the transaction's own fields and, for a token
 *   write, the recipient or spender and the amount decoded from the call.
 *
 * The intent digest is taken over the canonical action exactly as received,
 * and the expected-effect digest over the projection, which is what the
 * mined transaction is later compared to.
 */
export class EvmAdapter implements EffectAdapter<EvmAction> {
  public readonly id: string;
  public readonly version: string;
  public readonly confirmation: ConfirmationCapability;

  public constructor(private readonly options: EvmAdapterOptions) {
    this.id = options.id;
    this.version = options.version;
    this.confirmation = options.confirmation ?? DEFAULT_EVM_CONFIRMATION;
  }

  public get actionTypes(): readonly string[] {
    return EVM_ACTION_NAMES;
  }

  public prepare(action: EvmAction): PreparedAction {
    if (action.profile !== EVM_PROFILE) throw new EvmActionError("EVM_PROFILE_UNKNOWN");
    if (action.chain_id !== this.options.chainId) {
      throw new EvmActionError("EVM_CHAIN_NOT_CONFIGURED");
    }
    const projection = expectedEvmEffect(action);
    return {
      expectedEffect: projection,
      expectedEffectDigest: jcsDigest(projection),
      intentDigest: jcsDigest(action as unknown as JsonObject),
      requestDigest: jcsDigest(action.transaction as unknown as JsonObject),
      resourceRef: evmTarget(action),
      effectType: EVM_EFFECT_TYPES[action.action.type],
      domain: "EVM",
      actionType: action.action.type,
    };
  }

  public async execute(execution: AdapterExecution<EvmAction>): Promise<ProviderResult> {
    return await this.options.transport.execute(execution);
  }

  /**
   * The observation, limited to the projection's fields. Only a read of the
   * mined transaction produces one; a hash alone carries none.
   */
  public observeEffect(result: ProviderResult, prepared: PreparedAction): JsonObject | null {
    if (result.observed === null) return null;
    const observed: JsonObject = {};
    for (const field of Object.keys(prepared.expectedEffect)) {
      const value = result.observed[field];
      if (value !== undefined) observed[field] = value;
    }
    return observed;
  }

  public async confirm(context: AdapterConfirmation): Promise<ProviderConfirmationResult> {
    return await this.options.transport.confirm(context);
  }

  public async reconcile(context: AdapterReconciliation): Promise<ProviderReconciliationResult> {
    return await this.options.transport.reconcile(context);
  }
}
