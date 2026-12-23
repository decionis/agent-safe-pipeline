import { createHash } from "node:crypto";
import type {
  EffectPreparedAction,
  ExecutionCapability,
  ExecutorScope,
  JsonObject,
} from "@decionis/agent-safe-pipeline";
import { EffectAdapterExecutor, type ActionDescription } from "../EffectAdapterExecutor.js";
import { evmActionName, evmTarget, type EvmAction } from "./EvmAction.js";
import type { EvmAdapter } from "./EvmAdapter.js";

export const EVM_PLATFORM = "evm";

/** The longest idempotency key an intent carries; a longer request id is carried by its digest. */
const MAX_IDEMPOTENCY_KEY = 180;

/** The projection fields a policy decides with, read from the calldata, never claimed. */
const DECODED_FACTS = [
  "token",
  "sender",
  "recipient",
  "owner",
  "spender",
  "amount",
  "unlimited",
  "selector",
];

export interface EvmExecutorOptions {
  readonly adapter: EvmAdapter;
  readonly capabilities?: (scope: ExecutorScope) => Promise<readonly ExecutionCapability[]>;
  readonly clock?: () => Date;
}

/**
 * The EVM family on `agent-safe.executors.native/1`, dispatch style. How an
 * EVM action reads as an intent:
 *
 * - the action is `evm.<type>` and the resource `evm:<chain id>:<to>`;
 * - the system of record is the downstream the action names;
 * - the retry identity is the action's `request_id`;
 * - the facts are what the transaction does, as this executor decoded it:
 *   the chain, the sender, the value and, for a token write, the token, the
 *   recipient or spender and the amount. The policy limits what the calldata
 *   says, not what the agent said the calldata says.
 */
export class EvmExecutor extends EffectAdapterExecutor<EvmAction> {
  public constructor(options: EvmExecutorOptions) {
    super({
      adapter: options.adapter,
      platform: EVM_PLATFORM,
      describe: describeEvmAction,
      ...(options.capabilities === undefined ? {} : { capabilities: options.capabilities }),
      ...(options.clock === undefined ? {} : { clock: options.clock }),
    });
  }
}

/** How an EVM action reads as an `agent-safe.intent/1` binding. */
export function describeEvmAction(
  action: EvmAction,
  prepared: EffectPreparedAction,
): ActionDescription {
  const requestId = action.action.request_id;
  const effect = prepared.expectedEffect;
  const decoded: JsonObject = {};
  for (const field of DECODED_FACTS) {
    const value = effect[field];
    if (value !== undefined) decoded[field] = value;
  }
  return {
    proposal: {
      action: evmActionName(action),
      target: evmTarget(action),
      parameters: action as unknown as JsonObject,
    },
    downstreamTarget: {
      system: action.downstream.provider,
      operation: action.downstream.operation,
      ...(action.downstream.environment === undefined
        ? {}
        : { environment: action.downstream.environment }),
    },
    idempotencyKey:
      requestId.length <= MAX_IDEMPOTENCY_KEY
        ? requestId
        : `sha256:${createHash("sha256").update(requestId, "utf8").digest("hex")}`,
    facts: {
      evm: {
        chain_id: action.chain_id,
        action_type: action.action.type,
        effect_type: prepared.effectType,
        from: action.transaction.from,
        to: action.transaction.to,
        value: action.transaction.value,
        data_digest: effect["data_digest"] ?? null,
        ...decoded,
      },
    },
  };
}
