import type { ConfirmationCapability } from "@decionis/agent-safe-pipeline";
import type { HandlerRegistration } from "../../handlers/HandlerRegistration.js";
import { executorActionHandler } from "../AdapterActionHandler.js";
import { EVM_ACTION_NAMES, EvmActionSchema, type EvmAction } from "./EvmAction.js";
import { EvmAdapter } from "./EvmAdapter.js";
import { EvmExecutor } from "./EvmExecutor.js";
import { JsonRpcEvmTransport } from "./JsonRpcEvmTransport.js";

export interface EvmHandlerOptions {
  /** The EIP-155 chain id this connection sends on, as a decimal string. */
  readonly chainId: string;
  /** The signer's JSON-RPC endpoint; the configured downstream URL when absent. */
  readonly signerUrl?: string;
  /** Where the chain is read; the signer's endpoint when absent. */
  readonly readUrl?: string | null;
  /** Blocks deep before an effect counts as confirmed. One when absent. */
  readonly confirmations?: number;
  readonly pollIntervalMs?: number;
  readonly confirmation?: ConfirmationCapability;
  readonly id?: string;
  readonly version?: string;
  readonly onMismatch?: (mismatched: readonly string[]) => void;
}

/**
 * The reference registration for the EVM family: every action type, bridged
 * to one adapter over one chain and one signer. The signer is whatever
 * answers `eth_sendTransaction` at the configured endpoint (a node holding
 * the key, or a remote signer in front of one); AgentSafe never sees a key.
 */
export function evmHandlers(options: EvmHandlerOptions): HandlerRegistration {
  if (!/^[1-9]\d{0,77}$/.test(options.chainId)) throw new Error("EVM_CHAIN_ID_INVALID");
  return (context) => {
    const adapter = new EvmAdapter({
      id: options.id ?? "evm-json-rpc",
      version: options.version ?? "0.1.0",
      chainId: options.chainId,
      ...(options.confirmation === undefined ? {} : { confirmation: options.confirmation }),
      transport: new JsonRpcEvmTransport({
        signerUrl: options.signerUrl ?? context.downstream.url,
        readUrl: options.readUrl ?? null,
        chainId: options.chainId,
        confirmations: options.confirmations ?? 1,
        pollIntervalMs: options.pollIntervalMs ?? 1_000,
        credential: context.credential,
        fetch: context.fetch,
        source: "EVM_JSON_RPC",
      }),
    });
    const handler = executorActionHandler<EvmAction>(new EvmExecutor({ adapter }), {
      schema: EvmActionSchema,
      register: context.effects,
      timeoutMs: context.downstream.timeoutMs,
      ...(options.onMismatch === undefined ? {} : { onMismatch: options.onMismatch }),
    });
    for (const name of EVM_ACTION_NAMES) context.registry.register(name, handler);
    return EVM_ACTION_NAMES;
  };
}
