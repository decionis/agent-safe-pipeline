import { z } from "zod";
import type { JsonObject } from "@decionis/agent-safe-pipeline";
import type {
  DownstreamCredential,
  DownstreamRequest,
} from "../../credential/DownstreamCredential.js";
import { SignedRequestCredential } from "../../credential/SignedRequestCredential.js";
import { grantOf } from "../../credential/GrantOf.js";
import type { FetchLike } from "../../handlers/HandlerRegistration.js";
import { jcsDigest } from "../JcsDigest.js";
import {
  IndeterminateOutcome,
  type AdapterConfirmation,
  type AdapterExecution,
  type AdapterReconciliation,
  type ObservationMethod,
  type ProviderConfirmationResult,
  type ProviderReconciliationResult,
  type ProviderResult,
} from "../EffectAdapter.js";
import { decimalToHex, hexToDecimal } from "./Calldata.js";
import type { EvmAction } from "./EvmAction.js";
import { observedEvmEffect, type ReceiptLog } from "./EvmEffect.js";

/** What an EVM transport does: send once, then read the chain. Reads never send. */
export interface EvmTransport {
  execute(execution: AdapterExecution<EvmAction>): Promise<ProviderResult>;
  confirm(context: AdapterConfirmation): Promise<ProviderConfirmationResult>;
  reconcile(context: AdapterReconciliation): Promise<ProviderReconciliationResult>;
}

export interface JsonRpcEvmOptions {
  /**
   * The JSON-RPC endpoint that signs and sends: a node or remote signer that
   * holds the key and answers `eth_sendTransaction`. AgentSafe never holds a
   * private key; whoever runs this endpoint decides which accounts it signs
   * for.
   */
  readonly signerUrl: string;
  /** Where the chain is read; the signer's endpoint when absent. */
  readonly readUrl?: string | null;
  /** The EIP-155 chain id this connection sends on, as a decimal string. */
  readonly chainId: string;
  /** Blocks a receipt must be under before its effect counts as confirmed; at least 1. */
  readonly confirmations: number;
  /** How often a receipt is asked for while the dispatch is still open. */
  readonly pollIntervalMs: number;
  readonly credential: DownstreamCredential;
  readonly fetch: FetchLike;
  readonly source: string;
  readonly sleep?: (ms: number) => Promise<void>;
}

const HASH = /^0x[0-9a-f]{64}$/;

/**
 * JSON-RPC errors that may mean the transaction is already in a mempool or
 * already mined: a second send of the same signed bytes, or a nonce someone
 * already used. Neither is a refusal this boundary can rely on.
 */
const AMBIGUOUS_SEND =
  /already known|known transaction|already imported|nonce too low|replacement transaction underpriced/i;

const RpcErrorSchema = z.object({
  jsonrpc: z.literal("2.0"),
  error: z.object({ code: z.number().int(), message: z.string().max(2_000) }),
});
const RpcResultSchema = z.object({ jsonrpc: z.literal("2.0") });

const ReceiptSchema = z.object({
  transactionHash: z.string(),
  blockHash: z.string().regex(HASH),
  blockNumber: z.string(),
  status: z.enum(["0x0", "0x1"]),
  logs: z.array(
    z.object({ address: z.string(), topics: z.array(z.string()).max(4), data: z.string() }),
  ),
});

const TransactionSchema = z.object({
  hash: z.string(),
  blockHash: z.string().nullable(),
  from: z.string(),
  to: z.string().nullable(),
  value: z.string(),
  input: z.string(),
});

type RpcAnswer =
  | { readonly kind: "not_sent" }
  | { readonly kind: "result"; readonly value: unknown }
  | { readonly kind: "error"; readonly code: number; readonly message: string }
  | { readonly kind: "unreachable" }
  | { readonly kind: "server_error"; readonly status: number }
  | { readonly kind: "unreadable"; readonly status: number };

/** Who a request is made for: the attempt's key and the intent it executes. */
interface Attempt {
  readonly idempotencyKey: string;
  readonly intentHash: string;
}

/** What the chain shows for a transaction hash, as far as this boundary will say. */
type ChainState =
  | { readonly state: "PENDING" }
  | { readonly state: "UNREADABLE" }
  | {
      readonly state: "MINED" | "REVERTED";
      readonly depth: bigint;
      readonly result: ProviderResult;
    };

/**
 * The reference EVM transport: one `eth_sendTransaction`, then reads.
 *
 * | The chain says                                  | This boundary reports                          |
 * | ----------------------------------------------- | ---------------------------------------------- |
 * | the node is on another chain                    | `FAILED`, nothing was sent                     |
 * | the signer refused the transaction              | `FAILED`, nothing was sent                     |
 * | a hash, then a receipt with status 1, deep enough | `COMMITTED`, read back from the mined transaction |
 * | a hash, no receipt yet, or not deep enough      | `COMMITTED`, `PENDING` until `confirm` reads it |
 * | a receipt with status 0, deep enough            | `FAILED`, reverted (the fee was still spent)   |
 * | a duplicate or stale-nonce error, a timeout, a 5xx | indeterminate, and reconciliation owns it   |
 *
 * The observation is taken from the chain, never from the signer's answer:
 * the mined transaction's sender, target, value and calldata, and the token
 * contract's own event. A signer that sent something other than what was
 * authorised shows up as a mismatch.
 *
 * A transaction is looked up by its hash, which is the provider reference.
 * A chain has no lookup by idempotency key, so an attempt that never got a
 * hash back is `UNKNOWN` to reconciliation, and says so.
 */
export class JsonRpcEvmTransport implements EvmTransport {
  private readonly sleep: (ms: number) => Promise<void>;

  public constructor(private readonly options: JsonRpcEvmOptions) {
    if (!Number.isInteger(options.confirmations) || options.confirmations < 1) {
      throw new Error("EVM_CONFIRMATIONS_INVALID");
    }
    this.sleep =
      options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms).unref?.()));
  }

  public async execute(execution: AdapterExecution<EvmAction>): Promise<ProviderResult> {
    const tx = execution.action.transaction;
    const signal = execution.deadline.signal();
    const attempt: Attempt = {
      idempotencyKey: execution.idempotencyKey,
      intentHash: execution.authorization.intentHash,
    };
    // Nothing is sent to a node on another chain: a chain id in the signed
    // transaction would make it fail there anyway, but a signer that omits
    // it would not, and the effect would land somewhere nobody authorised.
    const chain = await this.call(this.options.signerUrl, "eth_chainId", [], attempt, signal);
    if (chain.kind !== "result") return this.refused("EVM_NODE_UNAVAILABLE", null);
    if (hexToDecimal(chain.value) !== this.options.chainId) {
      return this.refused("EVM_CHAIN_MISMATCH", String(chain.value));
    }
    const params: JsonObject = {
      from: tx.from,
      to: tx.to,
      value: decimalToHex(tx.value),
      data: tx.data,
      chainId: decimalToHex(execution.action.chain_id),
      ...(tx.nonce === undefined ? {} : { nonce: decimalToHex(tx.nonce) }),
      ...(tx.gas === undefined ? {} : { gas: decimalToHex(tx.gas) }),
      ...(tx.max_fee_per_gas === undefined
        ? {}
        : { maxFeePerGas: decimalToHex(tx.max_fee_per_gas) }),
      ...(tx.max_priority_fee_per_gas === undefined
        ? {}
        : { maxPriorityFeePerGas: decimalToHex(tx.max_priority_fee_per_gas) }),
    };
    const body = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_sendTransaction",
      params: [params],
    });
    const request: DownstreamRequest = {
      method: "POST",
      url: this.options.signerUrl,
      body,
      idempotencyKey: execution.idempotencyKey,
      intentHash: execution.authorization.intentHash,
      grant: grantOf(execution.authorization),
    };
    const sent = await this.post(request, body, signal, {
      // Every header a signing credential covers, and the digests of what
      // was authorised, so a signer that checks them can refuse anything else.
      ...SignedRequestCredential.coveredHeaders(request),
      "x-evm-intent-digest": execution.prepared.intentDigest,
      "x-evm-expected-effect-digest": execution.prepared.expectedEffectDigest,
    });
    if (sent.kind === "not_sent") return this.refused("EVM_CREDENTIAL_UNAVAILABLE", null);
    if (sent.kind === "unreachable") throw new IndeterminateOutcome("PROVIDER_UNREACHABLE");
    if (sent.kind === "server_error") {
      throw new IndeterminateOutcome("PROVIDER_SERVER_ERROR", String(sent.status));
    }
    if (sent.kind === "unreadable") {
      throw new IndeterminateOutcome("PROVIDER_RESPONSE_UNREADABLE", String(sent.status));
    }
    if (sent.kind === "error") {
      const status = `RPC_${sent.code}`;
      if (AMBIGUOUS_SEND.test(sent.message)) {
        throw new IndeterminateOutcome("EVM_SEND_AMBIGUOUS", status);
      }
      return this.refused("EVM_SEND_REFUSED", status);
    }
    const hash = typeof sent.value === "string" ? sent.value.toLowerCase() : null;
    if (hash === null || !HASH.test(hash)) {
      throw new IndeterminateOutcome("PROVIDER_RESPONSE_UNREADABLE");
    }
    // The hash is the provider's reference from here on: whatever happens
    // next, reconciliation can look the attempt up by it.
    for (;;) {
      const read = await this.read(hash, attempt, signal);
      if (read.state === "MINED" || read.state === "REVERTED") {
        if (read.depth >= BigInt(this.options.confirmations)) return read.result;
        break;
      }
      if (execution.deadline.remainingMs <= this.options.pollIntervalMs * 2) break;
      await this.sleep(this.options.pollIntervalMs);
    }
    return {
      status: "COMMITTED",
      providerStatus: "SUBMITTED",
      providerReference: hash,
      responseDigest: jcsDigest({ transaction_hash: hash, status: "SUBMITTED" }),
      failureReason: null,
      // A hash is an acknowledgement, not an effect; none is invented for it.
      observed: null,
      observationMethod: "DOWNSTREAM_ACK",
      providerGenerated: true,
      source: this.options.source,
      confirmation: "PENDING",
    };
  }

  public async confirm(context: AdapterConfirmation): Promise<ProviderConfirmationResult> {
    const hash = context.providerReference;
    if (hash === null || !HASH.test(hash)) return { status: "PENDING" };
    const read = await this.read(hash, context, AbortSignal.timeout(10_000));
    if (read.state !== "MINED" && read.state !== "REVERTED") return { status: "PENDING" };
    if (read.depth < BigInt(this.options.confirmations)) return { status: "PENDING" };
    if (read.state === "REVERTED") {
      return { status: "FAILED", reason: "EVM_TRANSACTION_REVERTED", result: read.result };
    }
    return { status: "CONFIRMED", result: read.result };
  }

  public async reconcile(context: AdapterReconciliation): Promise<ProviderReconciliationResult> {
    const hash = context.providerReference;
    if (hash === null || !HASH.test(hash)) return { status: "UNKNOWN" };
    const read = await this.read(hash, context, AbortSignal.timeout(10_000));
    if (read.state !== "MINED" && read.state !== "REVERTED") return { status: "UNKNOWN" };
    if (read.depth < BigInt(this.options.confirmations)) return { status: "UNKNOWN" };
    if (read.state === "REVERTED") return { status: "NOT_EXECUTED" };
    return {
      status: "COMPLETED",
      result: { ...read.result, observationMethod: "STATE_RECONCILIATION" },
    };
  }

  /**
   * What the chain shows for a hash. The receipt and the transaction must
   * name the same block, so a read that straddles a reorganisation is
   * pending rather than half of each.
   */
  private async read(hash: string, attempt: Attempt, signal: AbortSignal): Promise<ChainState> {
    const url = this.options.readUrl ?? this.options.signerUrl;
    const call = async (method: string, params: readonly unknown[]): Promise<RpcAnswer> =>
      await this.call(url, method, params, attempt, signal);
    const chain = await call("eth_chainId", []);
    if (chain.kind !== "result" || hexToDecimal(chain.value) !== this.options.chainId) {
      return { state: "UNREADABLE" };
    }
    const receiptAnswer = await call("eth_getTransactionReceipt", [hash]);
    if (receiptAnswer.kind !== "result") return { state: "UNREADABLE" };
    if (receiptAnswer.value === null) return { state: "PENDING" };
    const receipt = ReceiptSchema.safeParse(receiptAnswer.value);
    if (!receipt.success || receipt.data.transactionHash.toLowerCase() !== hash) {
      return { state: "UNREADABLE" };
    }
    const txAnswer = await call("eth_getTransactionByHash", [hash]);
    const head = await call("eth_blockNumber", []);
    if (txAnswer.kind !== "result" || head.kind !== "result") return { state: "UNREADABLE" };
    const tx = TransactionSchema.safeParse(txAnswer.value);
    const minedAt = hexToDecimal(receipt.data.blockNumber);
    const latest = hexToDecimal(head.value);
    if (!tx.success || minedAt === null || latest === null) return { state: "UNREADABLE" };
    if (tx.data.blockHash?.toLowerCase() !== receipt.data.blockHash.toLowerCase()) {
      return { state: "PENDING" };
    }
    const depth = BigInt(latest) - BigInt(minedAt) + 1n;
    const reverted = receipt.data.status === "0x0";
    const material: JsonObject = {
      transaction_hash: hash,
      block_hash: receipt.data.blockHash.toLowerCase(),
      block_number: minedAt,
      status: reverted ? "REVERTED" : "SUCCEEDED",
    };
    const logs: readonly ReceiptLog[] = receipt.data.logs;
    const result: ProviderResult = {
      status: reverted ? "FAILED" : "COMMITTED",
      providerStatus: reverted ? "REVERTED" : "SUCCEEDED",
      providerReference: hash,
      responseDigest: jcsDigest(material),
      failureReason: reverted ? "EVM_TRANSACTION_REVERTED" : null,
      observed: reverted ? null : observedEvmEffect(this.options.chainId, tx.data, logs),
      observationMethod: "READ_AFTER_WRITE" satisfies ObservationMethod,
      providerGenerated: true,
      source: this.options.source,
    };
    return { state: reverted ? "REVERTED" : "MINED", depth: depth < 0n ? 0n : depth, result };
  }

  private refused(reason: string, providerStatus: string | null): ProviderResult {
    return {
      status: "FAILED",
      providerStatus,
      providerReference: null,
      responseDigest: null,
      failureReason: reason,
      observed: null,
      observationMethod: "DOWNSTREAM_ACK",
      providerGenerated: false,
      source: this.options.source,
    };
  }

  private async call(
    url: string,
    method: string,
    params: readonly unknown[],
    attempt: Attempt,
    signal: AbortSignal,
  ): Promise<RpcAnswer> {
    const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method, params });
    return await this.post({ method: "POST", url, body, ...attempt }, body, signal, {});
  }

  private async post(
    request: DownstreamRequest,
    body: string,
    signal: AbortSignal,
    extra: Readonly<Record<string, string>>,
  ): Promise<RpcAnswer> {
    let headers: Readonly<Record<string, string>>;
    try {
      headers = await this.options.credential.headersFor(request);
    } catch {
      return { kind: "not_sent" };
    }
    let response: Response;
    try {
      response = await this.options.fetch(request.url, {
        method: "POST",
        headers: { ...headers, ...extra, "content-type": "application/json" },
        body,
        signal,
      });
    } catch {
      return { kind: "unreachable" };
    }
    if (response.status >= 500) return { kind: "server_error", status: response.status };
    let parsed: unknown;
    try {
      parsed = JSON.parse(await response.text());
    } catch {
      return { kind: "unreadable", status: response.status };
    }
    const error = RpcErrorSchema.safeParse(parsed);
    if (error.success) {
      return { kind: "error", code: error.data.error.code, message: error.data.error.message };
    }
    // A result is present or it is not: `null` is an answer, a missing key is not.
    if (
      !response.ok ||
      !RpcResultSchema.safeParse(parsed).success ||
      !Object.prototype.hasOwnProperty.call(parsed, "result")
    ) {
      return { kind: "unreadable", status: response.status };
    }
    return { kind: "result", value: (parsed as { readonly result: unknown }).result };
  }
}
