import type { FetchLike } from "../../src/handlers/HandlerRegistration.js";
import type { EvmAction } from "../../src/adapters/evm/EvmAction.js";
import { SELECTORS } from "../../src/adapters/evm/Calldata.js";

export const CHAIN_ID = "8453";
export const SIGNER = `0x${"1".repeat(40)}`;
export const TOKEN = `0x${"2".repeat(40)}`;
export const RECIPIENT = `0x${"3".repeat(40)}`;
export const SPENDER = `0x${"4".repeat(40)}`;
export const ROUTER = `0x${"5".repeat(40)}`;
export const TX_HASH = `0x${"ab".repeat(32)}`;
export const BLOCK_HASH = `0x${"cd".repeat(32)}`;

const word = (hex: string): string => hex.replace(/^0x/, "").padStart(64, "0");
const amountWord = (amount: bigint): string => amount.toString(16).padStart(64, "0");

export function transferData(recipient: string, amount: bigint): string {
  return `${SELECTORS.transfer}${word(recipient)}${amountWord(amount)}`;
}

export function approveData(spender: string, amount: bigint): string {
  return `${SELECTORS.approve}${word(spender)}${amountWord(amount)}`;
}

export function transferFromData(owner: string, recipient: string, amount: bigint): string {
  return `${SELECTORS.transferFrom}${word(owner)}${word(recipient)}${amountWord(amount)}`;
}

export function evmAction(
  overrides: {
    readonly type?: EvmAction["action"]["type"];
    readonly to?: string;
    readonly value?: string;
    readonly data?: string;
    readonly chainId?: string;
  } = {},
): EvmAction {
  return {
    profile: "decionis.evm/v1",
    action: { type: overrides.type ?? "TRANSFER_TOKEN", request_id: "synthetic-idempotency-0001" },
    actor: { type: "AGENT", id: "synthetic-agent-1" },
    principal: { type: "ORGANIZATION", id: "synthetic-org-1" },
    chain_id: overrides.chainId ?? CHAIN_ID,
    transaction: {
      from: SIGNER,
      to: overrides.to ?? TOKEN,
      value: overrides.value ?? "0",
      data: overrides.data ?? transferData(RECIPIENT, 2_500_000n),
    },
    downstream: { provider: "EVM_SIGNER", operation: "SEND_TRANSACTION", environment: "LOCAL" },
  };
}

export interface MinedState {
  readonly status: "0x0" | "0x1";
  readonly blockNumber: number;
  readonly head: number;
  readonly from?: string;
  readonly to?: string;
  readonly value?: string;
  readonly input?: string;
  readonly logs?: readonly { address: string; topics: string[]; data: string }[];
  readonly txBlockHash?: string | null;
}

type Answer = { readonly result: unknown } | { readonly error: { code: number; message: string } };

/**
 * A JSON-RPC node and signer in one, for tests: it answers the five methods
 * the transport uses from state the test sets, and records every call.
 */
export class EvmChainDouble {
  public chainId = `0x${BigInt(CHAIN_ID).toString(16)}`;
  public send: Answer | "unreachable" | "server_error" = { result: TX_HASH };
  public mined: MinedState | null = null;
  public readonly calls: { method: string; params: unknown[]; headers: Headers }[] = [];

  public readonly fetch: FetchLike = async (_input, init) => {
    const request = JSON.parse(String(init?.body)) as { method: string; params: unknown[] };
    this.calls.push({ ...request, headers: new Headers(init?.headers) });
    if (request.method === "eth_sendTransaction") {
      if (this.send === "unreachable") throw new TypeError("fetch failed");
      if (this.send === "server_error") return new Response("bad gateway", { status: 502 });
      return this.reply(this.send);
    }
    return this.reply({ result: this.answer(request.method) });
  };

  public methods(): string[] {
    return this.calls.map((call) => call.method);
  }

  private answer(method: string): unknown {
    if (method === "eth_chainId") return this.chainId;
    const mined = this.mined;
    if (method === "eth_blockNumber") return `0x${(mined?.head ?? 1).toString(16)}`;
    if (mined === null) return null;
    if (method === "eth_getTransactionReceipt") {
      return {
        transactionHash: TX_HASH,
        blockHash: BLOCK_HASH,
        blockNumber: `0x${mined.blockNumber.toString(16)}`,
        status: mined.status,
        logs: mined.logs ?? [],
      };
    }
    if (method === "eth_getTransactionByHash") {
      return {
        hash: TX_HASH,
        blockHash: mined.txBlockHash === undefined ? BLOCK_HASH : mined.txBlockHash,
        from: mined.from ?? SIGNER,
        to: mined.to ?? TOKEN,
        value: mined.value ?? "0x0",
        input: mined.input ?? transferData(RECIPIENT, 2_500_000n),
      };
    }
    throw new Error(`unexpected method ${method}`);
  }

  private reply(answer: Answer): Response {
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, ...answer }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }
}

export function transferLog(from: string, to: string, amount: bigint, token = TOKEN) {
  return {
    address: token,
    topics: [
      "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
      `0x${word(from)}`,
      `0x${word(to)}`,
    ],
    data: `0x${amountWord(amount)}`,
  };
}

export function approvalLog(owner: string, spender: string, amount: bigint, token = TOKEN) {
  return {
    address: token,
    topics: [
      "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925",
      `0x${word(owner)}`,
      `0x${word(spender)}`,
    ],
    data: `0x${amountWord(amount)}`,
  };
}
