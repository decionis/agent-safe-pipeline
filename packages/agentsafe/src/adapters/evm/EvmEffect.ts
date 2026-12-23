import { createHash } from "node:crypto";
import type { JsonObject } from "@decionis/agent-safe-pipeline";
import {
  APPROVAL_TOPIC,
  addressTopic,
  CalldataError,
  decodeCall,
  hexToDecimal,
  topicAddress,
  TRANSFER_TOPIC,
  UINT256_MAX,
  type DecodedCall,
} from "./Calldata.js";
import type { EvmAction, EvmActionType } from "./EvmAction.js";

/** The effect each action type produces. */
export const EVM_EFFECT_TYPES: Readonly<Record<EvmActionType, string>> = {
  TRANSFER_NATIVE: "NATIVE_TRANSFERRED",
  TRANSFER_TOKEN: "TOKEN_TRANSFERRED",
  APPROVE_TOKEN: "TOKEN_APPROVED",
  CONTRACT_CALL: "CONTRACT_CALLED",
};

export class EvmActionError extends Error {
  public constructor(public readonly code: string) {
    super(code);
    this.name = "EvmActionError";
  }
}

/** The digest of calldata, so a 64 KiB call is compared by 71 characters. */
export function dataDigest(data: string): string {
  return `sha256:${createHash("sha256").update(data.toLowerCase(), "utf8").digest("hex")}`;
}

/**
 * What the calldata says the action is, checked against what the action
 * calls itself. A token transfer labelled as a contract call, or a contract
 * call labelled as a native transfer, is refused here: a policy written for
 * `evm.transfer_token` must not be stepped around by naming the same bytes
 * something else.
 */
export function decodeAction(action: EvmAction): DecodedCall {
  let decoded: DecodedCall;
  try {
    decoded = decodeCall(action.transaction.data);
  } catch (error) {
    if (error instanceof CalldataError) throw new EvmActionError(error.code);
    throw error;
  }
  const value = BigInt(action.transaction.value);
  const type = action.action.type;
  const fits =
    (type === "TRANSFER_NATIVE" && decoded.kind === "NONE" && value > 0n) ||
    (type === "TRANSFER_TOKEN" && decoded.kind === "TRANSFER" && value === 0n) ||
    (type === "APPROVE_TOKEN" && decoded.kind === "APPROVE" && value === 0n) ||
    (type === "CONTRACT_CALL" && decoded.kind === "OTHER" && decoded.selector !== null);
  if (!fits) throw new EvmActionError("EVM_ACTION_TYPE_MISMATCH");
  return decoded;
}

/**
 * The expected effect: what the chain will show if the transaction does what
 * it was authorised to do. The base fields are the transaction's own; the
 * rest are read from the calldata, so the amount a policy limits is the
 * amount the token contract will move.
 */
export function expectedEvmEffect(action: EvmAction): JsonObject {
  const decoded = decodeAction(action);
  const tx = action.transaction;
  return {
    effect_type: EVM_EFFECT_TYPES[action.action.type],
    chain_id: action.chain_id,
    from: tx.from,
    to: tx.to,
    value: tx.value,
    data_digest: dataDigest(tx.data),
    ...detail(decoded, tx.from, tx.to),
  };
}

function detail(decoded: DecodedCall, from: string, to: string): JsonObject {
  if (decoded.kind === "TRANSFER") {
    return {
      token: to,
      sender: decoded.sender ?? from,
      recipient: decoded.recipient,
      amount: decoded.amount,
    };
  }
  if (decoded.kind === "APPROVE") {
    return {
      token: to,
      owner: from,
      spender: decoded.spender,
      amount: decoded.amount,
      unlimited: BigInt(decoded.amount) === UINT256_MAX,
    };
  }
  if (decoded.kind === "OTHER") return { selector: decoded.selector };
  return {};
}

/** A mined transaction, as `eth_getTransactionByHash` gives it. */
export interface MinedTransaction {
  readonly from: string;
  readonly to: string | null;
  readonly value: string;
  readonly input: string;
}

/** A receipt log, as `eth_getTransactionReceipt` gives it. */
export interface ReceiptLog {
  readonly address: string;
  readonly topics: readonly string[];
  readonly data: string;
}

/**
 * The effect as the chain shows it: the mined transaction's own fields, and
 * for a token write the event the token contract emitted. Nothing here comes
 * from the action; a field the chain does not show is left out, which the
 * comparison reads as a difference.
 *
 * A token transfer is observed from its `Transfer` event, not its calldata:
 * a token that takes a fee, or emits nothing, shows a different amount or no
 * event, and that is a mismatch rather than a confirmation of what was asked.
 */
export function observedEvmEffect(
  chainId: string,
  tx: MinedTransaction,
  logs: readonly ReceiptLog[],
): JsonObject {
  const from = tx.from.toLowerCase();
  const to = tx.to?.toLowerCase() ?? null;
  const input = tx.input.toLowerCase();
  const value = hexToDecimal(tx.value);
  let decoded: DecodedCall;
  try {
    decoded = decodeCall(input);
  } catch {
    decoded = { kind: "OTHER", selector: input.slice(0, 10) };
  }
  const observed: JsonObject = {
    effect_type: effectTypeOf(decoded),
    chain_id: chainId,
    from,
    ...(to === null ? {} : { to }),
    ...(value === null ? {} : { value }),
    data_digest: dataDigest(input),
  };
  if (to === null) return observed;
  if (decoded.kind === "TRANSFER") {
    const sender = decoded.sender ?? from;
    const event = findEvent(logs, to, TRANSFER_TOPIC, sender, decoded.recipient);
    if (event === null) return observed;
    return { ...observed, token: to, sender, recipient: decoded.recipient, amount: event };
  }
  if (decoded.kind === "APPROVE") {
    const event = findEvent(logs, to, APPROVAL_TOPIC, from, decoded.spender);
    if (event === null) return observed;
    return {
      ...observed,
      token: to,
      owner: from,
      spender: decoded.spender,
      amount: event,
      unlimited: BigInt(event) === UINT256_MAX,
    };
  }
  if (decoded.kind === "OTHER") return { ...observed, selector: decoded.selector };
  return observed;
}

function effectTypeOf(decoded: DecodedCall): string {
  if (decoded.kind === "NONE") return EVM_EFFECT_TYPES.TRANSFER_NATIVE;
  if (decoded.kind === "TRANSFER") return EVM_EFFECT_TYPES.TRANSFER_TOKEN;
  if (decoded.kind === "APPROVE") return EVM_EFFECT_TYPES.APPROVE_TOKEN;
  return EVM_EFFECT_TYPES.CONTRACT_CALL;
}

/** The amount of the first event of `topic` the contract emitted between the two accounts. */
function findEvent(
  logs: readonly ReceiptLog[],
  contract: string,
  topic: string,
  first: string,
  second: string,
): string | null {
  for (const log of logs) {
    if (log.address.toLowerCase() !== contract) continue;
    const topics = log.topics.map((entry) => entry.toLowerCase());
    if (topics.length !== 3 || topics[0] !== topic) continue;
    if (topics[1] !== addressTopic(first) || topics[2] !== addressTopic(second)) continue;
    if (topicAddress(topics[1]) === null || topicAddress(topics[2]) === null) continue;
    const amount = hexToDecimal(log.data);
    if (amount !== null && log.data.length === 66) return amount;
  }
  return null;
}
