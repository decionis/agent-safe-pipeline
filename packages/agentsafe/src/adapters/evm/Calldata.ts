/**
 * The calldata this family reads for itself: the three ERC-20 writes that
 * move or expose a balance. Anything else is a contract call whose meaning
 * the policy has to take from its target and selector.
 *
 * Decoding is strict. A word that is not a canonical ABI encoding (an address
 * with high bytes set, trailing bytes, a short word) is refused rather than
 * read leniently, because a lenient reader and a token contract can disagree
 * about what the same bytes mean, and the authority would have decided on
 * the reader's version.
 */

export const SELECTORS = {
  transfer: "0xa9059cbb",
  approve: "0x095ea7b3",
  transferFrom: "0x23b872dd",
} as const;

/** `Transfer(address,address,uint256)`. */
export const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
/** `Approval(address,address,uint256)`. */
export const APPROVAL_TOPIC = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925";

/** 2^256 - 1: the allowance a wallet sets when it means "no limit". */
export const UINT256_MAX = (1n << 256n) - 1n;

export type DecodedCall =
  | { readonly kind: "NONE" }
  | {
      readonly kind: "TRANSFER";
      readonly sender: string | null;
      readonly recipient: string;
      readonly amount: string;
    }
  | { readonly kind: "APPROVE"; readonly spender: string; readonly amount: string }
  | { readonly kind: "OTHER"; readonly selector: string | null };

export class CalldataError extends Error {
  public constructor(public readonly code: string) {
    super(code);
    this.name = "CalldataError";
  }
}

/**
 * What calldata asks a contract to do, as far as this family reads it.
 * `sender` is null for `transfer`, where the sender is the transaction's
 * `from`, and the owner for `transferFrom`.
 */
export function decodeCall(data: string): DecodedCall {
  if (data === "0x") return { kind: "NONE" };
  const hex = data.slice(2);
  if (hex.length < 8) return { kind: "OTHER", selector: null };
  const selector = `0x${hex.slice(0, 8)}`;
  const body = hex.slice(8);
  if (selector === SELECTORS.transfer) {
    const [to, amount] = words(body, 2);
    return {
      kind: "TRANSFER",
      sender: null,
      recipient: word(to!, "address"),
      amount: uint(amount!),
    };
  }
  if (selector === SELECTORS.transferFrom) {
    const [from, to, amount] = words(body, 3);
    return {
      kind: "TRANSFER",
      sender: word(from!, "address"),
      recipient: word(to!, "address"),
      amount: uint(amount!),
    };
  }
  if (selector === SELECTORS.approve) {
    const [spender, amount] = words(body, 2);
    return { kind: "APPROVE", spender: word(spender!, "address"), amount: uint(amount!) };
  }
  return { kind: "OTHER", selector };
}

function words(body: string, count: number): readonly string[] {
  if (body.length !== count * 64) throw new CalldataError("EVM_CALLDATA_NOT_CANONICAL");
  return Array.from({ length: count }, (_, index) => body.slice(index * 64, (index + 1) * 64));
}

function word(value: string, kind: "address"): string {
  if (kind === "address" && !value.startsWith("0".repeat(24))) {
    throw new CalldataError("EVM_CALLDATA_NOT_CANONICAL");
  }
  return `0x${value.slice(24)}`;
}

function uint(value: string): string {
  return BigInt(`0x${value}`).toString(10);
}

/** An address as a 32-byte topic, for matching a log. */
export function addressTopic(address: string): string {
  return `0x${"0".repeat(24)}${address.slice(2)}`;
}

/** A topic or data word read back as an address, or null when it is not one. */
export function topicAddress(topic: string): string | null {
  if (!/^0x[0-9a-f]{64}$/.test(topic) || !topic.startsWith(`0x${"0".repeat(24)}`)) return null;
  return `0x${topic.slice(26)}`;
}

/** A hex quantity (`0x1a`) as a decimal string, or null when it is not one. */
export function hexToDecimal(value: unknown): string | null {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{1,64}$/.test(value)) return null;
  return BigInt(value).toString(10);
}

/** A decimal string as the hex quantity JSON-RPC expects. */
export function decimalToHex(value: string): string {
  return `0x${BigInt(value).toString(16)}`;
}
