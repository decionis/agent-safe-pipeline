import { z } from "zod";

export const EVM_PROFILE = "decionis.evm/v1";

/** The action types this family runs, each a different kind of on-chain effect. */
export const EVM_ACTION_TYPES = [
  "TRANSFER_NATIVE",
  "TRANSFER_TOKEN",
  "APPROVE_TOKEN",
  "CONTRACT_CALL",
] as const;

export type EvmActionType = (typeof EVM_ACTION_TYPES)[number];

const identifier = z.string().regex(/^[A-Z][A-Z0-9_]{1,63}$/);
const reference = z.string().min(1).max(500);
const sha256 = z.string().regex(/^sha256:[0-9a-f]{64}$/);
/**
 * An address in lower case only. A checksummed address is a display form;
 * accepting both would give one account two spellings and two digests, so
 * the wire form is the one with nothing to normalise.
 */
const address = z.string().regex(/^0x[0-9a-f]{40}$/);
/**
 * A quantity as a decimal string: wei, gas, a nonce or a chain id. A JSON
 * number is refused, not merely discouraged, because a wei amount does not
 * fit in one, and `1e18` must never become the value a grant was signed for.
 * 78 digits holds every uint256.
 */
const quantity = z.string().regex(/^(0|[1-9]\d{0,77})$/);
/** Calldata, lower-case hex, whole bytes, at most 64 KiB. `0x` is no calldata. */
const calldata = z.string().regex(/^0x([0-9a-f]{2}){0,65536}$/);

export const EvmActionSchema = z.strictObject({
  profile: z.literal(EVM_PROFILE),
  action: z.strictObject({ type: z.enum(EVM_ACTION_TYPES), request_id: reference }),
  actor: z.strictObject({
    type: z.enum(["HUMAN", "APPLICATION", "AGENT", "SERVICE", "WORKFLOW", "SYSTEM"]),
    id: reference,
    runtime: reference.optional(),
  }),
  principal: z.strictObject({
    type: z.enum(["PERSON", "ORGANIZATION", "ORGANIZATIONAL_FUNCTION", "SERVICE"]),
    id: reference,
  }),
  /** EIP-155 chain id. The transport refuses to send when the node is on another chain. */
  chain_id: quantity,
  /**
   * The transaction exactly as the signer is asked to sign it. What the
   * action does is read from these bytes, never from anything the caller
   * says about them.
   */
  transaction: z.strictObject({
    from: address,
    to: address,
    value: quantity,
    data: calldata,
    nonce: quantity.optional(),
    gas: quantity.optional(),
    max_fee_per_gas: quantity.optional(),
    max_priority_fee_per_gas: quantity.optional(),
  }),
  downstream: z.strictObject({
    provider: identifier,
    operation: identifier,
    environment: identifier.optional(),
  }),
  evidence_refs: z
    .array(z.strictObject({ kind: identifier, ref: reference, digest: sha256.optional() }))
    .max(100)
    .optional(),
});

export type EvmAction = z.infer<typeof EvmActionSchema>;

/** The action name the transport carries for an EVM action. */
export function evmActionName(action: Pick<EvmAction, "action">): string {
  return `evm.${action.action.type.toLowerCase()}`;
}

/**
 * The transport target: the chain and the account the transaction is sent
 * to. For a token transfer that is the token contract; the recipient is a
 * fact read from the calldata.
 */
export function evmTarget(action: Pick<EvmAction, "chain_id" | "transaction">): string {
  return `evm:${action.chain_id}:${action.transaction.to}`;
}

/** Every transport name this family registers. */
export const EVM_ACTION_NAMES: readonly string[] = EVM_ACTION_TYPES.map(
  (type) => `evm.${type.toLowerCase()}`,
);
