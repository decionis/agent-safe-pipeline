import { describe, expect, it } from "vitest";
import { CalldataError, decodeCall, UINT256_MAX } from "../../../src/adapters/evm/Calldata.js";
import { EvmActionSchema } from "../../../src/adapters/evm/EvmAction.js";
import { EvmAdapter } from "../../../src/adapters/evm/EvmAdapter.js";
import { dataDigest, observedEvmEffect } from "../../../src/adapters/evm/EvmEffect.js";
import { describeEvmAction } from "../../../src/adapters/evm/EvmExecutor.js";
import {
  approvalLog,
  approveData,
  CHAIN_ID,
  evmAction,
  RECIPIENT,
  ROUTER,
  SIGNER,
  SPENDER,
  TOKEN,
  transferData,
  transferFromData,
  transferLog,
} from "../../support/EvmChainDouble.js";

const adapter = new EvmAdapter({
  id: "synthetic-evm",
  version: "0.1.0",
  chainId: CHAIN_ID,
  transport: {
    execute: () => Promise.reject(new Error("prepare only")),
    confirm: () => Promise.reject(new Error("prepare only")),
    reconcile: () => Promise.reject(new Error("prepare only")),
  },
});

describe("decodeCall", () => {
  it("reads the three ERC-20 writes and nothing else", () => {
    expect(decodeCall("0x")).toEqual({ kind: "NONE" });
    expect(decodeCall(transferData(RECIPIENT, 7n))).toEqual({
      kind: "TRANSFER",
      sender: null,
      recipient: RECIPIENT,
      amount: "7",
    });
    expect(decodeCall(transferFromData(SPENDER, RECIPIENT, 9n))).toEqual({
      kind: "TRANSFER",
      sender: SPENDER,
      recipient: RECIPIENT,
      amount: "9",
    });
    expect(decodeCall(approveData(SPENDER, UINT256_MAX))).toEqual({
      kind: "APPROVE",
      spender: SPENDER,
      amount: UINT256_MAX.toString(),
    });
    expect(decodeCall("0x12345678")).toEqual({ kind: "OTHER", selector: "0x12345678" });
  });

  it("refuses an encoding a lenient reader and a token could disagree about", () => {
    const dirtyAddress = transferData(RECIPIENT, 1n).replace(/^0xa9059cbb00/, "0xa9059cbbff");
    expect(() => decodeCall(dirtyAddress)).toThrow(CalldataError);
    expect(() => decodeCall(`${transferData(RECIPIENT, 1n)}00`)).toThrow(CalldataError);
    expect(() => decodeCall(transferData(RECIPIENT, 1n).slice(0, -2))).toThrow(CalldataError);
  });
});

describe("EvmActionSchema", () => {
  it("accepts the canonical action and refuses the forms that would give one account two spellings", () => {
    expect(EvmActionSchema.safeParse(evmAction()).success).toBe(true);
    const checksummed = evmAction();
    const mixed = { ...checksummed.transaction, to: TOKEN.replace("2", "A") };
    expect(EvmActionSchema.safeParse({ ...checksummed, transaction: mixed }).success).toBe(false);
    const numeric = { ...checksummed.transaction, value: 1 };
    expect(EvmActionSchema.safeParse({ ...checksummed, transaction: numeric }).success).toBe(false);
    const odd = { ...checksummed.transaction, data: "0xabc" };
    expect(EvmActionSchema.safeParse({ ...checksummed, transaction: odd }).success).toBe(false);
  });
});

describe("EvmAdapter.prepare", () => {
  it("projects a token transfer from the calldata, not from what the agent said", () => {
    const prepared = adapter.prepare(evmAction());
    expect(prepared.expectedEffect).toEqual({
      effect_type: "TOKEN_TRANSFERRED",
      chain_id: CHAIN_ID,
      from: SIGNER,
      to: TOKEN,
      value: "0",
      data_digest: dataDigest(transferData(RECIPIENT, 2_500_000n)),
      token: TOKEN,
      sender: SIGNER,
      recipient: RECIPIENT,
      amount: "2500000",
    });
    expect(prepared.resourceRef).toBe(`evm:${CHAIN_ID}:${TOKEN}`);
    expect(prepared.effectType).toBe("TOKEN_TRANSFERRED");
  });

  it("marks an unlimited approval as one", () => {
    const prepared = adapter.prepare(
      evmAction({ type: "APPROVE_TOKEN", data: approveData(SPENDER, UINT256_MAX) }),
    );
    expect(prepared.expectedEffect).toMatchObject({
      effect_type: "TOKEN_APPROVED",
      owner: SIGNER,
      spender: SPENDER,
      unlimited: true,
    });
  });

  it("projects a native transfer and a contract call by their own fields", () => {
    const native = adapter.prepare(
      evmAction({ type: "TRANSFER_NATIVE", to: RECIPIENT, value: "1000", data: "0x" }),
    );
    expect(native.expectedEffect).toMatchObject({
      effect_type: "NATIVE_TRANSFERRED",
      value: "1000",
    });
    const call = adapter.prepare(
      evmAction({ type: "CONTRACT_CALL", to: ROUTER, data: `0x38ed1739${"00".repeat(32)}` }),
    );
    expect(call.expectedEffect).toMatchObject({
      effect_type: "CONTRACT_CALLED",
      selector: "0x38ed1739",
    });
  });

  it("refuses an action whose name and bytes disagree", () => {
    const disguised = evmAction({ type: "CONTRACT_CALL" });
    expect(() => adapter.prepare(disguised)).toThrow("EVM_ACTION_TYPE_MISMATCH");
    const valued = evmAction({ value: "1" });
    expect(() => adapter.prepare(valued)).toThrow("EVM_ACTION_TYPE_MISMATCH");
    const empty = evmAction({ type: "TRANSFER_NATIVE", data: "0x", value: "0" });
    expect(() => adapter.prepare(empty)).toThrow("EVM_ACTION_TYPE_MISMATCH");
    const approve = evmAction({ type: "TRANSFER_TOKEN", data: approveData(SPENDER, 1n) });
    expect(() => adapter.prepare(approve)).toThrow("EVM_ACTION_TYPE_MISMATCH");
  });

  it("refuses a chain this connection does not send on", () => {
    expect(() => adapter.prepare(evmAction({ chainId: "1" }))).toThrow("EVM_CHAIN_NOT_CONFIGURED");
  });
});

describe("describeEvmAction", () => {
  it("gives the authority the decoded facts and the action's own retry identity", () => {
    const action = evmAction();
    const description = describeEvmAction(action, adapter.prepare(action));
    expect(description.proposal.action).toBe("evm.transfer_token");
    expect(description.proposal.target).toBe(`evm:${CHAIN_ID}:${TOKEN}`);
    expect(description.idempotencyKey).toBe("synthetic-idempotency-0001");
    expect(description.downstreamTarget).toEqual({
      system: "EVM_SIGNER",
      operation: "SEND_TRANSACTION",
      environment: "LOCAL",
    });
    expect(description.facts).toMatchObject({
      evm: {
        chain_id: CHAIN_ID,
        action_type: "TRANSFER_TOKEN",
        effect_type: "TOKEN_TRANSFERRED",
        token: TOKEN,
        recipient: RECIPIENT,
        amount: "2500000",
      },
    });
  });
});

describe("observedEvmEffect", () => {
  const mined = {
    from: SIGNER,
    to: TOKEN,
    value: "0x0",
    input: transferData(RECIPIENT, 2_500_000n),
  };

  it("matches the expectation when the token emitted the transfer that was asked for", () => {
    const expected = adapter.prepare(evmAction()).expectedEffect;
    const observed = observedEvmEffect(CHAIN_ID, mined, [
      transferLog(SIGNER, RECIPIENT, 2_500_000n),
    ]);
    expect(observed).toEqual(expected);
  });

  it("shows a different amount when the token took a fee, and no amount when it emitted nothing", () => {
    const fee = observedEvmEffect(CHAIN_ID, mined, [transferLog(SIGNER, RECIPIENT, 2_400_000n)]);
    expect(fee["amount"]).toBe("2400000");
    const silent = observedEvmEffect(CHAIN_ID, mined, []);
    expect(silent["amount"]).toBeUndefined();
    const elsewhere = observedEvmEffect(CHAIN_ID, mined, [
      transferLog(SIGNER, RECIPIENT, 2_500_000n, ROUTER),
    ]);
    expect(elsewhere["amount"]).toBeUndefined();
  });

  it("reads an approval from the Approval event", () => {
    const input = approveData(SPENDER, 5n);
    const observed = observedEvmEffect(CHAIN_ID, { ...mined, input }, [
      approvalLog(SIGNER, SPENDER, 5n),
    ]);
    expect(observed).toMatchObject({
      effect_type: "TOKEN_APPROVED",
      amount: "5",
      unlimited: false,
    });
  });
});
