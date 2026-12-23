import { describe, expect, it } from "vitest";
import type { DownstreamCredential } from "../../../src/credential/DownstreamCredential.js";
import { MonotonicDeadline } from "../../../src/time/MonotonicClock.js";
import {
  IndeterminateOutcome,
  type AdapterExecution,
} from "../../../src/adapters/EffectAdapter.js";
import { compareEffect } from "../../../src/adapters/EffectComparison.js";
import type { EvmAction } from "../../../src/adapters/evm/EvmAction.js";
import { EvmAdapter } from "../../../src/adapters/evm/EvmAdapter.js";
import { JsonRpcEvmTransport } from "../../../src/adapters/evm/JsonRpcEvmTransport.js";
import {
  CHAIN_ID,
  EvmChainDouble,
  evmAction,
  RECIPIENT,
  SIGNER,
  TX_HASH,
  transferData,
  transferLog,
} from "../../support/EvmChainDouble.js";

const credential: DownstreamCredential = {
  kind: "STATIC_HEADER",
  headersFor: () => Promise.resolve({ authorization: "Bearer synthetic-signer-credential" }),
};

function setup(options: { readonly confirmations?: number } = {}) {
  const chain = new EvmChainDouble();
  const transport = new JsonRpcEvmTransport({
    signerUrl: "https://signer.example/rpc",
    chainId: CHAIN_ID,
    confirmations: options.confirmations ?? 1,
    pollIntervalMs: 1,
    credential,
    fetch: chain.fetch,
    source: "EVM_JSON_RPC",
    sleep: () => Promise.resolve(),
  });
  const adapter = new EvmAdapter({
    id: "synthetic-evm",
    version: "0.1.0",
    chainId: CHAIN_ID,
    transport,
  });
  const execution = (
    action: EvmAction = evmAction(),
    budgetMs = 200,
  ): AdapterExecution<EvmAction> => ({
    action,
    prepared: adapter.prepare(action),
    authorization: {
      decisionId: "synthetic-decision-1",
      dossierId: "synthetic-dossier-1",
      grantId: "synthetic-grant-1",
      intentHash: `sha256:${"a".repeat(64)}`,
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    },
    idempotencyKey: "synthetic-idempotency-0001",
    deadline: MonotonicDeadline.after(budgetMs),
  });
  return { chain, transport, adapter, execution };
}

const minedTransfer = {
  status: "0x1" as const,
  blockNumber: 100,
  head: 100,
  logs: [transferLog(SIGNER, RECIPIENT, 2_500_000n)],
};

async function indeterminate(work: Promise<unknown>): Promise<IndeterminateOutcome> {
  try {
    await work;
  } catch (error) {
    if (error instanceof IndeterminateOutcome) return error;
    throw error;
  }
  throw new Error("expected an indeterminate outcome");
}

describe("JsonRpcEvmTransport.execute", () => {
  it("checks the chain, sends once, and confirms from the mined transaction", async () => {
    const { chain, transport, adapter, execution } = setup();
    chain.mined = minedTransfer;
    const run = execution();
    const result = await transport.execute(run);
    expect(result).toMatchObject({
      status: "COMMITTED",
      providerStatus: "SUCCEEDED",
      providerReference: TX_HASH,
      observationMethod: "READ_AFTER_WRITE",
    });
    expect(chain.methods().filter((method) => method === "eth_sendTransaction")).toHaveLength(1);
    expect(chain.methods()[0]).toBe("eth_chainId");
    const sent = chain.calls.find((call) => call.method === "eth_sendTransaction")!;
    expect(sent.params[0]).toEqual({
      from: SIGNER,
      to: run.action.transaction.to,
      value: "0x0",
      data: run.action.transaction.data,
      chainId: "0x2105",
    });
    expect(sent.headers.get("idempotency-key")).toBe("synthetic-idempotency-0001");
    expect(sent.headers.get("x-evm-expected-effect-digest")).toBe(
      run.prepared.expectedEffectDigest,
    );
    const observed = adapter.observeEffect(result, run.prepared);
    expect(compareEffect(run.prepared.expectedEffect, observed)).toEqual({
      comparison: "MATCH",
      mismatched: [],
    });
  });

  it("shows a signer that sent something else as a mismatch", async () => {
    const { chain, transport, adapter, execution } = setup();
    const other = `0x${"9".repeat(40)}`;
    chain.mined = {
      ...minedTransfer,
      input: transferData(other, 2_500_000n),
      logs: [transferLog(SIGNER, other, 2_500_000n)],
    };
    const run = execution();
    const result = await transport.execute(run);
    const comparison = compareEffect(
      run.prepared.expectedEffect,
      adapter.observeEffect(result, run.prepared),
    );
    expect(comparison.comparison).toBe("MISMATCH");
    expect(comparison.mismatched).toEqual(expect.arrayContaining(["data_digest", "recipient"]));
  });

  it("sends nothing to a node on another chain", async () => {
    const { chain, transport, execution } = setup();
    chain.chainId = "0x1";
    const result = await transport.execute(execution());
    expect(result).toMatchObject({ status: "FAILED", failureReason: "EVM_CHAIN_MISMATCH" });
    expect(chain.methods()).not.toContain("eth_sendTransaction");
  });

  it("reports a signer's refusal as nothing effected", async () => {
    const { chain, transport, execution } = setup();
    chain.send = { error: { code: -32000, message: "insufficient funds for gas * price + value" } };
    const result = await transport.execute(execution());
    expect(result).toMatchObject({
      status: "FAILED",
      failureReason: "EVM_SEND_REFUSED",
      providerStatus: "RPC_-32000",
      providerReference: null,
    });
  });

  it("never reads a duplicate or a stale nonce as a refusal", async () => {
    const { chain, transport, execution } = setup();
    chain.send = { error: { code: -32000, message: "nonce too low" } };
    expect((await indeterminate(transport.execute(execution()))).reason).toBe("EVM_SEND_AMBIGUOUS");
    chain.send = { error: { code: -32000, message: "already known" } };
    expect((await indeterminate(transport.execute(execution()))).reason).toBe("EVM_SEND_AMBIGUOUS");
  });

  it("calls a lost connection or a server error on the send indeterminate", async () => {
    const { chain, transport, execution } = setup();
    chain.send = "unreachable";
    expect((await indeterminate(transport.execute(execution()))).reason).toBe(
      "PROVIDER_UNREACHABLE",
    );
    chain.send = "server_error";
    expect((await indeterminate(transport.execute(execution()))).reason).toBe(
      "PROVIDER_SERVER_ERROR",
    );
    chain.send = { result: "0x1234" };
    expect((await indeterminate(transport.execute(execution()))).reason).toBe(
      "PROVIDER_RESPONSE_UNREADABLE",
    );
  });

  it("leaves a transaction that is not mined deep enough pending, with its hash", async () => {
    const { chain, transport, execution } = setup({ confirmations: 3 });
    chain.mined = { ...minedTransfer, head: 101 };
    const result = await transport.execute(execution(evmAction(), 20));
    expect(result).toMatchObject({
      status: "COMMITTED",
      confirmation: "PENDING",
      providerReference: TX_HASH,
      observed: null,
      observationMethod: "DOWNSTREAM_ACK",
    });
  });

  it("reports a reverted transaction as failed", async () => {
    const { chain, transport, execution } = setup();
    chain.mined = { ...minedTransfer, status: "0x0", logs: [] };
    const result = await transport.execute(execution());
    expect(result).toMatchObject({
      status: "FAILED",
      providerStatus: "REVERTED",
      failureReason: "EVM_TRANSACTION_REVERTED",
      providerReference: TX_HASH,
    });
  });
});

describe("JsonRpcEvmTransport.confirm and reconcile", () => {
  const context = (providerReference: string | null) => {
    const { adapter } = setup();
    return {
      idempotencyKey: "synthetic-idempotency-0001",
      providerReference,
      intentHash: `sha256:${"a".repeat(64)}`,
      prepared: adapter.prepare(evmAction()),
      attempt: 1,
      committedAt: new Date().toISOString(),
      deadlineAt: new Date(Date.now() + 60_000).toISOString(),
    };
  };

  it("confirms once the receipt is deep enough, and not before", async () => {
    const { chain, transport } = setup({ confirmations: 2 });
    chain.mined = { ...minedTransfer, head: 100 };
    expect(await transport.confirm(context(TX_HASH))).toEqual({ status: "PENDING" });
    chain.mined = { ...minedTransfer, head: 101 };
    const answer = await transport.confirm(context(TX_HASH));
    expect(answer.status).toBe("CONFIRMED");
  });

  it("stays pending across a reorganisation, when the receipt and the transaction name different blocks", async () => {
    const { chain, transport } = setup();
    chain.mined = { ...minedTransfer, txBlockHash: `0x${"ef".repeat(32)}` };
    expect(await transport.confirm(context(TX_HASH))).toEqual({ status: "PENDING" });
  });

  it("reconciles by hash and admits it cannot without one", async () => {
    const { chain, transport } = setup();
    expect(await transport.reconcile(context(null))).toEqual({ status: "UNKNOWN" });
    expect(await transport.reconcile(context(TX_HASH))).toEqual({ status: "UNKNOWN" });
    chain.mined = minedTransfer;
    const done = await transport.reconcile(context(TX_HASH));
    expect(done).toMatchObject({
      status: "COMPLETED",
      result: { observationMethod: "STATE_RECONCILIATION", providerReference: TX_HASH },
    });
    chain.mined = { ...minedTransfer, status: "0x0" };
    expect(await transport.reconcile(context(TX_HASH))).toEqual({ status: "NOT_EXECUTED" });
  });

  it("never sends from confirm or reconcile", async () => {
    const { chain, transport } = setup();
    chain.mined = minedTransfer;
    await transport.confirm(context(TX_HASH));
    await transport.reconcile(context(TX_HASH));
    expect(chain.methods()).not.toContain("eth_sendTransaction");
  });
});
