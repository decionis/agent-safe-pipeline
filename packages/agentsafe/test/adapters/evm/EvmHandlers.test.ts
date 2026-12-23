import { ActionRegistry } from "@decionis/agent-safe-pipeline";
import { describe, expect, it } from "vitest";
import { EffectEvidenceRegister } from "../../../src/adapters/EffectEvidenceRegister.js";
import { EVM_ACTION_NAMES } from "../../../src/adapters/evm/EvmAction.js";
import { evmHandlers } from "../../../src/adapters/evm/EvmHandlers.js";
import type { DownstreamConfig } from "../../../src/config/ExecutorConfig.js";
import type { DownstreamCredential } from "../../../src/credential/DownstreamCredential.js";

const downstream = {
  url: "https://signer.example/rpc",
  lookupUrl: null,
  system: "evm_signer",
  operation: "send_transaction",
  environment: "local",
  timeoutMs: 2_000,
} as unknown as DownstreamConfig;

const credential: DownstreamCredential = {
  kind: "STATIC_HEADER",
  headersFor: () => Promise.resolve({}),
};

function register() {
  const registry = new ActionRegistry();
  const names = evmHandlers({ chainId: "8453" })({
    registry,
    downstream,
    credential,
    fetch: () => Promise.reject(new Error("not reached")),
    effects: new EffectEvidenceRegister(),
    banking: {
      adapterId: "UNUSED",
      adapterVersion: "0.0.0",
      onEffectMismatch: "HALT",
      lookupByReferenceUrl: null,
    },
  });
  return { registry, names };
}

describe("evmHandlers", () => {
  it("registers every EVM action under its transport name", () => {
    const { registry, names } = register();
    expect(names).toEqual(EVM_ACTION_NAMES);
    expect(names).toEqual([
      "evm.transfer_native",
      "evm.transfer_token",
      "evm.approve_token",
      "evm.contract_call",
    ]);
    for (const name of names) expect(registry.has(name)).toBe(true);
  });

  it("refuses a chain id that is not one", () => {
    expect(() => evmHandlers({ chainId: "0" })).toThrow("EVM_CHAIN_ID_INVALID");
    expect(() => evmHandlers({ chainId: "0x2105" })).toThrow("EVM_CHAIN_ID_INVALID");
  });

  it("refuses parameters that are not a canonical action, at the registry's own gate", () => {
    const { registry } = register();
    registry.seal();
    const captured = {
      intent: { action: "evm.transfer_token", parameters: { to: "0xabc", amount: 1 } },
    } as unknown as Parameters<typeof registry.validate>[0];
    expect(() => registry.validate(captured)).toThrow("ACTION_PARAMETERS_INVALID");
  });
});
