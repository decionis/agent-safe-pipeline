# EVM transactions

The `evm` adapter family runs an agent's on-chain transaction through AgentSafe like any other
consequential action. Decionis decides **ALLOW**, **ESCALATE** or **BLOCK** on what the transaction
actually does, the transaction is sent once on a single-use grant, and the effect is read back from
the chain and compared with what was authorized.

It is new in this build and has been tested against a JSON-RPC double, not yet against a live
chain. Treat it as a reference adapter to run on a test network first.

## What an action looks like

An action is a `decionis.evm/v1` document, carried as the proposal's parameters:

```json
{
  "profile": "decionis.evm/v1",
  "action": { "type": "TRANSFER_TOKEN", "request_id": "payout-2026-12-23-0001" },
  "actor": { "type": "AGENT", "id": "treasury-agent" },
  "principal": { "type": "ORGANIZATION", "id": "org_example" },
  "chain_id": "8453",
  "transaction": {
    "from": "0x1111111111111111111111111111111111111111",
    "to": "0x2222222222222222222222222222222222222222",
    "value": "0",
    "data": "0xa9059cbb000000000000000000000000333333333333333333333333333333333333333300000000000000000000000000000000000000000000000000000000002625a0"
  },
  "downstream": { "provider": "EVM_SIGNER", "operation": "SEND_TRANSACTION" }
}
```

- Addresses are lower case and quantities (wei, gas, nonce, chain id) are decimal strings. A JSON
  number is refused, because a wei amount does not fit in one.
- `nonce`, `gas`, `max_fee_per_gas` and `max_priority_fee_per_gas` are optional. When present they
  are part of the intent the grant binds.

| Action type       | Transport name        | Calldata                                      | Effect               |
| ----------------- | --------------------- | --------------------------------------------- | -------------------- |
| `TRANSFER_NATIVE` | `evm.transfer_native` | none, with a value above zero                 | `NATIVE_TRANSFERRED` |
| `TRANSFER_TOKEN`  | `evm.transfer_token`  | ERC-20 `transfer` or `transferFrom`, no value | `TOKEN_TRANSFERRED`  |
| `APPROVE_TOKEN`   | `evm.approve_token`   | ERC-20 `approve`, no value                    | `TOKEN_APPROVED`     |
| `CONTRACT_CALL`   | `evm.contract_call`   | any other call                                | `CONTRACT_CALLED`    |

The intent's target is `evm:<chain id>:<to>`.

## What the policy decides on

The adapter reads the calldata itself, and the facts the authority receives come from those bytes,
never from what the agent says about them:

- the chain, sender, target account and value;
- the digest of the calldata;
- for a token write, the token, the sender or owner, the recipient or spender, and the amount;
- whether an approval is unlimited (2^256 − 1).

Before the authority is asked, the adapter refuses an action whose type and calldata disagree.
For example, an ERC-20 `transfer` labelled `CONTRACT_CALL` is refused, so a rule written for
`evm.transfer_token` cannot be stepped around by renaming the same bytes. It also refuses calldata
that is not a canonical ABI encoding, and a chain other than the one the connection sends on.

## Who holds the key

AgentSafe never holds a private key. The adapter sends `eth_sendTransaction` to a JSON-RPC endpoint
you run, either a node that holds the account or a remote signer in front of one. That endpoint
decides which accounts it signs for.

The send carries the grant headers a signing credential covers, plus `x-evm-intent-digest` and
`x-evm-expected-effect-digest`. A signer that checks them can refuse anything that was not
authorized.

```ts
import { evmHandlers, TrustedExecutorService } from "@decionis/agentsafe";

// The signer is the configured downstream URL unless `signerUrl` names another.
const service = TrustedExecutorService.create(
  config,
  secrets,
  evmHandlers({
    chainId: "8453",
    readUrl: "https://base-rpc.example", // optional: read the chain from another node
    confirmations: 3, // blocks deep before an effect counts
  }),
);
```

## How an outcome is reported

| The chain says                                     | AgentSafe reports                                          |
| -------------------------------------------------- | ---------------------------------------------------------- |
| The node is on another chain                       | `FAILED`; nothing was sent                                 |
| The signer refused the transaction                 | `FAILED`; nothing was sent                                 |
| A hash, then a successful receipt, deep enough     | `COMMITTED`, read back from the mined transaction          |
| A hash, with no receipt yet or not deep enough     | `COMMITTED` and `PENDING` until the receipt is deep enough |
| A reverted receipt, deep enough                    | `FAILED`, reverted; the fee was still spent                |
| A duplicate or stale-nonce error, a timeout, a 5xx | indeterminate; reconciliation owns it                      |

The observation comes from the chain, never from the signer's answer:

- the mined transaction's sender, target, value and calldata;
- for a token write, the `Transfer` or `Approval` event the token contract emitted.

A signer that sent a different transaction, or a token that took a fee or emitted no event, shows
up as an effect mismatch rather than a confirmation.

Reconciliation looks a transaction up by its hash, which is the provider reference. A chain cannot
be searched by idempotency key, so an attempt that never got a hash back stays `UNKNOWN` until
someone resolves it.

## What it does not do

- **Delegated asks.** It does not ask under a cross-company delegation. The gateway asks for its own
  organization. Asking as a grantee under another organization's delegation is tracked in
  [#637](https://github.com/decionis/agent-safe-pipeline/issues/637).
- **Calldata decoding.** It decodes nothing beyond the three ERC-20 writes. A swap, a bridge, a
  multicall, a `permit` signature or a Permit2 approval is a `CONTRACT_CALL`, judged by its target
  and selector.
- **Simulation and mempool protection.** It does not simulate a transaction, estimate its outcome
  or protect it from front-running.
- **Finality.** It treats a receipt a set number of blocks deep as confirmed. That depth is a
  setting, not a finality guarantee, and a deeper reorganization than it allows is not detected
  after confirmation.
- **Off-chain signatures.** It does not cover typed-data signatures (EIP-712) or any signature that
  moves value without a transaction.
- **Non-EVM chains.** It does not run on chains that do not speak Ethereum JSON-RPC.
