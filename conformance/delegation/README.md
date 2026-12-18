# decionis.delegation/v1: Delegation Spec vectors

The test vectors of the
[Decionis Delegation Spec v1](https://docs.decionis.com/delegation-spec), the contract by which one
company gives another company's agent limited, revocable authority in its systems. They are
archived here byte for byte as docs.decionis.com publishes them at
`https://docs.decionis.com/specs/delegation/v1/`, so each AgentSafe release carries them under its
DOI.

| File                      | Covers                                                                                                                            |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `v1/chain.json`           | Grants minted under a delegation and under one passed on from it, valid and refused, with the test JWKS, audience and status list |
| `v1/a2a.json`             | The same delegations as A2A 1.0 messages under the delegation extension, the grant request each becomes, and the task returned    |
| `v1/grant-status.json`    | A signed IETF Token Status List and grants listed valid, listed revoked, naming another list, and with no status                  |
| `v1/receipts/party.json`  | A party's receipts for one delegation: each event with its Signed Statement, transparency receipt and OpenTimestamps proof        |
| `v1/receipts/public.json` | The public receipts for the same delegation: digests and anchors only                                                             |
| `v1/receipts/*-jwks.json` | The test transparency service's receipt keys and the test issuer's public key                                                     |
| `v1/receipts/meta.json`   | The test issuer (`did:x509`) and transparency service the receipts name                                                           |
| `v1/index.json`           | Every file with its SHA-256 and size                                                                                              |

`test/automation/DelegationSpecVectors.test.mjs` holds every file to `index.json` and refuses
private key material. To refresh them, copy the published directory over `v1/` unchanged.

## Test keys only

The Decionis services generated these files with test keys published for the purpose. The
OpenTimestamps proofs are structural: they commit to each digest but are not Bitcoin proofs. Never
trust these keys outside the vectors. The customer organisation is a reserved fixture UUID, the
transparency service is on a reserved domain (`transparency.example`), and the two `decionis.com`
URIs are names a client compares, never hosts a fixture reaches.

## Checking them

With `@decionis/verify` 0.14.0 or later, in `v1/`:

```bash
npx @decionis/verify delegation receipts/party.json \
  --public receipts/public.json \
  --service-jwks receipts/service-jwks.json \
  --jwks receipts/issuer-jwks.json \
  --issuer "$(node -p 'require("./receipts/meta.json").issuer')"
```

The spec page also shows how to run every chain vector with `verifyExecutionGrant` at its own
`now` and compare it with its `expect`.
