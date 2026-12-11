# Koard attestation brief: what to build for the pilot

For Koard's engineers. In the joint pilot Koard fills the Presence role: when a bank's policy holds
an agent's card purchase for the cardholder, the cardholder taps their own card in the issuer's
app, and Koard signs a **presence attestation** over that exact purchase. Decionis verifies it and
evaluates the bank's policy again; only the bank's rule turns the hold into an `ALLOW`. Koard's
public documentation today covers Tap to Pay acceptance (the SDK, processor routing, webhooks,
UAT at `api.uat.koard.com`) and no signed attestation or key set, so the signer and the published
keys below are new work. Every rule here is the Decionis verifier's (`PresenceAttestationVerifier.ts`
and `PresenceProviderKeys.ts` in the Decionis API), not a recommendation.

## What Koard builds

1. A listener for the hold: the bank's `authority.escalation_required` event, directly or
   forwarded by the bank.
2. The tap ceremony in the issuer app, showing the cardholder the purchase from that event.
3. A server-side signer that issues the attestation with an Ed25519 key Koard holds.
4. A public JWKS with the signer's public keys, and a rotation procedure.
5. The handoff of the signed token to the issuer app's backend, which presents it to the bank's
   AgentSafe.

## 1. When the tap happens, and what it binds

Decionis sends `authority.escalation_required` to the bank's webhook subscriber when an enforced
purchase is held. Act on it when `verification.provider` is `koard` and `verification.methods`
contains `CARD_TAP`. The event carries:

| Field                                       | Use                                                                                |
| ------------------------------------------- | ---------------------------------------------------------------------------------- |
| `tenant_id`                                 | the bank's Decionis organisation: the token's `aud`                                |
| `intent_id`, `intent_hash`                  | copy verbatim into the token; never recompute or reformat                          |
| `expires_at`                                | the hold's deadline; nothing signed or presented after it can succeed              |
| `action.parameters`                         | `cardTokenRef`, `amountMinor`, `currency`, `merchantId`, optional `mcc`: show them |
| `selector`, `verification`                  | `{ "kind": "ROLE", "role_id": "CARDHOLDER" }`, `{ "provider": "koard", ... }`      |
| `decision_id`, `dossier_id`, `reason_codes` | correlation and display only                                                       |

The cardholder must see the amount (with the currency's exponent applied) and the merchant
before tapping. Koard then establishes, inside its PCI scope, that the tapped card is the card the
issuer's `cardTokenRef` names; the result goes in `presence.token_match`.

## 2. The token

A compact JWS. Every listed check is enforced; a failure is a refusal with the code shown.

| Part                     | Rule                                                                                                                        |
| ------------------------ | --------------------------------------------------------------------------------------------------------------------------- |
| header `alg`             | `EdDSA` (Ed25519)                                                                                                           |
| header `typ`             | `decionis-presence-attestation+jwt`                                                                                         |
| header `kid`             | a key id in Koard's JWKS; 1 to 200 characters, no whitespace                                                                |
| `iss`                    | exactly the issuer in Koard's directory entry (for example `koard`); at most 100 characters; `presence` is reserved         |
| `aud`                    | the event's `tenant_id`, as a single string, not an array (`PRESENCE_ATTESTATION_AUDIENCE_MISMATCH`)                        |
| `sub`                    | an opaque cardholder or token reference, at most 200 characters; a value shaped like a card number is refused               |
| `iat`, `exp`             | `exp` after `iat`, `exp - iat` at most 300 seconds; `iat` no more than 300 seconds in Decionis's future                     |
| `jti`                    | unique per attestation, at most 200 characters                                                                              |
| `intent_id`              | the event's `intent_id` (`PRESENCE_ATTESTATION_INTENT_MISMATCH`)                                                            |
| `intent_hash`            | the event's `intent_hash`, `sha256:` and 64 lowercase hex characters                                                        |
| `presence.method`        | `card_tap`; must be lowercase (`^[a-z][a-z0-9_.:-]*$`, at most 64)                                                          |
| `presence.result`        | `VERIFIED`; `FAILED` is well-formed but refused as `PRESENCE_ATTESTATION_NOT_VERIFIED`                                      |
| `presence.approver_role` | `cardholder`; lowercase, same pattern as `method`                                                                           |
| optional                 | `presence.card_token_ref` (opaque, never a card number), `presence.token_match` and `presence.network_validated` (booleans) |

The verifier accepts any well-formed `method` and `approver_role`; the bank's policy rule is what
requires `card_tap` and `cardholder`. The facts reach policy as `agent_safe.human_approval.*`
(provider, method, approver role, subject, attestation id, key id, `token_match`,
`network_validated`); `card_token_ref` is checked for shape and is not passed to policy, so the
binding of the tapped card to the purchase rests on `token_match`.

## 3. Signing, keys and rotation

- **Sign on Koard's server, never on the phone.** The private key stays in a KMS or HSM that holds
  Ed25519 keys, with signing restricted to the attestation service.
- **Publish a JWKS** at an `https` URL on a public address, answering `200` with JSON
  `{ "keys": [...] }` of at most 64 KiB and no redirect. Each key is `kty` `OKP`, `crv` `Ed25519`,
  a `kid`, and `x` (43 base64url characters); anything else in the set is ignored. Never publish
  `d`. One JWKS serves both the tap attestation and, if built, the standing-permission signal;
  use different `kid`s for them.
- **Caching.** Decionis keeps the set for ten minutes. A `kid` it does not hold triggers a refetch
  at most once every 30 seconds. A fetch that fails is an error, not an unknown key, so the hold
  cannot be released while the JWKS is unreachable: treat its availability as production.
- **Rotation.** Publish the new key, wait at least 30 seconds (plus any CDN cache time in front of
  the JWKS), then sign with it. Keep the retired key published for at least **[agree: one day]**:
  Decionis looks the key up again when the grant is claimed, so removing a key early fails claims
  of grants it admitted. Revocation is removal from the JWKS, effective within the ten-minute
  cache; a bank revoking Koard's admission takes effect at once.
- **The directory entry.** Decionis's platform operators record Koard once: `provider_id`
  `koard`, a display name, the `iss`, the `jwks_url` and `methods` `["CARD_TAP"]`. Each bank then
  admits Koard with `PUT /v1/execution/presence-providers/koard/admission`. A bank may instead pin
  a key itself at `POST /v1/execution/provider-keys` (purpose `presence_attestation`).

## 4. How the token reaches AgentSafe

Koard returns the token to the issuer app's backend, which presents it to the bank's AgentSafe,
`POST /v1/escalations`, as an `OPERATOR` holding the scope `escalations.resume`:

```json
{ "mode": "ATTESTATION", "intent": { "...": "the exact captured intent" }, "attestation": "<JWS>" }
```

AgentSafe re-hashes the intent, sends the token to Decionis as evidence and keeps nothing of it.
The answer is `HELD_FOR_AUTHORIZATION` on `ALLOW`, or a fail-closed `BLOCK` with the refusal code.
Decionis then emits `authority.escalation_resolved` with the outcome and the proof's facts, never
the proof. Koard never sends the token to Decionis directly.

**Open:** the event carries the intent's id and hash, not the full intent `POST /v1/escalations`
needs. The agent platform holds the full intent (its `ESCALATE_PENDING` answer), and so does the
issuer's platform on the fraud-queue path (the `PENDING` answer). The pilot has to choose: the
agent platform passes the intent to the issuer app's backend, the agent platform presents the
token itself, or AgentSafe adds a lookup of an open intent by id and hash (a new build).

## 5. Failure, abandonment and expiry

- **Transport failure:** re-present the same token, never a new one. The same proof replays the
  same `ALLOW`; once a grant exists, a different proof for the same intent is refused
  (`AUTHORITY_IDEMPOTENCY_CONFLICT`).
- **Failed or mismatched tap, cardholder declines:** sign nothing, or sign `presence.result`
  `FAILED`, which the bank sees as `REFUSED` with `PRESENCE_ATTESTATION_NOT_VERIFIED`. A cardholder
  may tap again within the hold's lifetime; each tap gets a new `jti`. **[agree with Koard and the
  pilot bank which.]**
- **Abandonment and expiry:** send nothing. The hold expires at `expires_at` (at most five minutes
  after the purchase was captured) with no effect. Never sign once `expires_at` has passed; the
  agent must propose again.

## 6. What never goes in a token, a log or an event

A card number (PAN or a device card number), expiry date, CVV, track or chip data, PIN data, or the
cardholder's name. `sub` and `card_token_ref` are opaque references; Decionis refuses either when
it is shaped like a card number. The purchase's terms are bound by `intent_hash`, not copied.

## 7. UAT

- A Decionis test organisation stands in for the bank, with a directory entry pointing at Koard's
  UAT JWKS, and Koard admitted.
- A bank-side AgentSafe in UAT, configured for enforcement, with an `escalations.resume` operator
  for the issuer app's backend and a webhook subscriber for Koard.
- Synthetic intents only: token references such as `tok_synthetic_card_a`, merchant ids such as
  `merchant_synthetic_1`, test cards from Koard's UAT environment. No customer data.
- A policy whose default holds every agent purchase for a Koard tap, plus the rule that releases a
  verified tap ([starter rules](./card-team-starter-rules.md), rule 10).
- **Prerequisite:** Decionis Core PR #1900 deployed. Before it, a held intent presented again with
  a verified proof replayed the cached `ESCALATE`, so no tap could release a hold.

## 8. Acceptance tests

From the joint design's "Koard + issuer app" and "Decionis + bank risk" rows:

| Test                                 | Pass when                                                                                                |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------- |
| The purchase shown to the cardholder | amount, currency and merchant on screen match the event's `action.parameters`                            |
| Proof bound to the card              | the issuer's card gives `token_match: true`; another card gives `false` or no token, and no `ALLOW`      |
| Signed handoff                       | a valid token through the issuer app's backend yields `HELD_FOR_AUTHORIZATION` and `escalation_resolved` |
| Failed and abandoned verification    | no `ALLOW`; the hold expires with no effect; a `FAILED` token is `PRESENCE_ATTESTATION_NOT_VERIFIED`     |
| Expiry                               | a token presented after the intent's `expires_at` is refused (`INTENT_EXPIRED`)                          |
| Another intent or another bank       | `PRESENCE_ATTESTATION_INTENT_MISMATCH`; `PRESENCE_ATTESTATION_AUDIENCE_MISMATCH`                         |
| Key rotation and revocation          | a new `kid` verifies within a minute of publication; a removed key is `PRESENCE_ATTESTATION_KEY_UNKNOWN` |
| No card data                         | a card-number-shaped `sub` is `PRESENCE_ATTESTATION_MALFORMED`; logs and events carry no card number     |

## Example (synthetic)

Protected header and claims of one attestation, decoded. Every value is synthetic; the hash is not
the hash of a real intent.

```json
{ "alg": "EdDSA", "typ": "decionis-presence-attestation+jwt", "kid": "koard-uat-2026-12" }
```

```json
{
  "iss": "koard",
  "aud": "0b1a0000-0000-4000-8000-000000000001",
  "sub": "tok_synthetic_card_a",
  "iat": 1797001230,
  "exp": 1797001350,
  "jti": "koard-tap-synthetic-0001",
  "intent_id": "7d2c6b1e-0000-4000-8000-000000000001",
  "intent_hash": "sha256:89d34ca7b7053598de56e69e24257d2b197cf6ccd53d5152c5ba59dd8a0b6a36",
  "presence": {
    "method": "card_tap",
    "result": "VERIFIED",
    "approver_role": "cardholder",
    "card_token_ref": "tok_synthetic_card_a",
    "token_match": true,
    "network_validated": false
  }
}
```
