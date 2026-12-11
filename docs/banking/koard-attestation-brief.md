# Koard attestation brief: what to build for the pilot

For Koard's engineers. In the joint pilot Koard is the presence provider for the card owner's
authorization: when a bank's policy holds an agent's card purchase for the cardholder, the
cardholder taps their own card in the issuer's app within five minutes, and Koard signs a
**presence attestation** over that exact purchase. (Decionis Presence is the other presence
provider, for the business authorization a card team member gives when policy escalates a
tap-approved purchase.) Decionis verifies it and
evaluates the bank's policy again; only the bank's rule turns the hold into an `ALLOW`. Koard's
public documentation today covers Tap to Pay acceptance (the SDK, processor routing, webhooks,
UAT at `api.uat.koard.com`) and no signed attestation or key set, so the signer and the published
keys below are new work. Every rule here is the Decionis verifier's (`PresenceAttestationVerifier.ts`
and `PresenceProviderKeys.ts` in the Decionis API), not a recommendation.

The pilot's design puts Decionis in the agent's execution path: the bank's AgentSafe holds the
purchase, Decionis sends Koard the approval request the same way it sends one to Decionis
Presence, and Koard answers the same way Presence does. Koard never needs the purchase intent
itself, because Decionis and AgentSafe already hold it. The Decionis side (build 1 in the
[pilot plan](./pilot-plan.md#builds-needed)) is not built yet; section 4 gives the contract it
mirrors and the interim path that works today.

## What Koard builds

1. An authority-request API, the same shape Decionis Presence offers: Decionis creates a request
   for a held purchase, reads its status, and cancels it.
2. The tap ceremony in the issuer app, showing the cardholder the purchase from that request,
   answered or abandoned within five minutes.
3. A server-side signer that issues the attestation with an Ed25519 key Koard holds, `VERIFIED`
   for an approving tap and `FAILED` for a declined or failed one.
4. A public JWKS with the signer's public keys, and a rotation procedure.
5. A completion notice to Decionis when the ceremony ends, as Presence sends one.
6. On the interim path only: the return of the signed token to the issuer app's backend.

## 1. When the tap happens, and what it binds

In the pilot's design the request comes from Decionis as an authority request (section 4). On
the interim path it is the `authority.escalation_required` event, sent to the bank's webhook
subscriber, which can be Koard's endpoint as the bank's delegate; act on it when
`verification.provider` is `koard` and `verification.methods` contains `CARD_TAP`. Either way the
request names:

| Field                                       | Use                                                                                |
| ------------------------------------------- | ---------------------------------------------------------------------------------- |
| `tenant_id`                                 | the bank's Decionis organisation: the token's `aud`                                |
| `intent_id`, `intent_hash`                  | copy verbatim into the token; never recompute or reformat                          |
| `expires_at`                                | the hold's deadline; nothing signed or presented after it can succeed              |
| `action.parameters`                         | `cardTokenRef`, `amountMinor`, `currency`, `merchantId`, optional `mcc`: show them |
| `selector`, `verification`                  | `{ "kind": "ROLE", "role_id": "CARDHOLDER" }`, `{ "provider": "koard", ... }`      |
| `decision_id`, `dossier_id`, `reason_codes` | correlation and display only                                                       |

The cardholder must see the amount (with the currency's exponent applied) and the merchant's
name before tapping. The event carries raw parameters, not a display: `amountMinor` must be
scaled by the currency's exponent (none for JPY, three places for BHD), and a merchant id is not a
name. The managed request Decionis sends Presence already carries the amount scaled by the
exponent; the merchant's name, from the issuer's lookup with an optional name the merchant
supplies, is build 3. Until it lands, the issuer app renders the parameters with the issuer's own
merchant lookup. Koard then establishes, inside its PCI scope, that the tapped card is the card
the issuer's `cardTokenRef` names; the result goes in `presence.token_match`.

## 2. The token

A compact JWS. Every listed check is enforced; a failure is a refusal with the code shown.

| Part                     | Rule                                                                                                                                     |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------- |
| header `alg`             | `EdDSA` (Ed25519)                                                                                                                        |
| header `typ`             | `decionis-presence-attestation+jwt`                                                                                                      |
| header `kid`             | a key id in Koard's JWKS; 1 to 200 characters, no whitespace                                                                             |
| `iss`                    | exactly the issuer in Koard's directory entry (for example `koard`); at most 100 characters; `presence` is reserved                      |
| `aud`                    | the event's `tenant_id`, as a single string, not an array (`PRESENCE_ATTESTATION_AUDIENCE_MISMATCH`)                                     |
| `sub`                    | an opaque cardholder or token reference, at most 200 characters; a value shaped like a card number is refused                            |
| `iat`, `exp`             | `exp` after `iat`, `exp - iat` at most 300 seconds; `iat` no more than 300 seconds in Decionis's future                                  |
| `jti`                    | unique per attestation, at most 200 characters                                                                                           |
| `intent_id`              | the event's `intent_id` (`PRESENCE_ATTESTATION_INTENT_MISMATCH`)                                                                         |
| `intent_hash`            | the event's `intent_hash`, `sha256:` and 64 lowercase hex characters                                                                     |
| `presence.method`        | `card_tap`; must be lowercase (`^[a-z][a-z0-9_.:-]*$`, at most 64)                                                                       |
| `presence.result`        | `VERIFIED` for an approving tap; `FAILED` for a decline, verified like any token and then refused as `PRESENCE_ATTESTATION_NOT_VERIFIED` |
| `presence.approver_role` | `cardholder`; lowercase, same pattern as `method`                                                                                        |
| optional                 | `presence.card_token_ref` (opaque, never a card number), `presence.token_match` and `presence.network_validated` (booleans)              |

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

## 4. How the request reaches Koard, and the answer reaches Decionis

**What Decionis does with Presence today.** A managed escalation is a row Decionis keeps per held
intent (`ManagedPresenceEscalation.ts`):

1. **Request.** Decionis calls Presence server to server, `POST /v1/authority-requests` (or
   `/v1/authority-chains` for an approval chain), with the authority requirement (selector,
   verification, expiry, and a presentation of title, description and display fields), the
   action context (the purchase as the approver sees it, amount scaled by the currency's
   exponent) and an idempotency key. It authenticates with a bearer service key it holds for
   Presence (`ManagedPresenceAuthorityClient.ts`). Presence then reaches the approver itself, by
   push to an enrolled device or by email.
2. **Status.** A scheduled worker reconciles a bounded batch of open escalations
   (`ManagedPresenceEscalationReconciliation.ts`, through
   `POST /v1/internal/execution-authority/managed-escalations/reconcile`): it reads
   `GET /v1/authority-requests/{id}` and acts on the ceremony status (`APPROVED`, `DENIED`,
   `EXPIRED`, `CANCELLED`, `UNDELIVERABLE`). A cancel is `DELETE`.
3. **Answer.** On `APPROVED`, Decionis fetches and verifies the signed proof itself; it never takes
   the answer from a callback. Presence may post a completion notice,
   `POST /v1/authority/presence-completions` (`presence.authority_completion/1`, authenticated
   with an organisation key that may write decisions), which only moves that escalation up the
   reconciliation queue and "produces no authority".
4. **Decision.** Decionis evaluates the intent again with the verified proof, and the bank's
   AgentSafe, polling `GET /v1/authority/escalations/{escalation_id}`, collects the grant or the
   refusal. `DENIED` ends the escalation as `REJECTED` (`PRESENCE_REJECTED`), which the outcome
   evidence states as the person's refusal.

**Koard's side is the same contract, as an admitted external provider.** Build 1 generalizes this
path so that a hold routed to `koard` with `CARD_TAP` is created at Koard instead of Presence,
with the same request, status, cancel and completion notice, and so that the proof Decionis
fetches on completion is Koard's signed attestation, verified against Koard's admitted JWKS
exactly as in section 2. A decline is the attestation with `result` `FAILED`, which Decionis maps
to the same `REJECTED` ending a Presence denial has; an unanswered request ends `EXPIRED`. To
agree while it is built: Koard's request endpoint (recorded beside the JWKS in the directory
entry), the credential Decionis uses to call it, and the credential Koard uses for the completion
notice (today that route takes an organisation key; a provider credential is part of build 1).
Today the managed path refuses a `CARD_TAP` requirement (`CEREMONY_REQUIREMENT_MISMATCH`).

**The interim path: through the issuer app.** Until builds 1 and 2 land, or for a bank whose
agents cannot yet use AgentSafe's managed path, the agent platform hands its held purchase (its
`ESCALATE_PENDING` answer, which carries the full intent) to the issuer app; Koard returns the
token to the issuer app's backend, which presents it to the bank's AgentSafe,
`POST /v1/escalations`, as an `OPERATOR` holding the scope `escalations.resume`:

```json
{ "mode": "ATTESTATION", "intent": { "...": "the exact captured intent" }, "attestation": "<JWS>" }
```

AgentSafe re-hashes the intent, sends the token to Decionis as evidence and keeps nothing of it.
The answer is `HELD_FOR_AUTHORIZATION` on `ALLOW`, or a fail-closed `BLOCK` with the refusal code.
AgentSafe has no lookup of a held purchase by intent id, so on this path whoever presents must
hold the full intent; the event carries only its id, hash and parameters.

On both paths Decionis then emits `authority.escalation_resolved` with the outcome and the
proof's facts, never the proof.

## 5. Decline, failure, abandonment and expiry

A declined, failed or expired tap blocks the purchase. The bank's card team takes no action on it.

- **The cardholder declines, or the card does not match:** sign the attestation with
  `presence.result` `FAILED`, so the block is explicit and evidenced. This matches the verifier: a
  `FAILED` token is checked for signature, bank and intent like any other, then refused as
  `PRESENCE_ATTESTATION_NOT_VERIFIED`, and the bank hears `authority.escalation_resolved` with
  `REFUSED` and that code. Two things do not match yet, and are build 4 (on the managed path, part
  of build 1): the outcome evidence states a refused attestation as a hold nobody answered, not as
  the cardholder's refusal, and the refusal does not close the hold, so a later `VERIFIED` token
  for the same intent would still release it. Until then, never sign `VERIFIED` for an intent you
  have signed `FAILED` for.
- **Abandonment and expiry:** the cardholder has five minutes; the purchase expires at
  `expires_at` (at most 300 seconds after capture) with no effect, and the agent must propose
  again. Send nothing, and never sign once `expires_at` has passed. On the managed path, report
  the request as expired.
- **Transport failure:** re-send the same token, never a new one. The same proof replays the same
  answer; once a grant exists, a different proof for the same intent is refused
  (`AUTHORITY_IDEMPOTENCY_CONFLICT`).

## 6. What never goes in a token, a log or an event

A card number (PAN or a device card number), expiry date, CVV, track or chip data, PIN data, or the
cardholder's name. `sub` and `card_token_ref` are opaque references; Decionis refuses either when
it is shaped like a card number. The purchase's terms are bound by `intent_hash`, not copied.

## 7. UAT

- A Decionis test organisation stands in for the bank, with a directory entry pointing at Koard's
  UAT JWKS, and Koard admitted.
- A bank-side AgentSafe in UAT, configured for enforcement. UAT starts on the interim path (a
  webhook subscriber for Koard and an `escalations.resume` operator for the issuer app's backend)
  and moves to the managed path when Decionis build 1 and AgentSafe build 2 land; the token is
  the same on both.
- Synthetic intents only: token references such as `tok_synthetic_card_a`, merchant ids such as
  `merchant_synthetic_1`, test cards from Koard's UAT environment. No customer data.
- A policy whose default holds every agent purchase for a Koard tap, plus the rule that releases a
  verified tap ([starter rules](./card-team-starter-rules.md), rule 10).
- **Prerequisite:** Decionis Core PR #1900 deployed. Before it, a held intent presented again with
  a verified proof replayed the cached `ESCALATE`, so no tap could release a hold.

## 8. Acceptance tests

From the joint design's "Koard + issuer app" and "Decionis + bank risk" rows:

| Test                                 | Pass when                                                                                                                                                                              |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The purchase shown to the cardholder | amount (scaled by the currency's exponent), currency and merchant name on screen match the request; the tap is answered within five minutes                                            |
| Proof bound to the card              | the issuer's card gives `token_match: true`; another card gives `false` or no token, and no `ALLOW`                                                                                    |
| Signed handoff                       | a valid token collected by Decionis through the managed request (interim: presented by the issuer app's backend) releases the hold: `HELD_FOR_AUTHORIZATION` and `escalation_resolved` |
| Decline, failure and abandonment     | `BLOCK` with no `ALLOW` ever: a declined or failed tap is a signed `FAILED` token (`PRESENCE_ATTESTATION_NOT_VERIFIED`); an abandoned one expires with no effect                       |
| Expiry                               | a token presented after the intent's `expires_at` is refused (`INTENT_EXPIRED`)                                                                                                        |
| Another intent or another bank       | `PRESENCE_ATTESTATION_INTENT_MISMATCH`; `PRESENCE_ATTESTATION_AUDIENCE_MISMATCH`                                                                                                       |
| Key rotation and revocation          | a new `kid` verifies within a minute of publication; a removed key is `PRESENCE_ATTESTATION_KEY_UNKNOWN`                                                                               |
| No card data                         | a card-number-shaped `sub` is `PRESENCE_ATTESTATION_MALFORMED`; logs and events carry no card number                                                                                   |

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
