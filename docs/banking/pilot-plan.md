# Agentic card authorization: joint pilot plan

For a bank's risk, card operations and platform teams. Decionis and Koard propose a pilot that
puts execution authorization in front of agent card purchases: the bank's card business team
writes the rules, the cardholder's tap decides what the rules hold, and autonomy grows one rule at
a time on evidence. The flow is [card-authorization.md](./card-authorization.md); the rules are
[card-team-starter-rules.md](./card-team-starter-rules.md); Koard's part is the
[attestation brief](./koard-attestation-brief.md).

## The problem

An agent bought the same thing several times: one approved transaction, repeated. Today a bank
has two answers for agent traffic, approve it in bulk or decline it in bulk, so either the repeats
go through with the genuine purchases or the genuine purchases are blocked with the repeats. What
is missing is a decision per purchase, taken before the card is submitted, that can ask the one
person who knows: the cardholder.

## Who runs what

| Party              | Runs                                                                                                                                                                      |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The agent platform | Proposes each purchase (`card.purchase`: card token reference, amount, currency, merchant) to the bank's AgentSafe, and waits before presenting the card.                 |
| AgentSafe, in bank | The open-source gateway. Holds the grant for an allowed purchase, matches the issuer's authorization to it, claims it once and records the result. Holds the stop.        |
| Decionis           | Evaluates the bank's versioned policy and issues one bound grant per allowed purchase, with a signed decision dossier. Hosted, dedicated to the bank, or run by the bank. |
| Koard              | The tap: the cardholder taps their own card in the issuer's app, and Koard signs that over the exact purchase. Koard is PCI-DSS verified on card terminals.               |
| The issuer         | Its real-time hook asks AgentSafe for a match before it decides; it keeps the final approve or decline, funds and fraud controls, and reports the result.                 |

The decision is taken before the authorization exists, because a person takes minutes and an
authorization has seconds. At the authorization the hook only matches and claims.

## Phases

| Phase                          | Weeks      | What happens                                                                                                                                                                                                                                                           | Exit                                                                                                                         |
| ------------------------------ | ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| 1. Integration in UAT          | 1 to 6     | AgentSafe in the bank's UAT; Decionis test organisation; Koard admitted; issuer hook connected; synthetic cards and merchants only. The joint test list: normal purchase, refusal, hold and tap, changed amount or merchant, expiry, duplicate claim, unknown outcome. | Every joint test passes; the hook's added latency measured on the bank's own link.                                           |
| 2. Shadow                      | 7 to 9     | The card team's rules run in `SHADOW` on production agent traffic: nothing is held or refused; every decision is recorded and compared with what the bank did.                                                                                                         | Per-rule shadow agreement and predicted hold volume accepted by risk and card operations.                                    |
| 3. One card range, with a stop | 10 to 12   | Holds for the cardholder's tap are enforced on one card range; everything else stays in shadow. The stop (`POST /v1/control/halt`) is rehearsed before the first enforced purchase.                                                                                    | False-hold and tap-completion figures inside the bars the bank set; no bypass of a required grant.                           |
| 4. Widen                       | 13 onwards | Refusals enforced where they earned it; low-risk allows widened; more ranges, one at a time.                                                                                                                                                                           | Each move approved by two people on the evidence in the [autonomy ladder](./card-team-starter-rules.md#the-autonomy-ladder). |

## What the bank provides

- **Token and merchant mapping.** The card token reference and merchant id the agent proposes
  must be the ones the issuer's authorization names, or nothing matches.
- **The issuer hook and its deadline.** Where the hook runs, its answer budget, and the hosting
  tier that fits it (budgets: 150 ms at the 99th percentile with the hosted authority in the same
  region, 300 ms across regions, 10 ms with a local claim at the edge; confirmed on the bank's
  link).
- **A `NO_MATCH` and timeout policy.** What the issuer does with an agent purchase that has no
  grant, or when the hook does not answer in time. Strict enforcement must not silently bypass a
  required grant.
- **Where a tap may wait.** Before the authorization (built first), in the fraud queue (needs a
  platform that can pend), or after it (evidence only).
- **Facts the starter rules need and nothing supplies today:** card history beyond ten minutes,
  whether this card has used this merchant before, the cardholder's local time. These are issuer
  facts, and carrying them into the evaluation is a build to agree.
- **Rule owners.** A named owner on the card business team for each rule, and a second approver
  from risk or card operations.
- **A test range.** UAT cards and a production card range for phase 3, and the platform team that
  holds the stop.
- **Separate identities.** The agent platform, the issuer hook (`cards.authorize`) and the issuer
  app's backend (`escalations.resume`) each get their own principal.

## Success measures

| Measure                    | Definition                                                                                                 | Target                        |
| -------------------------- | ---------------------------------------------------------------------------------------------------------- | ----------------------------- |
| Repeats caught             | agent repeats of an approved purchase that were held or refused, over all such repeats the bank identifies | **[bank sets: 100%]**         |
| False holds                | holds the cardholder released by tapping, over all holds                                                   | **[bank sets: at most 10%]**  |
| Tap completion             | holds released by a tap, over holds released, refused and unanswered                                       | **[bank sets: at least 80%]** |
| Added latency at the hook  | the hook's added answer time, 99th percentile, on the bank's link                                          | inside the agreed budget      |
| Bypass of a required grant | enforced-range agent purchases approved by the issuer with no claimed grant                                | zero                          |
| Evidence completeness      | enforced purchases with a decision dossier, a claim and a recorded issuer result                           | **[bank sets: at least 99%]** |

## Risks and current limits

- **Velocity is coarse.** `card_velocity` counts holds and claims per card in a fixed ten-minute
  window. It does not distinguish merchant or amount, so the first form of the repeat rule also
  holds a genuine second purchase on the same card. Per-process unless the shared Postgres hold
  store is used.
- **One pending purchase per card per merchant.** A second purchase while the first is held is
  refused by AgentSafe before any rule runs.
- **Split authorizations are not offered.** Incremental ones are, per deployment, within the
  grant's ceiling.
- **The intent comes from the agent platform.** An authorization with no grant is `NO_GRANT`
  unless the fraud-queue evaluation or the ISO 8583 interceptor is used.
- **The issuer result is structured JSON from an authenticated operator,** not an issuer-signed
  receipt.
- **`NO_MATCH` is not a decline** and does not prove the cardholder was absent; the issuer's policy
  decides what it means.
- **No prevented-loss figure.** The outcome meter counts a hold as prevented only on a person's
  confirmation that the purchase was a real problem, which this version does not record.
- **Rotating the hold key drains holds** instead of re-sealing them; rotate between bursts.
- **The tap's handoff needs one decision:** the issuer app's backend presents the tap with the full
  purchase intent, which the agent platform holds; how it reaches the backend is agreed in phase 1.

## Prerequisites on our side

- **Decionis Core PR #1900 deployed.** Before it, a held purchase presented again with a verified
  tap replayed the cached hold, so a tap could never release it.
- **Koard's attestation signer and published key set,** built to the
  [attestation brief](./koard-attestation-brief.md), and Koard's directory entry in Decionis.
- **A pilot bank** and its hosting tier: hosted, dedicated single-tenant, or self-managed under
  licence ([hosting tiers and key custody](../gateway/deployment.md#hosting-tiers-and-where-the-keys-live)).
