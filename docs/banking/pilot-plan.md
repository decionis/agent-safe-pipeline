# Agentic card authorization: joint pilot plan

For a bank's risk, card operations and platform teams. Decionis and Koard propose a pilot that
puts execution authorization in front of agent card purchases: the bank's card business team
writes the rules, the cardholder's tap or the card team decides what the rules hold, and autonomy
grows one rule at a time on evidence. The flow is [card-authorization.md](./card-authorization.md);
the rules are [card-team-starter-rules.md](./card-team-starter-rules.md); Koard's part is the
[attestation brief](./koard-attestation-brief.md).

## The problem

An agent bought the same thing several times: one approved transaction, repeated. Today a bank
has two answers for agent traffic, approve it in bulk or decline it in bulk, so either the repeats
go through with the genuine purchases or the genuine purchases are blocked with the repeats. What
is missing is a decision per purchase, taken before the card is submitted, that can ask the one
person who knows: the cardholder, and, when the cardholder's answer is not enough, the bank's card
business team.

## The pilot's design: Decionis in the agent's execution path

The agent's purchase goes through the bank's AgentSafe before the card is presented. AgentSafe
holds it; Decionis evaluates the card team's rules and decides:

1. **`ALLOW`**: the grant is held for the issuer's hook, which matches and claims it when the
   authorization arrives.
2. **`BLOCK`**: nothing is held; the agent never presents the card.
3. **`ESCALATE` to the cardholder**: Decionis sends the approval request to Koard, Koard runs the
   tap in the issuer's app and returns the signed tap to Decionis by intent id. Decionis
   re-evaluates the purchase it already holds and AgentSafe releases or refuses the held
   execution. Neither Koard nor the issuer app ever handles the purchase intent itself.
4. **`ESCALATE` to the card business team**: where a rule says so, or when a tap is declined,
   fails or expires, Decionis asks the bank's card team (a role in the Decionis workspace, proved
   through Decionis Presence), and the team's decision gates the execution the same way.

This is the design to build to. It needs builds on the Decionis, AgentSafe and Koard sides,
listed [below](#builds-needed); Decionis Core already stores every intent by id and already runs
this pattern for bank roles (the managed escalation), so the work extends existing paths.

### The interim path

For UAT before those builds land, or for a bank whose agents cannot yet be routed through
AgentSafe's managed path: the agent platform hands the held purchase (its `ESCALATE_PENDING`
answer, which carries the full intent) to the issuer app; the issuer app runs the Koard tap and
presents Koard's signed tap to the bank's AgentSafe (`POST /v1/escalations`, as an operator
holding `escalations.resume`); Decionis decides. This works with the code that exists today once
Core PR #1900 is deployed. Escalation to the card team works on this path only as a rule's
alternative to the tap, within the five-minute intent window and, in a deployment that also has
tap rules, to the one approver direct escalation is configured with.

## Who runs what

| Party              | Target design                                                                                                                           | Interim path                                                                           |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| The agent platform | Proposes each `card.purchase` to the bank's AgentSafe and waits for the held execution to be released or refused.                       | Proposes, then hands the `ESCALATE_PENDING` intent to the issuer app and waits.        |
| AgentSafe, in bank | Holds the purchase, waits on the Decionis escalation, holds the grant for the issuer's hook, claims once, records the result; the stop. | The same, and accepts the tap from the issuer app's backend on `POST /v1/escalations`. |
| Decionis           | Evaluates policy; sends the approval request to Koard or the card team; verifies the tap or the team's proof; re-evaluates; grants.     | Evaluates policy; verifies the tap AgentSafe forwards; re-evaluates; grants.           |
| Koard              | Receives the approval request, runs the tap in the issuer app, returns the signed tap to Decionis by intent id.                         | Runs the tap in the issuer app and returns the signed tap to the issuer app's backend. |
| The card team      | Writes the rules; reviews the purchases its rules send to it, in Decionis Presence.                                                     | Writes the rules; one configured approver reviews, within five minutes.                |
| The issuer         | Its real-time hook asks AgentSafe for a match; it keeps the final approve or decline, funds and fraud controls; reports the result.     | The same; its app's backend also presents the tap.                                     |

The decision is taken before the authorization exists, because a person takes minutes and an
authorization has seconds. At the authorization the hook only matches and claims.

## How long a purchase can wait

| Clock                                     | Today                                                                                                                                                               |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The purchase intent                       | At most 300 seconds from capture (Decionis `MAX_LIFETIME_MS`; `agentsafe serve` caps `EXECUTOR_INTENT_TTL_SECONDS` at 300). Every hold, tap and grant ends with it. |
| A managed escalation that names no person | Up to seven days in Decionis, for a policy-routed approval (an approval chain); `agentsafe serve` cannot yet ask for more than 300 seconds.                         |
| The escalation itself                     | The rule's `expires_in_seconds`, bounded by the intent; a single managed Presence ceremony at most five minutes.                                                    |
| Koard's signed tap                        | Lifetime at most 300 seconds, accepted up to 300 seconds past `exp`; the intent's expiry is the tighter bound.                                                      |
| The held grant                            | Never outlives the intent; the issuer's authorization must arrive before it expires.                                                                                |
| Fraud-queue `PENDING`                     | Until the intent's `expires_at`.                                                                                                                                    |

A card team review that takes longer than five minutes therefore needs the longer managed window
on the AgentSafe side (build 5 below).

## Builds needed

| #   | Build                                                                                                                                                                                                                                                                                                                                                                                   | Owner repo                | Rough size    | Blocks the pilot?                                          |
| --- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------- | ------------- | ---------------------------------------------------------- |
| 0   | The fix that lets a tap release a hold (a held intent re-presented with a verified proof was answered with the cached `ESCALATE`).                                                                                                                                                                                                                                                      | Decionis (PR #1900, open) | done; deploy  | Yes, both designs                                          |
| 1   | Provider-routed managed escalation: when a rule routes to an admitted provider, Decionis keeps the hold, sends the provider the approval request, accepts the signed tap by intent id on a provider-authenticated route, re-evaluates and marks the escalation ready. Today the managed path accepts only Presence passkey ceremonies (`CEREMONY_REQUIREMENT_MISMATCH` for `CARD_TAP`). | Decionis                  | 1 to 2 weeks  | Yes, target design                                         |
| 2   | AgentSafe asks for a managed escalation for a card tap and waits on it, instead of handing back an `ATTESTATION` handoff; in managed mode it sends the rule's routing, not the deployment's configured ceremony.                                                                                                                                                                        | AgentSafe                 | about 1 week  | Yes, target design                                         |
| 3   | A cardholder display for card purchases: amount formatted by the currency's exponent, merchant name, category. The event carries raw parameters (`amountMinor`, `currency`, `merchantId`, `mcc`); display fields are built only for managed Presence ceremonies and have no merchant; `card.purchase` has no merchant-name field.                                                       | Decionis, AgentSafe       | 2 to 4 days   | Yes, target design; the interim issuer app renders its own |
| 4   | Card team fallback: on a declined, failed or expired tap, route the same hold to the card team role. `fallback_role_ids` is in the requirement schema but nothing acts on it, a failed tap is refused before policy sees it, and an expired intent cannot be revived.                                                                                                                   | Decionis                  | 1 to 2 weeks  | No; rules can route straight to the team meanwhile         |
| 5   | Longer intent windows for card team review: let `agentsafe serve` ask for the managed, policy-routed window (the library already supports up to seven days).                                                                                                                                                                                                                            | AgentSafe                 | 1 to 2 days   | Only for reviews longer than five minutes                  |
| 6   | Tap, then team: after a tap, a second `ESCALATE` to a bank role returns no new handoff from AgentSafe, and each evaluation carries one approval, so "tap and team" cannot both be required.                                                                                                                                                                                             | AgentSafe, Decionis       | about 1 week  | No                                                         |
| 7   | Per-merchant and per-amount repeat counts beside `card_velocity`.                                                                                                                                                                                                                                                                                                                       | AgentSafe                 | 2 to 3 days   | No; the per-card rule works, with more false holds         |
| 8   | Issuer facts in the evaluation: merchant seen for this card, cardholder local time, home currency.                                                                                                                                                                                                                                                                                      | Decionis, AgentSafe, bank | 1 to 2 weeks  | No                                                         |
| 9   | `amount` derived by the currency's exponent instead of `amountMinor / 100`.                                                                                                                                                                                                                                                                                                             | Decionis                  | under a day   | No; the rules use `amountMinor`                            |
| 10  | Koard's attestation signer and published key set; for the target design, an endpoint for Decionis's approval request and a call returning the tap by intent id.                                                                                                                                                                                                                         | Koard                     | Koard to size | Yes, both designs                                          |

## Phases

| Phase                          | Weeks      | What happens                                                                                                                                                                                                                                                                                                                                 | Exit                                                                                                                         |
| ------------------------------ | ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| 1. Integration in UAT          | 1 to 6     | Builds 1 to 3 land; until they do, UAT runs on the interim path. AgentSafe in the bank's UAT; Decionis test organisation; Koard admitted; issuer hook connected; synthetic cards and merchants only. Joint tests: normal purchase, refusal, hold and tap, team review, changed amount or merchant, expiry, duplicate claim, unknown outcome. | Every joint test passes on the target design; the hook's added latency measured on the bank's own link.                      |
| 2. Shadow                      | 7 to 9     | The card team's rules run in `SHADOW` on production agent traffic: nothing is held or refused; every decision is recorded and compared with what the bank did.                                                                                                                                                                               | Per-rule shadow agreement and predicted hold volume accepted by risk and card operations.                                    |
| 3. One card range, with a stop | 10 to 12   | Holds for the card team or the cardholder's tap are enforced on one card range; everything else stays in shadow. The stop (`POST /v1/control/halt`) is rehearsed before the first enforced purchase.                                                                                                                                         | False-hold, tap-completion and team-turnaround figures inside the bars the bank set; no bypass of a required grant.          |
| 4. Widen                       | 13 onwards | Decisions move from the team to the tap to automatic where they earned it; refusals enforced; more ranges, one at a time.                                                                                                                                                                                                                    | Each move approved by two people on the evidence in the [autonomy ladder](./card-team-starter-rules.md#the-autonomy-ladder). |

## What the bank provides

- **Token and merchant mapping.** The card token reference and merchant id the agent proposes
  must be the ones the issuer's authorization names, or nothing matches; and a merchant name for
  the cardholder's screen.
- **The issuer hook and its deadline.** Where the hook runs, its answer budget, and the hosting
  tier that fits it (budgets: 150 ms at the 99th percentile with the hosted authority in the same
  region, 300 ms across regions, 10 ms with a local claim at the edge; confirmed on the bank's
  link).
- **A `NO_MATCH` and timeout policy.** What the issuer does with an agent purchase that has no
  grant, or when the hook does not answer in time. Strict enforcement must not silently bypass a
  required grant.
- **Where a tap may wait.** Before the authorization (the pilot's design), in the fraud queue
  (needs a platform that can pend), or after it (evidence only).
- **Facts the starter rules need and nothing supplies today:** card history beyond ten minutes,
  whether this card has used this merchant before, the cardholder's local time (build 8).
- **The card team.** A named owner for each rule, a second approver from risk or card operations,
  and the reviewers assigned to the card team role in the Decionis workspace, with the turnaround
  they can commit to.
- **A test range.** UAT cards and a production card range for phase 3, and the platform team that
  holds the stop.
- **Separate identities.** The agent platform, the issuer hook (`cards.authorize`) and, on the
  interim path, the issuer app's backend (`escalations.resume`) each get their own principal.

## Success measures

| Measure                    | Definition                                                                                                 | Target                        |
| -------------------------- | ---------------------------------------------------------------------------------------------------------- | ----------------------------- |
| Repeats caught             | agent repeats of an approved purchase that were held or refused, over all such repeats the bank identifies | **[bank sets: 100%]**         |
| False holds                | holds released by the cardholder or the team, over all holds                                               | **[bank sets: at most 10%]**  |
| Tap completion             | holds released by a tap, over holds released, refused and unanswered                                       | **[bank sets: at least 80%]** |
| Team turnaround            | time from a hold routed to the card team to its decision, 90th percentile                                  | **[bank sets: 4 minutes]**    |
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
- **Five minutes, unless managed.** A purchase waits at most five minutes for a tap or a review
  until build 5 lands; a card team review has to fit inside that window.
- **One approval per evaluation.** A rule can send a purchase to the tap or to the team, but
  cannot require both (build 6).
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

## Prerequisites on our side

- **Decionis Core PR #1900 deployed.** Before it, a held purchase presented again with a verified
  tap replayed the cached hold, so a tap could never release it.
- **Builds 1 to 3** for the target design; the interim path needs none of them.
- **Koard's attestation signer and published key set,** built to the
  [attestation brief](./koard-attestation-brief.md), and Koard's directory entry in Decionis.
- **A pilot bank** and its hosting tier: hosted, dedicated single-tenant, or self-managed under
  licence ([hosting tiers and key custody](../gateway/deployment.md#hosting-tiers-and-where-the-keys-live)).
