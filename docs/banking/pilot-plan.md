# Agentic card authorization: joint pilot plan

For a bank's risk, card operations and platform teams. Decionis and Koard propose a pilot that
puts execution authorization in front of agent card purchases: the bank's card business team
writes the rules, the cardholder's tap answers for the card owner, the business rules still apply
after the tap, and autonomy grows one rule at a time on evidence. The flow is
[card-authorization.md](./card-authorization.md); the rules are
[card-team-starter-rules.md](./card-team-starter-rules.md); Koard's part is the
[attestation brief](./koard-attestation-brief.md).

## The problem

An agent bought the same thing several times: one approved transaction, repeated. Today a bank
has two answers for agent traffic, approve it in bulk or decline it in bulk, so either the repeats
go through with the genuine purchases or the genuine purchases are blocked with the repeats. What
is missing is a decision per purchase, taken before the card is submitted, that can ask the one
person who knows, the cardholder, and still apply the bank's business rules to the answer.

## The pilot's design: Decionis in the agent's execution path

The agent's purchase goes through the bank's AgentSafe before the card is presented. AgentSafe
holds it; Decionis evaluates the card team's rules and decides:

1. **`ALLOW`**: the grant is held for the issuer's hook, which matches and claims it when the
   authorization arrives.
2. **`BLOCK`**: nothing is held; the agent never presents the card.
3. **`ESCALATE` to the cardholder**: Decionis sends the tap request to Koard the same way it
   sends an approval request to Decionis Presence, and collects Koard's signed answer the same
   way. The cardholder has five minutes. A declined, failed or expired tap is a `BLOCK`.
4. **After a verified tap, the business rules run again** on the same purchase: `ALLOW`,
   `BLOCK`, or `ESCALATE` to the card business team, whose member approves through Decionis
   Presence.

There are two presence providers, one per kind of authority:

| Presence provider | Proves                                                                                       |
| ----------------- | -------------------------------------------------------------------------------------------- |
| Koard             | The card owner's authorization: the cardholder tapped their own card for this purchase.      |
| Decionis Presence | The business authorization: a card team member approved a tap-approved purchase policy held. |

The card team's job is to author and review the policy, and to approve the post-tap escalations.
It takes no action on a declined, failed or expired tap.

This is the design to build to. It needs builds on the Decionis, AgentSafe and Koard sides,
listed [below](#builds-needed). Decionis already runs this exact pattern for Decionis Presence
(the managed escalation): it keeps the hold, asks Presence server to server, reconciles the
answer, verifies the proof, re-evaluates and hands AgentSafe the grant or the refusal. The main
build is to let an admitted external provider stand where Presence stands.

### The interim path

For UAT before those builds land, or for a bank whose agents cannot yet be routed through
AgentSafe's managed path: the agent platform hands the held purchase (its `ESCALATE_PENDING`
answer, which carries the full intent) to the issuer app; the issuer app runs the Koard tap and
presents Koard's signed tap to the bank's AgentSafe (`POST /v1/escalations`, as an operator
holding `escalations.resume`); Decionis decides. This works with the code that exists today once
Core PR #1900 is deployed, with post-tap rules limited to `ALLOW` and `BLOCK`.

## Who runs what

| Party              | Pilot's design                                                                                                                                                                                 | Interim path                                                                           |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| The agent platform | Proposes each `card.purchase` to the bank's AgentSafe and waits for the held execution to be released or refused.                                                                              | Proposes, then hands the `ESCALATE_PENDING` intent to the issuer app and waits.        |
| AgentSafe, in bank | Holds the purchase, waits on the Decionis escalation, holds the grant for the issuer's hook, claims once, records the result; the stop.                                                        | The same, and accepts the tap from the issuer app's backend on `POST /v1/escalations`. |
| Decionis           | Evaluates policy; sends the tap request to Koard and a post-tap review to Decionis Presence; verifies each proof; re-evaluates; grants or blocks.                                              | Evaluates policy; verifies the tap AgentSafe forwards; re-evaluates; grants or blocks. |
| Koard              | Serves the tap request as Presence serves an approval request; runs the tap in the issuer app; answers with a signed `VERIFIED` or `FAILED`.                                                   | Runs the tap in the issuer app and returns the signed tap to the issuer app's backend. |
| Decionis Presence  | Runs the card team member's approval of a post-tap escalation.                                                                                                                                 | Not used.                                                                              |
| The card team      | Authors and reviews the rules; approves post-tap escalations.                                                                                                                                  | Authors and reviews the rules.                                                         |
| The issuer         | Its real-time hook asks AgentSafe for a match; it keeps the final approve or decline, funds and fraud controls; reports the result; its merchant lookup names the merchant for the cardholder. | The same; its app's backend also presents the tap.                                     |

The decision is taken before the authorization exists, because a person takes minutes and an
authorization has seconds. At the authorization the hook only matches and claims.

## How long a purchase can wait

| Clock                                     | Today                                                                                                                                                               |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The purchase intent                       | At most 300 seconds from capture (Decionis `MAX_LIFETIME_MS`; `agentsafe serve` caps `EXECUTOR_INTENT_TTL_SECONDS` at 300). Every hold, tap and grant ends with it. |
| The cardholder's tap                      | Five minutes, inside the intent's window; a single managed ceremony is also capped at five minutes.                                                                 |
| Koard's signed tap                        | Lifetime at most 300 seconds, accepted up to 300 seconds past `exp`; the intent's expiry is the tighter bound.                                                      |
| A managed escalation that names no person | Up to seven days in Decionis, for a policy-routed approval (an approval chain); `agentsafe serve` cannot yet ask for more than 300 seconds.                         |
| The held grant                            | Never outlives the intent; the issuer's authorization must arrive before it expires.                                                                                |
| Fraud-queue `PENDING`                     | Until the intent's `expires_at`.                                                                                                                                    |

The tap fits the 300-second window. Only the card team's post-tap review may need longer, which
is build 6.

## Builds needed

| #   | Build                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Owner repo                | Rough size     | Blocks the pilot?                                                                                  |
| --- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------- | -------------- | -------------------------------------------------------------------------------------------------- |
| 0   | The fix that lets a tap release a hold (a held intent re-presented with a verified proof was answered with the cached `ESCALATE`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | Decionis (PR #1900, open) | done; deploy   | Yes, both designs                                                                                  |
| 1   | Generalize managed escalation so an admitted external presence provider (Koard, `CARD_TAP`) is reached and answers exactly like Decionis Presence: a provider client beside the Presence one (create, status, cancel), the provider's request endpoint and credential in its directory entry, a provider-authenticated completion notice, the attestation verified as the proof, and Koard's decline mapped to Presence's `REJECTED`. The escalation store, reconciliation worker, status route and re-evaluation exist; today the managed path refuses `CARD_TAP` (`CEREMONY_REQUIREMENT_MISMATCH`). | Decionis                  | about 1 week   | Yes, pilot's design                                                                                |
| 2   | AgentSafe asks for a managed escalation for a card tap and waits on it, instead of handing back an `ATTESTATION` handoff; in managed mode it sends the rule's routing, not the deployment's configured ceremony. Managed polling exists.                                                                                                                                                                                                                                                                                                                                                              | AgentSafe                 | 3 to 5 days    | Yes, pilot's design                                                                                |
| 3   | The cardholder's display: the merchant's name from the issuer's lookup, with an optional name the merchant supplies (labelled as such), and the category, added to the request the approver sees. The managed request already scales the amount by the currency's exponent; `card.purchase` has no merchant name and the event carries only raw parameters.                                                                                                                                                                                                                                           | AgentSafe, Decionis, bank | 3 to 5 days    | Yes, pilot's design; the interim issuer app renders its own                                        |
| 4   | A declined tap closes the hold and is evidenced as the cardholder's refusal. Today a signed `FAILED` tap is refused before policy runs and stated as a hold nobody answered, and a later verified tap could still release the purchase. On the managed path this comes with build 1.                                                                                                                                                                                                                                                                                                                  | Decionis, AgentSafe       | 1 to 2 days    | Before phase 3 on the interim path; meanwhile Koard never re-signs                                 |
| 5   | Tap, then team, on one purchase: after a verified tap, a post-tap `ESCALATE` to the card team gets a Presence escalation of its own, and the team's evaluation still carries the tap's facts (today each evaluation carries one approval, and AgentSafe returns no new handoff).                                                                                                                                                                                                                                                                                                                      | Decionis, AgentSafe       | 1 to 1.5 weeks | No: the first range runs post-tap rules as `ALLOW` and `BLOCK`; team review turns on when it lands |
| 6   | A longer window for the card team's post-tap review only: let `agentsafe serve` ask for the managed, policy-routed window (the library already supports up to seven days). The tap itself fits five minutes.                                                                                                                                                                                                                                                                                                                                                                                          | AgentSafe                 | 1 to 2 days    | Only with build 5, for reviews longer than the purchase's window                                   |
| 7   | Per-merchant and per-amount repeat counts beside `card_velocity`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | AgentSafe                 | 2 to 3 days    | No; the per-card rule works, with more false holds                                                 |
| 8   | Issuer facts in the evaluation: merchant seen for this card, cardholder local time, home currency.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | Decionis, AgentSafe, bank | 1 to 2 weeks   | No                                                                                                 |
| 9   | Policy's top-level `amount` derived by the currency's exponent instead of `amountMinor / 100`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Decionis                  | under a day    | No; the rules use `amountMinor`                                                                    |
| 10  | Koard: the attestation signer (`VERIFIED` and `FAILED`) and published key set; the authority-request API Presence offers (create, status, cancel) and the completion notice.                                                                                                                                                                                                                                                                                                                                                                                                                          | Koard                     | Koard to size  | Yes; the signer and keys for both designs, the API for the pilot's design                          |

## Phases

| Phase                          | Weeks      | What happens                                                                                                                                                                                                                                                                                                                                                                   | Exit                                                                                                                         |
| ------------------------------ | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------- |
| 1. Integration in UAT          | 1 to 6     | Builds 1 to 4 land; until they do, UAT runs on the interim path. AgentSafe in the bank's UAT; Decionis test organisation; Koard admitted; issuer hook connected; synthetic cards and merchants only. Joint tests: normal purchase, refusal, tap approved, tap declined, tap abandoned, post-tap refusal, changed amount or merchant, expiry, duplicate claim, unknown outcome. | Every joint test passes on the pilot's design; the hook's added latency measured on the bank's own link.                     |
| 2. Shadow                      | 7 to 9     | The card team's rules run in `SHADOW` on production agent traffic: nothing is held or refused; every decision is recorded and compared with what the bank did.                                                                                                                                                                                                                 | Per-rule shadow agreement and predicted hold volume accepted by risk and card operations.                                    |
| 3. One card range, with a stop | 10 to 12   | Holds for the cardholder's tap are enforced on one card range, with post-tap rules limited to `ALLOW` and `BLOCK`; everything else stays in shadow. The stop (`POST /v1/control/halt`) is rehearsed before the first enforced purchase.                                                                                                                                        | False-hold and tap-completion figures inside the bars the bank set; no bypass of a required grant.                           |
| 4. Widen                       | 13 onwards | Post-tap team review turns on when build 5 lands; decisions move from the tap and the team to the tap alone to policy alone where they earned it; refusals enforced; more ranges, one at a time.                                                                                                                                                                               | Each move approved by two people on the evidence in the [autonomy ladder](./card-team-starter-rules.md#the-autonomy-ladder). |

## What the bank provides

- **Token and merchant mapping.** The card token reference and merchant id the agent proposes
  must be the ones the issuer's authorization names, or nothing matches; and a merchant lookup
  that names the merchant for the cardholder's screen.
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
  and, for post-tap review, members assigned to the card team role in the Decionis workspace,
  with the turnaround they can commit to.
- **A test range.** UAT cards and a production card range for phase 3, and the platform team that
  holds the stop.
- **Separate identities.** The agent platform, the issuer hook (`cards.authorize`) and, on the
  interim path, the issuer app's backend (`escalations.resume`) each get their own principal.

## Success measures

| Measure                    | Definition                                                                                                 | Target                        |
| -------------------------- | ---------------------------------------------------------------------------------------------------------- | ----------------------------- |
| Repeats caught             | agent repeats of an approved purchase that were held or refused, over all such repeats the bank identifies | **[bank sets: 100%]**         |
| False holds                | holds the cardholder released by tapping, over all holds                                                   | **[bank sets: at most 10%]**  |
| Tap completion             | holds answered by a tap (approved or declined) within five minutes, over all holds sent to the cardholder  | **[bank sets: at least 80%]** |
| Team turnaround            | once build 5 is on: time from a post-tap escalation to the team's decision, 90th percentile                | **[bank sets]**               |
| Added latency at the hook  | the hook's added answer time, 99th percentile, on the bank's link                                          | inside the agreed budget      |
| Bypass of a required grant | enforced-range agent purchases approved by the issuer with no claimed grant                                | zero                          |
| Evidence completeness      | enforced purchases with a decision dossier, a claim and a recorded issuer result, or a recorded block      | **[bank sets: at least 99%]** |

## Risks and current limits

- **Velocity is coarse.** `card_velocity` counts holds and claims per card in a fixed ten-minute
  window. It does not distinguish merchant or amount, so the first form of the repeat rule also
  holds a genuine second purchase on the same card. Per-process unless the shared Postgres hold
  store is used.
- **One pending purchase per card per merchant.** A second purchase while the first is held is
  refused by AgentSafe before any rule runs.
- **A decline is not yet evidenced as one** (build 4): until it lands, a declined tap blocks the
  purchase but is recorded as a hold nobody answered.
- **One approval per evaluation.** Until build 5, a post-tap rule can allow or refuse, but cannot
  send a tap-approved purchase to the card team.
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
- **Builds 1 to 4** for the pilot's design; the interim path needs only build 4, before phase 3.
- **Koard's build 10,** to the [attestation brief](./koard-attestation-brief.md), and Koard's
  directory entry in Decionis.
- **A pilot bank** and its hosting tier: hosted, dedicated single-tenant, or self-managed under
  licence ([hosting tiers and key custody](../gateway/deployment.md#hosting-tiers-and-where-the-keys-live)).

## Still open

- **Koard's request API and credentials.** The endpoint Decionis calls to create, read and cancel a
  tap request, the credential it uses, and the provider credential Koard uses for the completion
  notice: agreed while build 1 is built.
- **The issuer's merchant lookup.** Where it runs, how Decionis or AgentSafe reaches it, and how a
  merchant-supplied name is shown beside the issuer's.
- **How Koard establishes `token_match`** (the tapped card is the card the issuer's token names),
  and whether the bank's release rule requires it.
- **How the first range is scoped on the agent path.** `binRanges` scopes only the ISO 8583
  interceptor; the choice is an enforcing AgentSafe for the range beside a shadow one, or a token
  reference list in the policy.
- **How long Koard keeps a retired signing key published** (Decionis looks it up again at claim).
- **The card team's turnaround,** which decides whether post-tap review needs build 6.
