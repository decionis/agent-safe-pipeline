# Starter rules for a bank's card business team

Plain-English rules a card business team can enter in the Decionis Policy Writer for the joint
pilot with Koard. There are two presence providers. Koard proves the cardholder's authorization:
the cardholder taps their own card in the issuer's app, and Koard signs that tap over the exact
purchase. Decionis Presence proves the business authorization: a member of the card team approves
a purchase that policy still escalates after the tap. The card team's job is to author and review
these rules, and to approve those post-tap escalations; it takes no action on a tap that was
declined, failed or expired, which is a `BLOCK`. The Policy Writer turns each
sentence into a policy proposal, a second person approves it, and the policy runs in `SHADOW`
before it enforces anything. The flow these rules govern is [card-authorization.md](./card-authorization.md);
what Koard builds is the [attestation brief](./koard-attestation-brief.md); the bank-facing plan is
the [pilot plan](./pilot-plan.md).

Every threshold, list and window below is a placeholder, written **[bank sets: example]**. The
examples are synthetic and illustrate the shape only; the card team replaces each one before the
proposal is approved.

## The problem these rules answer first

An agent performed the same, already approved transaction several times. A bank that can only
bulk-approve or bulk-decline agent traffic either blocks the genuine purchases with the repeats or
approves the repeats with the genuine purchases. These rules do neither: a repeat is held for the
cardholder's tap, a clearly bad purchase is refused, a low-risk purchase goes through, and a
tap-approved purchase still meets the business rules, which may allow it, refuse it or send it to
the card team. The card team moves each rule up a stage only when the evidence supports it.

## What the policy sees

A rule can only read what reaches the evaluation. For an agent's `card.purchase`, that is the
intent AgentSafe captures inside the bank and the facts Decionis adds. The paths below are the
fact paths a rule names; they were checked against AgentSafe's `TrustedExecutorService`,
`CardPurchase.ts` and `CardFlow.test.ts`, and against the Decionis authority's request mapping.

| Fact path                                                 | What it is                                                                                                                         | Supplied by                                   |
| --------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------- |
| `agent_safe.action.type`                                  | `card.purchase`                                                                                                                    | the agent's proposal                          |
| `agent_safe.action.parameters.cardTokenRef`               | the issuer's token reference for the card, never a card number                                                                     | the agent's proposal                          |
| `agent_safe.action.parameters.amountMinor`                | the ceiling, in minor units of the currency                                                                                        | the agent's proposal                          |
| `agent_safe.action.parameters.currency`                   | ISO 4217 code; a currency AgentSafe has no exponent for is refused                                                                 | the agent's proposal                          |
| `agent_safe.action.parameters.merchantId`                 | the merchant id, as the issuer's authorization will name it                                                                        | the agent's proposal                          |
| `agent_safe.action.parameters.mcc`                        | the merchant category code; optional, so a rule must not assume it is there                                                        | the agent's proposal                          |
| `agent_safe.actor.id`, `agent_safe.actor.type`            | the agent the purchase is for, as the bank's AgentSafe configured the proposing principal                                          | AgentSafe configuration                       |
| `caller_principal`                                        | the AgentSafe principal that proposed                                                                                              | AgentSafe                                     |
| `agent_safe.captured_at`                                  | when the intent was captured, an ISO 8601 UTC time                                                                                 | AgentSafe                                     |
| `card_velocity.holds`, `card_velocity.claims`             | how many purchases were held for this card, and how many authorizations claimed one, in the last `card_velocity.window_seconds`    | AgentSafe, counted per card                   |
| `card_velocity.window_seconds`                            | `600`, fixed                                                                                                                       | AgentSafe                                     |
| `agent_safe.human_approval.*`                             | after a tap: `verified`, `provider`, `method`, `approver_role`, `subject`, `attestation_id`, and `token_match` when Koard sends it | Decionis, from Koard's verified attestation   |
| `agent_safe.signed_signals.card_delegation.covers_intent` | a standing permission (Tap to Authenticate) covers this purchase: action, agent, amount, currency and card                         | Decionis, from Koard's verified signed signal |

Two cautions on reading these:

- **Write amounts in minor units with the currency.** The authority also derives a top-level
  `amount` as `amountMinor / 100`, whatever the currency's exponent, so it is wrong for JPY (no
  minor unit) or BHD (three places). Every ceiling below pairs `amountMinor` with a currency.
- **`card_velocity` counts per card, in one window of ten minutes.** It does not say whether the
  earlier purchases were at the same merchant or for the same amount. With the default in-memory
  hold store it counts what one AgentSafe process saw; with `EXECUTOR_CARD_HOLDS_STORE=postgres`
  every replica shares the count.

AgentSafe also refuses one case before any rule runs: a second purchase on the same card at the
same merchant while the first is still held and unspent is `409 CARD_GRANT_ALREADY_HELD`. That
refusal is the host's, not the policy's, and it is not a decision the outcome meter counts.

## The rules

Each rule gives the sentence as the card team would write it, the read-back Decionis gives before
the proposal is submitted, the verdict and the stage at which it starts (see the
[autonomy ladder](#the-autonomy-ladder)). There are four verdict paths:

| Verdict path                        | In the policy                                                                                                                                                                                   |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ALLOW`                             | the grant is held for the issuer's hook                                                                                                                                                         |
| Hold for a Koard tap                | `ESCALATE`, selector `{ "kind": "ROLE", "role_id": "CARDHOLDER" }`, verification `{ "provider": "koard", "methods": ["CARD_TAP"], "level": "STANDARD" }`                                        |
| After a tap, hold for the card team | `ESCALATE`, selector `{ "kind": "ROLE", "role_id": "CARD_OPERATIONS" }` (**[bank names the role]**), verification through Decionis Presence: `{ "methods": ["WEBAUTHN"], "level": "STANDARD" }` |
| `BLOCK`                             | nothing is held; the agent never presents the card                                                                                                                                              |

One escalation is either a tap or a team approval: Decionis refuses a requirement that mixes a
provider's `CARD_TAP` with a Presence ceremony. The team is asked only about a purchase the
cardholder already approved ([rule 10](#10-the-tap-and-what-follows-it)).

### 1. A repeat on the same card is held for the cardholder

> When an agent asks to use a card that already completed an agent purchase in the last ten
> minutes, hold the purchase until the cardholder taps their card.

- **Read-back:** `agent_safe.action.type` is `card.purchase` and `card_velocity.claims` is at
  least **[bank sets: 1]**.
- **Verdict:** hold for a Koard tap.
- **Starts at:** stage 1.
- **What it cannot tell yet:** whether the earlier purchase was at the same merchant or for the
  same amount, so a genuine second purchase at another merchant is also held. The precise form of
  Koard's example ("same card, same merchant, same amount within N minutes") needs per-merchant
  and per-amount counts. AgentSafe already keys holds by card and merchant, so these are a
  natural extension of `card_velocity` (for example `same_merchant_claims` and
  `same_amount_claims`), but they are a new AgentSafe build, not a fact today.

### 2. A burst is held, and a runaway burst is refused

> When an agent has had three or more purchases held on one card in ten minutes, hold the next
> one for the cardholder's tap. At ten or more, refuse it.

- **Read-back:** `card_velocity.holds` is at least **[bank sets: 3]**, hold; at least
  **[bank sets: 10]**, refuse.
- **Verdict:** hold for a Koard tap; `BLOCK` above the second threshold.
- **Starts at:** the hold at stage 1; the refusal at stage 2.

### 3. Amount ceilings

> Agent purchases above USD 250.00 need the cardholder's tap. Agent purchases above USD 2,000.00
> are refused.

- **Read-back:** `agent_safe.action.parameters.currency` is `USD` and `amountMinor` is greater
  than **[bank sets: 25000]**, hold; greater than **[bank sets: 200000]**, refuse. One pair of
  thresholds per currency the bank accepts.
- **Verdict:** hold for a Koard tap; `BLOCK` above the second ceiling.
- **Starts at:** the hold at stage 1; the refusal at stage 2. AgentSafe's own host ceilings
  (`HardLimits`) remain a backstop independent of policy.

### 4. Risky merchant categories

> Agent purchases at gambling, quasi-cash, money-transfer and crypto merchants are refused.
> Agent purchases at airlines, electronics and jewellery merchants need the cardholder's tap.

- **Read-back:** `agent_safe.action.parameters.mcc` is in **[bank sets: 7995, 6051, 4829]**,
  refuse; in **[bank sets: 4511, 5732, 5944]**, hold. A purchase that
  names no category matches neither, and falls to the default hold (rule 10) unless rule 9 allows
  it, and rule 9 requires a category.
- **Verdict:** `BLOCK` for the first list; hold for a Koard tap for the second.
- **Starts at:** the hold at stage 1; the refusal at stage 2.

### 5. The first purchase with a merchant

> The first time an agent buys from a merchant with this card, the cardholder taps.

- **Read-back today:** `agent_safe.action.parameters.merchantId` is not in the bank's list of
  approved merchants **[bank sets: list]**, hold. This is a static list in the policy, the same
  for every card; it is not "first for this card".
- **Verdict:** hold for a Koard tap.
- **Starts at:** stage 1, in its list form.
- **What it needs:** whether this card has bought from this merchant before is history no one
  supplies to the evaluation today. Either the issuer supplies it as a fact (a "merchant seen for
  this card" flag computed from its own authorization history) or it is a new build that carries
  issuer facts into the intent; AgentSafe's proposal schema refuses any caller-supplied context,
  so the agent cannot send it.

### 6. Unusual currency and out-of-hours purchases

> Agent purchases in a currency other than US or Canadian dollars need the cardholder's tap. So do
> agent purchases made between midnight and six in the morning, cardholder's time.

- **Read-back:** `agent_safe.action.parameters.currency` is not in **[bank sets: USD, CAD]**, hold.
- **Verdict:** hold for a Koard tap.
- **Starts at:** stage 1 for the currency half.
- **What it needs:** the cardholder's local time. The only time the policy sees is
  `agent_safe.captured_at`, in UTC; a pattern on its hour gives a UTC window, which is wrong for a
  bank whose cardholders span time zones. The cardholder's time zone, or the local hour, has to be
  an issuer fact, which is the same new build as rule 5. A per-card home currency is the same
  kind of fact; the list above is per bank.

### 7. Unknown agents are refused

> Only the agents we enrolled may buy with our cards. Refuse anything else.

- **Read-back:** `agent_safe.actor.id` is not in **[bank sets: enrolled agent ids]**, or
  `agent_safe.actor.type` is not `AI_AGENT`.
- **Verdict:** `BLOCK`.
- **Starts at:** stage 2. Until then it is entered as a hold for a Koard tap (see stage 1).
- **Note:** on the fraud-queue path (`EXECUTOR_CARD_NO_GRANT=evaluate`) the intent belongs to the
  commit actor the deployment names, `SYSTEM` by default, unless the issuer names the card's
  holder; scope this rule to the agent path or list that actor.

### 8. A standing permission covers the purchase (Tap to Authenticate)

> If the cardholder tapped to let this agent buy on their behalf, and this purchase is within what
> they allowed, it goes through without another tap.

- **Read-back:** `agent_safe.signed_signals.card_delegation.covers_intent` is `true`: the signal
  is verified, unexpired, and none of its action, agent, amount, currency or card terms is
  exceeded.
- **Verdict:** `ALLOW`.
- **Starts at:** stage 3, and only after Koard also signs the standing permission
  (`typ` `decionis-signed-signal+jwt`), which is a second piece of work beside the tap attestation.
- **Order matters:** this rule ranks below every hold and refusal, so a standing permission never
  lets a repeat (rule 1), a burst (rule 2) or an over-ceiling purchase (rule 3) through without a
  tap. Do not put `card_delegation` in the policy-wide `required_signals` unless every agent
  purchase must carry one; without it, a purchase with no signal simply does not match this rule.

### 9. Low-risk purchases at known merchants go through

> An agent purchase of up to USD 50.00, at a merchant on our approved list, in an approved
> category, on a card with no other agent purchase in the last ten minutes, goes through without a
> tap.

- **Read-back:** `merchantId` in **[bank sets: list]**, `mcc` in **[bank sets: list]**, `currency`
  is `USD`, `amountMinor` at most **[bank sets: 5000]**, `card_velocity.holds` is `0` and
  `card_velocity.claims` is `0`.
- **Verdict:** `ALLOW`. The grant is held for the issuer's hook; the issuer still takes the final
  card decision.
- **Starts at:** stage 1 at the starting threshold; each widening (a higher amount, more
  merchants, more categories) is a stage 3 move.

### 10. The tap, and what follows it

The cardholder's answer comes first; the business rules still apply after it.

> If the cardholder declines the tap, the tap fails, or nobody taps in time, the purchase is
> refused.

- **Verdict:** `BLOCK`, with no team step. A declined or failed tap is a signed `FAILED`
  attestation from Koard; an unanswered one expires with the purchase (at most five minutes).
- **How it is recorded today:** the effect is already a block, since no grant is ever held and the
  agent never presents the card. The evidence does not yet say "declined":
  - A `FAILED` attestation is verified (signature, bank, intent) and then refused before policy
    runs, as `PRESENCE_ATTESTATION_NOT_VERIFIED`: no new decision or dossier is recorded,
    `authority.escalation_resolved` reports `REFUSED` with that code, and AgentSafe answers a
    fail-closed `BLOCK` and records the resumption. The outcome evidence then states the purchase
    as an escalated hold that nobody answered (`HOLD`, no review, `NOT_EXECUTED`), not as the
    cardholder's refusal, because only `PRESENCE_DENIED` and `PRESENCE_REJECTED` count as a
    person refusing. The hold also stays open: a later verified tap for the same purchase, before
    it expires, would still release it.
  - An expired purchase is refused by AgentSafe (`INTENT_EXPIRED`) before anything is asked, and
    is stated the same way: `HOLD`, no review, `NOT_EXECUTED`.

  Making the decline explicit and final is a small change (build 4 in the
  [pilot plan](./pilot-plan.md#builds-needed)): a `FAILED` tap closes the hold and is recorded as
  the cardholder's refusal. On the pilot's managed path it falls out of build 1, which maps Koard's
  decline to the same refusal Decionis Presence reports for a denied approval.

After a verified tap the policy runs again on the same purchase, now with the tap's facts
(`agent_safe.human_approval.provider` `koard`, `method` `card_tap`, `approver_role`
`cardholder`). These are the post-tap rules:

> Even after the cardholder taps, we refuse agent purchases at jewellery and precious-metal
> merchants, and any tap where Koard could not match the tapped card to this card.

- **Read-back:** the tap facts above, and `agent_safe.action.parameters.mcc` in
  **[bank sets: 5944, 5094]**, or `agent_safe.human_approval.token_match` is `false`.
- **Verdict:** `BLOCK`.

> A tap-approved agent purchase above USD 1,000.00 also needs card operations' approval.

- **Read-back:** the tap facts above, `currency` is `USD` and `amountMinor` is greater than
  **[bank sets: 100000]**.
- **Verdict:** after a tap, hold for the card team. Until build 5 lands, a range enforces this rule
  as `BLOCK` or keeps it in shadow (see [the card team's role](#the-card-teams-role)).

> Otherwise, a purchase the cardholder approved by tapping their own card goes through.

- **Read-back:** `agent_safe.human_approval.verified` is `true`, `provider` is `koard`, `method` is
  `card_tap`, `approver_role` is `cardholder`, and **[bank decides: `token_match` is `true`]**.
- **Verdict:** `ALLOW`.

And the rule every version ends with:

> Any agent card purchase that no other rule allows is held for the cardholder's tap.

- **Read-back:** `agent_safe.action.type` is `card.purchase`.
- **Verdict:** hold for a Koard tap.

The Decionis verifier accepts any well-formed lowercase `method` and `approver_role`; it is these
rules that require `card_tap` and `cardholder`. Without the release rule, no tap ever turns a hold
into an `ALLOW`.

### The order the rules run in

Higher priority is checked first, and the first matching rule decides:

1. Refusals: rules 2, 3 and 4 above their refusal thresholds, rule 7, and the post-tap refusals.
2. After a tap: the card team's review (rule 10, second post-tap rule).
3. After a tap: the release (rule 10, third post-tap rule).
4. Holds: rules 1, 2, 3, 4, 5 and 6.
5. Allows: rules 8 and 9.
6. The default hold.

A tap is presented with the same intent, so the second evaluation sees the same `card_velocity`
and the same amount. Putting the post-tap rules above the holds is what lets a tap release a
repeat; putting them below the refusals is what keeps a tap from releasing a refused purchase.

## The card team's role

The card business team authors these rules in the Policy Writer, reviews them on the evidence
below, and approves the purchases that policy escalates after a tap. It is a role in the Decionis
workspace (`^[A-Z][A-Z0-9_]{1,63}$`, such as `CARD_OPERATIONS`) with its members assigned, and
each approval is a Decionis Presence passkey ceremony: Decionis Presence is the presence provider
for business authorization, as Koard is for the cardholder's.

What works today, and what does not:

- **Tap, then team, on one purchase.** Not yet (build 5). Each evaluation carries one approval,
  so the team's approval would replace the tap's facts rather than add to them, and a policy
  could not require both; and after a tap, a second hold for a bank role gets no new handoff from
  AgentSafe. The first enforced range therefore runs with post-tap rules limited to `ALLOW` and
  `BLOCK`; the team's post-tap review turns on when build 5 lands.
- **The team's clock.** The tap fits inside the purchase's five minutes. A team review that may
  take longer needs a longer window: Decionis allows a managed, policy-routed escalation to wait
  up to seven days, but `agentsafe serve` caps the intent at 300 seconds (build 6).
- **Approval chains.** In managed escalation Decionis asks whoever the policy's role names,
  including an approval chain of up to five tiers and a quorum of two.

## The autonomy ladder

Autonomy is earned rule by rule. A rule moves up one stage at a time, on evidence, with two
people's approval.

| Stage                 | What the rule does                                                                                                                                                                                                                                                                                                          |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0. Shadow             | Every rule is evaluated and recorded, nothing is held or refused. AgentSafe runs in `SHADOW`; each decision is compared with what the bank actually did with the authorization and what happened afterwards (disputes, chargebacks, cardholder contacts). No taps happen in shadow: AgentSafe refuses a resume in `SHADOW`. |
| 1. Holds on one range | Holds for a Koard tap are enforced on one card range, with the stop ready (`POST /v1/control/halt`). Refusal rules are entered as holds at this stage, so a person still decides; a cardholder who taps through a would-be refusal is evidence against that refusal.                                                        |
| 2. Refusals           | `BLOCK` is enforced for the refusal rules that earned it, on the same range.                                                                                                                                                                                                                                                |
| 3. Wider allows       | The `ALLOW` thresholds of rules 8 and 9 widen, one step at a time, and the range widens with them.                                                                                                                                                                                                                          |

### Who decides, as a rule earns autonomy

The same ladder moves each held purchase from people to policy, one rule at a time:

| Who decides                      | When a rule is here                                                                                                                                                  |
| -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The cardholder, then the team    | A new or high-risk rule, once build 5 lands: its purchases need the cardholder's tap and then a card team approval, and the team records why it approves or refuses. |
| The cardholder's tap alone       | Once the team approves nearly all of the rule's tap-approved purchases, and none it approved was later confirmed as a problem, the team step is removed.             |
| Policy alone: `ALLOW` or `BLOCK` | Once the taps release, or decline, nearly all of a rule's holds, its threshold moves so those purchases are allowed (stage 3) or refused (stage 2) without a person. |

A rule can also move back: a confirmed bad `ALLOW` returns its purchases to the tap, or to the tap
and the team.

### What moves a rule up

Each figure is per rule, over a window the bank sets, and read from the decision dossiers and the
outcome evidence (`EXECUTOR_CARD_OUTCOMES`) rather than from a dashboard total.

| Move              | Evidence                                                                                                                                                                                                                                                                                                                                                                                |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0 to 1            | At least **[bank sets: 2 weeks and 200 decisions]** in shadow; **shadow agreement** of at least **[bank sets: 95%]** (the rule's verdict matches what the bank did, or what the bank later confirmed was right); a predicted hold volume card operations can absorb.                                                                                                                    |
| Team to tap alone | At least **[bank sets: 100]** post-tap team decisions on the rule; the team approved at least **[bank sets: 95%]** of them, and none it approved was later confirmed as a problem.                                                                                                                                                                                                      |
| 1 to 2            | **False-hold rate** (holds the cardholder released by tapping, over all holds the rule made) at most **[bank sets: 10%]** for the hold form; for a refusal rule, no would-be refusal released by a cardholder tap that the bank confirms was genuine; **tap completion rate** (holds released by a tap, over holds released, declined and unanswered) of at least **[bank sets: 80%]**. |
| 2 to 3            | No confirmed bad purchase allowed by the rule in **[bank sets: 30 days]**; added latency at the issuer hook inside the agreed budget; the meter's "pending" (unanswered) holds below **[bank sets: 5%]**.                                                                                                                                                                               |
| Down              | Any confirmed bad `ALLOW`, or a false-hold rate above the bar for **[bank sets: 7 days]**, moves the rule down a stage at once. The stop is always available and needs one operator.                                                                                                                                                                                                    |

Two notes on the figures. A hold the cardholder released is, by the outcome meter's own
definition, a false hold, so for Koard's example (where the cardholder wanted the first purchase
but not the repeats) the false-hold rate measures how often the repeat was in fact wanted. And the
outcome meter never counts a hold as a prevented loss on AgentSafe's evidence alone: that needs a
person's confirmation that the purchase was a real problem, which this version does not record.

### Who approves a move

Two named people, and never the same one twice in a move:

- **The rule owner** on the card business team writes the change in the Policy Writer: the new
  stage, the new threshold, and the evidence above, cited by dossier and outcome period.
- **A second approver** from risk or card operations approves the proposal in the Decionis
  workspace. The approval publishes a new policy version; the previous version stays available
  to roll back to.

Stage 1 also needs the bank's platform team, since it is the one that scopes enforcement to the
card range and holds the stop.
