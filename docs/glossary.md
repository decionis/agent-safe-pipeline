# Glossary

The words a newcomer meets in the README, the quickstart, ONBOARDING and the CLI's own output, in
plain terms. Each entry links the page that defines it; when the two disagree, the linked page is
right and this one is the bug.

**`agentsafe-decision`.** Response header added by the gateway to a relayed answer in enforcement
with the authority's decision; any `agentsafe-*` header the upstream sent is dropped.
([HTTP interception](./gateway/http-interception.md#what-is-forwarded),
[Hosted](./install/hosted.md#what-a-tenant-of-the-fleet-sees))

**`agentsafe-dossier-id`.** Response header added by the gateway to a relayed answer in enforcement
identifying the Decision Dossier for that request.
([HTTP interception](./gateway/http-interception.md#what-is-forwarded),
[Hosted](./install/hosted.md#what-a-tenant-of-the-fleet-sees))

**`agentsafe-execution`.** Response header added by the gateway stating what happened to the
request (`PASSTHROUGH`, `FORWARDED`, `FORWARDED_UNGOVERNED`, `FAILED`, `NOT_FORWARDED`, `HELD`,
`INDETERMINATE` or `WITHHELD`). An answer without `agentsafe-execution` did not come through the
gateway. ([HTTP interception](./gateway/http-interception.md#what-each-outcome-means),
[Responses the gateway makes itself](./gateway/http-interception.md#responses-the-gateway-makes-itself),
[Failure policy](./gateway/failure-policy.md#fail-open),
[Subject-bound sessions](./gateway/subject-sessions.md#reads))

**`agentsafe-intent-hash`.** Response header added by the gateway to a relayed answer carrying the
hash of the captured execution intent.
([HTTP interception](./gateway/http-interception.md#what-is-forwarded))

**`agentsafe-mode`.** Response header added by the gateway to a relayed answer when an evaluated
request runs in shadow mode (`agentsafe-mode: SHADOW`).
([Hosted](./install/hosted.md#what-a-tenant-of-the-fleet-sees))

**`ALLOW`, `ESCALATE`, `BLOCK`.** The three verdicts. `ALLOW` means Decionis issued an execution
grant; `ESCALATE` means a person must decide, and the action waits; `BLOCK` means nothing runs.
([Concepts](./concepts.md))

**`AUTHORITY_UNAVAILABLE`.** Decionis could not be asked. It is not a verdict: the gateway answers
`503` with `Retry-After`, and what it forwards then is its [failure policy](./gateway/failure-policy.md).
([How AgentSafe works](./overview.md#what-a-gateways-caller-sees))

**BEAP (Banking Execution Authority Profile).** The banking profile, v1.0, that names
`@decionis/agentsafe` the reference Trusted Executor, the process a bank deploys at the execution
boundary. This repository implements the executor-side subset and claims no conformance level.
([BEAP: what the executor implements](./beap-conformance.md))

**Boundary.** The point between an agent and the API it writes to, where AgentSafe stands: the
gateway, the MCP proxy or the trusted executor. It holds when nothing unauthorized crosses it,
which is what `agentsafe test` checks. ([How AgentSafe works](./overview.md),
[the enforcement boundary](./authority/enforcement-boundary.md))

**Changed Conditions Test.** The test that an honest agent's authorized work is refused when the
world changed between the decision and the commit: a new configuration, a withdrawn approval, a
policy release. ([The Changed Conditions Test](./changed-conditions-test.md))

**Claim and finalize.** An `ALLOW` is not permission; a claimed grant is. The executor claims the
single-use grant immediately before the action runs, then reports what happened (`COMMITTED`,
`FAILED` or `INDETERMINATE`) to Decionis as evidence. ([Claim and finalize](./authority/claim-finalize.md))

**Compromised Principal Test.** The test that a valid identity with a valid credential, calling an
API it may call, still cannot commit an action nobody authorized. It is a vendor-neutral
specification any boundary can run. ([The Compromised Principal Test v1](../spec/compromised-principal/v1/README.md),
[running it with AgentSafe](./compromised-principal-test.md))

**Decision Dossier.** The record of why Decionis allowed, escalated or blocked an intent: the
policy, the inputs and the grant's metadata, signed so anyone can check it against published keys.
It is evidence, never an execution credential. ([Decision Dossiers](./decision-dossiers.md))

**Decionis.** The hosted service that decides. AgentSafe decides nothing itself: it asks Decionis
and does what the decision says. ([How AgentSafe works](./overview.md))

**Direction Contract.** The signed agreement between a person, an agent and live policy under which
Decionis decides for an organization. ([Decionis](https://decionis.com))

**Edge evaluator.** Deciding inside your own deployment against a policy bundle Decionis signed,
instead of asking Decionis about every intent. ([The edge evaluator](./edge-evaluator.md),
[edge authority](./gateway/edge-authority.md))

**Enforcement.** The mode in which decisions are binding: only an `ALLOW` with a claimed grant
reaches the target. Compare shadow, below. ([Shadow mode](./shadow-mode.md))

**Enforcement boundary.** Which gateway or executor admitted an effect, as an identity of its own
that is bound inside the intent hash, so a dossier can say where the action passed.
([The enforcement boundary](./authority/enforcement-boundary.md))

**Execution intent.** The immutable, short-lived, hashed statement of exactly what an agent
proposes, captured together with context only the trusted runtime may supply, such as the
idempotency key; the agent's proposal cannot carry it. ([Concepts](./concepts.md),
[execution intent](./execution-intent.md), [Agent-Safe Intent v1](../spec/intent/v1/README.md))

**ExecutionBinding.** What Decionis binds its decision and its grant to: the captured intent, so a
grant issued for one action cannot be presented for another.
([ExecutionBinding](./authority/execution-binding.md))

**Fail closed, fail open.** What the gateway does with a
consequential request when Decionis cannot be asked. Fail closed, the default, forwards nothing;
fail open forwards it ungoverned and records that it did. A route that releases money always fails
closed. ([Failure policy](./gateway/failure-policy.md))

**`FORWARDED`, `NOT_FORWARDED`, `PASSTHROUGH`.** Values of `agentsafe-execution` alongside `FAILED`,
`FORWARDED_UNGOVERNED`, `HELD`, `INDETERMINATE` and `WITHHELD`. `FORWARDED` means a claimed grant
was forwarded in enforcement and the upstream answered `2xx` or `3xx`; `NOT_FORWARDED` means the
request did not reach the upstream; `PASSTHROUGH` means the request was relayed without being
evaluated (a `GET`, `HEAD` or `OPTIONS`, for example) or in shadow mode; `FORWARDED_UNGOVERNED`
means fail open forwarded the request with no verdict; `WITHHELD` means a read reached the upstream
and its answer was refused.
([HTTP interception](./gateway/http-interception.md#what-each-outcome-means),
[Hosted](./install/hosted.md#what-a-tenant-of-the-fleet-sees),
[Failure policy](./gateway/failure-policy.md#fail-open),
[Subject-bound sessions](./gateway/subject-sessions.md#reads))

**Govern.** The workflow gate: one Decionis verdict in front of a CI step (a deploy, a migration,
a release), with the command run only on a claimed grant. ([Govern](./govern.md))

**`governTool()`.** The wrapper that puts an agent framework's tool (Vercel AI SDK, OpenAI Agents
SDK, LangChain) behind the same decision, from inside the agent's code.
([Govern an agent framework's tool call](./frameworks/govern-tool.md))

**Grant.** A signed, single-use permission bound to one allowed intent. Only a grant authorizes an
action, and only once. ([Concepts](./concepts.md))

**`HELD`.** The execution state of an `ESCALATE`: the gateway answers `202` with a `resume` path,
keeps the request until the intent expires and forwards nothing unless a fresh `ALLOW` arrives.
([Presence](./authority/presence.md))

**`INDETERMINATE`.** Dispatch began and its completion could not be proved (a timeout, a `5xx`, no
answer). The side effect may have happened, so it is reconciled first, never retried as an ordinary
failure. ([Execution outcomes](./execution-outcomes.md))

**Local demo authority (`local/demo`).** What the gateway uses when it has no Decionis key: a
stand-in on loopback with a synthetic policy, labelled `local/demo` on every line and refused in
production (`NODE_ENV=production`). ([Quickstart](./quickstart/README.md#send-your-first-governed-action),
[deployment](./gateway/deployment.md))

**Presence.** Decionis's human verification: on an `ESCALATE`, a named person approves that exact
action on their own device. It never authorizes anything itself; Decionis decides again with its
evidence. ([Presence](./authority/presence.md), [human approval](./human-approval.md))

**Presence Record.** The signed result of a Presence ceremony: which person completed which
verification for which exact intent. Evidence that Decionis re-checks, never authority on its own.
([Presence evidence](./presence-evidence.md))

**Provisional workspace.** A free Decionis workspace minted with no signup, email or card
(`agentsafe login --provision`): 50 governed actions a month, shadow only, and every dossier it
leaves marked `provisional_anonymous`. ([Quickstart](./quickstart/README.md#connect-decionis))

**Shadow.** The mode in which every action goes through unchanged while Decionis
records what it would have decided. It cannot stop, delay or change anything, and any grant
returned is discarded. It is how you see the decisions before they bind. ([Shadow mode](./shadow-mode.md))

**Trusted executor.** The process that holds the downstream credentials and runs an action only on
a claimed grant: `@decionis/agentsafe` as `agentsafe serve`. The agent never holds those
credentials. ([Trust boundary](./trust-boundary.md), [deploy](../deploy/README.md))

**Verifying Provider Profile.** The provider's half of the boundary: how a system of record checks
for itself that a write arrived with a claimed grant, and refuses one that did not.
([Verifying Provider Profile](./authority/verifying-provider.md))

## Outcome words, side by side

Four vocabularies describe what happened to an action, each from a different place. A caller
branches on one field only: `agentsafe-execution` from the gateway, or `outcome` from the library.
The others are evidence and terminal output, for reading after the fact.

| Where you meet it                                       | The words                                                                                                                     | What they say                                                               | Branch on it                     |
| ------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- | -------------------------------- |
| The gateway's `agentsafe-execution` response header     | `FORWARDED`, `HELD`, `NOT_FORWARDED`, `FAILED`, `INDETERMINATE`, `PASSTHROUGH`, `FORWARDED_UNGOVERNED`, `WITHHELD`            | What the gateway did with this request, and what the upstream answered      | Yes, as the gateway's caller     |
| The library's `SafeExecutor` result, `outcome`          | `COMPLETED`, `BLOCKED`, `FAILED_BEFORE_DISPATCH`, `DEFINITELY_NOT_EXECUTED`, `UNKNOWN_AFTER_DISPATCH`, and `HELD` from `hold` | What the executor did in process, and whether the handler's effect is known | Yes, as the library's caller     |
| Finalized with the authority, on the Decision Dossier   | `COMMITTED`, `FAILED`, `INDETERMINATE`                                                                                        | What the target did, recorded as commit evidence after the attempt          | No: evidence, never authority    |
| The gateway's terminal lines (`Execution`, `Finalized`) | `FORWARDED (200)`, `HELD`, `NOT FORWARDED` and the other header values in words; `RECORDED`, `PENDING` or `UNSUPPORTED`       | The same facts as the header and the finalization, for a person to read     | No: parse the header or `--json` |

They line up: a gateway `FORWARDED` or a library `COMPLETED` is finalized `COMMITTED`; a gateway
`FAILED`, a library `FAILED_BEFORE_DISPATCH` or `DEFINITELY_NOT_EXECUTED` is finalized `FAILED`;
and a gateway `INDETERMINATE` or a library `UNKNOWN_AFTER_DISPATCH` is finalized `INDETERMINATE`.
`HELD` and `BLOCKED` consumed no grant and finalize nothing.
([HTTP interception](./gateway/http-interception.md#what-each-outcome-means),
[execution outcomes](./execution-outcomes.md#finalization),
[the library's outcomes](../packages/pipeline/README.md#outcomes))
