# Telemetry reference

What the gateway measures, what it records about adoption, and what it never sends.

## Operational metrics

`GET /_agentsafe/metrics` renders OpenMetrics text (guarded by `AGENTSAFE_METRICS_TOKEN` when one
is set), which a Prometheus scraper or an OpenTelemetry collector's Prometheus receiver reads. No
SDK is embedded. Label values are verdicts, states, codes, and the action names and fingerprint
digest the configuration itself produced, never anything a caller sent.

| Family                                         | Labels    | Meaning                                                 |
| ---------------------------------------------- | --------- | ------------------------------------------------------- |
| `agentsafe_requests_total`                     | `kind`    | requests received: `governed`, `passthrough`, `control` |
| `agentsafe_interceptions_total`                | `action`  | consequential requests captured as intents              |
| `agentsafe_decisions_total`                    | `verdict` | authority decisions received in enforcement             |
| `agentsafe_allows_total`                       |           | `ALLOW` decisions enforced                              |
| `agentsafe_blocks_total`                       |           | `BLOCK` decisions enforced                              |
| `agentsafe_escalations_total`                  |           | `ESCALATE` decisions held                               |
| `agentsafe_shadow_decisions_total`             | `verdict` | what the authority would have decided, in shadow        |
| `agentsafe_authority_latency_ms_sum`, `_count` |           | time waiting for the authority                          |
| `agentsafe_forward_latency_ms_sum`, `_count`   |           | time waiting for the upstream                           |
| `agentsafe_authority_errors_total`             | `code`    | fail-closed authority outcomes, by reason code          |
| `agentsafe_execution_indeterminate_total`      |           | executions whose upstream outcome is unknown            |
| `agentsafe_ungoverned_forwards_total`          |           | forwards under an explicit fail-open policy             |
| `agentsafe_escalations_held`                   |           | escalations held right now (a gauge)                    |
| `agentsafe_effects_total`                      | `effect`  | forwarded writes, by what their read-back confirmed     |
| `agentsafe_refusal_observations_total`         | `outcome` | refused writes read again, by what the read showed      |
| `agentsafe_deployment_fingerprint`             | `digest`  | `1`, labelled with this gateway's fingerprint digest    |
| `agentsafe_action_space_drift`                 |           | `1` while the deciding release drifted (a gauge)        |

The two latency families are a running sum and a count, from which a scraper computes rates and
means between scrapes. `effect` is `CONFIRMED`, `UNKNOWN` or `PENDING`, the gateway's own read-back
of a write the upstream accepted in enforcement; `outcome` is `UNCHANGED`, `CHANGED` or
`UNREADABLE`, the target read again after a refusal
([HTTP interception](../gateway/http-interception.md#the-target-a-write-names)).

## The boundary, said once

At start, beside the banner, the gateway says which enforcement boundary it is, on the report
stream: `{"event":"BOUNDARY_IDENTIFIED","at":"...","boundary_id":"prod-payments-eu",
"boundary_source":"configured","deployment_type":"kubernetes","environment":"production",
"protocol_version":"agent-safe.intent/1","conformance_version":"agent-safe-intent-v1"}`. On a
terminal it is two rows under the banner.

The line carries identifiers and versions and nothing else. The container, pod and node this
process happens to be are reported only by `agentsafe identity`, on the operator's own terminal,
and reach neither this line nor any intent ([the enforcement
boundary](../authority/enforcement-boundary.md)).

## The workload, when a runtime described one

Beside the boundary, and only when a provider had something to say:
`{"event":"WORKLOAD_RESOLVED","at":"...","runtime":"docker","artifact_type":"oci",
"image":"...","digest":"sha256:...","publisher":null,"source":"docker",
"trust_level":"supplied"}`.

`trust_level` is always beside the digest, because a reader must never have to guess whether it
was checked ([workload provenance](../authority/workload-provenance.md)). A workload nobody
described produces no line at all.

## Where each lifecycle event is recorded

There is no single event stream and no plan for one: the runtime keeps four, each with a different
audience and a different retention, and a fifth would be a fifth place for a secret to end up.
This table says which stream carries each step of the lifecycle, so an integrator wiring a
collector knows where to look rather than where to guess.

| Step                           | Stream                                 | Record                                                                                              |
| ------------------------------ | -------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `gateway_started`              | report (`agent-safe.gateway-events/1`) | `GATEWAY_STARTED`                                                                                   |
| `boundary_identified`          | report                                 | `BOUNDARY_IDENTIFIED`                                                                               |
| `workload_resolved`            | report                                 | `WORKLOAD_RESOLVED`, when a provider had something to say                                           |
| `deployment_fingerprinted`     | gateway chain + metrics                | `DEPLOYMENT_FINGERPRINT` at start, then on a change; `agentsafe_deployment_fingerprint`             |
| `action_space_drifted`         | gateway chain + metrics                | `ACTION_SPACE_DRIFT`, once per release; `agentsafe_action_space_drift`                              |
| `intent_intercepted`           | report / audit                         | `INTERCEPTED`; `INTENT_CAPTURED` on the evidence chain                                              |
| `authority_requested`          | audit (`agent-safe.audit/1`)           | `AUTHORITY_DECISION`, or `AUTHORITY_FAILED_CLOSED` when it failed closed                            |
| `allow` / `block` / `escalate` | report + metrics                       | `INTERCEPTED.state` and `.verdict`; `agentsafe_decisions_total{verdict}`                            |
| `claim_succeeded`              | audit                                  | `GRANT_CONSUMED`                                                                                    |
| `claim_refused`                | report + metrics                       | `INTERCEPTED.state`; `agentsafe_authority_errors_total{code}`                                       |
| `dispatch_started`             | audit                                  | `EXECUTION_STARTED`                                                                                 |
| `dispatch_completed`           | audit                                  | `EXECUTION_COMPLETED`                                                                               |
| `dispatch_failed`              | audit                                  | `EXECUTION_FAILED_BEFORE_DISPATCH`, `EXECUTION_REFUSED_AFTER_DISPATCH`, `EXECUTION_OUTCOME_UNKNOWN` |
| `finalized`                    | audit + report                         | the finalization on the execution event; `INTERCEPTED.finalization`                                 |
| `verification_failed`          | security (`agent-safe.security/1`)     | `EFFECT_MISMATCH`, `EFFECT_RECEIPT_MISMATCH`, `PROVIDER_REFUSED`                                    |
| `target_unreadable`            | gateway chain + metrics                | `TARGET_STATE_UNREADABLE`; `agentsafe_requests_total{kind="target_state_unreadable"}`               |
| `effect_observed`              | gateway chain + report + metrics       | `EFFECT_OBSERVED`; `INTERCEPTED.effect`; `agentsafe_effects_total{effect}`                          |
| `refusal_observed`             | gateway chain + metrics                | `REFUSAL_OBSERVATION`; `agentsafe_refusal_observations_total{outcome}`                              |
| `acceptance_run`               | gateway chain                          | `ACCEPTANCE_RUN_OPENED`, `ACCEPTANCE_SHADOW_DECIDED`, `ACCEPTANCE_SIGNED`                           |

Every one of these carries identifiers, codes, digests and counts. None carries a parameter, a
header, a body, a credential or a caller's address: the security stream's schema has no field one
could ride in, and the audit recorder refuses a metadata key matching `authorization`,
`credential`, `password`, `secret`, `token`, `parameters`, `context` or a provider result.

## Activation milestones

The runtime reports, once each, the steps of its own adoption, on the report stream, as a name and
a time and nothing else. On a terminal each is one dim line (`✓ first governed action`); in JSON
output it is `{"event":"ACTIVATION","milestone":"...","at":"..."}`; `/_agentsafe/status` shows the
gateway's own under `activation`. The path, in order (`ACTIVATION_PATH`):

| Step                    | Reached when                                                                                            | Reported by                     |
| ----------------------- | ------------------------------------------------------------------------------------------------------- | ------------------------------- |
| `installation`          | the installer's last line, `Installed agentsafe <version>`; a process cannot see itself being installed | `install.sh`                    |
| `boundary_tested`       | `agentsafe test` ran to a verdict, whatever it found; the gateway cannot see a test that ran before it  | `agentsafe test`, its last line |
| `gateway_started`       | the listener is bound                                                                                   | the gateway                     |
| `shadow_enabled`        | started in shadow                                                                                       | the gateway                     |
| `first_interception`    | the first consequential request was captured and evaluated                                              | the gateway                     |
| `first_governed_action` | the first verdict was enforced: forwarded once, held, or refused                                        | the gateway                     |
| `decionis_connected`    | started against Decionis rather than the demo authority                                                 | the gateway                     |
| `enforcement_enabled`   | started in enforcement                                                                                  | the gateway                     |
| `production_deployment` | started under `NODE_ENV=production`                                                                     | the gateway                     |

`first_governed_action` is the number this repository measures itself by.

## The funnel end to end

Each step is measured where it can be seen, and nowhere is a person or a machine identified:

| Step                                                                                                     | Where it is counted                                                                                                                                                                                                                                                                                                                                                                                                        |
| -------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| installation, by surface                                                                                 | Release asset downloads to date, per asset, recorded daily on the `metrics` branch (`github-releases.jsonl`): what Homebrew, the installer and the Linux packages fetch. npm downloads per package beside them. Image pulls from GHCR and a tap's Homebrew installs have no public counter and are not estimated                                                                                                           |
| `boundary_tested`, `gateway_started`, first interception and governed action, against the demo authority | The process's own lines only; nothing is sent                                                                                                                                                                                                                                                                                                                                                                              |
| `decionis_connected`, first governed action against Decionis, `enforcement_enabled`                      | The authority's own record of the calls it received: every `enforce-and-bind` carries `mode` (`SHADOW` or `ENFORCEMENT`) in its body and, in its `User-Agent`, the runtime (`example=agentsafe-gateway@<version>`, or `agentsafe-test@<version>` when `agentsafe test --hosted` made the call) and the surface it was installed from (`surface=homebrew`, `linux`, `installer`, `docker`, `kubernetes`, `npm` or `source`) |

Read down the last row per surface and the funnel is one question per distribution: of the
installs this surface produced, how many reached a first governed action against Decionis, and
how many of those turned enforcement on. The surface is one closed token from `AGENTSAFE_SURFACE`,
which the image, the chart and the systemd unit set, or from where the executable sits when the
variable is unset; a location that is none of the named ones sends no surface at all, never a
guess. What the authority does with the token is its own accounting; it is not decision input and
does not enter the dossier.

## What leaves the process

Nothing about the funnel. The milestones are written where the gateway's own output goes and
nowhere else; there is no telemetry endpoint, no opt-in for one, and no identifier of the machine,
the user or the network in any line. The only thing Decionis learns is what every hosted call
already carries: the `User-Agent` of `enforce-and-bind`, `claim-token` and `finalize-token`,
naming the pipeline package and its version, `example=agentsafe-gateway@<version>`, and the
install surface when one is known, all of which is sent only when a key is configured, is not
decision input, and does not enter the dossier ([how it is wired](../../packages/pipeline/README.md#adoption-path)).
`agentsafe login --provision`, run by the person, sends the same `User-Agent` on its one call to
mint a workspace, and nothing else. `agentsafe status` shows the surface the process would send as
`Surface`.

## What is never in a metric or a line

Request bodies, response bodies, request headers, credentials, grant tokens, Presence biometrics,
secrets or their digests. The [evidence](../authority/evidence.md) page says what a line carries.
