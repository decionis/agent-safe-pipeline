# The edge evaluator

The trusted executor normally asks Decionis about every intent (`POST /v1/authority/enforce-and-bind`).
With the edge evaluator it decides inside the deployment instead: the same binding, evaluated
against a policy bundle Decionis signed, by a WebAssembly build of the Decionis policy core, gives
the same `ALLOW`, `ESCALATE` or `BLOCK` the hosted route gives, with no network call on the way.
Escalations still go to Decionis, so Presence and presence attestations work exactly as they do
hosted.

The HTTP gateway hosts the same module with `authority.kind: edge`; see
[the gateway at the edge](./gateway/edge-authority.md).

Since 21 October 2026 that policy core is the only engine hosted Decionis decides with. The hosted
service and the edge module are two builds of one Rust crate, sharing its policy-graph evaluation and
held to one conformance corpus, so a binding the edge decides is decided by the engine the hosted
route runs. Governed policy and commerce-preflight requests need checks only the hosted build
carries, and stay with the hosted service ([Limits](#limits)).

```text
proposal -> intent -> EdgeDecisionAuthority --ALLOW--> local authorization -> SafeExecutor (once)
                              |  (module + signed bundle, in process)
                              +--BLOCK--> refused
                              +--ESCALATE / no usable bundle--> DecionisGate (enforce-and-bind)
```

## Licensing

The default engine, `@decionis/policy-kernel`, is Apache-2.0. It is a dependency of
`@decionis/agentsafe`, so the npm package and the image carry it; the single executable does not.
It is published compiled, with its Node loader; the policy core's Rust source is not public. The
older module behind the deprecated `agentsafe` engine is proprietary to Decionis and licensed
separately; it is in neither the package nor the image. What is in this repository is the open
host: `EdgeDecisionAuthority`, the bundle manager and the local authorization verifier in
`@decionis/agent-safe-pipeline`, Apache-2.0 like the rest of the pipeline. Without edge mode the
executor runs on the hosted authority exactly as before. In edge mode the executor reads the signed
entitlement Decionis issues and reports its edge usage monthly, but only to warn: no licence
condition ever stops, delays or changes a decision, and the host refuses no feature for want of
one ([Entitlement warnings](#entitlement-warnings)). See [OPEN-CORE.md](../OPEN-CORE.md).

## How a bank runs it

1. Choose the engine. By default the executor decides with `@decionis/policy-kernel` 0.3.2,
   installed with `@decionis/agentsafe`, which brings its own module: there is nothing to mount, and
   a kernel that cannot be loaded refuses the start (`CONFIG_INVALID: EXECUTOR_EDGE_ENGINE (…)`).
   The deprecated `agentsafe` engine, for one more release, is chosen by
   `EXECUTOR_EDGE_ENGINE=agentsafe` or inferred from a module file given with no engine; it needs
   the module from Decionis under the edge licence, mounted read-only (for example
   `/opt/decionis/policy_core_edge.wasm`). That host speaks module ABIs 3 to 12
   (`EDGE_MODULE_ABI`) and refuses to start on anything else: a file it cannot read, bytes that are
   not WebAssembly, an ABI below 3 or one above 12. See
   [upgrading to the kernel default](gateway/edge-authority.md#upgrading-to-the-kernel-default).
2. Give the executor an organisation API key with `policy:read` (the bundle route) beside the
   scopes it already needs. It is the existing `DECIONIS_API_KEY`; no new secret exists.
3. Configure:

   | Variable                            | Value                                                                                                                    |
   | ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
   | `EXECUTOR_DECISION_AUTHORITY`       | `edge`                                                                                                                   |
   | `EXECUTOR_EDGE_ENGINE`              | `kernel` (default) or `agentsafe` (deprecated): see [the decision engine](gateway/edge-authority.md#the-decision-engine) |
   | `EXECUTOR_EDGE_WASM_PATH`           | `agentsafe` engine only (named, or inferred from this file): the module, an absolute path                                |
   | `EXECUTOR_EDGE_BUNDLE_JWKS_PATH`    | `kernel` engine only: a JWKS file that replaces the kernel's pinned keys, read at start                                  |
   | `EXECUTOR_EDGE_ORG_ID`              | the Decionis organisation the bundles are issued to                                                                      |
   | `EXECUTOR_EDGE_BUNDLE_SOURCE`       | `url` (default) or `file`                                                                                                |
   | `EXECUTOR_EDGE_BUNDLE_FILE`         | `file` only: where an operator places the signed bundle                                                                  |
   | `EXECUTOR_EDGE_REFRESH_SECONDS`     | routine refresh, 60 to 86400, 3600 by default                                                                            |
   | `EXECUTOR_EDGE_ON_UNAVAILABLE`      | `hosted` (default) or `block`                                                                                            |
   | `EXECUTOR_EDGE_REPLAY_STORE`        | `memory` (default) or `postgres`: where single use is held                                                               |
   | `EXECUTOR_EDGE_SINGLE_REPLICA`      | `true`: required with `memory`, the statement that one replica runs                                                      |
   | `EXECUTOR_EDGE_REPLAY_DATABASE_URL` | `postgres` only: the connection string; secret (`_FILE` in production)                                                   |
   | `EXECUTOR_EDGE_REPLAY_TABLE`        | `postgres` only: the claims table, `agentsafe_edge_replay` by default                                                    |
   | `EXECUTOR_EDGE_INSTALLATION_ID`     | the installation a usage report names; generated and kept when absent                                                    |
   | `EXECUTOR_EDGE_USAGE_SIGNING_KEY`   | Ed25519 PKCS#8 key usage reports are signed with; secret                                                                 |
   | `EXECUTOR_EDGE_USAGE_KEY_ID`        | the `kid` it is registered under; the key's RFC 7638 thumbprint by default                                               |
   | `EXECUTOR_EDGE_USAGE_REPORT_DIR`    | `file` only: where signed usage reports are written for upload                                                           |
   | `EXECUTOR_EDGE_ENTITLEMENT_FILE`    | `file` only: the signed entitlement an operator placed                                                                   |
   | `EXECUTOR_EDGE_JWKS_FILE`           | `file` only: the Decionis JWKS pinned to verify it, given with the above                                                 |

   Edge settings without `EXECUTOR_DECISION_AUTHORITY=edge` are refused rather than ignored.

4. Start the executor. It loads the module before it listens, fetches the first bundle when it
   starts listening, and writes `EDGE_BUNDLE_LOADED` (bundle id, policy version, key id, expiry) to
   the security stream.

## What each verdict does

| Local verdict            | What happens                                                                                                                                   |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `ALLOW` (enforcement)    | A local authorization, held in process and consumed once by `SafeExecutor`; no Decionis grant exists, so nothing is claimed or finalized there |
| `BLOCK`                  | Refused, as it would be hosted                                                                                                                 |
| `ESCALATE` (enforcement) | The same intent goes to Decionis (`enforce-and-bind`, with `MANAGED` escalation when configured); the handoff and resumption are hosted        |
| Approval evidence        | Always evaluated hosted                                                                                                                        |
| In `SHADOW`              | The verdict is recorded and returned; nothing is authorized and nothing escalates                                                              |

An intent runs once whichever path allowed it: the local verifier claims the `intent_id` for a
local authorization and for a hosted grant alike, in a store every replica shares when there is
more than one ([Replicas](#replicas-and-the-shared-replay-store)).

## The bundle refresh model

A bundle is a compact JWS Decionis signs over the organisation's active, approved policy bundle,
valid for a window (`nbf` to `exp`, seven days by default). The module verifies the signature
against keys pinned in its release, the audience against `EXECUTOR_EDGE_ORG_ID`, the window against
the time the host supplies, and the bundle against its digest.

- **`url`**: `GET /v1/edge/policy-bundles/current?abi=<module ABI>` on `DECIONIS_API_URL`,
  through the guarded fetch, with the organisation's key. The `abi` is the loaded module's, so
  Decionis never signs a bundle in a format this module cannot read: it answers `409`
  `POLICY_BUNDLE_ABI_UNSUPPORTED` with the `required_abi` instead. That refusal is a failed refresh
  like any other: the current bundle stays, and the line is `EDGE_BUNDLE_REFRESH_FAILED` with the
  code `EDGE_BUNDLE_ABI_UNSUPPORTED` and `required_abi`, the ABI of the module to deploy. Fetched every `EXECUTOR_EDGE_REFRESH_SECONDS`, and earlier
  whenever less than a quarter of the loaded bundle's window remains, but never more often than
  every 30 seconds while that bundle is current.
- **`file`**: for a deployment with no route to Decionis. An operator places the bundle (the JWS on
  its own, or the issuance response as returned) at `EXECUTOR_EDGE_BUNDLE_FILE`; the executor reads
  it at least every ten seconds and loads it when it holds a different bundle.

A new bundle is loaded and verified beside the current one, becomes current in one step, and the
old one is then released from the module. A fetch that fails, or a bundle the module refuses,
leaves the current bundle in place and is retried with backoff (one second, doubling, at most five
minutes and never beyond the routine interval). Each failure is an `EDGE_BUNDLE_REFRESH_FAILED`
line with a code such as `BUNDLE_HTTP_503` or `BUNDLE_SIGNATURE_INVALID`; no URL, header, body or
key is ever logged.

## What happens on expiry

There is no grace period. At the bundle's `exp` the executor releases it (`EDGE_BUNDLE_EXPIRED`)
and decides nothing on it again. Until a fresh bundle loads, every intent follows
`EXECUTOR_EDGE_ON_UNAVAILABLE`:

- `hosted` (default): ask Decionis, exactly as a hosted deployment does;
- `block`: refuse, fail closed, with the reason `EDGE_BUNDLE_UNAVAILABLE`.

The same applies before the first bundle loads, when the module faults, and when its answer cannot
be read. A module that traps is not called again by that process: its memory can no longer be
trusted, so decisions follow `EXECUTOR_EDGE_ON_UNAVAILABLE` until the executor restarts. The edge
never allows without a valid bundle. A local authorization never outlives the intent or the bundle
it was decided on.

## Evidence

Every local decision is a line on the executor's hash-chained evidence stream
(`agent-safe.executor-evidence/1`), beside the lifecycle lines `SafeExecutor` writes:

| Event                      | Fields                                                                                                                                                                                      |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EDGE_DECISION`            | `mode`, `intent_id`, `intent_hash`, `action_type`, `decision_id`, `verdict`, `reason_codes`, `policy_version`, `bundle_id`, `bundle_digest`, `kid`, `jti`, `evaluation_digest`, `delegated` |
| `EDGE_UNAVAILABLE`         | `mode`, `intent_id`, `intent_hash`, `reason`, `module_code`, `fallback` (`HOSTED` or `BLOCK`)                                                                                               |
| `EDGE_EXECUTION_FINALIZED` | `intent_id`, `intent_hash`, `decision_id`, `outcome`: a local attempt's commit outcome, which has no hosted dossier to join                                                                 |

No line carries a parameter, an amount, an account or any other value from the intent: the same
identifiers and digests the hosted record carries, and nothing more. A decision that cannot be
recorded is not made (`EDGE_RECORD_UNAVAILABLE`). These lines are what edge usage is counted from.
`action_type` is the intent's action (an identifier such as `payment.create`), and `bundle_digest`
the signed bundle's own `bundle_digest` claim, or null for a bundle that carries none.

## Decisions as dossiers

With `EXECUTOR_EDGE_RECORDS=federate`, each local decision also becomes a Decionis native record
(`decionis.native-record/1`, platform `edge`), which Decionis seals into a Decision Dossier like
any hosted decision. Off by default; nothing about a decision changes when it is on. The gateway
deciding at the edge federates the same way under `AGENTSAFE_EDGE_RECORDS*`
([the gateway at the edge](gateway/edge-authority.md#decisions-as-dossiers)).

- **The record.** `record_id` (a UUID), `tenant` and `company` (from
  `EXECUTOR_EDGE_RECORDS_TENANT` and `EXECUTOR_EDGE_RECORDS_COMPANY`), `action_type`,
  `subject_digest` and `facts_digest`, `kernel_output`, `bundle` (`id`, `version` the policy
  version, `digest`), `decided_at` (the decision line's time), `mode` (`enforce` or `shadow`),
  `prev_record_digest` and `signature`. The two digests are SHA-256 over the RFC 8785 (JCS) form of
  identifiers only: `subject_digest` over `{intent_id, intent_hash}`, `facts_digest` over
  `{intent_hash, evaluation_digest}`. No parameter, amount or party leaves the executor this way;
  only commitments to them do.
- **`kernel_output`.** `{decision, checks: [], profile: "decide", verdict, reason_codes,
evaluation_digest}`. `decision` is the verdict in the policy kernel's words, one fixed table:
  `ALLOW` → `PROCEED`, `ESCALATE` → `ESCALATE`, `BLOCK` → `BLOCK`. Decionis refuses a record whose
  two disagree. No `decision_domain` is sent, as the binding carries none, so Decionis files the
  dossier under `AUTHORITY`.
- **The chain and the signature.** Records form one chain per installation and company:
  `prev_record_digest` is the digest of the record before it (null for the first), and a record's
  digest is SHA-256 over the JCS form of the record without its `signature`. The signature is
  Ed25519 (`alg` EdDSA) over those same bytes, with `EXECUTOR_EDGE_RECORDS_SIGNING_KEY` and the
  `kid` the key is registered under. Decionis refuses an unsigned edge record.
- **The queue.** A record is made before its `EDGE_DECISION` line and synced to
  `<EXECUTOR_JOURNAL_DIR>/edge/native-records.jsonl` after it, before the decision is answered. A
  record that cannot be made (for instance a bundle without its digest claim) or kept is a decision
  that is not made: the authority refuses it (`EDGE_RECORD_UNAVAILABLE`, with the code), as it
  does when the evidence line cannot be written. `EDGE_UNAVAILABLE` lines are not records: no
  decision was made.
- **Federation.** Every `EXECUTOR_EDGE_RECORDS_INTERVAL_SECONDS` (a minute by default), and at
  start, the queue is sent front first to `POST /v1/native/records` in batches of at most 100
  (`{installation_id, records}`), with the organisation's key, through the guarded fetch. Each
  answer is read record by record, in order:
  - `sealed`, or `duplicate` (Decionis already holds it), leaves the queue;
  - a record refused for good (`SIGNATURE_INVALID`, `INSTALLATION_MISMATCH`, `SCHEMA_INVALID` and
    the like) goes to `native-records.dead.jsonl` with its code and is never sent again
    (`EDGE_RECORD_DEAD_LETTERED`); the records after it go on in order, and Decionis notes the gap
    in the chain;
  - `SEAL_UNAVAILABLE` stops the round at that record, which is first in the next round.

  A batch with no usable answer (a network failure, a `401`, `403` or `404`, a `503`) stays
  whole and is sent again next round (`EDGE_RECORDS_FEDERATION_FAILED` with the code). Each round
  that moved records is an `EDGE_RECORDS_FEDERATED` line with the counts and the backlog;
  `agentsafe_edge_records{result}` counts them and `agentsafe_edge_records_backlog` gauges the
  queue. The monthly usage report is unchanged.

- **Restarts.** The queue's position and the chain head persist beside it
  (`native-records.json`), so the chain continues across a restart. A queue file without its
  state is sent again from the start; Decionis answers what it holds as duplicates. A queue that
  still holds another installation's or company's records refuses the start
  (`EDGE_RECORDS_OUTBOX_OTHER_INSTALLATION`): send them under the old settings first.

Federation needs the `url` bundle source, a journal (`EXECUTOR_JOURNAL_DIR`), an
`EXECUTOR_EDGE_INSTALLATION_ID` Decionis accepts (letters, digits, `.`, `_`, `-`, at most 100), the
tenant and company, and the signing key; any of them missing refuses the start, as do the
federation settings without `EXECUTOR_EDGE_RECORDS=federate`. Register the installation and its
key once, with an operator's key that holds `native:register` for the installation:

```bash
EXECUTOR_EDGE_RECORDS_SIGNING_KEY_FILE=/var/run/agent-safe/records.pem \
EXECUTOR_EDGE_INSTALLATION_ID=branch-7.executor-0 \
EXECUTOR_EDGE_RECORDS_TENANT="Contoso Bank" EXECUTOR_EDGE_RECORDS_COMPANY=payments-eu \
  agentsafe edge record-key --register
```

This is `PUT /v1/native/installations/{id}` (platform `edge`) and then
`POST /v1/native/installations/{id}/keys` with the public JWK; without `--register` the command
prints the `kid` and both bodies. The executor logs `EDGE_RECORDS_KEY_LOADED` with the `kid` at
start; without `EXECUTOR_EDGE_RECORDS_KEY_ID` it is `edge-` and 32 hex digits of the key's RFC
7638 thumbprint. The executor's runtime key needs `native:records` for the installation, and never
`native:register`. Each replica is its own installation, as for usage reports.

To rotate the record key, register the new key first (`agentsafe edge record-key --register` with
the new key file), then replace the key file the executor reads. A record signed with a key Decionis
does not yet hold is refused `SIGNATURE_KEY_UNKNOWN` and dead-lettered. The previous key keeps
verifying until Decionis retires it, 30 days after the rotation by default.

## Replicas and the shared replay store

A local authorization is consumed once, and so is every intent: the local verifier claims the
`intent_id` in a `ReplayStore` before it lets the executor run, for a local authorization and for a
hosted grant alike, and the edge authority asks the same store before it decides, so an intent that
has already run is refused (`INTENT_ALREADY_CONSUMED`) without being decided or counted again.

Where the store lives decides how far "once" reaches:

- **`memory`** (the default) holds claims in the process. It is right for exactly one replica, and
  the executor says so by refusing to start with it unless `EXECUTOR_EDGE_SINGLE_REPLICA=true`
  (`CONFIG_INVALID: EXECUTOR_EDGE_REPLAY_STORE`).
- **`postgres`** is shared by every replica: a claim is one row, unique on `(namespace, intent_id)`
  (the namespace is `EXECUTOR_EDGE_ORG_ID`), inserted with `ON CONFLICT DO NOTHING`, so of two
  replicas that decided the same intent the database lets one run it. Several replicas need it.

The operator creates the table once, before the first replica starts; the executor never creates
or alters it, and its database role needs `SELECT`, `INSERT` and `DELETE` on that table and nothing
else. `agentsafe edge replay-schema [--table <name>]` prints the DDL:

```sql
CREATE TABLE IF NOT EXISTS agentsafe_edge_replay (
  namespace text NOT NULL,
  intent_id text NOT NULL,
  expires_at timestamptz NOT NULL,
  claimed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (namespace, intent_id)
);
CREATE INDEX IF NOT EXISTS agentsafe_edge_replay_expires_at ON agentsafe_edge_replay (expires_at);
```

Card holds have a shared store of their own, `EXECUTOR_CARD_HOLDS_STORE=postgres`, so the
issuer's authorization may reach any replica; a hold claimed locally on one replica is then settled
on another, which records the finalization in its own chain. It is described in
[the card authorization guide](banking/card-authorization.md#6-replicas-and-restarts).

The connection string is a secret like any other (`EXECUTOR_EDGE_REPLAY_DATABASE_URL_FILE` in
production; TLS through the URL's `sslmode`). The connection is direct TCP from the executor, not
through the guarded HTTP fetch, so the network policy must allow it. At start the executor probes
the table and refuses to start when it cannot (`REPLAY_STORE_UNAVAILABLE`), since nothing could then
be run once. Every hour it deletes claims that lapsed more than a day ago; a row is never claimable
again while it exists, so the store is never weaker than the in-memory one. The `pg` driver is an
optional dependency of `@decionis/agentsafe`, present in the npm install and the image and loaded
only when this store is configured; the single-file executable does not carry it
(`REPLAY_DRIVER_MISSING`), so a replicated deployment runs the image or the npm package.

## Usage reports

The governed action is the single meter everywhere, edge decisions included. Each installation
counts its `EDGE_DECISION` lines per UTC calendar month and reports them to Decionis in a signed
usage report; Decionis adds `total - delegated` to the organisation's usage for the month through
the same metering hosted actions use (a delegated decision is an `ESCALATE` Decionis decided and
already metered).

- **What is counted.** Every `EDGE_DECISION` line whose `at` falls in the month, by `mode` and by
  `verdict`, the delegated ones also counted apart, and the `jti` of every bundle decided on. An
  `EDGE_UNAVAILABLE` line is not a decision and is not counted.
- **The range.** The report names the evidence chain it was counted from (`stream`) and the first
  and last counted line (`first_seq`, `first_hash`, `last_seq`, `last_hash`), all null in a month
  with no decision. Anyone holding the collected log can recount it.
- **The installation.** One evidence chain. `EXECUTOR_EDGE_INSTALLATION_ID` names it; without it the
  executor generates `inst_<uuid>` and keeps it in `<EXECUTOR_JOURNAL_DIR>/edge/usage.json` beside
  the tally, which persists with the chain's head (at the journal's cadence and on stop) so the count
  resumes exactly where the chain does. With several replicas each has its own installation id (in
  Kubernetes, a StatefulSet's pod name with its journal volume; see "Several replicas" below). A tally whose head is not the
  chain's restored head belongs to a chain that is gone; it is dropped with `EDGE_USAGE_TALLY_RESET`
  and that month is recounted from the log.
- **The key.** `EXECUTOR_EDGE_USAGE_SIGNING_KEY` (Ed25519, PKCS#8). The executor logs
  `EDGE_USAGE_KEY_LOADED` with its `kid` at start; `agentsafe edge usage-key` prints the `kid`, the
  public JWK and the body to register it with `POST /v1/execution/provider-keys` as a
  `usage_report` key whose `issuer` is the installation id, and
  `agentsafe edge usage-key --register` registers it (`DECIONIS_API_URL`, and in
  `DECIONIS_API_KEY` or `DECIONIS_API_KEY_FILE` an operator's key with `policy:write`, used for
  this call only; the executor's runtime key needs only `policy:read`). Register each
  installation once, before its first month ends; until then its reports are refused
  `USAGE_REPORT_KEY_UNKNOWN` and retried every hour.
- **When.** Within the hour after a month ends, and every hour until delivered: `url` deployments
  `POST /v1/edge/usage-reports` (`{"report": "<compact JWS>"}`, the organisation's key; a
  `USAGE_REPORT_DUPLICATE` conflict, Decionis already holding the month at the same or a later
  chain position, counts as delivered, and any other refusal is logged by its code, such as
  `USAGE_REPORT_KEY_UNKNOWN` for a key not yet registered); `file` deployments write
  `usage-<YYYY-MM>-<installation>.jws` to `EXECUTOR_EDGE_USAGE_REPORT_DIR` for an operator to upload.
  A month with no decision is still reported, so a quiet installation is never overdue. Each
  delivery is an `EDGE_USAGE_REPORTED` line, each failure an `EDGE_USAGE_REPORT_FAILED` line with a
  code, and `agentsafe_edge_usage_reports{result}` counts both.

### Several replicas

Decionis keeps one current report per installation per month, and binds each registered key to
one installation (its `issuer`). So every replica is its own installation, with its own id, its
own evidence chain and its own registered `kid`:

- **Installation id.** One per replica, stable across restarts. In Kubernetes, run the executor as
  a StatefulSet and set `EXECUTOR_EDGE_INSTALLATION_ID` from the pod name, which is stable and
  unique, with each pod's journal on its own volume. A Deployment's replicas share one
  configuration, so a fixed id there would name several chains: Decionis keeps the first chain it
  sees for the month and refuses the others `USAGE_REPORT_STREAM_CHANGED`, and their decisions go
  unreported.
- **Key id.** Replicas may share one key file, but not one `kid`: Decionis keeps one registration
  per `kid`, and registering it again for another installation re-points it, after which the first
  installation's reports are refused `USAGE_REPORT_ISSUER_MISMATCH`. Give each replica its own
  `EXECUTOR_EDGE_USAGE_KEY_ID` (for example the pod name with a suffix).
  `agentsafe edge usage-key --register` refuses a `kid` already registered, unrevoked, to another
  installation (`KEY_ID_IN_USE`) and changes nothing.

```yaml
# StatefulSet container env (the pod name is <statefulset>-<ordinal>)
- name: POD_NAME
  valueFrom: { fieldRef: { fieldPath: metadata.name } }
- name: EXECUTOR_EDGE_INSTALLATION_ID
  value: "branch-7.$(POD_NAME)"
- name: EXECUTOR_EDGE_USAGE_KEY_ID
  value: "usage-branch-7.$(POD_NAME)"
```

Register each replica once (for example from a job per ordinal, or by hand when scaling up):

```bash
EXECUTOR_EDGE_INSTALLATION_ID=branch-7.executor-0 EXECUTOR_EDGE_USAGE_KEY_ID=usage-branch-7.executor-0 \
  agentsafe edge usage-key --register
```

The report is a compact JWS, `alg` EdDSA, `typ` `decionis-edge-usage+jwt`, `kid` the registered key:

```json
{
  "iss": "branch-7.executor-0",
  "aud": "<organisation id>",
  "iat": 1790816400,
  "jti": "<uuid>",
  "period": "2026-09",
  "period_start": "2026-09-01T00:00:00.000Z",
  "period_end": "2026-10-01T00:00:00.000Z",
  "counts": {
    "by_mode": { "ENFORCEMENT": 3, "SHADOW": 1 },
    "by_verdict": { "ALLOW": 2, "ESCALATE": 1, "BLOCK": 1 },
    "total": 4
  },
  "delegated": 1,
  "chain": {
    "stream": "agent-safe.executor-evidence/1",
    "first_seq": 3,
    "last_seq": 7,
    "first_hash": "sha256:...",
    "last_hash": "sha256:..."
  },
  "bundles": ["jti-1", "jti-2"]
}
```

`period_end` is exclusive: the first instant of the next month. Each breakdown sums to `total`.
[`conformance/edge/usage-report-v1.json`](../conformance/edge/usage-report-v1.json) is a signed
report with the evidence it was counted from and its key's public half, for an ingestion to verify.

Offline, from the collected log of the executor's stdout:

```sh
# Count a month and sign the report (--out <file> to write it, --send to deliver it now).
agentsafe edge usage-report --period 2026-09 --log executor.log \
  --key usage.pem --installation branch-7.executor-0 --org <organisation id>
# Check a report's signature, then recount it from the log.
agentsafe edge verify-usage-report usage-2026-09-branch-7.executor-0.jws \
  --log executor.log --public-jwk usage.jwk
```

`usage-report` walks the chain back from the log's last line (or `--head <hash>`), past any branch
a crash abandoned, and refuses to sign when a line's hash does not match it or the log does not
reach back to the month's start. `verify-usage-report` requires the range to be one unbroken chain
from `first_hash` to `last_hash` and the decisions on it to count exactly what the report says;
it exits 0 when they do and 1 when they do not.

## Entitlement warnings

Decionis issues a signed entitlement per organisation (`typ` `decionis-edge-entitlement+jwt`): the
plan, the tier, the actions a month includes, a self-managed volume band, whether the edge is
included, and how many days after a month its usage report is due. The executor reads it at start
and every hour: `GET /v1/edge/entitlement` with the organisation's key, verified against the keys at
`/.well-known/decionis-policy-bundle-jwks.json` on the same origin (`url`), or the file at
`EXECUTOR_EDGE_ENTITLEMENT_FILE` verified against the JWKS pinned at `EXECUTOR_EDGE_JWKS_FILE`
(`file`).

| Warning                     | When                                                                                                |
| --------------------------- | --------------------------------------------------------------------------------------------------- |
| `ENTITLEMENT_MISSING`       | No entitlement could be read                                                                        |
| `ENTITLEMENT_INVALID`       | Its signature did not verify against the JWKS, or it is not an entitlement for this organisation    |
| `ENTITLEMENT_EXPIRED`       | Its `exp` has passed (the rest of it is still read)                                                 |
| `EDGE_NOT_ENTITLED`         | `edge` is `false`                                                                                   |
| `INCLUDED_ACTIONS_EXCEEDED` | This installation's governed actions this month (decisions not delegated) exceed the plan's         |
| `VOLUME_BAND_EXCEEDED`      | They exceed the volume band's `max_actions_per_month`, when the band states one                     |
| `USAGE_REPORT_KEY_MISSING`  | No usage-report key is configured, so no report will ever be made                                   |
| `USAGE_REPORT_OVERDUE`      | A completed month's report is undelivered `usage_report_due_days` (35 without an entitlement) after |

A warning that begins is an `EDGE_LICENCE_WARNING` line on the security stream and sets
`agentsafe_edge_licence_warning{code}` to 1; one that ends is `EDGE_LICENCE_CLEARED` and sets it to 0.
That is all a warning does. **No licence condition ever stops, delays, degrades or changes a
decision**: the licence check holds no reference to the decision path, and an executor whose
entitlement is missing, expired or excludes the edge decides exactly as one whose entitlement is
current. The count it compares is this installation's own; Decionis meters the organisation.

## Air-gapped operation

A deployment with no route to Decionis runs `EXECUTOR_EDGE_BUNDLE_SOURCE=file`, and everything that
would cross the network crosses it by hand:

| What                      | Direction           | How                                                                                           |
| ------------------------- | ------------------- | --------------------------------------------------------------------------------------------- |
| Policy bundle             | Decionis → executor | Place it at `EXECUTOR_EDGE_BUNDLE_FILE`; read every ten seconds                               |
| Entitlement and JWKS      | Decionis → executor | Place them at `EXECUTOR_EDGE_ENTITLEMENT_FILE` and `EXECUTOR_EDGE_JWKS_FILE`; re-read hourly  |
| Monthly usage report      | executor → Decionis | Collect `usage-<YYYY-MM>-<installation>.jws` from `EXECUTOR_EDGE_USAGE_REPORT_DIR` and upload |
| Usage-report key (public) | executor → Decionis | `agentsafe edge usage-key --register`, once per installation (each replica is one)            |

Decision records are not federated from an air-gapped deployment: `EXECUTOR_EDGE_RECORDS=federate`
needs the `url` source, and its decisions stay on the evidence chain.

The entitlement's `exp` (about 35 days) and the report's due days set the rhythm: one transfer a
month in each direction keeps every warning clear. Escalations still need Decionis: an `ESCALATE` is handed to the hosted authority, and in a
deployment that cannot reach it the hosted call fails closed, so an air-gapped policy should not
escalate.

## Limits

- What hosted Decionis computes from its own state (ledgers, current-state lookups, grant issuance,
  managed escalation) is out of the module's scope; anything that needs it is an `ESCALATE` or is
  decided hosted.
- Governed policy (bundles released through PolicyAgent) is decided only by the hosted service: an
  organisation with governed policy is issued no edge bundle (the bundle route answers
  `governed_online_authority_required`), so its executor asks Decionis.
- A commerce-preflight request (an intent whose context carries `commerce_preflight` or
  `commerce_preflight_transport`) is decided by hosted Decionis with its commerce checks, which the
  edge build does not carry. From `edge-module-v1.1.0` the module refuses such a request
  (`commerce_preflight_requires_hosted`), and the refusal follows `EXECUTOR_EDGE_ON_UNAVAILABLE`:
  with `hosted` Decionis decides it, with `block` it is refused, so a deployment that submits
  commerce-preflight requests keeps `hosted`. `edge-module-v1.0.0` does not detect such a request
  and would decide it on the policy graph alone, so a deployment still on 1.0.0 that submits them
  runs with `EXECUTOR_DECISION_AUTHORITY=hosted`; on 1.1.0 it can return to `edge`.
- A rule that compares two facts (`EQ_FACT`, `NEQ_FACT`, such as the
  [subject-bound session](./gateway/subject-sessions.md#writes) rule) is not decided at the edge:
  modules 1.0.0 and 1.1.0 are ABI 3, which predates those operators. An executor on such a module
  asks for bundles of ABI 3; Decionis refuses a policy that needs a later format
  (`EDGE_BUNDLE_ABI_UNSUPPORTED`, with the `required_abi`), so the executor keeps any bundle it
  already holds, an older policy, until that bundle expires, and then follows
  `EXECUTOR_EDGE_ON_UNAVAILABLE`. With a `file` source, or a Decionis without ABI-aware delivery,
  the bundle comes in a format the module refuses (`bundle_abi_unsupported`), to the same effect. This host also starts on a module of ABI 7 or later (up to
  12), which reads them. Until such a module is released to you, an organisation whose policy uses
  these operators runs with `EXECUTOR_DECISION_AUTHORITY=hosted`.
- The usage tally and the licence comparison are per installation; the organisation's total is
  Decionis's, from every installation's reports.
