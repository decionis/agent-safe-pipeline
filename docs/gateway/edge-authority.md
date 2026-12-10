# The gateway at the edge

`authority.kind: edge` (`AGENTSAFE_AUTHORITY=edge`, `--authority edge`) makes the gateway decide
inside your deployment, with the same Decionis edge module and signed policy bundles the trusted
executor uses ([the edge evaluator](../edge-evaluator.md)). Nothing is decided by AgentSafe itself:
the module gives the verdict Decionis would give for the same binding and bundle, and the gateway
enforces it.

```text
request -> intent -> EdgeDecisionAuthority --ALLOW--> local single-use grant -> forwarded once
                          |  (module + signed bundle, in this process)
                          +--BLOCK--> refused, nothing forwarded
                          +--ESCALATE--> Decionis (enforce-and-bind), held as today
                          +--cannot decide--> AGENTSAFE_EDGE_ON_UNAVAILABLE: Decionis, or refused
```

## What goes to Decionis

- **An `ESCALATE`.** The same intent is handed to Decionis, so a hold, managed Presence approval
  and resumption work exactly as they do with `authority.kind: decionis`.
- **An intent the module refuses to decide.** These are the `*_requires_hosted` refusals
  (`evidence_requires_hosted`, `presence_claim_requires_hosted`, `material_signals_require_hosted`,
  `commerce_preflight_requires_hosted`), a missing or expired bundle, and a module fault. Each one
  follows `AGENTSAFE_EDGE_ON_UNAVAILABLE`. With `hosted`, the default, it goes to Decionis. With
  `block`, it fails closed: nothing is forwarded and the reason is the edge's own
  (`EDGE_BUNDLE_UNAVAILABLE`, `EDGE_MODULE_REFUSED`, `EDGE_MODULE_FAULTED`).
- **The bundle itself**, fetched with the organization's key (`url`, the default). With
  `AGENTSAFE_EDGE_BUNDLE_SOURCE=file` the gateway reads a bundle an operator placed and fetches
  nothing.
- **A route that releases money.** That route still reserves against the cumulative limits in the
  Decionis exposure ledger before forwarding. With the ledger unreachable, the route's `exposure`
  failure policy applies ([cumulative limits](./exposure.md)).

An `ALLOW` and a `BLOCK` never leave the process. With the network to Decionis cut, the gateway
still forwards what the bundle allows and refuses what it blocks. An `ESCALATE`, and an intent the
module says only Decionis can decide (`*_requires_hosted`), is refused on every route when
Decionis cannot be asked (`503`, `EDGE_ESCALATION_UNAVAILABLE`): **failOpen never overrides a
verdict**. Only when nothing was decided here (no usable bundle, a module fault) does the route's
[failure policy](./failure-policy.md) apply.

## With the network cut

`pnpm --filter @decionis/agentsafe demo:edge-offline` runs the gateway at the edge, lets it take
its signed bundle, and then closes Decionis's listener, so every call to Decionis is refused, as
it would be with the network gone. Then it sends requests and checks what happened
(`test/gateway/EdgeNetworkCut.test.ts`):

| Request                                         | What the gateway does with Decionis unreachable                                                     |
| ----------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| Allowed by the bundle                           | Decides `ALLOW` here and forwards it once; the local grant is finalized `COMMITTED`.                |
| Blocked by the bundle                           | Decides `BLOCK` here and forwards nothing.                                                          |
| `ESCALATE`, on a fail-closed route              | `503`, nothing forwarded: only Decionis can resolve an escalation.                                  |
| `ESCALATE`, on a route left on `failOpen`       | `503`, nothing forwarded, and no `EXECUTION_UNGOVERNED` line: `failOpen` never overrides a verdict. |
| A route that releases money, gateway `failOpen` | `503`, nothing forwarded, even after a local `ALLOW` (`EXPOSURE_UNAVAILABLE`): money fails closed.  |

Each of those local decisions is queued on disk as a signed native record while Decionis is gone.
When the listener comes back at the same address, the next federation round sends them in order,
each chained on the one before, and the backlog returns to 0.

What it does not show:

- The module in that run is the JavaScript double of the edge evaluator, which decides by amount.
  The real module runs the same path in `test/gateway/EdgeGatewayConformance.test.ts`, also with
  Decionis unreachable, when you give it an edge build with the public test keys and the corpus:
  `AGENTSAFE_EDGE_WASM=<policy_core_edge.wasm> AGENTSAFE_EDGE_CONFORMANCE=<core>/conformance/policy-core`.
  The demo script runs that suite too, and it is skipped without them.
- A gateway that starts with Decionis already unreachable has no bundle to decide with, unless
  `AGENTSAFE_EDGE_BUNDLE_SOURCE=file` points at one an operator placed. With `url`, start it
  connected once.
- The records are sent by the gateway's own federation round (every
  `AGENTSAFE_EDGE_RECORDS_INTERVAL_SECONDS`, 60 by default), not the moment the network returns.

## Single use

An edge `ALLOW` is a local grant: a 256-bit token this process holds. The gateway's verifier
takes it once, checks that it names the same intent, hash, decision and expiry, and claims the
intent in the replay store before anything is forwarded. A grant Decionis issued, after an
escalation, goes through the hosted verifier as before, and is claimed in the same replay store. An
intent already claimed is refused before the module is asked again (`INTENT_ALREADY_CONSUMED`). If
the replay store cannot be asked, nothing is decided (`EDGE_REPLAY_STORE_UNAVAILABLE`). A shared
store that cannot be reached at start is a refusal to start.

- `memory`, the default, holds single use in one process. The gateway accepts it only with
  `AGENTSAFE_EDGE_SINGLE_REPLICA=true`: your statement that one replica runs.
- `postgres` is shared by every replica. The connection string is the secret
  `AGENTSAFE_EDGE_REPLAY_DATABASE_URL` (`_FILE` in production).

## Evidence

Each edge decision is an `EDGE_DECISION` line on the gateway's evidence chain
(`agent-safe.executor-evidence/1`). The chain is the one that already holds `EXECUTION_COMPLETED`
and `EXECUTION_BLOCKED`, written through the same writer. A local grant's outcome is an
`EDGE_EXECUTION_FINALIZED` line, and an edge that could not decide records `EDGE_UNAVAILABLE` with
its fallback. A decision that cannot be recorded is not made (`EDGE_RECORD_UNAVAILABLE`).

The effect evidence the gateway reads back of a write rides on a hosted grant's finalization. A
local grant has no Decionis grant to finalize, so it stays in the gateway's evidence, as it does for
the executor. Hosted keeps a signed monthly usage count (`AGENTSAFE_EDGE_USAGE_SIGNING_KEY`).

## Decisions as dossiers

With `AGENTSAFE_EDGE_RECORDS=federate`, each local decision also becomes a signed Decionis native
record (`decionis.native-record/1`, platform `edge`), which Decionis seals into a Decision Dossier.
It is the executor's federation, the same record, chain, queue, refusal handling and metrics
(`agentsafe_edge_records{result}`, `agentsafe_edge_records_backlog`), under the gateway's names;
see [decisions as dossiers](../edge-evaluator.md#decisions-as-dossiers) for the record and how it
is sent. Off by default.

- The queue is `<AGENTSAFE_EVIDENCE_DIR>/edge/native-records.jsonl`, so federation needs
  `AGENTSAFE_EVIDENCE_DIR` (or `evidence.journalDir`), the `url` bundle source, an
  `AGENTSAFE_EDGE_INSTALLATION_ID` Decionis accepts, the tenant and company, and the signing key.
  Any of them missing refuses the start, as do the record settings without `federate`.
- A decision whose record cannot be made or kept is not made (`EDGE_RECORD_UNAVAILABLE`).
- An `ESCALATE` is an edge record and, once Decionis holds it, a hosted dossier as well.

Register the installation and its key once, with an operator's key that holds `native:register`.
`agentsafe edge record-key` reads the gateway's variables when the executor's are absent:

```bash
AGENTSAFE_EDGE_RECORDS_SIGNING_KEY_FILE=/var/run/agent-safe/records.pem \
AGENTSAFE_EDGE_INSTALLATION_ID=branch-7.gateway-0 \
AGENTSAFE_EDGE_RECORDS_TENANT="Contoso Bank" AGENTSAFE_EDGE_RECORDS_COMPANY=payments-eu \
  agentsafe edge record-key --register
```

The gateway's runtime key (`DECIONIS_API_KEY`) needs `native:records` for the installation.

## The decision engine

`AGENTSAFE_EDGE_ENGINE` chooses what decides at the edge. Both give the verdict hosted Decionis
would give for the same binding and bundle, and the gateway treats their answers the same way:
the bundle window, single use, records and the failure policy do not change.

| Engine                   | What decides                                                                                                                                                                                                                      |
| ------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `kernel` (default)       | `@decionis/policy-kernel` 0.3.2, the Decionis policy kernel. It brings its own module (ABI 12), so leave `AGENTSAFE_EDGE_WASM_PATH` unset: the gateway refuses to start with both.                                                |
| `agentsafe` (deprecated) | The module file you place at `AGENTSAFE_EDGE_WASM_PATH` (ABI 3 to 12), hosted by AgentSafe. When you name it, or give a module file and no engine, for one more release; an `EDGE_ENGINE_DEPRECATED` line says so at every start. |

### Upgrading to the kernel default

The default changed from `agentsafe` to `kernel` in the release after runtime 0.9.0. What happens
at your next start depends on what you set:

| You set                                                       | What happens                                                                                                                                                                                                                          |
| ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Nothing (no engine, no module file)                           | The kernel decides.                                                                                                                                                                                                                   |
| `AGENTSAFE_EDGE_ENGINE=kernel`                                | The kernel decides, as before.                                                                                                                                                                                                        |
| `AGENTSAFE_EDGE_ENGINE=agentsafe` and a module file           | The agentsafe engine decides, as before. The security stream logs, once at start, `{"event":"EDGE_ENGINE_DEPRECATED","engine":"agentsafe","setting":"AGENTSAFE_EDGE_ENGINE","inferred":false,"replacement":"kernel"}`.                |
| `AGENTSAFE_EDGE_WASM_PATH` only (no engine)                   | Set up for the old default: the agentsafe engine decides, as before, inferred from the module file, never moved to the kernel, whose keys differ. The line says why: `"setting":"AGENTSAFE_EDGE_WASM_PATH","inferred":true`.          |
| `AGENTSAFE_EDGE_ENGINE=kernel` and `AGENTSAFE_EDGE_WASM_PATH` | A contradiction: the gateway refuses to start, `CONFIG_INVALID: AGENTSAFE_EDGE_WASM_PATH (only with AGENTSAFE_EDGE_ENGINE=agentsafe)`.                                                                                                |
| Nothing, in the single executable                             | The executable does not carry the kernel: the gateway refuses to start, `CONFIG_INVALID: AGENTSAFE_EDGE_ENGINE (EDGE_KERNEL_NOT_IN_EXECUTABLE: …)`, saying to name `agentsafe` with a module file or to run the npm package or image. |

- **To keep the old engine for now**, keep your `AGENTSAFE_EDGE_WASM_PATH`; naming
  `AGENTSAFE_EDGE_ENGINE=agentsafe` beside it says so explicitly. The executor's variables are
  `EXECUTOR_EDGE_ENGINE` and `EXECUTOR_EDGE_WASM_PATH`.
- **When it goes away.** The `agentsafe` engine stays selectable for this one release and is
  planned to be removed in the release after it. From then, `AGENTSAFE_EDGE_ENGINE=agentsafe` and
  `AGENTSAFE_EDGE_WASM_PATH` will refuse the start. Move to the kernel before then: review
  [its trust model](#the-kernels-trust-model), unset the module file, and set the engine to
  `kernel` (or leave it unset).
- **The single executable** (the Homebrew formula, the installer, the Linux packages) does not
  carry the kernel. Until the `agentsafe` engine is removed, run edge mode there with
  `AGENTSAFE_EDGE_ENGINE=agentsafe` and a module file. After that, edge mode needs the npm
  package (`@decionis/agentsafe`) or the container image; the single executable keeps running the
  hosted and local authorities.
- **Parity.** Before the default changed, every edge decision test and the Core conformance
  corpus ran through both engines on the same core (`EngineParity.test.ts` in the library), with
  the same verdicts, reason codes, results and `EDGE_DECISION` records. The one difference by
  construction: one module holds at most 16 bundles at once, while the kernel engine makes one
  kernel per bundle. The gateway holds at most two at once, so it is never reached.

With `kernel`:

- **The package comes with the runtime.** `@decionis/policy-kernel` is a dependency of
  `@decionis/agentsafe`, pinned exactly to 0.3.2. If it is missing, or another version is
  installed, the gateway refuses to start with
  `CONFIG_INVALID: AGENTSAFE_EDGE_ENGINE (EDGE_KERNEL_MISSING)` or `(EDGE_KERNEL_VERSION)`, whether
  you named the engine or it is the default. It never falls back to the other engine, or to
  hosted. In the single executable, which does not carry it, the reason is
  `EDGE_KERNEL_NOT_IN_EXECUTABLE` and says what to do instead.
- **Bundles are verified against the kernel's own keys, or yours.** See
  [the kernel's trust model](#the-kernels-trust-model).
- **Bundles are fetched for ABI 12.** Decionis issues a bundle the kernel reads, or refuses with
  `EDGE_BUNDLE_ABI_UNSUPPORTED` and the ABI it needs, as for any module.
- **Verdicts stay `ALLOW`, `ESCALATE` and `BLOCK`.** If the kernel answers `PROCEED`, the gateway
  records `ALLOW`. If it answers `HOLD`, the gateway records `ESCALATE` and hands the intent to
  Decionis. Any other word is a result the gateway cannot read: no verdict, so
  `AGENTSAFE_EDGE_ON_UNAVAILABLE` and the failure policy apply.
- **A bundle its digest does not cover whole is refused.** Since kernel 0.3.1, a bundle with a
  member named `__proto__` or a non-finite number (`1e400`) is refused as `bundle_malformed` before
  the digest check: the digest's canonical form leaves the one out and writes the other as `null`,
  and Decionis never signs such a bundle.
- **A malformed bundle is refused as malformed.** A token with no `kid`, another `alg` or `typ`,
  a `crit` header or the wrong number of parts is refused as `bundle_malformed`, as Core's
  `load_bundle` and the `agentsafe` engine do. Kernel 0.3.2 reads the token before it looks up
  the `kid`; 0.3.1 did not and answered `bundle_key_unknown`, so the gateway checks the token
  itself as well. Either way the bundle is not loaded.
- **Fail-closed cases are unchanged.** An `ESCALATE`, an intent only Decionis can decide, an intent
  already run and a decision that could not be recorded are refused on every route, `failOpen` or
  not, and a route that releases money fails closed (`test/gateway/EdgeKernelGateway.test.ts` runs
  them on both engines).

### The kernel's trust model

- **By default, the pinned keys.** A bundle loads only if it is signed with a production key the
  installed kernel release pins (`keys/policy-bundle-jwks.json`, compiled into its module). Nothing
  is fetched to decide that, so it works fully offline. This differs from `agentsafe`, which trusts
  the keys built into the module file you place. Have your security reviewer agree to the trust
  model before you switch a production gateway.
- **Revocation is a kernel release.** A key Decionis withdraws stays trusted until you install a
  kernel release without it. That is why `@decionis/agentsafe` pins the kernel version exactly,
  never a range, and why the gateway refuses any other installed version.
- **Or your own keys: `AGENTSAFE_EDGE_BUNDLE_JWKS_PATH`.** Name a JWKS file, an absolute path,
  and its keys verify bundles **instead of** the pinned keys: the kernel's module check and the
  gateway's key match both use it.
  - **Replace, never merge.** A pinned kid your file leaves out is refused
    (`bundle_key_unknown`), so a key you no longer trust cannot come back through the pinned set,
    and the trust you review is exactly the file. To trust the pinned production keys as well,
    list them in your file.
  - **The file.** It must be a JWKS object with at least one key and at most 100. Each key must
    be an Ed25519 public key, `{"kty":"OKP","crv":"Ed25519","kid","x"}`, with no `d`, `use`
    `sig` and `alg` `EdDSA` if given, and a unique kid of letters, digits, `.`, `:`, `_` and `-`.
  - **A broken file refuses the start.** A missing, unreadable or invalid file stops the gateway
    with `CONFIG_INVALID: AGENTSAFE_EDGE_BUNDLE_JWKS_PATH (…)` and the reason, for example
    `(no such file)`, `(no keys)` or `(key 2 (my-kid): duplicate kid)`. It never falls back to the
    pinned keys.
  - **The kernel must support it.** The kernel module must declare the `trust_anchors`
    capability (0.3.0 and later do). A module that does not would ignore your keys and verify against
    its pinned ones, so the gateway refuses to start with
    `(EDGE_KERNEL_TRUST_ANCHORS_UNSUPPORTED)`. If the kernel itself rejects the set, the reason is
    `(EDGE_KERNEL_TRUST_ANCHORS_REFUSED)`.
  - **Only with `kernel`.** With the `agentsafe` engine the variable is refused:
    `CONFIG_INVALID: AGENTSAFE_EDGE_BUNDLE_JWKS_PATH (only with AGENTSAFE_EDGE_ENGINE=kernel)`.
  - **Read once, at start.** `SIGHUP` re-reads secret files, not this one. To rotate keys, change
    the file and restart the gateway.
- **The active trust is logged once, at start.** An `EDGE_KERNEL_TRUST` line on the security
  stream gives `source` (`pinned` or `trust_anchors`), `kernel_version` and the `kids`, plus the
  `path` for your own file. It never contains key material.
- **Fail-closed rules hold either way.** A bundle signed by a kid outside the active set is
  refused, as is any bundle that fails the signature, audience, window or digest checks.

The kernel's test build ships in the package, so the real-module suites always run against the
kernel engine, with no module file to supply. Give `AGENTSAFE_EDGE_CONFORMANCE` as well and the
kernel replays every `decide` vector in the Core corpus.

## Configuration

`authority.kind: edge` needs the same Decionis key and organization as `decionis`. The bundles are
issued to that organization, and every intent the gateway captures names it, so
`AGENTSAFE_EDGE_ORG_ID` defaults to `DECIONIS_TENANT_ID`. Naming any other organization is refused
at start, because the module would refuse every decision about it.

| Variable                                        | Meaning                                                                                                        |
| ----------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `AGENTSAFE_EDGE_ENGINE`                         | `kernel` (default) or `agentsafe` (deprecated): what decides; see [the decision engine](#the-decision-engine)  |
| `AGENTSAFE_EDGE_WASM_PATH`                      | `agentsafe` engine only: the module, an absolute path; required, and the gateway refuses to start on a bad one |
| `AGENTSAFE_EDGE_BUNDLE_JWKS_PATH`               | `kernel` engine only: a JWKS file, an absolute path, that replaces the kernel's pinned keys; read at start     |
| `AGENTSAFE_EDGE_ORG_ID`                         | the organization the bundles are issued to; `DECIONIS_TENANT_ID`, and only that                                |
| `AGENTSAFE_EDGE_BUNDLE_SOURCE`                  | `url` (default) or `file`                                                                                      |
| `AGENTSAFE_EDGE_BUNDLE_FILE`                    | `file` only: where an operator places the signed bundle                                                        |
| `AGENTSAFE_EDGE_REFRESH_SECONDS`                | routine refresh, 60 to 86400, 3600 by default                                                                  |
| `AGENTSAFE_EDGE_ON_UNAVAILABLE`                 | `hosted` (default) or `block`: what an intent the module cannot decide does                                    |
| `AGENTSAFE_EDGE_REPLAY_STORE`                   | `memory` (default) or `postgres`                                                                               |
| `AGENTSAFE_EDGE_SINGLE_REPLICA`                 | `true`: required with `memory`                                                                                 |
| `AGENTSAFE_EDGE_REPLAY_DATABASE_URL`, `_TABLE`  | `postgres` only: the connection string (secret) and the claims table                                           |
| `AGENTSAFE_EDGE_INSTALLATION_ID`                | the installation usage reports and records name; generated and kept when absent                                |
| `AGENTSAFE_EDGE_USAGE_SIGNING_KEY`, `_KEY_ID`   | Ed25519 PKCS#8 key usage reports are signed with (secret), and its registered `kid`                            |
| `AGENTSAFE_EDGE_USAGE_REPORT_DIR`               | `file` only: where signed usage reports are written for upload                                                 |
| `AGENTSAFE_EDGE_RECORDS`                        | `off` (default) or `federate`: each decision as a signed native record                                         |
| `AGENTSAFE_EDGE_RECORDS_TENANT`, `_COMPANY`     | `federate` only: the tenant and company the installation is registered with                                    |
| `AGENTSAFE_EDGE_RECORDS_SIGNING_KEY`, `_KEY_ID` | `federate` only: Ed25519 PKCS#8 key records are signed with (secret), and its `kid`                            |
| `AGENTSAFE_EDGE_RECORDS_INTERVAL_SECONDS`       | `federate` only: how often the queue is sent, 10 to 3600, 60 by default                                        |
| `AGENTSAFE_EDGE_ENTITLEMENT_FILE`, `_JWKS_FILE` | `file` only: the signed entitlement and the pinned Decionis key set, both or neither                           |

These are the executor's `EXECUTOR_EDGE_*` settings under the gateway's prefix, read by the same
loader with the same rules. Any `AGENTSAFE_EDGE_*` variable without `authority.kind: edge` is
refused rather than ignored. Edge is accepted under `NODE_ENV=production`.

A hosted gateway refuses `edge`, in shadow and in enforcement. It runs on Decionis's side, and the
edge module decides in yours. `agentsafe host` passes no authority or edge variable to a tenant.

In shadow the module decides and records the verdict (`mode: SHADOW`), and every request is
forwarded, as in any shadow gateway. An acceptance run's outage case still runs against the hosted
authority, as it does for `decionis`.
