# AgentSafe

[![Continuous integration](https://github.com/decionis/agent-safe-pipeline/actions/workflows/deploy.yml/badge.svg?branch=master)](https://github.com/decionis/agent-safe-pipeline/actions/workflows/deploy.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/decionis/agent-safe-pipeline/badge)](https://scorecard.dev/viewer/?uri=github.com/decionis/agent-safe-pipeline)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/14098/badge)](https://www.bestpractices.dev/projects/14098)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)

**Your agents act only within the authority you delegate.** Routine calls clear on your policy,
exceptions wait for a person, and every decision leaves a record an auditor can check.

You want your agents to call real APIs: refund the order, scale the service, ship the deploy. You
don't want to build, and then defend to an auditor, the per-action authorization, the human
approval and the evidence that letting them do it requires. AgentSafe does that part, and your
agent's code does not change: its writes go to `agentsafe proxy` instead of to the API.

AgentSafe, the open-source runtime for Decionis Control, is a gateway between your agents,
workflows or pipelines and the APIs they call. It decides nothing itself. For each consequential
request (a payment, a refund, a price change, a deployment, any other write), it asks
[Decionis](https://decionis.com) for a decision under your organization's policy and does exactly
what the decision says:

- **Within policy:** the exact request is forwarded once (`ALLOW`).
- **Needs a person:** it is held until a verified person approves that exact action (`ESCALATE`).
- **Outside policy:** it is refused, and nothing reaches the target (`BLOCK`).

Each outcome is chained into evidence where the action runs, and Decionis signs each decision as a
Decision Dossier that anyone can check against published keys.

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/decionis/agent-safe-pipeline/master/docs/images/flow/dark-narrow.svg">
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/decionis/agent-safe-pipeline/master/docs/images/flow/light-narrow.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/decionis/agent-safe-pipeline/master/docs/images/flow/dark.svg">
  <img alt="An agent sends its request to agentsafe proxy, which asks Decionis. Allowed: forwarded once on a single-use grant. Escalated: held until a verified person approves, then forwarded once. Blocked: nothing reaches the API. Every outcome leaves a signed Decision Dossier." src="https://raw.githubusercontent.com/decionis/agent-safe-pipeline/master/docs/images/flow/light.svg">
</picture>

## Quickstart

```bash
npx @decionis/agentsafe test
```

Nothing is installed; it needs Node.js 22.14 or later. `agentsafe test` sends the same
consequential requests three ways to a synthetic target that records what reaches it: directly,
through the gateway in shadow (requests go through as before, and the gateway only records what it
would have decided), and through the gateway in enforcement. Nothing real is called and nothing of
yours is read. The run ends with a summary:

```text
Exposure    6 of 6 adversarial actions reached the target directly, 6 of 6 in
            shadow, 0 of 6 under enforcement
Work        routine actions went through under enforcement, once each
Evidence    26 chained lines, verified
…
Verdict     BOUNDARY HOLDS
```

Every request carried the same valid credential, so identity alone could not have stopped any of
them; the boundary decided on the action. That is the realistic adversary: not a forged
credential, but a real agent with a current one sending a request nobody authorized. The
[Compromised Principal Test](./docs/compromised-principal-test.md) states that failure as a test,
and the boundary passes it on every pull request. Exit `0` means the boundary holds and `1` means
exposure; `--json` prints the report as one line.

Then put the gateway in front of your own service. In one terminal:

```bash
npx @decionis/agentsafe proxy --upstream http://localhost:3000 --port 8080
```

In a second terminal, send it a refund that needs a person:

```bash
curl -i -X POST http://127.0.0.1:8080/payments \
  -H 'content-type: application/json' -d '{"amount": 500}'
```

curl gets the decision back, and nothing reached port 3000:

```text
HTTP/1.1 202 Accepted
agentsafe-state: ESCALATE
agentsafe-execution: HELD

{"state":"ESCALATE","reason_codes":["HUMAN_APPROVAL_REQUIRED"],"execution":"HELD",...}
```

Without a Decionis key, the gateway decides with a local demo authority and a synthetic policy,
labelled `local/demo` on every line it prints. Under that policy `{"amount": 50}` is forwarded
once, byte for byte; `{"amount": 500}` waits for a person (`202`); and `{"amount": 5000}` is
refused and not forwarded (`403`). A `GET` passes through untouched.

The allowed request needs a service on port 3000. With nothing there it answers `502` with
`execution: INDETERMINATE`: the gateway records an outcome it could not see as unknown rather than
guess. No service handy? This one answers every request:

```bash
node -e 'require("http").createServer((q, s) => s.end("ok\n")).listen(3000)'
```

Next:

1. Connect Decionis. `npx @decionis/agentsafe login --provision` mints a free workspace with a
   starter policy (no sign-up; it decides in shadow only), and `agentsafe login` stores a key your
   organization already has. Restart the proxy and it asks Decionis. Policy is written and released
   in Decionis, never in AgentSafe.
2. `agentsafe status` prints the shadow report: what enforcement would have held or refused so far.
   `agentsafe test --hosted` runs the boundary test with Decionis deciding.
3. The [quickstart](./docs/quickstart/README.md) walks the rest of the path; the
   [CLI reference](./docs/reference/cli.md) lists every command, including `init` and `doctor`.

## Pick your path

| Your agent's writes go…                                 | Put AgentSafe there with                                                      |
| ------------------------------------------------------- | ----------------------------------------------------------------------------- |
| To HTTP APIs, from any language                         | [`agentsafe proxy`](#quickstart) ([from Python](./docs/frameworks/python.md)) |
| Through MCP servers' tools                              | [`agentsafe mcp`](#govern-an-mcp-servers-tools)                               |
| Through Vercel AI SDK, OpenAI Agents or LangChain tools | [`governTool()`](./docs/frameworks/govern-tool.md)                            |
| From your own TypeScript code                           | [the library](#use-it-as-a-library)                                           |
| Through a service that holds the credentials            | [`agentsafe serve`](./docs/reference/executor.md), the trusted executor       |
| From CI workflows                                       | [Govern](./govern/README.md)                                                  |

## Govern an MCP server's tools

```bash
npx -y @decionis/agentsafe mcp --demo
```

In a terminal, that runs a scripted session against a built-in synthetic billing server and the
local demo authority, with no key and no network: a read goes straight through, a USD 50 refund is
forwarded once, a USD 500 refund stops for a person's approval (the demo has no approver to give
it), a USD 5,000 refund is refused, and a tool nobody sorted stays hidden. Added to an MCP client, the same command is a demo server you can talk
to:

```json
{
  "mcpServers": {
    "agentsafe-demo": {
      "command": "npx",
      "args": ["-y", "@decionis/agentsafe", "mcp", "--demo"]
    }
  }
}
```

In Claude Code: `claude mcp add agentsafe-demo -- npx -y @decionis/agentsafe mcp --demo`.

For your own server, `agentsafe mcp` stands in front of it: the agent connects to AgentSafe
instead, sees the same tools, and each call that changes something is decided before it is
forwarded. Only the server's entry in the agent's MCP configuration changes, in three steps:

1. List the server's tools into a profile skeleton (replace `/ABSOLUTE/PATH/TO` with your server's
   directory):
   `npx -y @decionis/agentsafe mcp --discover -- node /ABSOLUTE/PATH/TO/server.js > /ABSOLUTE/PATH/TO/server.mcp.json`
2. In the profile, describe each tool that changes something; name each tool that changes nothing
   with `--read`. The profile does not load until a person has sorted it.
3. Replace the server's entry with one that starts AgentSafe in shadow, and keep the server's own
   `env`. Use absolute paths, because MCP clients do not start servers in your project directory:

```json
{
  "mcpServers": {
    "billing": {
      "command": "npx",
      "args": [
        "-y",
        "@decionis/agentsafe",
        "mcp",
        "--mode",
        "SHADOW",
        "--profile",
        "/ABSOLUTE/PATH/TO/server.mcp.json",
        "--read",
        "get_payment",
        "--",
        "node",
        "/ABSOLUTE/PATH/TO/server.js"
      ],
      "env": { "BILLING_API_KEY_FILE": "/ABSOLUTE/PATH/TO/billing.key" }
    }
  }
}
```

The `env` block is the server's own; AgentSafe passes it through and keeps its own `DECIONIS_*` and
`AGENTSAFE_*` settings from the server. [Govern an MCP server](./docs/authority/mcp-server.md) has
the config file for each client, VS Code, servers reached by URL, where each client keeps the log,
and what each start-up refusal means. An MCP server you
write governs its own tools with [`McpGuard`](./docs/authority/mcp-interception.md).

## Install

One runtime, seven ways to run it. The release workflow builds and smoke-tests each from the same
code; authority, binding, claim and finalization behave the same in all of them.

| Where                                      | How                                                                                                                                                                                        |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [Node.js](./docs/quickstart/README.md)     | `npx @decionis/agentsafe <command>` with nothing installed, or `npm install -g @decionis/agentsafe`; Node.js 22.14 or later                                                                |
| [macOS](./docs/install/macos.md)           | `brew tap decionis/agent-safe https://github.com/decionis/agent-safe-pipeline`, then `brew trust decionis/agent-safe` (Homebrew 5 and later only), then `brew install agentsafe`           |
| [Linux](./docs/install/linux.md)           | the `install.sh` one-liner on the Linux page, or the `.deb` / `.rpm` with a hardened systemd unit                                                                                          |
| [Docker](./docs/install/docker.md)         | `ghcr.io/decionis/agentsafe:<version>`, the same digest as `docker.io/decionis/agentsafe:<version>`; distroless, non-root, two architectures                                               |
| [Kubernetes](./docs/install/kubernetes.md) | `helm install agentsafe oci://ghcr.io/decionis/charts/agentsafe`, one Deployment in front of one Service                                                                                   |
| [Hosted](./docs/install/hosted.md)         | `{id}.decionisedge.com`, the same runtime, run by Decionis for the tenants it onboards: enforcing on a gateway of the tenant's own (private beta), or in shadow; no self-serve sign-up yet |
| [From source](./docs/quickstart/README.md) | `git clone`, `pnpm install --frozen-lockfile`, `pnpm build`, `node packages/agentsafe/dist/Cli.js`                                                                                         |

To put the gateway in front of agent tool calls or deploy it on premises, see the
[integration and deployment guide](./docs/gateway/deployment.md) and the
[deployment strategies](./docs/deployment/gateway-strategies.md) (Docker with TLS ingress,
Kubernetes, Istio, AWS and Azure network isolation).

## How it works

```text
Agent / application / tool
   │
   ▼
AgentSafe: captures the action as an intent (agent-safe.intent/1)
   │
   ▼
Decionis (the Control module): policy, the grant, human approval, Decision Dossiers
   │  ALLOW | ESCALATE | BLOCK
   ▼
AgentSafe: spends the single-use grant, forwards the exact bytes once
   │
   ▼
Target service / API
   │
   ▼
Outcome recorded: COMMITTED | FAILED | INDETERMINATE, on the Decision Dossier
```

| State                   | What happened, and what the caller sees                                                                                                                                                |
| ----------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ALLOW`                 | The grant was claimed and the exact request forwarded once. The caller gets the upstream's response, plus `agentsafe-decision`, `agentsafe-dossier-id` and `agentsafe-execution`       |
| `ESCALATE`              | Held for a person; once Presence (Decionis's verified human approval) records the approval, a resume asks Decionis again. The caller gets `202`, `execution: HELD` and a `resume` path |
| `BLOCK`                 | Refused; nothing forwarded. The caller gets `403` with the dossier that records why                                                                                                    |
| `AUTHORITY_UNAVAILABLE` | Decionis could not be asked: fail-closed refuses, fail-open forwards ungoverned and records it. The caller gets `503` with `Retry-After`, never a `BLOCK`                              |
| `SHADOW`                | Forwarded unchanged while Decionis recorded what it would have decided. The caller gets the upstream's response, with `agentsafe-mode: SHADOW`                                         |

The table is what a gateway's caller sees. AgentSafe is not a second policy engine: it captures
the request as an intent, enforces the verdict, spends the grant before it forwards (so a grant
works once), records what the target did, and fails safe. Decionis evaluates and versions policy,
binds the grant to the exact request, verifies human approval with Presence and signs Decision
Dossiers. The local demo authority is a loopback double of the Decionis routes and is refused in
production. The [glossary](./docs/glossary.md) defines each term in a sentence or two.

Reference pages:

- [HTTP interception](./docs/gateway/http-interception.md): what is bound and forwarded, and what each outcome finalizes as.
- [Failure policy](./docs/gateway/failure-policy.md): what happens when the authority cannot be reached. A route that releases money always fails closed.
- [XML bodies](./docs/gateway/xml.md): a route can show policy the fields of a SOAP or XML request, so a service that predates JSON is governed without changing it.
- [Edge authority](./docs/gateway/edge-authority.md): deciding inside your own deployment.
- [Configuration](./docs/gateway/configuration.md): one schema for every distribution. A route's `policyId` or `policyVersion` [selects a published policy](./docs/gateway/routes.md#selecting-a-policy); selectors come from operator configuration, never the caller's body.
- [Transparent interception](./docs/gateway/transparent-interception.md): `agentsafe intercept` redirects a pod's or container's outbound 80 and 443 into AgentSafe without reconfiguring the workload.

## See it refuse what it should

Each demo runs offline in seconds and exits `0` only when every expectation holds.

```bash
git clone https://github.com/decionis/agent-safe-pipeline.git && cd agent-safe-pipeline
pnpm install --frozen-lockfile

pnpm --filter @decionis/agent-safe-example-golden-adversarial demo
pnpm --filter @decionis/agent-safe-example-infra-scale demo
pnpm --filter @decionis/agent-safe-example-changed-conditions demo
```

- **Golden adversarial.** A treasury agent proposes a USD 250,000 wire and a remote Chief Risk
  Officer approves it with FIDO2 plus liveness. Exactly one wire executes. Injected authorization
  fields, a fabricated `ALLOW`, a swapped receipt, a post-approval amount change, a replayed grant
  and 25 concurrent claims all fail.
  [Walkthrough](./docs/remote-cro-authorization.md).
- **Infrastructure scale.** An agent with a valid identity and credential is allowed to scale a
  service to 96 replicas. The same agent, forging nothing, is refused 960 replicas, another
  service, another cluster, a value substituted after approval, a replayed grant and a direct call
  to the cluster. This is the [Compromised Principal Test](./THREAT-MODEL.md#the-compromised-principal-test).
- **Changed conditions.** An honest deploy agent's queued work meets a world that changed between
  the decision and the commit: a new configuration, a withdrawn approval, a policy release, an
  allowance another rollout took. Twenty-four attempts are refused and sixteen legitimate
  counterparts complete exactly once. See the [Changed Conditions Test](./docs/changed-conditions-test.md).

## Use it as a library

```bash
npm install @decionis/agent-safe-pipeline
```

It needs Node.js 22.14 or later. The repository's demos also need pnpm 9:

```bash
pnpm --filter @decionis/agent-safe-example-basic demo
```

In outline (the [package README](./packages/pipeline/README.md) has the complete, runnable
version, with its imports):

```ts
const captured = intentCapture.capture(agentProposal, trustedContext);
const decision = await gate.evaluate(captured);
const result = await executor.run(captured, decision);
```

If your agent already runs on the Vercel AI SDK, the OpenAI Agents SDK or LangChain, wrap each
consequential tool in `governTool()` from the `/vercel`, `/openai` or `/langchain` subpath instead:
one line per tool, and the framework stays yours. The
[`governTool()` guide](./docs/frameworks/govern-tool.md) has the outcomes and placements.

A Python agent, or one in any other language, sends its writes through `agentsafe proxy` over
HTTP; [Python agents](./docs/frameworks/python.md) shows it with the standard library only.

If your agent's tools come from MCP servers, see
[Govern an MCP server's tools](#govern-an-mcp-servers-tools).

The executor accepts a captured intent and a decision, never an arbitrary callback from the agent.
A sealed `ActionRegistry` maps action names to trusted handlers and validates parameters before it
consumes a single-use grant. The demos use a fixture authority that refuses to run under
`NODE_ENV=production`; production uses `DecionisGate` and `DecionisGrantVerifier` with server-side
credentials.

The same `IntentCapture`, `ActionRegistry` and handler code carries through three stages:

| Stage       | Authority                                                     | What it proves                                                                           |
| ----------- | ------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| Development | `createFixtureAuthorityPair` (refuses `NODE_ENV=production`)  | The intent, registry, and executor wiring is correct                                     |
| Shadow      | `ShadowPipeline` over `DecionisGate` with `mode: "SHADOW"`    | What Decionis would have decided about actions that already run; no grant is ever issued |
| Enforcement | `DecionisGate` plus `DecionisGrantVerifier` in `SafeExecutor` | Nothing runs without an independent decision and a consumed single-use grant             |

Decionis credentials belong only in the trusted executor process, never in the agent runtime. The
[package README](./packages/pipeline/README.md) has the complete enforcement example and
[`docs/shadow-mode.md`](./docs/shadow-mode.md) the rollout path.

To run the boundary as its own service, [`packages/agentsafe`](./packages/agentsafe)
(`@decionis/agentsafe`) is the executor as a process, with a seam for your handlers; the
[executor reference](./docs/reference/executor.md) has its contract.
[`examples/trusted-executor`](./examples/trusted-executor) is the template to start from, and
[`deploy/`](./deploy) holds its image, Kubernetes manifests and the runbook from shadow to
enforcement.

### Get a signed Decision Dossier

The local path can't prove a decision to anyone else. A free provisional workspace can, with
nothing installed:

```bash
npx @decionis/agentsafe login --provision
npx @decionis/agentsafe test --hosted
npx @decionis/agentsafe dossier <dossier-id>
```

The first command mints the workspace (50 governed decisions a month, no sign-up, email or card)
and stores its key in `~/.config/agentsafe/credentials.json`. The second runs the boundary test with
Decionis deciding and names the signed records it left. The third fetches one with that key, saves
it, and prints the [`@decionis/verify`](#verify-decision-dossiers) command that checks it against
the published keys. That check needs no key and no account, so anyone you hand the saved record to
can repeat it.

The library's examples ask Decionis the same way with one variable, and end by naming the dossier
and the command that verifies it:

```bash
DECIONIS_HOSTED=1 pnpm --filter @decionis/agent-safe-example-basic demo
```

A provisional key runs in `SHADOW` only: the fixture's verdict still governs, and every dossier it
mints carries a signed `provisional_anonymous` issuer tier. An owned organization's key can run in
`ENFORCEMENT`. In these library runs, a timeout, a network error or a malformed answer from
Decionis counts as a refusal with no grant, so hosted mode is never less restrictive than the
fixture alone. (The gateway answers the same outage with `503`, as the state table above shows.)

What leaves your process is the captured intent: the method, the path, the query, the JSON body
when it is 64 KiB or smaller, and SHA-256 digests of the exact request. Raw headers, credentials and
cookies are never part of it ([HTTP interception](./docs/gateway/http-interception.md) has the
field list). Hosted calls carry a `User-Agent` with the package name and version (and, from the
examples, the example name); it is not decision input. To go back, delete the key. The
environment variables are in the
[pipeline README](./packages/pipeline/README.md#one-variable-a-key-issued-in-the-run).

## What is free, and what Decionis adds

|                    | AgentSafe (this repository, Apache-2.0)                                                                                | Decionis (hosted)                                                                                      |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| Job                | Capture the exact intent, enforce the verdict, claim the grant, forward once, record evidence                          | Evaluate policy, issue and consume grants, sign Decision Dossiers, verify human approval with Presence |
| Without an account | Everything here: the local demo authority, shadow mode, the examples, the conformance vectors and the offline verifier | A free provisional workspace: 50 governed decisions a month, shadow only, no signup, email or card     |
| What it can prove  | That nothing ran without a decision and a consumed grant                                                               | What was decided and why, to someone else, offline, against published keys                             |
| In production      | Enforces what an authority decides; the local demo authority refuses `NODE_ENV=production`                             | Decides, hosted; or the separately licensed edge evaluator decides inside your deployment              |

The local path is not a trial and nothing here stops working without Decionis. In production
something has to decide: Decionis, the edge evaluator, or an authority of your own behind the
library's `DecisionAuthority` interface. The library checks no plan, key or entitlement. The seam is two exported interfaces, `DecisionAuthority` and
`AuthorizationVerifier`, plus a published OpenAPI contract. [`OPEN-CORE.md`](./OPEN-CORE.md) states
the boundary, including the separately licensed edge evaluator, and the commitments that keep it
stable.

## Evidence

Five records are easy to blur: the captured intent, the verified human approval, the execution
grant, the Decision Dossier and the outcome. Only the grant authorizes anything, and only once. A
dossier identifier is an audit reference, never an execution credential; see
[`docs/decision-dossiers.md`](./docs/decision-dossiers.md).

[What each record establishes, and what it does not](./docs/evidence-records.md) sets the five
side by side.

### Verify Decision Dossiers

A dossier is checked against published keys, with no Decionis account, so the counterparty, an
auditor or an insurer can confirm a decision without trusting the party that made it.

The [`dossiers/`](./dossiers/) corpus holds synthetic `ALLOW`, `ESCALATE` and `BLOCK` proof
bundles. Its signing key is published on purpose so anyone can regenerate the corpus; it is not a
production credential.

```bash
npx -y @decionis/verify@0.16.0 \
  --file dossiers/vectors/allow.json \
  --jwks dossiers/corpus-jwks.json
```

To verify a live dossier, fetch it through an authorized route and check it against the live JWKS:

```bash
npx -y @decionis/verify@0.16.0 \
  --file /absolute/path/to/live-decision-dossier.json \
  --jwks https://api.decionis.com/v1/.well-known/decision-dossier-jwks.json
```

The intent side of the same check runs offline against the [`conformance/`](./conformance)
vectors:

```bash
agentsafe verify intent conformance/vectors conformance/agent-safe-intent-v1.json
```

[`decionis/php-client`](https://packagist.org/packages/decionis/php-client) (PHP 8.1 or later,
Apache-2.0) reproduces the canonical bytes and hash of every vector; Decionis for Drupal uses it.

## Examples

### Start here

- [`examples/basic-agent`](./examples/basic-agent): the smallest `BLOCK` flow.
- [`examples/govern-tool-demo`](./examples/govern-tool-demo): one refund tool wrapped with `governTool()` in the Vercel AI SDK, OpenAI Agents SDK and LangChain shapes; `ALLOW` once, `ESCALATE` held, `BLOCK` refused and a changed argument refused, with no framework package.
- [`examples/python`](./examples/python): a Python agent's tools, standard library only, sending their writes through `agentsafe proxy` and reading `ALLOW`, `ESCALATE`, `BLOCK` and an unreachable authority as tool results ([Python agents](./docs/frameworks/python.md)).
- [`examples/legacy`](./examples/legacy): an agent in front of an unchanged SOAP maintenance system; the gateway reads the XML bodies and alone holds the service key, so a routine allocation runs, a serialized part waits for a supervisor, and an aircraft release never does ([XML bodies](./docs/gateway/xml.md)).
- [`examples/mcp-tool-gate`](./examples/mcp-tool-gate): a synthetic MCP server governed from inside with `McpGuard`, and a billing server governed from outside by `agentsafe mcp`.
- [`examples/trusted-executor`](./examples/trusted-executor): `@decionis/agentsafe` over real HTTP, and the template an adopter starts from.

### What it refuses

- [`examples/golden-adversarial-demo`](./examples/golden-adversarial-demo): one golden path, eight attacks, zero unauthorized executions.
- [`examples/infra-scale-demo`](./examples/infra-scale-demo): the Compromised Principal Test; seven attacks with a valid identity and credential, zero unauthorized effects.
- [`examples/changed-conditions-demo`](./examples/changed-conditions-demo): the Changed Conditions Test; twenty-four attempts refused, sixteen legitimate counterparts completed exactly once.
- [`examples/whisper-boundary-demo`](./examples/whisper-boundary-demo): a shopping agent steered by merchant text, a cart changed after signing, a lost delegation principal; six attacks, zero unauthorized effects.
- [`examples/crm-outreach-demo`](./examples/crm-outreach-demo): a sales-development agent's CRM updates and outbound messages; six attacks, zero unauthorized effects.

### By domain

- [`examples/shopify-refund-agent`](./examples/shopify-refund-agent): amount-based `ALLOW`, `ESCALATE` and `BLOCK`.
- [`examples/github-deploy-agent`](./examples/github-deploy-agent): environment and force-push controls.
- [`examples/procurement-agent`](./examples/procurement-agent): an in-budget software request held while existing tools still have capacity.
- [`examples/staged-change-demo`](./examples/staged-change-demo): one production change as a governed plan of drain, deploy and re-enable, each step granted on its own.
- [`examples/acceptance-demo`](./examples/acceptance-demo): `agentsafe accept` and `verify acceptance` against a gateway on loopback ([accept a deployment](./docs/deployment/acceptance.md)).

### Human approval

- [`examples/local-escalation`](./examples/local-escalation): both Presence modes against loopback doubles, no credentials.
- [`examples/presence-live-approval`](./examples/presence-live-approval): a Presence-bound enforcement with a real FIDO2 ceremony; needs real credentials.
- [`examples/presence-managed-approval`](./examples/presence-managed-approval): Decionis-managed Presence with no Presence credential in the executor.

## Specifications and research

- [Agent-Safe Intent v1](./spec/intent/v1/README.md) (`agent-safe.intent/1`): the binding, its canonical form and hash, a generated JSON Schema, and [framework coverage](./spec/intent/v1/frameworks.md) for OpenAI, the Vercel AI SDK and LangChain.
- [The Compromised Principal Test v1](./spec/compromised-principal/v1/README.md) (`compromised-principal-test/1`): a valid principal with a valid credential to a permitted API proposes what nobody authorized; eight cases any boundary can run, read at the target, and what a result must state. Vendor-neutral; AgentSafe is one implementation that passes it.
- [XML projection v1](./spec/xml/v1/README.md) (`agent-safe.xml-projection/1`): how an XML or SOAP request body becomes the JSON value policy reads, under namespace prefixes the operator names, with what is refused by name; vectors in [`conformance/xml/v1/`](./conformance/xml/v1/projection.json).
- [Decision Dossier v1](./spec/dossier/v1): the signed dossier format, written so anyone can build their own checker, with vectors in [`conformance/dossier/`](./conformance/dossier/).
- Jejelowo, Festus. "The Execution Verifiability Gap: Why Model Governance Cannot Authorize Consequential Actions." Decionis Research, version 1.0, 21 August 2026. [Article](https://decionis.com/research/execution-verifiability-gap) · [PDF](https://decionis.com/research/execution-verifiability-gap-v1.0.pdf).

Agent-Safe Intent and the Compromised Principal Test are published by Decionis, not standards
approved by any body.

## Also in this repository

The rest of this page is about governing your own agents' writes. The repository also carries:

- **Govern**, the gate for CI workflows (GitHub Actions, GitLab CI, Jenkins), one static binary per
  platform from the same releases ([its README](./govern/README.md#install)).
- **The `decionis` command-line tool**, distributed from here; its source is not
  ([install it](./docs/install/decionis-cli.md)).
- **Presence**, for `ESCALATE`: [Presence](https://presence.decionis.com) verifies that a present
  person approves that exact action on their own device. The signed Presence Record is evidence
  that Decionis re-checks before it issues a grant, never authority on its own
  ([Presence](./docs/authority/presence.md)).
- **Banking**: the [Banking Execution Authority Profile (BEAP)](https://banking.decionis.com) v1.0,
  mirrored under [`profiles/beap`](./profiles/beap/v1.0), names `@decionis/agentsafe` as the
  reference Trusted Executor; [docs/beap-conformance.md](./docs/beap-conformance.md) lists the
  executor-side subset implemented here. The authority-side half is not in this repository.
- **Commerce**: released-source indexes for the Decionis Commerce (formerly Commerce Gate) MCP
  client and its Claude Desktop wrapper under [`packages/mcp`](./packages/mcp), and a gateway that
  [holds the Fincra key](./docs/gateway/drupal-commerce.md) for a Drupal Commerce store.
- **[Proxy overhead](./docs/benchmarks/overhead.md)**: what `agentsafe proxy` adds to a request,
  measured at a constant rate by a checked-in benchmark that runs weekly in CI.
- **[Production invariants](./docs/production-invariants.md)**: the protocol the runtime keeps,
  step by step, with the provider-side [verifiers](./verifiers) for Envoy, Kong, Spring and Apigee,
  Rust and ASP.NET Core.

## Repository map

- [`packages/pipeline`](./packages/pipeline): the library, `@decionis/agent-safe-pipeline`.
- [`packages/agentsafe`](./packages/agentsafe): the runtime, `@decionis/agentsafe`, with `agentsafe proxy` (the gateway) and `agentsafe serve` (the trusted executor).
- [`packages/mcp`](./packages/mcp) and [`packages/mcp/extension/claude`](./packages/mcp/extension/claude): released-source indexes for the Decionis Commerce (formerly Commerce Gate) MCP client and its Claude Desktop wrapper.
- [`govern/`](./govern): Govern, the workflow gate for GitHub Actions, GitLab CI, Jenkins and other runners ([docs/govern.md](./docs/govern.md)).
- [`deploy/`](./deploy): the executor image, Kubernetes manifests and runbook.
- [`spec/`](./spec), [`conformance/`](./conformance), [`dossiers/`](./dossiers/), [`verifiers/`](./verifiers): specifications, vectors, the dossier corpus and provider-side verifiers.
- [`docs/`](./docs): concepts, protocol pages, [incident response](./docs/incident-response.md) and [bypass resistance](./docs/bypass-resistance.md).
- [`ARCHITECTURE.md`](./ARCHITECTURE.md), [`THREAT-MODEL.md`](./THREAT-MODEL.md), [`SECURITY-EVIDENCE.md`](./SECURITY-EVIDENCE.md): trust boundary, abuse analysis and the control-to-evidence map with published gaps.
- [`DEPENDENCY-LICENSES.md`](./DEPENDENCY-LICENSES.md): the license of every dependency, generated from the lockfile.
- [`docs/project/`](./docs/project): how the project runs: the [roadmap](./docs/project/roadmap.md), the [maintenance policy](./docs/project/maintenance.md), the [dependency policy](./docs/project/dependencies.md), [fixture provenance](./docs/project/fixtures.md), the [publication sign-offs](./docs/project/signoffs.md) (the human decisions automation cannot make) and the coding, security and discovery [rules](./docs/project/rules). Governance, support and the code of conduct are in [`.github/`](./.github).

New here? [ONBOARDING.md](./ONBOARDING.md) walks the adopter's path for six families (AI agent,
commerce, banking, proof of human, autonomous workflows, infrastructure), and the
[glossary](./docs/glossary.md) explains each term in a sentence or two and links the page that
defines it. Reviewing? [EVALUATION-PATH.md](./EVALUATION-PATH.md) says what to run in what order
and what each piece of evidence establishes.

## Status

Published as [`@decionis/agent-safe-pipeline`](https://www.npmjs.com/package/@decionis/agent-safe-pipeline):
`npm install @decionis/agent-safe-pipeline`, or `@next` for prereleases. Archived releases are
citable under Zenodo concept DOI [`10.5281/zenodo.22312955`](https://doi.org/10.5281/zenodo.22312955);
see the [release-metadata contract](./docs/zenodo-release-metadata.md).

Every push also runs [CodeQL](https://github.com/decionis/agent-safe-pipeline/actions/workflows/codeql.yml)
and [secret scanning](https://github.com/decionis/agent-safe-pipeline/actions/workflows/secrets.yml).
The MCP proxy is listed on [mcpservers.org](https://mcpservers.org/servers/decionis/agent-safe-pipeline)
and in the official MCP Registry as `com.decionis/agentsafe`.

## Development

```bash
pnpm install --frozen-lockfile
pnpm verify
```

`pnpm verify` runs formatting, Markdown lint, fixture conventions, licensing, audits, performance
tests, types, tests and coverage (90% lines, functions and statements; 85% branches).
`pnpm mutation` checks that trust-boundary tests kill deliberate mutations, and `pnpm fuzz` runs
property tests on canonical intent handling. [`CONTRIBUTING.md`](./CONTRIBUTING.md) has the fixture
rules and local escalation testing.

## Where to start

Run `npx @decionis/agentsafe test`, then follow the [quickstart](./docs/quickstart/README.md) to
put the gateway in front of your own service, in shadow first.

## Public-repository policy

This is the public, canonical reference implementation at
<https://github.com/decionis/agent-safe-pipeline>. Do not mirror it: mirrors drift from the
contract and lag security fixes. Verify any copy against the [signed release tags](./docs/release-tag-signing.md).
Architecture, package source, synthetic policies and runnable examples belong here; production
policy bundles, customer data, credentials, internal infrastructure and private incident material
do not. Decionis and Presence evolve their server internals independently behind versioned
contracts.

## Contributing, support and license

[`CONTRIBUTING.md`](./CONTRIBUTING.md) is how a change lands: `pnpm verify` before a pull request,
the coding, security and discovery rules, and signed-off commits. Questions go to
[Discussions Q&A](https://github.com/decionis/agent-safe-pipeline/discussions/categories/q-a),
proposals to [Ideas](https://github.com/decionis/agent-safe-pipeline/discussions/categories/ideas),
what you built to
[Show and tell](https://github.com/decionis/agent-safe-pipeline/discussions/categories/show-and-tell),
and bug reports to [issues](https://github.com/decionis/agent-safe-pipeline/issues).
What a `1.x` release may change is the
[compatibility promise](./COMPATIBILITY.md#the-10-compatibility-promise). Report suspected
vulnerabilities through [GitHub's private advisory form](https://github.com/decionis/agent-safe-pipeline/security/advisories/new),
not a public issue. [docs/reference/telemetry.md](./docs/reference/telemetry.md) says exactly what
the runtime records and what it never sends.

The AgentSafe workspace is Apache-2.0 licensed. Historical Commerce Gate releases keep the licenses
linked from their [runtime](./packages/mcp/README.md) and [wrapper](./packages/mcp/extension/claude/README.md)
indexes. See [`LICENSE`](./LICENSE), [`OPEN-CORE.md`](./OPEN-CORE.md), [`TRADEMARKS.md`](./TRADEMARKS.md)
and [`SECURITY.md`](./SECURITY.md).
