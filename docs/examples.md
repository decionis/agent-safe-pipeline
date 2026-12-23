# Examples

Every example runs offline from a clone, against loopback doubles and a synthetic policy, unless it
says it needs real credentials. Each is a workspace package with its own README.

## See it refuse

Each demo runs offline in seconds and exits `0` only when every expectation holds:

```bash
git clone https://github.com/decionis/agent-safe-pipeline.git
cd agent-safe-pipeline
pnpm install --frozen-lockfile

pnpm --filter @decionis/agent-safe-example-golden-adversarial demo
pnpm --filter @decionis/agent-safe-example-infra-scale demo
pnpm --filter @decionis/agent-safe-example-changed-conditions demo
```

- **Golden adversarial.** A treasury agent proposes a USD 250,000 wire and a remote Chief Risk
  Officer approves it with FIDO2 plus liveness. Exactly one wire executes. Injected authorization
  fields, a fabricated `ALLOW`, a swapped receipt, a post-approval amount change, a replayed grant
  and 25 concurrent claims all fail. [Walkthrough](./remote-cro-authorization.md).
- **Infrastructure scale.** An agent with a valid identity and credential is allowed to scale a
  service to 96 replicas. The same agent, forging nothing, is refused 960 replicas, another
  service, another cluster, a value substituted after approval, a replayed grant and a direct call
  to the cluster. This is the
  [Compromised Principal Test](../THREAT-MODEL.md#the-compromised-principal-test).
- **Changed conditions.** An honest deploy agent's queued work meets a world that changed between
  the decision and the commit: a new configuration, a withdrawn approval, a policy release, an
  allowance another rollout took. Twenty-four attempts are refused and sixteen legitimate
  counterparts complete exactly once. See the [Changed Conditions Test](./changed-conditions-test.md).

## Start here

- [`examples/basic-agent`](../examples/basic-agent): the smallest refusal (`BLOCK`).
- [`examples/govern-tool-demo`](../examples/govern-tool-demo): one refund tool wrapped with
  `governTool()` in the Vercel AI SDK, OpenAI Agents SDK and LangChain shapes; `ALLOW` once,
  `ESCALATE` held, `BLOCK` refused and a changed argument refused, with no framework package.
- [`examples/python`](../examples/python): a Python agent's tools, standard library only, sending
  their writes through `agentsafe proxy` and reading `ALLOW`, `ESCALATE`, `BLOCK` and an
  unreachable authority as tool results ([Python agents](./frameworks/python.md)).
- [`examples/legacy`](../examples/legacy): an agent in front of an unchanged SOAP maintenance
  system; the gateway reads the XML bodies and alone holds the service key, so a routine allocation
  runs, a serialized part waits for a supervisor, and an aircraft release never does
  ([XML bodies](./gateway/xml.md)).
- [`examples/mcp-tool-gate`](../examples/mcp-tool-gate): a synthetic MCP server governed from
  inside with `McpGuard`, and a billing server governed from outside by `agentsafe mcp`.
- [`examples/trusted-executor`](../examples/trusted-executor): `@decionis/agentsafe` over real
  HTTP, and the template an adopter starts from.

## What it refuses

- [`examples/golden-adversarial-demo`](../examples/golden-adversarial-demo): one golden path,
  eight attacks, zero unauthorized executions.
- [`examples/infra-scale-demo`](../examples/infra-scale-demo): the Compromised Principal Test;
  seven attacks with a valid identity and credential, zero unauthorized effects.
- [`examples/changed-conditions-demo`](../examples/changed-conditions-demo): the Changed Conditions
  Test; twenty-four attempts refused, sixteen legitimate counterparts completed exactly once.
- [`examples/whisper-boundary-demo`](../examples/whisper-boundary-demo): a shopping agent steered
  by merchant text, a cart changed after signing, a lost delegation principal; six attacks, zero
  unauthorized effects.
- [`examples/crm-outreach-demo`](../examples/crm-outreach-demo): a sales-development agent's CRM
  updates and outbound messages; six attacks, zero unauthorized effects.

## By domain

- [`examples/shopify-refund-agent`](../examples/shopify-refund-agent): amount-based `ALLOW`,
  `ESCALATE` and `BLOCK`.
- [`examples/github-deploy-agent`](../examples/github-deploy-agent): environment and force-push
  controls.
- [`examples/procurement-agent`](../examples/procurement-agent): an in-budget software request held
  while existing tools still have capacity.
- [`examples/staged-change-demo`](../examples/staged-change-demo): one production change as a
  governed plan of drain, deploy and re-enable, each step granted on its own.
- [`examples/acceptance-demo`](../examples/acceptance-demo): `agentsafe accept` and
  `verify acceptance` against a gateway on loopback
  ([accept a deployment](./deployment/acceptance.md)).

## Human approval

- [`examples/local-escalation`](../examples/local-escalation): both Presence modes against loopback
  doubles, no credentials.
- [`examples/presence-live-approval`](../examples/presence-live-approval): a Presence-bound
  enforcement with a real FIDO2 ceremony; needs real credentials.
- [`examples/presence-managed-approval`](../examples/presence-managed-approval): Decionis-managed
  Presence with no Presence credential in the executor.

## With Decionis deciding

From a clone, the library's examples ask Decionis with one variable, and end by naming the dossier
and the command that verifies it:

```bash
DECIONIS_HOSTED=1 \
  pnpm --filter @decionis/agent-safe-example-basic demo
```

A provisional key runs in `SHADOW` only: the fixture's verdict still governs, and every dossier it
mints is signed as coming from an anonymous workspace that no account has claimed. An owned
organization's key can run in `ENFORCEMENT`. In these library runs, a timeout, a network error or a
malformed answer from Decionis counts as a refusal with no grant, so hosted mode is never less
restrictive than the fixture alone. (The gateway answers the same outage with `503`, as
[How AgentSafe works](./overview.md#what-a-gateways-caller-sees) shows.) The environment variables
are in the
[pipeline README](../packages/pipeline/README.md#one-variable-a-key-issued-in-the-run).
