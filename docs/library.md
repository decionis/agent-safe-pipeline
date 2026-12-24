# Use AgentSafe as a library

The gateway and the MCP proxy govern an agent from outside its code. When the agent is TypeScript
and you would rather govern its writes in process, use the library,
`@decionis/agent-safe-pipeline`:

```bash
npm install @decionis/agent-safe-pipeline
```

It needs Node.js 22.14 or later. From a clone, the repository's demos also need pnpm 9:

```bash
pnpm --filter @decionis/agent-safe-example-basic demo
```

In outline (the [package README](../packages/pipeline/README.md) has the complete, runnable
version, with its imports):

```ts
const captured = intentCapture.capture(agentProposal, trustedContext);
const decision = await gate.evaluate(captured);
const result = await executor.run(captured, decision);
```

If your agent already runs on the Vercel AI SDK, the OpenAI Agents SDK or LangChain, wrap each
consequential tool in `governTool()` from the `/vercel`, `/openai` or `/langchain` subpath instead:
one line per tool, and the framework stays yours. The
[`governTool()` guide](./frameworks/govern-tool.md) has the outcomes and placements.

A Python agent, or one in any other language, sends its writes through `agentsafe proxy` over
HTTP; [Python agents](./frameworks/python.md) shows it with the standard library only. If your
agent's tools come from MCP servers, see [Govern an MCP server's tools](./authority/mcp-server.md).

## What the executor accepts

The executor accepts a captured intent and a decision, never an arbitrary callback from the agent.
A sealed `ActionRegistry` maps action names to trusted handlers and validates parameters before it
consumes a single-use grant. The demos use a fixture authority that refuses to run under
`NODE_ENV=production`; production uses `DecionisGate` and `DecionisGrantVerifier` with server-side
credentials.

## From development to enforcement

The same `IntentCapture`, `ActionRegistry` and handler code carries through three stages:

- **Development:** `createFixtureAuthorityPair` (refuses `NODE_ENV=production`) proves the intent,
  registry and executor wiring is correct.
- **Shadow:** `ShadowPipeline` over `DecionisGate` with `mode: "SHADOW"` shows what Decionis would
  have decided about actions that already run; no grant is ever issued.
- **Enforcement:** `DecionisGate` plus `DecionisGrantVerifier` in `SafeExecutor`: nothing runs
  without an independent decision and a consumed single-use grant.

Decionis credentials belong only in the trusted executor process, never in the agent runtime. The
[package README](../packages/pipeline/README.md) has the complete enforcement example and
[shadow mode](./shadow-mode.md) the rollout path.

## The executor as a service

To run the boundary as its own service, [`packages/agentsafe`](../packages/agentsafe)
(`@decionis/agentsafe`) is the executor as a process, with a seam for your handlers; the
[executor reference](./reference/executor.md) has its contract.
[`examples/trusted-executor`](../examples/trusted-executor) is the template to start from, and
[`deploy/`](../deploy) holds its image, Kubernetes manifests and the runbook from shadow to
enforcement.

## Without Decionis

The library checks no plan, key or entitlement. In production something has to decide: Decionis,
the [policy kernel](./edge-evaluator.md) (Apache-2.0, deciding in your process on a signed policy
bundle), or an authority of your own behind the two exported interfaces, `DecisionAuthority` and `AuthorizationVerifier`, plus a published OpenAPI contract.
[OPEN-CORE.md](../OPEN-CORE.md) states the boundary and the commitments that keep it stable.
