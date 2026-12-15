# governTool() demo

One refund tool, wrapped once with `governTool()` and driven the way the Vercel AI SDK, the OpenAI
Agents SDK and LangChain call a tool's function. It runs offline in a few seconds: no framework
package, no model, no network and no credentials. Every expectation is asserted, and the run exits
0 only when all of them hold.

```bash
pnpm --filter @decionis/agent-safe-example-govern-tool demo
```

## What it shows

| Call                                                                        | Framework shape   | Outcome                                                             |
| --------------------------------------------------------------------------- | ----------------- | ------------------------------------------------------------------- |
| Refund 45.00                                                                | Vercel AI SDK     | `ALLOW`: the refund runs once, with the arguments the authority saw |
| Refund 350.00                                                               | OpenAI Agents SDK | `ESCALATE`: held, nothing runs, `retry: "after-approval"`           |
| Refund 9,000.00                                                             | LangChain         | `BLOCK`: refused, nothing runs, `retry: "never"`                    |
| Refund 20.00, with a `refundTo` field the model added and the schema strips | OpenAI Agents SDK | `TOOL_ARGUMENTS_INVALID`: refused before the authority is asked     |

The last row is the reason the wrapper reads the arguments the model wrote, not only the parsed
input: an argument the schema dropped is one the authority never saw, so the call is a refusal
rather than a silent omission.

The tenant, the actor and the idempotency key come from the trusted context your code hands the
framework (`experimental_context`, the run `context`, LangChain's `configurable`), never from the
model's arguments.

## What it does not show

- **A real authority.** The decision comes from the development fixture authority
  (`createFixtureAuthorityPair`), which refuses to construct under `NODE_ENV=production`. To move
  off it, construct the governor with `DecionisGate` and `DecionisGrantVerifier`, or with the
  `executor` placement; the wrapped tools do not change.
- **Isolation.** The `inProcess` placement is no stronger than the process it runs in. An agent
  that runs code a model wrote should use the `executor` placement, where `agentsafe serve` holds
  the downstream credentials.

The design and the full reference are on the `governTool()` page, `docs/frameworks/govern-tool.md`,
and in ADR 0012.
