# Govern an agent framework's tool call

> **Since `@decionis/agent-safe-pipeline` 0.7.0.** This
> page was written before the code, and the code was built to it. Where the build differs, this
> page now says what was built; [ADR 0012](../architecture/decisions/0012-govern-tool.md) records
> the decisions and the differences. [`examples/govern-tool-demo`](../../examples/govern-tool-demo)
> runs every outcome below offline, in each framework's shape.

`governTool()` wraps one consequential tool in the Vercel AI SDK, the OpenAI Agents SDK or
LangChain. The model still chooses the tool and builds the arguments. What changes is the step
after that: the exact call is captured as an intent and decided by the authority. It runs once,
on a single-use grant, only when the answer is `ALLOW`. Your framework, your tools and your prompts
stay yours, and the change to your code is one wrapper per tool.

## Introduction

Construct a governor once, in trusted startup code. In development it uses the fixture
authority, which refuses to run under `NODE_ENV=production`:

```ts
import { createToolGovernor } from "@decionis/agent-safe-pipeline";
import { createFixtureAuthorityPair } from "@decionis/agent-safe-pipeline/testing";

type Support = { ticketId: string };

const { authority, verifier } = createFixtureAuthorityPair(
  (captured) => (Number(captured.intent.parameters.amountMinor) > 10_000 ? "ESCALATE" : "ALLOW"),
  { unsafeAllowDevelopmentFixture: true },
);

export const governor = createToolGovernor<Support>({
  mode: "ENFORCEMENT",
  placement: {
    inProcess: {
      authority,
      verifier,
      tenantId: "00000000-0000-4000-8000-000000000001",
      actor: { id: "support-agent", type: "AI_AGENT" },
    },
  },
});
```

Then say, once per tool, what the call is in your terms. The model supplies none of this:

```ts
export const refundGovernance = {
  governor,
  action: "refund_order",
  target: "shop:order:{orderId}",
  downstreamTarget: { system: "shop", operation: "refund" },
  idempotencyKey: (input: { orderId: string }, call: { context: Support }) =>
    `refund-${input.orderId}-${call.context.ticketId}`,
};
```

**Vercel AI SDK.** Wrap the definition you already pass to `tool`:

```ts
import { tool } from "ai";
import { z } from "zod";
import { governTool } from "@decionis/agent-safe-pipeline/vercel";

export const refundOrder = tool(
  governTool(
    {
      description: "Refund an order",
      inputSchema: z.object({ orderId: z.string(), amountMinor: z.number().int() }),
      execute: async ({ orderId, amountMinor }) => shop.refund(orderId, amountMinor),
    },
    refundGovernance,
  ),
);
```

**OpenAI Agents SDK.** The same, with the Agents SDK's field names:

```ts
import { tool } from "@openai/agents";
import { z } from "zod";
import { governTool } from "@decionis/agent-safe-pipeline/openai";

export const refundOrder = tool(
  governTool(
    {
      name: "refund_order",
      description: "Refund an order",
      parameters: z.object({ orderId: z.string(), amountMinor: z.number().int() }),
      execute: async ({ orderId, amountMinor }) => shop.refund(orderId, amountMinor),
    },
    refundGovernance,
  ),
);
```

**LangChain.** LangChain takes the function first, so the wrapper is handed the schema too:

```ts
import { tool } from "@langchain/core/tools";
import { z } from "zod";
import { governTool } from "@decionis/agent-safe-pipeline/langchain";

const schema = z.object({ orderId: z.string(), amountMinor: z.number().int() });

export const refundOrder = tool(
  governTool(async ({ orderId, amountMinor }) => shop.refund(orderId, amountMinor), {
    ...refundGovernance,
    schema,
  }),
  { name: "refund_order", description: "Refund an order", schema },
);
```

Run the agent as you do today. A refund of 5,000 minor units runs once and returns `shop.refund`'s
own result. A refund of 50,000 returns, without running:

```json
{
  "agentsafe": {
    "verdict": "ESCALATE",
    "executed": false,
    "reason": "HUMAN_APPROVAL_REQUIRED",
    "intentHash": "sha256:…",
    "dossierId": "…",
    "retry": "after-approval"
  }
}
```

The model reads that as the tool's answer and can tell the person it is talking to that the refund
is waiting for approval.

## Explanation

### What is the model's and what is yours

The model supplies the tool's name and its arguments, and nothing else. Everything else that
authority must be bound to comes from the governor and the governance object you wrote:

- the action name;
- the target, filled from the arguments by your template;
- the tenant and the actor;
- the downstream system;
- the idempotency key.

This is the [trust boundary](../trust-boundary.md). An agent that could state these could state
the ones it wants.

The tenant and the actor may be functions of the run context rather than values, for a service
whose conversations belong to different organizations or people. The run context is the object
your code hands the framework:

- `experimental_context` in the AI SDK;
- `context` in the Agents SDK's `run`;
- `configurable` in LangChain.

It is your code's, and the model cannot write it.

### What happens on each call

1. **Validate.** The tool's own schema checks the arguments, read through the Standard Schema
   interface that Zod 4, Valibot and ArkType implement. An argument the schema dropped is a
   refusal, not a silent omission. A dropped argument is one the authority never saw. Under
   `/openai` and `/langchain` the wrapper sees what the model sent and checks for one; the Vercel
   AI SDK hands `execute` only the input it already parsed, so under `/vercel` that check cannot
   run, and the schema's own strictness is what keeps an argument from being dropped unseen.
2. **Fill the target.** `shop:order:{orderId}` becomes `shop:order:1001`. A template that names an
   argument the call did not carry is a refusal, never a guess.
3. **Capture.** The arguments are frozen and hashed whole into an `agent-safe.intent/1` binding
   with the trusted fields.
4. **Decide.** The authority answers `ALLOW`, `ESCALATE` or `BLOCK`.
5. **Run once.** On `ALLOW` the grant is claimed, the arguments' digest is checked again, and your
   `execute` runs with the arguments the authority saw. Arguments that changed after the decision
   are a different intent, and nothing runs.

### Shadow first

With `mode: "SHADOW"` your tool runs exactly as it does today, and the authority is asked beside
it what it would have decided. No grant is issued and no call is held or refused. The observation
goes to `onObservation` and to the audit recorder, if you gave one. Run in shadow against real
traffic until the observations are what you expect, then change the one word. The mode has no
default, because a default in either direction would surprise someone.

Three things shadow does not do. A call that cannot become an intent (its arguments refused, its
target or context unresolved) still runs, and nothing is recorded for it, because there was no
intent to observe. With the executor placement the observation goes to `onObservation` only, not
to the audit recorder, since the executor keeps its own. And a governor in `SHADOW` in front of an
executor running in enforcement cannot stop the executor: the executor decides and runs as it is
configured, and the observation comes back marked `GOVERNOR_MODE_MISMATCH`. Run both in the same
mode.

### Two placements

`inProcess` runs your tool's `execute` in the agent's own process, behind the claimed grant. Use
it for development, for shadow, and for agents that run no code a model wrote. **In enforcement
it is no stronger than the process it runs in.** An agent that can run code it was handed can
reach the tool's credentials without asking anyone.

`executor` sends the proposal to [`agentsafe serve`](../../packages/agentsafe/README.md)
(`POST /v1/actions`), where a registered handler holds the downstream credentials. The agent
process then holds none. In enforcement, your local `execute` is never called: the executor's
handler for the action runs instead. In shadow, your local `execute` runs as before and the
executor only observes. The tenant and actor come from the executor's configuration, so the
governor does not carry them.

```ts
const governor = createToolGovernor<Support>({
  mode: "ENFORCEMENT",
  placement: {
    executor: { url: "https://executor.internal:8443", credential: () => secrets.proposer() },
  },
});
```

### Moving off the fixture

The tools do not change. Only the governor's construction does: `DecionisGate` and
`DecionisGrantVerifier` in place of the fixture pair, with credentials only in the trusted
process. Or use the executor placement, where the executor holds them
([package README](../../packages/pipeline/README.md)).

## Reference

### `createToolGovernor(options)`

From `@decionis/agent-safe-pipeline`.

```ts
function createToolGovernor<TContext = unknown>(
  options: ToolGovernorOptions<TContext>,
): ToolGovernor<TContext>;

interface ToolGovernorOptions<TContext> {
  mode: "SHADOW" | "ENFORCEMENT";
  placement:
    | {
        inProcess: {
          authority: DecisionAuthority;
          verifier: AuthorizationVerifier;
          tenantId: string | ((context: TContext) => string);
          actor: IntentActor | ((context: TContext) => IntentActor);
        };
      }
    | { executor: { url: string; credential: string | (() => string) } };
  audit?: AuditRecorder;
  signals?: ExecutionSignals;
  shadowTimeoutMs?: number; // default 2000, clamped to [1, 15000], as ShadowPipeline
  onObservation?: (observation: ShadowObservation, call: ToolCall<TContext>) => void;
  onRefusal?: "result" | "throw"; // default "result"
}
```

The governor it returns exposes `mode` and `placement` (`"inProcess"` or `"executor"`).

Construction throws, with the code as the message, when:

- `mode` is missing or not one of the two (`TOOL_GOVERNOR_MODE_REQUIRED`);
- the placement is not exactly one of `inProcess` and `executor`
  (`TOOL_GOVERNOR_PLACEMENT_INVALID`);
- an `inProcess` tenant or actor is neither a value nor a function
  (`TOOL_GOVERNOR_CONTEXT_INVALID`);
- an `inProcess` authority is an enforcement authority in `SHADOW`
  (`SHADOW_AUTHORITY_MUST_BE_OBSERVATIONAL`);
- an `executor` URL does not parse (`TOOL_EXECUTOR_URL_INVALID`), or is plaintext and not loopback
  (`TOOL_EXECUTOR_URL_MUST_USE_HTTPS`);
- `onRefusal` is neither `"result"` nor `"throw"` (`TOOL_GOVERNOR_REFUSAL_INVALID`).

`governTool` throws when the governance is incomplete (`TOOL_GOVERNANCE_INVALID`) or the schema
does not implement Standard Schema (`TOOL_SCHEMA_NOT_STANDARD`, which is also what a `/langchain`
tool without `governance.schema` gets).

### `governTool(definition, governance)`

From `/vercel`, `/openai` and `/langchain`. Returns the definition in the shape it was given:

| Subpath      | `definition`                                 | Schema read from    | Call id read from        |
| ------------ | -------------------------------------------- | ------------------- | ------------------------ |
| `/vercel`    | `{ description?, inputSchema, execute }`     | `inputSchema`       | `toolCallId`             |
| `/openai`    | `{ name, description, parameters, execute }` | `parameters`        | the tool call's `callId` |
| `/langchain` | the function `(input, config) => result`     | `governance.schema` | `config.toolCall.id`     |

```ts
interface ToolGovernance<TInput, TContext> {
  governor: ToolGovernor<TContext>;
  action: string; // the operator's name for it, never the model's
  target: string; // a template; {name} is filled from the validated arguments
  downstreamTarget: { system: string; operation: string; endpoint?: string; environment?: string };
  idempotencyKey: (input: TInput, call: ToolCall<TContext>) => string;
  consequential?: readonly string[]; // argument names a reviewer should read first; narrows nothing
  schema?: StandardSchemaV1; // required by /langchain only
}

interface ToolCall<TContext> {
  callId: string | undefined; // the framework's, kept in the intent's context for correlation
  context: TContext; // the run context your code handed the framework
}
```

The call id is kept for correlation and is never the idempotency key. It identifies the model's
call. A retry of the same work by your runtime must present the same intent, and a new call that
reuses the id must not.

### Outcomes

| What happened                             | The tool returns                                          | `retry`                        |
| ----------------------------------------- | --------------------------------------------------------- | ------------------------------ |
| `ALLOW`, the grant claimed, `execute` ran | `execute`'s own result, unchanged                         | n/a                            |
| `ESCALATE`                                | `{ agentsafe: { verdict: "ESCALATE", executed: false } }` | `after-approval`               |
| `BLOCK`                                   | `{ agentsafe: { verdict: "BLOCK", executed: false } }`    | `never`                        |
| Refused before the authority was asked    | `verdict: null`, `executed: false`                        | `never`                        |
| The authority could not be reached        | `verdict: null`, `executed: false`                        | `later`                        |
| `ALLOW`, the provider refused the attempt | `verdict: "ALLOW"`, `executed: false`                     | `never`                        |
| Dispatched, the outcome was lost          | `verdict: "ALLOW"`, `executed: null`                      | `reconcile`                    |
| The executor's answer was lost            | `verdict: null`, `executed: null`                         | `reconcile`                    |
| The executor refused the request          | `verdict: null`, `executed: false`                        | `later` on `503`, else `never` |
| `SHADOW`, any verdict                     | `execute`'s own result, unchanged                         | n/a                            |

`executed: null` means the call may have taken effect. Running it again would be a second attempt
at an effect that may already exist. Reconcile through the provider's idempotency instead
([execution outcomes](../execution-outcomes.md)). With `onRefusal: "throw"`, every row except the
first and last throws a `GovernedToolRefusal` that carries the same object.

### Reason codes

The wrapper's own codes are below. Every other `reason` is the authority's or the executor's,
passed through unchanged.

| `reason`                    | Meaning                                                                                         |
| --------------------------- | ----------------------------------------------------------------------------------------------- |
| `TOOL_ARGUMENTS_INVALID`    | The schema refused the arguments, dropped one the model sent, or they were too large to capture |
| `TOOL_TARGET_UNRESOLVED`    | The target template names an argument the call did not carry                                    |
| `TOOL_CONTEXT_UNRESOLVED`   | The tenant, actor or `idempotencyKey` function threw, or returned nothing usable                |
| `TOOL_ARGUMENTS_MISMATCH`   | The arguments' digest changed between the decision and the dispatch                             |
| `GOVERNOR_MODE_MISMATCH`    | The executor answered in a mode other than the governor's; nothing ran                          |
| `AUTHORITY_UNAVAILABLE`     | The authority could not be asked; nothing ran                                                   |
| `EXECUTOR_UNAVAILABLE`      | The executor could not be reached                                                               |
| `EXECUTOR_RESPONSE_INVALID` | The executor answered with something that is not its response shape                             |
| `EXECUTOR_HTTP_<status>`    | The executor answered with that HTTP status                                                     |

## Troubleshooting

**Every call comes back `TOOL_ARGUMENTS_INVALID`.** A Zod object strips keys it does not name,
and under `/openai` and `/langchain` the wrapper refuses a call whose arguments lost one. The model is sending an argument your
schema does not describe. Describe it, or make the schema `.strict()` so the framework rejects the
call before it reaches the wrapper. Either way the authority never decides on arguments it did not
see.

**`TOOL_TARGET_UNRESOLVED` on some calls only.** The template names an optional argument. Make it
required, or name the target from an argument every call carries.

**The model retries after `BLOCK`.** It is reading the refusal as a transient error. Say in the
tool's description that `retry: "never"` is final. Or set `onRefusal: "throw"` if your framework
stops the run on a tool error.

**`ESCALATE`, and then nothing.** In this version an escalation is held, not resumed inside the run.
The person approves out of band, and a new call is decided afresh. Resuming inside the run, through
the Agents SDK's own approval interruption or Presence, is later work
([ADR 0012](../architecture/decisions/0012-govern-tool.md)).

**A second, legitimate refund is refused as a replay.** Two different pieces of work produced the
same idempotency key. Derive it from your own record of the work, such as the ticket, the order
or the job, and not from the order alone.

**Shadow records nothing.** Each observation is bounded at `shadowTimeoutMs`. Look for `TIMED_OUT`
or `UNAVAILABLE` in `onObservation`: the authority is slow or unreachable from this process. Your
tool still ran.

**The fixture throws at start in production.** It is meant to. Construct the governor over
`DecionisGate` and `DecionisGrantVerifier`, or use the executor placement.

**The agent can run code, and the tool holds a payment key.** Move to the executor placement.
`inProcess` enforcement holds against what a model can say, not against code running beside the
tool.

**The types stop lining up after a framework upgrade.** The subpaths declare only the structural
shape they read, and do not import the framework, so no framework version is pinned. The shapes
are the ones in the [framework coverage vectors](../../conformance/frameworks), read from each
framework's documentation and source on 2026-09-19, and the tests drive the subpaths with those
vectors. A mismatch with a current release is a correction to report as an issue.

## What this does not do

- It does not govern a tool it does not wrap. An unwrapped consequential tool is an ungoverned
  path; [bypass resistance](../bypass-resistance.md) covers how to find one.
- It does not read prompts or responses. A content guardrail's verdict can be bound as a signal
  ([ADR 0010](../architecture/decisions/0010-guardrail-verdicts-as-signals.md)).
- It does not import or pin any framework, and it sends nothing anywhere but the authority you
  configured, or the executor.
- It does not cover Python. A Python agent reaches the same boundary over HTTP through
  `agentsafe proxy` or `agentsafe serve`.
