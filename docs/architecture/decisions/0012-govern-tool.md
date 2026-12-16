# ADR 0012: `governTool()`, one wrapper per agent framework

Status: accepted, 2026-12-15. The [design page](../../frameworks/govern-tool.md) was written
first, as the page a developer would read, and the implementation followed it. It is on master and
ships in the next release of `@decionis/agent-safe-pipeline` after 0.6.1. Where the build
differs from the design, [Differences from the design](#differences-from-the-design) says how, and
the page describes what was built.

## Problem

A developer building on the Vercel AI SDK, the OpenAI Agents SDK or LangChain already has the
moment worth governing: the model has chosen a tool and built its arguments, and nothing has
happened yet. The [framework coverage](../../../spec/intent/v1/frameworks.md) shows that each
framework's record carries the action and the arguments, and that the adapter from that record
to an intent is small. But the adapter lives in a test, not in the package. A developer who wants
it has to learn `IntentCapture`, `ActionRegistry`, `SafeExecutor`, the trusted context and the
shadow pipeline before their own tool call is governed once.

MCP already has what the frameworks lack. `bindMcpInvocation` and `McpGuard` in
`@decionis/agentsafe` take a tool, an operator's binding and the host's trusted context, and give
back an outcome: executed, refused or unknown. Nothing equivalent exists for the three
frameworks that carry most agent tool calls.

## Existing implementation

- `IntentCapture`, `SafeExecutor`, `ActionRegistry`, `ShadowPipeline`, `DecionisGate` and
  `DecionisGrantVerifier` in `@decionis/agent-safe-pipeline`; `createFixtureAuthorityPair` in its
  `/testing` subpath, which refuses `NODE_ENV=production`.
- `McpGuard` (`packages/agentsafe/src/adapters/mcp`): a binding with an action name, a target
  template filled from the arguments, an argument schema that refuses an unnamed argument rather
  than dropping it, a digest of the arguments rechecked immediately before dispatch, and the outcome
  vocabulary `executed: true | false | null`.
- `agentsafe serve`, whose `POST /v1/actions` takes only the proposal, an idempotency key and a
  correlation id, and runs a registered handler behind the executor's own credentials.
- [The trust boundary](../../trust-boundary.md): the agent is untrusted even in the same process,
  and meaningful enforcement puts the executor in a separate service.

## Options considered

**Where the code lives.**

1. **A new package per framework.** Rejected. Each would add a release, a provenance chain and an
   audit surface to maintain, for a few dozen lines each.
2. **Subpaths of `@decionis/agentsafe`, beside `McpGuard`.** Rejected. The runtime is the gateway
   and executor process; a developer adding a wrapper to an agent should not install a server.
3. **Subpaths of `@decionis/agent-safe-pipeline`.** **Chosen.** The library is what an agent
   process already imports. The framework-neutral core goes in the main entry; one subpath per
   framework shapes it to that framework's tool.

**How a framework is depended on.** No framework becomes a dependency, runtime or peer. Each
subpath declares the structural shape it reads (the tool definition, the per-call options) and
nothing else. The argument schema is read through the Standard Schema interface (`~standard`),
which Zod 4, Valibot and ArkType implement, so the tool's own schema is reused rather than
declared twice.

**What the wrapper wraps.**

1. **The constructed tool** (the AI SDK's `tool(...)` result, the Agents SDK's `FunctionTool`).
   Rejected. Those objects are the frameworks' internals and change between minor versions.
2. **The definition before construction.** **Chosen.** The developer's code changes from
   `tool({...})` to `tool(governTool({...}, governance))`. The definition's shape is the
   framework's documented public input.

**How a refusal reaches the model.**

1. **Throw.** Rejected as the default. Each framework turns a thrown error into something
   different, and a model that sees an error tends to retry.
2. **Return a tool result.** **Chosen as the default**, with `onRefusal: "throw"` available. The
   result is a small fixed object stating the verdict, that nothing ran, and whether a retry can
   change that.

**Where the action runs.**

1. **Always in the agent process.** Rejected as the only placement. It contradicts the trust
   boundary for any agent that can run code it was handed.
2. **Always in a separate executor.** Rejected as the only placement. It puts a deployment
   between the developer and the first governed call.
3. **Both, named.** **Chosen.** `inProcess` runs the tool's own `execute` behind a claimed grant;
   it is for development, shadow, and agents that run no model-written code. `executor` sends the
   proposal to `agentsafe serve` (`POST /v1/actions`), whose registered handler holds the
   credentials; the agent process then holds no downstream credential at all.

## Decision

1. **The governor.** `createToolGovernor(options)` is constructed once, in trusted startup code.
   It holds the placement, the mode, the tenant, the actor and, for `inProcess`, the authority and
   the verifier. Tenant and actor may be values, or functions of the framework's per-call run
   context (`experimental_context`, `RunContext.context`, `config.configurable`). That context is
   the host's, and the model cannot write it.
2. **The wrapper.** `governTool(definition, governance)` from `/vercel`, `/openai` and
   `/langchain` returns a definition of the same shape. `governance` names the `governor`, the
   `action`, a `target` template filled from the arguments (the `McpToolBinding` rule: a target
   that cannot be filled is a refusal), the `downstreamTarget`, and an `idempotencyKey` function.
   The key is the runtime's retry identity and is required; the framework's call id is kept in the
   context for correlation and is never the key.
3. **Arguments.** The tool's own schema validates them through Standard Schema. An argument that
   is present in the input but absent from the validated output is refused
   (`TOOL_ARGUMENTS_INVALID`), as `McpGuard` refuses one. The validated arguments are frozen, hashed
   whole into the intent, and are the only arguments `execute` receives. In `inProcess`, their
   digest is rechecked immediately before dispatch.
4. **The mode is required.** `mode: "SHADOW" | "ENFORCEMENT"` has no default, because a silent
   default either way misleads. In `SHADOW` the tool runs exactly as before and the observation is
   recorded beside it; no grant is ever issued.
5. **Outcomes.** An executed `ALLOW` returns the tool's own result, unchanged. Anything else
   returns `{ agentsafe: { verdict, executed, reason, dossierId, retry } }`. Here `executed` is
   `false` or `null`, and `retry` is `"never"`, `"after-approval"` or `"reconcile"`. `executed:
null` means the outcome was lost after dispatch, and a second attempt is never made.
6. **Escalation.** `ESCALATE` returns a held result in this version. Resolving it inside the run
   (the Agents SDK's own approval interruption, Presence through `PresenceApprovalCoordinator`)
   is later work, recorded here and not promised.
7. **Development.** The design page's examples use `createFixtureAuthorityPair()`, which refuses
   to run in production. The step to a real authority changes the governor's construction, not
   the tools.
8. **Shared code.** The target template, the argument-dropping check and the digest recheck move
   into the pipeline, and `McpGuard` imports them from there, so MCP and the frameworks bind one
   way.

## Consequences

- One line per tool changes in the developer's code, and the framework stays theirs.
- A new framework is a subpath, a conformance vector under `conformance/frameworks/` and a row in
  the coverage matrix, in that order.
- The subpaths' structural types are driven in the test suite by the
  [framework coverage vectors](../../../conformance/frameworks), and the page states the date the
  shapes were read. No framework is imported, so no version is pinned; a framework change that
  breaks a shape is a correction to the vectors and the page.
- `inProcess` in `ENFORCEMENT` is no stronger than the process it runs in. The design page says so
  where the option is introduced, not only in troubleshooting.
- Nothing here phones home. A hosted authority sees the intent it is asked about, exactly as it
  does from `IntentCapture` today.

## Differences from the design

The build keeps to decisions 1 to 7, with these differences, all recorded on the design page:

- **The Vercel argument check.** The AI SDK parses the model's input before it calls `execute`,
  so `/vercel` never sees an argument the schema dropped. The check in decision 3 runs under
  `/openai` and `/langchain`; under `/vercel` the schema's own strictness stands in for it.
- **Shadow gaps.** In `SHADOW`, a call that cannot become an intent runs and nothing is recorded,
  because there is no intent to observe. With the executor placement, observations go to
  `onObservation` only; the executor keeps its own record.
- **Mixed modes.** A governor in `SHADOW` in front of an executor in enforcement cannot stop the
  executor. The answer comes back marked `GOVERNOR_MODE_MISMATCH`, and the page says to run both
  in the same mode.
- **More outcomes than the table had.** A provider that refuses after `ALLOW`, an executor answer
  that was lost and an executor refusal each have their own row, and the reasons gained
  `AUTHORITY_UNAVAILABLE`, `EXECUTOR_UNAVAILABLE`, `EXECUTOR_RESPONSE_INVALID` and
  `EXECUTOR_HTTP_<status>`. Construction errors carry a code each.
- **Decision 8 is deferred.** The target template, the argument check and the digest recheck live
  under `packages/pipeline/src/tool/`, and `McpGuard` still has its own. Moving `McpGuard` onto them
  is a change to the runtime package with its own review, not part of this one.

## What this does not do

- It does not govern a tool it does not wrap. An unwrapped consequential tool is an ungoverned
  path, and `agentsafe probe-containment` remains the check for one.
- It does not inspect text. A content guardrail's verdict can be bound as a signal
  ([ADR 0010](./0010-guardrail-verdicts-as-signals.md)); this wrapper decides nothing about prompts
  or responses.
- It does not cover CrewAI, AutoGen, Mastra or any Python framework. A Python agent reaches the
  same boundary through `agentsafe proxy` or `agentsafe serve` over HTTP.
