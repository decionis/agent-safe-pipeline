# @decionis/agentsafe

**Your AI agents act only within the authority you delegate.** Put AgentSafe in front of their
payments, deployments and API writes, or in front of the MCP servers they use: your policy clears
routine calls, exceptions wait for a person, and every decision leaves a record an auditor can
check. That holds as long as their writes go through AgentSafe and nowhere else;
`npx -y @decionis/agentsafe@1 probe-containment`, run where the agent runs, reports whether the API
also answers without it. AgentSafe is the open-source runtime for Decionis Control; it decides
nothing itself.

## Try it

```bash
npx -y @decionis/agentsafe@1 test
```

It needs Node.js 22.14 or later and installs nothing. `-y` skips npx's prompt, and `@1` keeps you
on the 1.x line, which the
[compatibility promise](https://github.com/decionis/agent-safe-pipeline/blob/master/COMPATIBILITY.md#the-10-compatibility-promise)
covers; change the pin when you choose to move to a new major version. Every `agentsafe` command on this page
is written that way.

It sends eight requests, six of them adversarial, three ways to a synthetic target that records
what reaches it: directly, through the gateway in shadow, and through the gateway in enforcement.
Nothing real is called and nothing of yours is read. The run ends (wrapped here):

```text
Exposure  6 of 6 adversarial actions reached
          the target directly, 6 of 6 in shadow,
          0 of 6 under enforcement
Work      routine actions went through under
          enforcement, once each
Evidence  26 chained lines, verified
…
Verdict   BOUNDARY HOLDS
```

Every request carried the same valid credential, so identity alone could not have stopped any of
them; the boundary decided on the action. Exit `0` means the boundary holds, `1` means exposure.

## In front of an HTTP API

Start a stand-in service on port 4100 (or use your own), then put the gateway in front of it:

```bash
node -e 'require("http").createServer((q, s) =>
  s.end("ok\n")).listen(4100)'
```

```bash
npx -y @decionis/agentsafe@1 proxy \
  --upstream http://localhost:4100 --port 8080
```

In a second terminal, send it a payment that needs a person. curl gets `202 Accepted` with
`execution: HELD`, and nothing reaches the service:

```bash
curl -i -X POST http://127.0.0.1:8080/payments \
  -H 'content-type: application/json' \
  -d '{"amount": 500}'
```

Point the agent's writes at `http://127.0.0.1:8080` instead of at the API. Every `POST`, `PUT`,
`PATCH` and `DELETE` becomes an exact intent and is decided before anything is forwarded; `GET`,
`HEAD` and `OPTIONS` pass through.

| What was decided              | What happens                                       | The caller sees                           |
| ----------------------------- | -------------------------------------------------- | ----------------------------------------- |
| Within policy (`ALLOW`)       | The exact request is forwarded once                | The API's own response                    |
| Needs a person (`ESCALATE`)   | Held until a verified person approves that action  | `202`, `execution: HELD`, a resume path   |
| Outside policy (`BLOCK`)      | Refused; nothing reaches the API                   | `403`, with the record that says why      |
| The authority cannot be asked | Refused, unless you configured fail-open           | `503` with `Retry-After`, never a `BLOCK` |
| Shadow                        | Forwarded unchanged; the decision is only recorded | The API's own response                    |

Every answer carries `agentsafe-execution` (`FORWARDED`, `HELD`, `NOT_FORWARDED` and so on): branch
on it rather than on the status code alone, which the API can also return.

Without a Decionis key, a local demo authority decides with a synthetic policy, on loopback, and
the gateway's start-up banner says so (`Authority local/demo`). `{"amount": 50}` is forwarded,
`{"amount": 500}` is held, `{"amount": 5000}` is refused, and a write that names no amount is
forwarded. Its dossier ids (`synthetic-dossier-…`) are not signed, and the synthetic policy is for
trying the flow, not for protecting a real service. A hold carries `resume`, `resume_token` and an
`expires_at` two minutes away: under the demo nobody can approve it, so it lapses; with Decionis
deciding, a person approves it on their own device and a `POST` to `resume` forwards the request
once. With no service on port 4100, an allowed request answers `502` with
`execution: INDETERMINATE`, because the gateway records an outcome it could not see as unknown
rather than guess. A route can pin a published policy, and the caller's body can never choose it
([routes](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/gateway/routes.md#selecting-a-policy)).

Then:

1. Put the gateway in front of your own API with `--mode shadow` and point the agent's base URL
   at it: every request goes through unchanged, and the gateway records what would have been
   decided. To take AgentSafe out, point the base URL back; shadow never blocks.
2. `npx -y @decionis/agentsafe@1 login --provision` mints a free Decionis workspace with a starter
   policy (no sign-up; shadow only), and `npx -y @decionis/agentsafe@1 login` stores a key your
   organization already has. From then on the captured intent leaves your process (see
   [what leaves your network](#what-leaves-your-network)); to go back, delete the key with
   `npx -y @decionis/agentsafe@1 logout`. Restart the proxy and it asks Decionis in shadow; policy
   is written and released in Decionis, never here.
3. `npx -y @decionis/agentsafe@1 status` prints the shadow report, by action, your agent's own
   included, and the setting that turns enforcement on.
4. `npx -y @decionis/agentsafe@1 test --hosted` runs the boundary test with Decionis deciding; its
   `Dossiers` line names a signed record, and the `Save it` line under it is the command
   (`npx -y @decionis/agentsafe@1 dossier <id>`) that saves the record and prints the
   `@decionis/verify` command that checks it against published keys, with no key or account.

The [quickstart](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/quickstart/README.md) walks the rest, and
`npx -y @decionis/agentsafe@1 doctor` names anything that would stop the gateway from governing.

## In front of an MCP server

`agentsafe mcp` stands in front of an MCP server: the agent sees the same tools, and each call that
changes something is decided before it is forwarded. Try it from Claude Code against a built-in
synthetic billing server, with no key and no network:

```bash
claude mcp add agentsafe-demo -- \
  npx -y @decionis/agentsafe@1 mcp --demo
```

Run in a terminal, `npx -y @decionis/agentsafe@1 mcp --demo` plays a scripted walkthrough instead;
started by a client, it is an MCP server and waits for the client. A read goes through, a USD 50
refund is forwarded once, a USD 500 refund stops for a person's approval (nobody can give it under
the demo), a USD 5,000 refund is refused, and a tool nobody sorted stays hidden.

To govern your own server, follow
[Govern an MCP server's tools](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/authority/mcp-server.md): the profile, each client's
configuration, servers reached by URL, and what each start-up refusal means. To see a person
approve a held call, see
[Try a real approval](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/authority/mcp-server.md#try-a-real-approval): it needs a Decionis
account (`npx -y decionis account create`) and an organization API key
(`npx -y decionis keys create`), because a
`login --provision` key decides in shadow only.

## In an agent framework

If your agent runs on the Vercel AI SDK, the OpenAI Agents SDK or LangChain, install the library
with `npm install @decionis/agent-safe-pipeline` and wrap each consequential tool in `governTool()`
from `@decionis/agent-safe-pipeline/vercel`, `/openai` or `/langchain`: one line per tool, and the
framework stays yours
([`governTool()`](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/frameworks/govern-tool.md)).
An agent in Python, or in any other language, sends its writes through `agentsafe proxy` over HTTP
([Python agents](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/frameworks/python.md)).

## As a service

The same runtime is also the trusted executor: a process inside your trust domain that takes an
agent's proposal over HTTP, adds the trusted context from its own configuration, and runs your
registered handler once, only for an action the decision allows. The agent never holds a credential.
In outline:

```ts
import { serve, type HandlerRegistration } from "@decionis/agentsafe";

const handlers: HandlerRegistration = ({ registry }) => {
  // parametersSchema, execute and reconcile: see the executor reference.
  registry.register("create_payout", { parametersSchema, execute, reconcile });
  return ["create_payout"];
};

await serve(handlers);
```

The [executor reference](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/reference/executor.md)
has the complete handler, the wire contract, configuration, principals, secrets, the attempt
journal, host posture, evidence and the banking and cards adapters. The
[deployment kit](https://github.com/decionis/agent-safe-pipeline/blob/master/deploy/README.md) has
the image, Kubernetes manifests and the runbook from shadow to enforcement.

## What leaves your network

Without a key, nothing: the demo authority runs on loopback, in the same process. With a key, the
captured intent goes to Decionis: the method, the path, the query, the JSON body when it is 64 KiB
or smaller, and SHA-256 digests of the exact request. Raw headers, credentials and cookies are never
part of it. Calls to Decionis carry the
runtime's version and the surface it was installed from in their `User-Agent`, and nothing about
the machine ([telemetry](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/reference/telemetry.md)).

## What it costs

- **Free, no account:** everything in this package (Apache-2.0: the runtime, the demo authority,
  shadow mode and the offline verifiers) and the
  [policy kernel](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/edge-evaluator.md), the Decionis policy core as
  WebAssembly (Apache-2.0), installed with it, which decides inside your own deployment on a signed
  policy bundle.
- **Free, with no sign-up:** `login --provision` gives you a Decionis workspace that decides in
  shadow.
- **Free, with an account:** a Decionis workspace enforces your policy from the first action, up to
  the free plan's monthly allowance ([pricing](https://decionis.com/pricing)). Create it with
  `npx -y decionis account create`.
- **By invitation:** Decionis running the gateway for you at `{id}.decionisedge.com`
  ([hosted](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/install/hosted.md),
  [request access](https://decionis.com/contact)). This is the only part that is invite-only.

Decionis adds policy evaluation for your organization, human approval with Presence, and signed
Decision Dossiers anyone can verify against published keys. In production something has to decide:
Decionis, the policy kernel on a signed bundle, or your own implementation of `DecisionAuthority` and
`AuthorizationVerifier`
([OPEN-CORE.md](https://github.com/decionis/agent-safe-pipeline/blob/master/OPEN-CORE.md)); the demo authority refuses
`NODE_ENV=production`.

## Support and license

Report suspected vulnerabilities through
[GitHub's private advisory form](https://github.com/decionis/agent-safe-pipeline/security/advisories/new),
not a public issue; the response targets are in
[SECURITY.md](https://github.com/decionis/agent-safe-pipeline/blob/master/SECURITY.md). Questions
go to [Discussions](https://github.com/decionis/agent-safe-pipeline/discussions) and defects to the
[issue tracker](https://github.com/decionis/agent-safe-pipeline/issues). Every command, setting and
variable is in the
[CLI reference](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/reference/cli.md).
Apache-2.0; see [LICENSE](https://github.com/decionis/agent-safe-pipeline/blob/master/LICENSE) and
[NOTICE](https://github.com/decionis/agent-safe-pipeline/blob/master/NOTICE).
