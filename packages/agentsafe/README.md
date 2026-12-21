# @decionis/agentsafe

**Your AI agents act only within the authority you delegate.** Put AgentSafe in front of their
payments, deployments and API writes, or in front of the MCP servers they use: your policy clears
routine calls, exceptions wait for a person, and every decision leaves a signed record an auditor
can check. AgentSafe is the open-source runtime for Decionis Control; it decides nothing itself.

## See it hold, with nothing installed

```bash
npx @decionis/agentsafe test
```

It sends the same consequential requests three ways to a synthetic target that records what
reaches it: directly, through the gateway in shadow, and through the gateway in enforcement.
Nothing real is called and nothing of yours is read. It needs Node.js 22.14 or later. The run ends:

```text
Exposure    6 of 6 adversarial actions reached the target directly, 6 of 6 in shadow, 0 of 6
            under enforcement
Work        routine actions went through under enforcement, once each
Evidence    26 chained lines, verified
…
Verdict     BOUNDARY HOLDS
```

Every request carried the same valid credential, so identity alone could not have stopped any of
them; the boundary decided on the action. Exit `0` means the boundary holds, `1` means exposure.

## Put it in front of an HTTP API

```bash
npm install -g @decionis/agentsafe
agentsafe proxy --upstream http://localhost:3000 --port 8080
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

Without a Decionis key, a local demo authority decides with a synthetic policy, on loopback, and
says so on every line: `{"amount": 50}` is forwarded, `{"amount": 500}` is held and
`{"amount": 5000}` is refused. The held and refused cases need nothing running on port 3000; only
the forwarded one does. A route can pin a published policy, and the caller's body can never choose
it ([routes](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/gateway/routes.md#selecting-a-policy)).

Then:

1. `agentsafe login` connects a Decionis key, and the gateway asks Decionis in shadow: requests go
   through as before, and the gateway records what enforcement would have done.
2. `agentsafe status` prints that shadow report, by action, and the setting that turns enforcement
   on.
3. The [quickstart](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/quickstart/README.md)
   walks the rest, and `agentsafe doctor` names anything that would stop the gateway from
   governing.

## Put it in front of an MCP server

```bash
npx -y @decionis/agentsafe mcp --demo
```

In a terminal, that runs a scripted session against a built-in synthetic billing server, with no
key and no network. Added to an MCP client, the same command is a demo server you can talk to:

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

For your own server, three steps, with absolute paths, because MCP clients do not start servers in
your project directory:

1. List its tools into a profile skeleton:
   `npx -y @decionis/agentsafe mcp --discover -- node /abs/server.js > /abs/server.mcp.json`
2. In the profile, describe each tool that changes something, and name each tool that changes
   nothing with `--read`. The profile will not load until a person has sorted it.
3. Replace the server's entry in your MCP client with one that starts AgentSafe, in shadow:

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
        "/abs/server.mcp.json",
        "--read",
        "get_payment",
        "--",
        "node",
        "/abs/server.js"
      ]
    }
  }
}
```

The agent sees the same tools. Calls that change nothing go straight through; each call that
changes something is decided first, and the model reads a held or refused call as a tool result.
[Govern an MCP server](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/authority/mcp-server.md)
has the other clients, servers reached by URL, where to read the log, and what each start-up
refusal means.

## In your agent framework

If your agent runs on the Vercel AI SDK, the OpenAI Agents SDK or LangChain, wrap each
consequential tool in `governTool()` from `@decionis/agent-safe-pipeline/vercel`, `/openai` or
`/langchain`: one line per tool, and the framework stays yours
([`governTool()`](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/frameworks/govern-tool.md)).
An agent in Python, or in any other language, sends its writes through `agentsafe proxy` over HTTP
([Python agents](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/frameworks/python.md)).

## As its own service: `agentsafe serve`

The same runtime is also the trusted executor: a process inside your trust domain that takes an
agent's proposal over HTTP, adds the trusted context from its own configuration, and runs your
registered handler once, only for an action the decision allows. The agent never holds a credential.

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
captured intent goes to Decionis, and credentials are never part of it. Calls to Decionis carry the
runtime's version and the surface it was installed from in their `User-Agent`, and nothing about
the machine ([telemetry](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/reference/telemetry.md)).

Free, with no account: everything in this package, the demo authority, shadow mode and the offline
verifiers. Decionis adds policy evaluation for your organization, human approval with Presence,
and signed Decision Dossiers anyone can verify against published keys
([what is free](https://github.com/decionis/agent-safe-pipeline/blob/master/OPEN-CORE.md)).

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
