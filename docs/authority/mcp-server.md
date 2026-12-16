# Govern an MCP server's tools: `agentsafe mcp`

> **Partly built.** Step 2 of [ADR 0013](../architecture/decisions/0013-mcp-server.md) is on
> `master`, not yet in a release: stdio in front, the upstream server as a child process behind,
> in shadow and enforcement. Streamable HTTP (`--upstream`, and `/mcp` on `agentsafe proxy`) is
> step 3, the hosted form on `agentsafe host` is step 4, and the registry listing is step 5;
> what this page says about them is still design. Until a release carries `agentsafe mcp`,
> [`McpGuard`](./mcp-interception.md) governs the tools of an MCP server you write yourself.

`agentsafe mcp` is an MCP server that stands in front of the MCP servers your agent already uses.
Your agent connects to AgentSafe instead of to them. It sees the same tools. When it calls a
consequential one, the exact call becomes an intent and Decionis decides it: `ALLOW` forwards the
call to the real server once, on a single-use grant; `ESCALATE` and `BLOCK` come back as a tool
result the model can read, and nothing is forwarded.

```text
agent (Claude, Cursor, an Agents SDK app, ...)
  │  MCP: initialize, tools/list, tools/call
  ▼
agentsafe mcp   ── intent ──▶ Decionis: ALLOW, ESCALATE or BLOCK
  │  ALLOW only: the call, once, with the arguments that were decided
  ▼
the MCP servers you already run (stdio or streamable HTTP)
```

Nothing about the upstream servers changes, and the agent needs no code change: only the server
entry in its MCP configuration does.

## Three ways to run it

| Where                      | Agent connects to                        | Upstream server                      | Mode                                                                                  |
| -------------------------- | ---------------------------------------- | ------------------------------------ | ------------------------------------------------------------------------------------- |
| On the developer's machine | `npx @decionis/agentsafe mcp ...`, stdio | a child process, or streamable HTTP  | `SHADOW` or `ENFORCEMENT`                                                             |
| On your own gateway        | `https://<your gateway>/mcp`             | streamable HTTP from the gateway     | `SHADOW` or `ENFORCEMENT`                                                             |
| Hosted by Decionis         | `https://{id}.decionisedge.com/mcp`      | streamable HTTP, public origins only | `SHADOW`; enforcement in the private beta, as for [hosted HTTP](../install/hosted.md) |

The hosted address is the tenant's own hostname, the one its HTTP gateway already has. There is
no shared hosted MCP address: every name under `decionisedge.com` is a tenant, and a shared origin
would put tenants side by side on one site, which is what that domain exists to prevent.

### On a developer's machine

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
        "billing.mcp.json",
        "--",
        "node",
        "billing-server.js"
      ]
    }
  }
}
```

Everything after `--` is the upstream server's own command, started by AgentSafe as a child
process with AgentSafe's environment, so the upstream server's credentials go into AgentSafe's
environment, never into the agent's configuration, and the agent cannot reach the server around
it. (Step 3, not yet built: `--upstream <url>` names a streamable-HTTP server instead, with
`--upstream-credential <header>=<file>`.)

| Option            | Meaning                                                                                      |
| ----------------- | -------------------------------------------------------------------------------------------- |
| `--mode <m>`      | `SHADOW` or `ENFORCEMENT`; required, no default                                              |
| `--profile <f>`   | the [MCP Tool Profile](../../spec/profiles/mcp/v1/README.md) of the governed tools; required |
| `--read <tool>`   | a tool forwarded without a decision; repeat for each                                         |
| `--actor <id>`    | the intent's actor; else `AGENTSAFE_MCP_ACTOR`, else `mcp-agent`                             |
| `--tenant <uuid>` | the Decionis organization, with a key; else `DECIONIS_TENANT_ID`, else the stored login's    |
| `--subject <id>`  | the session subject a governed tool's subject argument must name                             |
| `--discover`      | list the upstream server's tools, print a profile skeleton and a `--read` line, and exit     |

### The profile, and the reads

The governed tools are described by the [MCP Tool Profile](../../spec/profiles/mcp/v1/README.md)
that `McpGuard` already reads, unchanged: for each consequential tool, the action it becomes, its
target template, the argument that names its subject, the arguments that decide what it does and
the arguments it accepts.

```json
{
  "profile": "agent-safe.profile.mcp/1",
  "id": "billing/mcp/v1",
  "title": "Billing MCP server",
  "system": "billing.example",
  "environment": "production",
  "tools": [
    {
      "tool": "refund_payment",
      "action": "payment.refund",
      "operation": "payments.refund",
      "summary": "Refund a payment.",
      "target": "billing:payment:{paymentId}",
      "consequential": ["paymentId", "amountMinor"],
      "arguments": {
        "paymentId": { "type": "string", "required": true, "maxLength": 64 },
        "amountMinor": { "type": "integer", "required": true }
      }
    }
  ]
}
```

The tools that change nothing are named to the proxy, not to the profile, because the profile is
a published contract about consequential tools:

```bash
agentsafe mcp --mode SHADOW --profile billing.mcp.json --read get_payment --read list_refunds -- node billing-server.js
```

- A tool in the profile is governed: decided before it runs, forwarded once on `ALLOW`.
- A tool named with `--read` is forwarded without a decision. Name a tool there only if calling it
  changes nothing.
- A tool named in neither is not listed to the agent, and is refused if called
  (`MCP_TOOL_NOT_BOUND`, as `McpGuard` refuses it today). Adding a tool to an upstream server
  cannot quietly add an ungoverned path; it appears once someone decides which it is.

`agentsafe mcp --discover -- <command>` connects to the upstream server, lists its tools and
prints a profile skeleton (stdout) and a `--read` line (stderr) with every tool left unassigned,
for a person to sort. The skeleton's `action`, `target`, `system` and `consequential` are empty on
purpose: the profile does not load until someone fills them in, and the tools that change nothing
come out of it and into `--read`.

## What the agent sees

`tools/list` returns the governed and read tools with the upstream server's own names,
descriptions and input schemas. One `agentsafe mcp` fronts one upstream server, with one profile;
an agent that uses three servers has three entries, so no two tools can collide.

`tools/call` on a governed tool returns, in the order the call went:

| What happened                           | Tool result                                    | `structuredContent`                                                 |
| --------------------------------------- | ---------------------------------------------- | ------------------------------------------------------------------- |
| `ALLOW`, forwarded, the server answered | the upstream server's result, unchanged        | the upstream server's, unchanged                                    |
| `ESCALATE`                              | `isError: true`, a sentence the model can read | `verdict: "ESCALATE"`, `executed: false`, `retry: "after-approval"` |
| `BLOCK`                                 | `isError: true`                                | `verdict: "BLOCK"`, `executed: false`, `retry: "never"`             |
| Refused before the authority was asked  | `isError: true`                                | `verdict: null`, `executed: false`, `reason`, `retry: "never"`      |
| The authority could not be reached      | `isError: true`                                | `verdict: null`, `executed: false`, `retry: "later"`                |
| `ALLOW`, the server answered an error   | `isError: true`                                | `verdict: "ALLOW"`, `executed: false`, `retry: "never"`             |
| Forwarded, the answer was lost          | `isError: true`                                | `verdict: "ALLOW"`, `executed: null`, `retry: "reconcile"`          |
| `SHADOW`, any verdict                   | the upstream server's result, unchanged        | the upstream server's, unchanged                                    |

The fields are the ones [`governTool()`](../frameworks/govern-tool.md) returns, so an agent that
reads one reads the other. `executed: null` is not "no": the server was reached and may have
acted, and calling again would be a second attempt.

`structuredContent` on a refusal also carries `intentHash` and `dossierId`, the record to look
up, and the text content is one sentence for the model, which says whether to retry.

The reasons are `McpGuard`'s ([what it refuses](./mcp-interception.md#what-it-refuses-and-when)),
plus three of the proxy's own:

- `MCP_UPSTREAM_ERROR_<code>`: the call was allowed and forwarded, and the upstream server
  answered with a JSON-RPC error (`MCP_UPSTREAM_ERROR_32602` for `-32602`). It refused the call,
  so it did not act, and the same call will be refused the same way. A tool result the server
  itself marks `isError` is the server's result and is passed through unchanged.
- `MCP_UPSTREAM_CLOSED` and `MCP_UPSTREAM_TIMEOUT`: the call was forwarded and the server exited,
  or gave no answer in 60 seconds. It may have acted: `executed: null`, `retry: "reconcile"`.

A read, or a shadow call, whose server is gone is a JSON-RPC error `-32603` with the message
`MCP_UPSTREAM_UNAVAILABLE`, since no decision was made about it. A server that does not speak one
of the revisions below stops `agentsafe mcp` at start (`MCP_UPSTREAM_PROTOCOL`, exit `1`).

## Who is asking

The intent's actor and tenant come from AgentSafe's side, never from the model:

- **stdio:** from the command line or the environment (`--actor`, `--tenant`), as written by
  whoever configured the agent.
- **Your gateway, and hosted:** from the caller's credential, as for every other request the
  gateway admits. The hosted gateway requires `AgentSafe-Tenant-Key`, sent by MCP clients as a
  configured header. OAuth for hosted MCP clients is a later step (ADR 0013).
- **A customer in context:** a session subject, as in
  [subject-bound sessions](../gateway/subject-sessions.md), checked against a tool's subject
  argument. On stdio it is `--subject`, fixed for the life of the process.

## Who decides

`agentsafe mcp` finds its authority as `agentsafe proxy` and `agentsafe test` do:

- With a key (`DECIONIS_API_KEY`, `DECIONIS_API_KEY_FILE`, or the key `agentsafe login` stored),
  Decionis decides, at `DECIONIS_API_URL` or the stored login's endpoint, for the organization
  `--tenant` names. A provisional workspace's key decides in shadow only, so `--mode ENFORCEMENT`
  with one refuses to start (`MCP_AUTHORITY_SHADOW_ONLY`).
- With no key, the local demo authority decides, in this process: `ALLOW` up to 10000 minor units,
  `ESCALATE` up to 100000, `BLOCK` above, read from an `amountMinor`, `amount_minor` or `amount`
  argument. It is for trying the proxy, so it refuses to start with `NODE_ENV=production`
  (`MCP_AUTHORITY_REQUIRED`).

Every refusal to start is one JSON line on stderr and exit `2`, before the upstream server is
started.

## Shadow first

`--mode` has no default. In `SHADOW` every governed call is forwarded as it would have been, and
the decision it would have had is recorded, as for HTTP. Run in shadow until the decisions are
what you expect, then change one word. A tool in neither the profile nor `--read` is refused in
shadow too: shadow observes the governed tools, it does not open the unsorted ones.

## What the operator sees

stdout is the MCP transport, so everything for the operator is on stderr, one JSON line each:
`MCP_STARTED` (mode, authority, upstream server, governed and read tools), an `MCP_CALL` line per
tool call (tool, `kind`, verdict, `executed`, reason, intent hash, dossier id), and the
hash-chained evidence lines (`agent-safe.executor-evidence/1`) that
`agentsafe verify chain` reads. In shadow the `MCP_CALL` line comes when the observation does,
after the agent already has its result.

## What it forwards, and what it does not

- `initialize`, `tools/list`, `tools/call`, `ping` and `notifications/tools/list_changed`.
  `tools/list` reads the upstream list each time it is asked (up to 50 pages), so after the
  notification the agent lists again and a new tool stays hidden until it is sorted.
- MCP revisions `2025-11-25`, `2025-06-18`, `2025-03-26` and `2024-11-05`: a client asking for
  one of them gets it, and any other gets `2025-11-25`. JSON-RPC batches are refused (`-32600`),
  as those revisions do.
- Not `notifications/cancelled`, in this version. A cancelled governed call still completes:
  once it is decided and forwarded, it runs once, and its evidence says so.
- Not resources, prompts, sampling or elicitation, in this version. AgentSafe advertises the
  `tools` capability only, so a client does not ask for the rest.
- Not a tool whose upstream server is reached some other way. An agent that also holds a direct
  connection to the server, or its credential, has an ungoverned path;
  `agentsafe probe-containment` is the check for one.

## Listing

`agentsafe mcp` is an MCP server, and is listed as one: the official MCP registry under
`com.decionis/agentsafe` (the namespace `@decionis/mcp` already proves), as the npm package with
the stdio transport. The hosted form is listed where a listing can name a per-tenant address.
`@decionis/mcp` stays the separate server for policy authoring and local evaluation; this one
governs tools.

## What this does not do

- It does not decide. Decionis decides; AgentSafe forwards on `ALLOW` and holds the grant.
- It does not inspect text, prompts or tool results. A content guardrail's verdict can be bound
  as a signal ([ADR 0010](../architecture/decisions/0010-guardrail-verdicts-as-signals.md)).
- It does not replace an upstream server's own authentication. It holds that credential for the
  agent, so the agent no longer needs it.
- It does not make an unsafe tool safe. A read that changes something, named with `--read`, runs
  ungoverned because someone said it was a read.

## How it is checked

- [`conformance/mcp/proxy-v1.json`](../../conformance/mcp/proxy-v1.json): the revision
  negotiation, the framing of each kind of line, and one exchange per method and per outcome,
  run by `packages/agentsafe/test/adapters/mcp/McpProxyConformance.test.ts`.
- `pnpm --filter @decionis/agent-safe-example-mcp-tool-gate interop`: the MCP SDK's own client
  talks to `agentsafe mcp`, which fronts an MCP SDK server, through every outcome above. The
  runtime itself depends on no MCP SDK; its JSON-RPC framing is its own.
