# Govern an MCP server's tools: `agentsafe mcp`

> **Design page, written ahead of the code.** Nothing on this page ships yet. It is the page a
> developer would read once `agentsafe mcp` exists, written first so the design can be read,
> argued with and changed before it is built.
> [ADR 0013](../architecture/decisions/0013-mcp-server.md) records the decisions behind it. Until
> it lands, [`McpGuard`](./mcp-interception.md) governs the tools of an MCP server you write
> yourself.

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
process. `--upstream <url>` names a streamable-HTTP server instead. The upstream server's
credentials go to AgentSafe (its environment, or `--upstream-credential <header>=<file>`), never
into the agent's configuration, so the agent cannot reach the server around it.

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

`agentsafe mcp --discover` connects to the upstream servers, lists their tools and prints a
profile skeleton and a `--read` line with every tool left unassigned, for a person to sort.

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
| Forwarded, the answer was lost          | `isError: true`                                | `verdict: "ALLOW"`, `executed: null`, `retry: "reconcile"`          |
| `SHADOW`, any verdict                   | the upstream server's result, unchanged        | the upstream server's, unchanged                                    |

The fields are the ones [`governTool()`](../frameworks/govern-tool.md) returns, so an agent that
reads one reads the other. `executed: null` is not "no": the server was reached and may have
acted, and calling again would be a second attempt.

The reasons are `McpGuard`'s ([what it refuses](./mcp-interception.md#what-it-refuses-and-when)),
plus `MCP_UPSTREAM_UNAVAILABLE` and `MCP_UPSTREAM_PROTOCOL` (the upstream
server answered outside the protocol).

## Who is asking

The intent's actor and tenant come from AgentSafe's side, never from the model:

- **stdio:** from the command line or the environment (`--actor`, `--tenant`), as written by
  whoever configured the agent.
- **Your gateway, and hosted:** from the caller's credential, as for every other request the
  gateway admits. The hosted gateway requires `AgentSafe-Tenant-Key`, sent by MCP clients as a
  configured header. OAuth for hosted MCP clients is a later step (ADR 0013).
- **A customer in context:** a session subject, as in
  [subject-bound sessions](../gateway/subject-sessions.md), checked against a tool's subject
  argument.

## Shadow first

`--mode` has no default. In `SHADOW` every call is forwarded as it would have been, and the
decision it would have had goes to the shadow report, as for HTTP. Run in shadow until the report
is what you expect, then change one word.

## What it forwards, and what it does not

- `initialize`, `tools/list`, `tools/call`, `ping` and `notifications/tools/list_changed` (which
  makes AgentSafe re-read the upstream list; a new tool stays hidden until it is sorted).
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
