# Govern an MCP server's tools: `agentsafe mcp`

> **Since `@decionis/agentsafe` 0.11.0** (release v0.7.1): `agentsafe mcp` on stdio, `/mcp` on
> `agentsafe proxy`, and `/mcp` on a hosted tenant's own hostname once Decionis turns it on for
> the tenant, in front of a child process or a streamable-HTTP server, in shadow and enforcement.
> [ADR 0013](../architecture/decisions/0013-mcp-server.md) records the decisions and each step as
> built. To govern the tools of an MCP server you write yourself, use
> [`McpGuard`](./mcp-interception.md) inside it instead.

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
| On your own gateway        | `https://<your gateway>/mcp`             | streamable HTTP from the gateway     | the gateway's own mode, `SHADOW` or `ENFORCEMENT`                                     |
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
it.

A server that already runs somewhere, and speaks MCP's streamable-HTTP transport, is named with
`--upstream` instead, and its credential with `--upstream-credential`: a header AgentSafe sets on
every request, read from the file each time, so a rotated file takes effect at once and the agent
never holds the value.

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
        "--upstream",
        "https://billing-mcp.internal.example/mcp",
        "--upstream-credential",
        "authorization=/run/secrets/billing-mcp"
      ]
    }
  }
}
```

| Option                                  | Meaning                                                                                                                                            |
| --------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--mode <m>`                            | `SHADOW` or `ENFORCEMENT`; required, no default                                                                                                    |
| `--profile <f>`                         | the [MCP Tool Profile](../../spec/profiles/mcp/v1/README.md) of the governed tools; required                                                       |
| `--read <tool>`                         | a tool forwarded without a decision; repeat for each                                                                                               |
| `--actor <id>`                          | the intent's actor; else `AGENTSAFE_MCP_ACTOR`, else `mcp-agent`                                                                                   |
| `--tenant <uuid>`                       | the Decionis organization, with a key; else `DECIONIS_TENANT_ID`, else the stored login's                                                          |
| `--subject <id>`                        | the session subject a governed tool's subject argument must name                                                                                   |
| `--discover`                            | list the upstream server's tools, print a profile skeleton and a `--read` line, and exit                                                           |
| `--upstream <url>`                      | the upstream server's streamable-HTTP endpoint, instead of `-- <command>`: https, or plain http on loopback, the gateway's rule for an upstream    |
| `--upstream-credential <header>=<file>` | with `--upstream`: the header AgentSafe presents, and the file holding its value; the header follows the gateway's rule for an upstream credential |

### On your own gateway

An `mcp` section in the [gateway's configuration](../gateway/configuration.md#mcp-mcp) serves the
same proxy at `/mcp` on `agentsafe proxy`, in front of one streamable-HTTP MCP server:

```yaml
mcp:
  upstream: "https://billing-mcp.internal.example/mcp"
  profile: "/etc/agentsafe/billing.mcp.json"
  read: ["get_payment", "list_refunds"]
  upstreamCredential: { header: "authorization", file: "/run/secrets/billing-mcp" }
```

The agent's MCP client connects to `https://<your gateway>/mcp` with the tenant key as a header
(`AgentSafe-Tenant-Key`) when the gateway has one. The gateway decides in its own mode, with its
own authority, boundary and evidence chain, as for its HTTP traffic. `/mcp` answers each request
with one JSON message and opens no event stream, so `notifications/tools/list_changed` is not
relayed there; behind, the gateway reads the MCP server's answers as JSON or as event streams.

On more than one replica, give every replica the same `mcp.sessionKeyFile` (or
`AGENTSAFE_MCP_SESSION_KEY_FILE`): the session id then carries the session, sealed, and any
replica continues a session another opened, behind a balancer that keeps no affinity and across a
rolling restart. Without one, sessions live in one process and the client initializes again on
the `404` another replica answers.

### Hosted by Decionis

A hosted tenant's MCP server is served at its own hostname, `https://{id}.decionisedge.com/mcp`,
by the same gateway that serves its HTTP traffic, with its tenant key, rate, proof, mode and
evidence. The operator adds it to the tenant's registry entry; the agent's MCP configuration
names the address and the tenant key:

```json
{
  "mcpServers": {
    "billing": {
      "url": "https://acme.decionisedge.com/mcp",
      "headers": { "AgentSafe-Tenant-Key": "<tenant key>", "Authorization": "Bearer <yours>" }
    }
  }
}
```

- **On the tenant's proven origin.** The entry names the MCP server as a path on the tenant's
  upstream (`path: /mcp`), so the ownership proof the tenant already gave covers it, and the
  hosted egress reaches no other server and no private address.
- **The credential stays where the hosted rule puts it.** In shadow, the caller's credential
  header (`forwardHeader`, for example `authorization`) is passed on with each request and never
  kept. In enforcement, the gateway presents the credential it holds, and the agent never has it.
- **Pinned profile.** The profile is a file the operator mounts, pinned by its SHA-256 in the
  entry; a changed profile rebuilds that tenant's gateway and no other.
- **Any replica serves a session.** The fleet's replicas share one session key, so a session
  opened on one is continued on another, and outlives a rolling deploy.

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
- `MCP_UPSTREAM_HTTP_<status>`: over streamable HTTP, the call was allowed and forwarded, and
  the server turned it away with a 4xx other than 408 (`MCP_UPSTREAM_HTTP_401` for a credential
  it refused). It did not act: `executed: false`, `retry: "never"`. A `404` on a session the
  server named is `MCP_UPSTREAM_SESSION_EXPIRED`, the same way.
- A call that was forwarded and whose answer was lost, because the server exited, gave no answer
  in 60 seconds, broke the connection, or answered a 5xx or a 408, may have acted:
  `executed: null`, `retry: "reconcile"`, with the executor's reason for an outcome nobody can
  say, `PROVIDER_OUTCOME_UNKNOWN`.

A read, or a shadow call, whose server is gone or turned it away is a JSON-RPC error `-32603` with
the message `MCP_UPSTREAM_UNAVAILABLE` and the reason in its data (`MCP_UPSTREAM_CLOSED`,
`MCP_UPSTREAM_TIMEOUT`, `MCP_UPSTREAM_FAILED`, `MCP_UPSTREAM_HTTP_<status>`), since no decision
was made about it. A server that does not speak one
of the revisions below stops `agentsafe mcp` at start (`MCP_UPSTREAM_PROTOCOL`, exit `1`).

## Who is asking

The intent's actor and tenant come from AgentSafe's side, never from the model:

- **stdio:** from the command line or the environment (`--actor`, `--tenant`), as written by
  whoever configured the agent.
- **Your gateway, and hosted:** from the caller's credential, as for every other request the
  gateway admits: the tenant key (`AgentSafe-Tenant-Key`, sent by MCP clients as a configured
  header) and the rate, then the gateway's own `actor` and organization. The hosted gateway
  requires the key. OAuth for hosted MCP clients is a later step (ADR 0013).
- **A customer in context:** a session subject, as in
  [subject-bound sessions](../gateway/subject-sessions.md), checked against a tool's subject
  argument. On stdio it is `--subject`, fixed for the life of the process; on a gateway it is the
  `AgentSafe-Session` or `AgentSafe-Subject-Token` the request carries, resolved per request, and
  one that does not stand is `401`.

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
after the agent already has its result. On a gateway, `MCP_CALL` is a line on the gateway's own
output beside its `INTERCEPTED` lines, and the evidence is on its chain.

## What it forwards, and what it does not

- `initialize`, `tools/list`, `tools/call`, `ping` and `notifications/tools/list_changed`.
  `tools/list` reads the upstream list each time it is asked (up to 50 pages), so after the
  notification the agent lists again and a new tool stays hidden until it is sorted.
- MCP revisions `2025-11-25`, `2025-06-18`, `2025-03-26` and `2024-11-05`: a client asking for
  one of them gets it, and any other gets `2025-11-25`. JSON-RPC batches are refused (`-32600`),
  as those revisions do.
- Over streamable HTTP in front (`/mcp`): one JSON answer per request, a session per
  `initialize` named in `Mcp-Session-Id` (each with an upstream session of its own) and ended by
  `DELETE`, the `Origin` checked against the allowed origins, and no event stream: `GET` is `405`
  and `initialize` advertises `listChanged: false`. Sessions live in the process, so a restart
  or another replica answers `404` and the client initializes again.
- Over streamable HTTP behind (`--upstream`, `mcp.upstream`): every message POSTed, the session
  and the negotiated revision (`MCP-Protocol-Version`) on every request after `initialize`, an
  answer read as JSON or as an event stream once the server ends it, a `DELETE` at the end. The
  server's own requests on a stream are answered (a ping) or refused; its standalone `GET`
  stream is not opened, and a broken stream is not resumed.
- Not `notifications/cancelled`, in this version. A cancelled governed call still completes:
  once it is decided and forwarded, it runs once, and its evidence says so.
- Not resources, prompts, sampling or elicitation, in this version. AgentSafe advertises the
  `tools` capability only, so a client does not ask for the rest.
- Not a tool whose upstream server is reached some other way. An agent that also holds a direct
  connection to the server, or its credential, has an ungoverned path;
  `agentsafe probe-containment` is the check for one.

## Listing

`agentsafe mcp` is an MCP server, and is listed as one: the official MCP Registry under
`com.decionis/agentsafe`, as the npm package `@decionis/agentsafe` with the stdio transport.
[`packages/agentsafe/server.json`](../../packages/agentsafe/server.json) is the entry: it starts
`npx @decionis/agentsafe mcp`, asks for `--mode` (shadow by default) and `--profile`, and offers
`--read`, `--upstream` and the Decionis key. The package names the entry in its `mcpName`, which
is how the registry admits it.
[`.github/workflows/mcp-registry.yml`](../../.github/workflows/mcp-registry.yml) publishes the
entry exactly as a release tag has it, once npm carries that runtime version: each release calls
it, and a maintainer can run it by hand with a tag (for example `v0.7.1`) to list a release that
is already out. A version the registry already lists is left alone. The hosted form is listed where a listing can name a per-tenant address.
It is also listed on [mcpservers.org](https://mcpservers.org/servers/decionis/agent-safe-pipeline).

`agentsafe mcp` has no tools of its own, so a directory that starts a server to read its tools
(Glama does) runs it in front of the synthetic billing server in
[`examples/mcp-tool-gate`](../../examples/mcp-tool-gate), in shadow with the local demo authority:
no key and no network. From a checkout, after `pnpm install` and a build of the runtime and the
example:

```bash
node packages/agentsafe/dist/Cli.js mcp --mode SHADOW \
  --profile examples/mcp-tool-gate/billing.mcp.json --read get_payment \
  -- node examples/mcp-tool-gate/dist/Upstream.js
```

It lists `refund_payment` (governed) and `get_payment` (a read), and hides `close_account`, which the
profile does not name.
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
- [`conformance/mcp/streamable-http-v1.json`](../../conformance/mcp/streamable-http-v1.json): what
  `/mcp` answers each HTTP request with, how an event stream is read, and what each upstream
  status means for a forwarded call, run by
  `packages/agentsafe/test/adapters/mcp/McpHttpConformance.test.ts`.
- `pnpm --filter @decionis/agent-safe-example-mcp-tool-gate interop`: the MCP SDK's own clients and
  servers on both sides, through every outcome above: its stdio client to `agentsafe mcp` over an
  SDK server started as the child; the same client to `agentsafe mcp --upstream` over an SDK
  streamable-HTTP server that requires a credential the agent never holds; and its
  streamable-HTTP client to `/mcp` on `agentsafe proxy` in front of the same kind of server. The
  runtime itself depends on no MCP SDK; its JSON-RPC and HTTP framing are its own.
