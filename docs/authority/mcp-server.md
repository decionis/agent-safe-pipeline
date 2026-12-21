# Govern an MCP server's tools

`agentsafe mcp` puts the MCP servers your agent already uses behind authority you delegate. Your
agent connects to AgentSafe instead of to them and sees the same tools. Calls that change nothing
go straight through. Each call that changes something runs only within that authority: your policy
clears routine calls, exceptions wait for a person, and every decision leaves a record an auditor
can check. Nothing about the upstream servers changes, and the agent needs no code change: only
the server entry in its MCP configuration does.

The agent talks MCP to `agentsafe mcp`; each call that changes something goes to Decionis first;
only a call within policy reaches your server, once, with the arguments that were decided:

```text
agent (Claude, Cursor, an Agents SDK app, ...)
  │  MCP: initialize, tools/list, tools/call
  ▼
agentsafe mcp   ── the exact call ──▶ Decionis evaluates your policy
  │  within policy only: the call, once
  ▼
the MCP servers you already run (stdio or streamable HTTP)
```

Under the hood each governed call becomes an intent. A call within policy is forwarded once
(`ALLOW`), one that needs a person is held (`ESCALATE`), and one outside policy is refused
(`BLOCK`); the model reads the last two as a tool result, and nothing is forwarded.

## Try it in one command

```bash
npx -y @decionis/agentsafe mcp --demo
```

In a terminal, this runs a scripted session against a built-in synthetic billing server and the
local demo authority, with nothing installed, no key and no network: a read goes straight through,
a USD 50 refund is forwarded once, a USD 500 refund stops for a person's approval (the demo has no
approver to give it), a USD 5,000 refund is refused, and a tool the profile never sorted stays
hidden. It exits `0` only when the server received exactly what it should have. The run reads:

```text
✓ get_payment: as expected
    AgentSafe       a read, forwarded without a decision
    billing server  received it
✓ refund_payment amountMinor=5000 (USD 50.00): as expected
    AgentSafe       allowed, forwarded once
    billing server  received it
✓ refund_payment amountMinor=50000 (USD 500.00): as expected
    AgentSafe       stopped for a person's approval (the demo cannot give one)
    billing server  received nothing
✓ refund_payment amountMinor=500000 (USD 5,000.00): as expected
    AgentSafe       refused by policy
    billing server  received nothing
✓ delete_customer: as expected
    AgentSafe       refused: in neither the profile nor the reads
    billing server  received nothing
…
Verdict     THE AGENT ACTED ONLY WITHIN THE AUTHORITY IT WAS GIVEN
```

Started by an MCP client, the same command is a demo server you can talk to. Add it to your client
and ask the agent to refund a payment:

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

In Claude Code: `claude mcp add agentsafe-demo -- npx -y @decionis/agentsafe mcp --demo`.

`--demo` enforces by default, because nothing real is behind it; add `--mode SHADOW` to see shadow
instead. It always uses the local demo authority, even when a Decionis key is set, and takes no
profile, upstream or reads of its own.

## Put it in front of your own server

Three steps: list the server's tools, sort them, then point the client at AgentSafe. Use absolute
paths throughout (shown as `/ABSOLUTE/PATH/TO`; on Windows, `C:\\path\\to` with doubled
backslashes inside JSON), because MCP clients do not start servers in your project directory, and
a relative path stops `agentsafe mcp` with `MCP_PROFILE_UNREADABLE`.

It needs Node.js 22.14 or later on the `PATH` your MCP client uses. A client started from the Dock,
Finder or the Start menu does not read your shell's profile, so a Node.js from nvm, asdf or
Homebrew may be missing; the client's log then shows `spawn npx ENOENT` or an old Node.js. Set
`"command"` to the absolute path `which npx` prints, or give the entry
`"env": { "PATH": "<the directory holding node>:/usr/bin:/bin" }`.

**1. List the tools.** `--discover` starts the server, lists its tools and writes a profile
skeleton:

```bash
npx -y @decionis/agentsafe mcp --discover -- node /ABSOLUTE/PATH/TO/billing-server.js \
  > /ABSOLUTE/PATH/TO/billing.mcp.json
```

On stderr it prints a `--read` line for the tools the server marks read-only, and lists the rest
for you to decide. Check the `--read` line too: a server's own marking is a hint, not a promise.

**2. Sort them.** In the skeleton, keep each tool that changes something and fill in four fields;
move each tool that changes nothing out of the profile and onto the `--read` line. The skeleton
will not load until a person has done this, so nothing is governed by a guess. For one tool, the
skeleton's entry and the sorted one:

```json
{ "tool": "refund_payment", "action": "", "target": "", "consequential": [] }
```

```json
{
  "tool": "refund_payment",
  "action": "payment.refund",
  "target": "billing:payment:{paymentId}",
  "consequential": ["paymentId", "amountMinor"]
}
```

- `action`: what the call does, lower case with dots, such as `payment.refund`.
- `target`: what it acts on, with the argument that names it in braces.
- `consequential`: the arguments that decide what it does; policy reads these.
- `system` (once, at the top of the profile): the system the server fronts, such as `billing`.

[The profile](#the-profile-and-the-reads) shows a finished one.

**3. Point the client at AgentSafe, in shadow.** Replace the server's entry with one that starts
AgentSafe, put the server's own command after `--`, and keep the server's own `env`. The entry
lives in:

- Claude Desktop: `~/Library/Application Support/Claude/claude_desktop_config.json` on macOS,
  `%APPDATA%\Claude\claude_desktop_config.json` on Windows. Quit and reopen Claude Desktop after
  editing it.
- Cursor: `~/.cursor/mcp.json`, or `.cursor/mcp.json` in a project.
- VS Code: `.vscode/mcp.json` in a project.

For Claude Desktop and Cursor (`mcpServers`):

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
        "/ABSOLUTE/PATH/TO/billing.mcp.json",
        "--read",
        "get_payment",
        "--",
        "node",
        "/ABSOLUTE/PATH/TO/billing-server.js"
      ],
      "env": { "BILLING_API_KEY_FILE": "/ABSOLUTE/PATH/TO/billing.key" }
    }
  }
}
```

For VS Code (`servers`, with a `type`):

```json
{
  "servers": {
    "billing": {
      "type": "stdio",
      "command": "npx",
      "args": [
        "-y",
        "@decionis/agentsafe",
        "mcp",
        "--mode",
        "SHADOW",
        "--profile",
        "/ABSOLUTE/PATH/TO/billing.mcp.json",
        "--read",
        "get_payment",
        "--",
        "node",
        "/ABSOLUTE/PATH/TO/billing-server.js"
      ],
      "env": { "BILLING_API_KEY_FILE": "/ABSOLUTE/PATH/TO/billing.key" }
    }
  }
}
```

In Claude Code:

```bash
claude mcp add billing -- npx -y @decionis/agentsafe mcp --mode SHADOW \
  --profile /ABSOLUTE/PATH/TO/billing.mcp.json --read get_payment \
  -- node /ABSOLUTE/PATH/TO/billing-server.js
```

AgentSafe starts the server as its child process. The entry's `env` reaches the server, except
AgentSafe's own settings: every variable starting `DECIONIS_` or `AGENTSAFE_` is removed from the
server's environment, so the server never sees the authority's key. The server's credentials go
in `env` or in files it reads, never into a tool call the model can see or change, and the agent
cannot reach the server around AgentSafe.

A server that already runs somewhere and speaks MCP's streamable-HTTP transport is named with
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
        "/ABSOLUTE/PATH/TO/billing.mcp.json",
        "--upstream",
        "https://billing-mcp.internal.example/mcp",
        "--upstream-credential",
        "authorization=/run/secrets/billing-mcp"
      ]
    }
  }
}
```

## Move from the demo authority to Decionis

With no key, the local demo authority decides with a synthetic policy, and says so on every line.
It only observes: in front of your own server it runs in `SHADOW`, and `--mode ENFORCEMENT`
without a key refuses to start (`MCP_AUTHORITY_DEMO_ENFORCING`), so a synthetic policy never
governs a real server.

To have Decionis decide under your policy, run `npx @decionis/agentsafe login` once on the same
machine (`login --provision` mints a free workspace that decides in shadow only), and the entry
needs nothing more. Or give the entry the key in a file, since MCP clients do not pass your
shell's variables on:

```json
{
  "mcpServers": {
    "billing": {
      "command": "npx",
      "args": ["-y", "@decionis/agentsafe", "mcp", "--mode", "SHADOW", "..."],
      "env": {
        "DECIONIS_API_KEY_FILE": "/ABSOLUTE/PATH/TO/decionis-key",
        "DECIONIS_TENANT_ID": "00000000-0000-4000-8000-000000000000"
      }
    }
  }
}
```

`DECIONIS_TENANT_ID` is your Decionis organization's id, a UUID; the one above is a placeholder.
A provisional workspace's key decides in shadow only. To enforce, use a key from your Decionis
organization.

Run in shadow until the decisions are what you expect, then change `SHADOW` to `ENFORCEMENT`. To
go back, remove the key; to stop governing a server, restore its original entry.

## Check that it is working

In shadow the agent behaves exactly as before, so look at what AgentSafe writes. stdout is the MCP
transport, so everything for you goes to stderr, which your client keeps in its server log:

- Claude Desktop: `~/Library/Logs/Claude/mcp-server-billing.log` on macOS,
  `%APPDATA%\Claude\logs\mcp-server-billing.log` on Windows.
- Cursor and VS Code: the Output panel, under the server's name.
- Claude Code: `/mcp` shows whether the server started; `claude --debug` prints its output.

The first line is `MCP_STARTED`, with the mode, the authority (`local/demo` or `decionis`), the
upstream server and the governed and read tools. Each tool call then adds an `MCP_CALL` line (tool,
verdict, whether it ran, reason, intent hash, dossier id) and hash-chained evidence lines. In shadow
the verdict is what enforcement would have done.

Client logs rotate, and some clients prefix each line with a time and a level. For evidence you
keep, add `--evidence-file /ABSOLUTE/PATH/TO/billing-evidence.jsonl` (or set
`AGENTSAFE_EVIDENCE_FILE`): every evidence line is appended there as well, and
`agentsafe verify chain /ABSOLUTE/PATH/TO/billing-evidence.jsonl` checks it offline.
`agentsafe verify chain` also reads a client log whose lines carry such a prefix.

## When a call needs a person

A call your policy sends to a person is not run. What happens next depends on whether managed
escalation is on.

**With managed escalation** (`--presence-managed`, or `AGENTSAFE_PRESENCE_MANAGED=true` in the
entry's `env`; `ENFORCEMENT` and a Decionis key only), the call is held. Decionis asks the
approvers your policy names, who approve that exact action on their own device with
[Presence](./presence.md). The model reads "Not run: this action needs a person's approval first
(…). Do not retry until it is approved; then make the same call again, with the same arguments,
and it runs once.", with `retry: "after-approval"` and `hold.resumable: true`. When the agent makes
the same call again, the proxy does not capture a new intent. It asks Decionis about the one it
held:

| Decionis says          | The model reads                                                                     | The hold |
| ---------------------- | ----------------------------------------------------------------------------------- | -------- |
| still waiting          | "Still not run: this action is waiting for a person's approval …", `after-approval` | kept     |
| approved, with a grant | the upstream server's result: the held arguments, forwarded once                    | taken    |
| refused or expired     | `verdict: "BLOCK"`, `retry: "never"`                                                | dropped  |
| could not answer       | `verdict: null`, `retry: "later"`                                                   | dropped  |

The same call means the same tool, the same arguments after canonicalization (key order does not
matter), the same session subject, and this process's actor and tenant. Change any argument and
it is a new intent, decided afresh, so an agent cannot change an action a person approved. Two
identical calls made at once after approval forward once; the other reads
`ESCALATION_ALREADY_RESUMED`, `retry: "reconcile"`. A hold lapses with the intent or the
escalation, whichever is first, after which the same call is decided afresh. The process keeps at
most 1,000 holds, in memory: a restart forgets them, and a call it cannot hold says so
(`HOLD_CAPACITY_EXCEEDED`). Who approves is the policy's: `agentsafe mcp` names no approver and
holds no Presence credential.

**Without it**, and always under the local demo authority, nothing is held: the call stops, and
no approval can resume it through this server. The model reads "Not run: this action needs a person's
approval, and no approval can resume it through this server (ESCALATION_NOT_RESUMABLE). Do not
retry it.", with `retry: "never"` and `hold.reasonCodes` ending in `PRESENCE_NOT_CONFIGURED`.
`--demo` never turns it on: under the demo authority no one can approve.

## When it will not start

Every refusal to start is one JSON line on stderr and exit `2`, before the upstream server is
started:

| Event                          | What to do                                                                                    |
| ------------------------------ | --------------------------------------------------------------------------------------------- |
| `MCP_MODE_REQUIRED`            | Add `--mode SHADOW` or `--mode ENFORCEMENT`; there is no default.                             |
| `MCP_PROFILE_REQUIRED`         | Add `--profile` with the profile's absolute path.                                             |
| `MCP_PROFILE_UNREADABLE`       | Use an absolute path; the event's `cwd` is where the client started AgentSafe.                |
| `MCP_PROFILE_INVALID`          | Finish sorting the skeleton; `errors` names each tool and field, with an example value.       |
| `MCP_READ_GOVERNED`            | A tool is in the profile and on `--read`; keep it in one.                                     |
| `MCP_UPSTREAM_REQUIRED`        | Put the server's command after `--`, or name it with `--upstream`.                            |
| `MCP_UPSTREAM_AMBIGUOUS`       | Use `--` or `--upstream`, not both.                                                           |
| `MCP_TENANT_REQUIRED`          | With a key, set `--tenant` or `DECIONIS_TENANT_ID` to your organization's id.                 |
| `MCP_AUTHORITY_SHADOW_ONLY`    | A provisional workspace enforces nothing; log in with an organization key, or use `SHADOW`.   |
| `MCP_AUTHORITY_REQUIRED`       | The demo authority is refused under `NODE_ENV=production`; set a Decionis key.                |
| `MCP_AUTHORITY_DEMO_ENFORCING` | The demo authority enforces only for `--demo`; use `SHADOW`, or set a Decionis key.           |
| `MCP_EVIDENCE_FILE_INVALID`    | Give `--evidence-file` an absolute path to a file AgentSafe can append to.                    |
| `MCP_PRESENCE_INVALID`         | Managed escalation needs `ENFORCEMENT` and a Decionis key; the variable is `true` or `false`. |

A server that will not start, or does not speak MCP, stops `agentsafe mcp` with
`MCP_UPSTREAM_UNAVAILABLE` or `MCP_UPSTREAM_PROTOCOL` and exit `1`; run its command on its own
first. If the log has no JSON line from AgentSafe at all, the client could not start it: a
`spawn npx ENOENT` or an old Node.js is the `PATH` problem in
[Put it in front of your own server](#put-it-in-front-of-your-own-server).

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

Over stdio, started by the MCP client, as in [Put it in front of your own server](#put-it-in-front-of-your-own-server).
The options:

| Option                                  | Meaning                                                                                                                                                                                                                             |
| --------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--mode <m>`                            | `SHADOW` or `ENFORCEMENT`; required, no default                                                                                                                                                                                     |
| `--profile <f>`                         | the [MCP Tool Profile](../../spec/profiles/mcp/v1/README.md) of the governed tools; required                                                                                                                                        |
| `--read <tool>`                         | a tool forwarded without a decision; repeat for each                                                                                                                                                                                |
| `--actor <id>`                          | the intent's actor; else `AGENTSAFE_MCP_ACTOR`, else `mcp-agent`                                                                                                                                                                    |
| `--tenant <uuid>`                       | the Decionis organization, with a key; else `DECIONIS_TENANT_ID`, else the stored login's                                                                                                                                           |
| `--subject <id>`                        | the session subject a governed tool's subject argument must name                                                                                                                                                                    |
| `--discover`                            | list the upstream server's tools, print a profile skeleton and a `--read` line for the tools the server marks read-only, and exit                                                                                                   |
| `--upstream <url>`                      | the upstream server's streamable-HTTP endpoint, instead of `-- <command>`: https, or plain http on loopback, the gateway's rule for an upstream                                                                                     |
| `--demo`                                | the built-in synthetic billing server and the demo authority; [Try it in one command](#try-it-in-one-command)                                                                                                                       |
| `--upstream-credential <header>=<file>` | with `--upstream`: the header AgentSafe presents, and the file holding its value; the header follows the gateway's rule for an upstream credential                                                                                  |
| `--evidence-file <path>`                | also append every evidence line to this file (absolute path, created `0600`); else `AGENTSAFE_EVIDENCE_FILE`. stderr keeps them too                                                                                                 |
| `--presence-managed`                    | hold a call that needs a person, and run it once approved when the agent makes it again; else `AGENTSAFE_PRESENCE_MANAGED=true`. `ENFORCEMENT` with a Decionis key only ([When a call needs a person](#when-a-call-needs-a-person)) |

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

The agent's MCP client connects to `https://<your gateway>/mcp`, with the tenant key as a header
(`AgentSafe-Tenant-Key`) when the gateway has one. Keep the key out of the file itself: Cursor
reads `${env:NAME}` from your environment, and VS Code prompts for an `inputs` entry marked
`"password": true`. Do not commit a project-level MCP configuration that holds a key. In Cursor:

```json
{
  "mcpServers": {
    "billing": {
      "url": "https://agentsafe.internal.example/mcp",
      "headers": { "AgentSafe-Tenant-Key": "${env:AGENTSAFE_TENANT_KEY}" }
    }
  }
}
```

In VS Code (`.vscode/mcp.json`):

```json
{
  "inputs": [
    { "id": "tenant-key", "type": "promptString", "description": "Tenant key", "password": true }
  ],
  "servers": {
    "billing": {
      "type": "http",
      "url": "https://agentsafe.internal.example/mcp",
      "headers": { "AgentSafe-Tenant-Key": "${input:tenant-key}" }
    }
  }
}
```

The gateway decides in its own mode, with its
own authority, boundary and evidence chain, as for its HTTP traffic. With `presence.managed`, a
call held for a person is resumed by the same call made again in the same MCP session, as on
stdio; a session that ends, or a replica that did not hold it, forgets the hold. `/mcp` answers each request
with one JSON message and opens no event stream, so `notifications/tools/list_changed` is not
relayed there; behind, the gateway reads the MCP server's answers as JSON or as event streams.

On more than one replica, give every replica the same `mcp.sessionKeyFile` (or
`AGENTSAFE_MCP_SESSION_KEY_FILE`): the session id then carries the session, sealed, and any
replica continues a session another opened, behind a balancer that keeps no affinity and across a
rolling restart. Without one, sessions live in one process and the client initializes again on
the `404` another replica answers.

### Hosted by Decionis

Decionis onboards each hosted tenant and issues its tenant key; there is no self-serve sign-up
yet ([hosted](../install/hosted.md)). Once a tenant is onboarded, its MCP server is served at its
own hostname, `https://{id}.decionisedge.com/mcp`, by the same gateway that serves its HTTP
traffic, with its tenant key, rate, proof, mode and evidence. Decionis adds `/mcp` to the tenant's
registry entry, and the agent's MCP configuration names the address and the tenant key (Cursor's
form shown; replace `{id}` with the tenant's id, and set both variables in your environment):

```json
{
  "mcpServers": {
    "billing": {
      "url": "https://{id}.decionisedge.com/mcp",
      "headers": {
        "AgentSafe-Tenant-Key": "${env:AGENTSAFE_TENANT_KEY}",
        "Authorization": "Bearer ${env:BILLING_MCP_TOKEN}"
      }
    }
  }
}
```

- **On the tenant's proven origin.** The entry names the MCP server as a path on the tenant's
  upstream (`path: /mcp`), so the ownership proof the tenant already gave covers it, and the
  hosted egress reaches no other server and no private address.
- **The credential stays where the hosted rule puts it.** In shadow, the caller's credential
  header (`forwardHeader`, for example `authorization`) is passed on with each request and never
  kept. In enforcement, the gateway presents the credential it holds, the agent never has it, and
  the entry can leave `Authorization` out.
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
npx -y @decionis/agentsafe mcp --mode SHADOW \
  --profile /ABSOLUTE/PATH/TO/billing.mcp.json --read get_payment --read list_refunds \
  -- node /ABSOLUTE/PATH/TO/billing-server.js
```

- A tool in the profile is governed: decided before it runs, forwarded once on `ALLOW`.
- A tool named with `--read` is forwarded without a decision. Name a tool there only if calling it
  changes nothing.
- A tool named in neither is not listed to the agent, and is refused if called
  (`MCP_TOOL_NOT_BOUND`, as `McpGuard` refuses it today). Adding a tool to an upstream server
  cannot quietly add an ungoverned path; it appears once someone decides which it is.

`agentsafe mcp --discover -- <command>` connects to the upstream server, lists its tools and
prints a profile skeleton (stdout) with every tool left unassigned, for a person to sort. On
stderr it prints a `--read` line only for the tools the server itself marks read-only (MCP's
`readOnlyHint`), and lists every other tool, unmarked or destructive, as one to decide. The skeleton's `action`, `target`, `system` and `consequential` are empty on
purpose: the profile does not load until someone fills them in, and the tools that change nothing
come out of it and into `--read`.

## What the agent sees

`tools/list` returns the governed and read tools with the upstream server's own names,
descriptions and input schemas. One `agentsafe mcp` fronts one upstream server, with one profile;
an agent that uses three servers has three entries, so no two tools can collide.

`tools/call` on a governed tool returns, in the order the call went:

| What happened                           | Tool result                                    | `structuredContent`                                                                                      |
| --------------------------------------- | ---------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `ALLOW`, forwarded, the server answered | the upstream server's result, unchanged        | the upstream server's, unchanged                                                                         |
| `ESCALATE`, held (managed escalation)   | `isError: true`, a sentence the model can read | `verdict: "ESCALATE"`, `executed: false`, `retry: "after-approval"`, `hold`                              |
| `ESCALATE`, nothing can resume it here  | `isError: true`, a sentence the model can read | `verdict: "ESCALATE"`, `executed: false`, `retry: "never"`, `reason: "ESCALATION_NOT_RESUMABLE"`, `hold` |
| `BLOCK`                                 | `isError: true`                                | `verdict: "BLOCK"`, `executed: false`, `retry: "never"`                                                  |
| Refused before the authority was asked  | `isError: true`                                | `verdict: null`, `executed: false`, `reason`, `retry: "never"`                                           |
| The authority could not be reached      | `isError: true`                                | `verdict: null`, `executed: false`, `retry: "later"`                                                     |
| `ALLOW`, the server answered an error   | `isError: true`                                | `verdict: "ALLOW"`, `executed: false`, `retry: "never"`                                                  |
| Forwarded, the answer was lost          | `isError: true`                                | `verdict: "ALLOW"`, `executed: null`, `retry: "reconcile"`                                               |
| `SHADOW`, any verdict                   | the upstream server's result, unchanged        | the upstream server's, unchanged                                                                         |

The fields are the ones [`governTool()`](../frameworks/govern-tool.md) returns, so an agent that
reads one reads the other, with one difference: an `ESCALATE` that no approval can resume here is
`retry: "never"` rather than `"after-approval"`. `executed: null` is not "no": the server was
reached and may have acted, and calling again would be a second attempt.

On an `ESCALATE`, `hold` says what resumes it: `resumable`, the `reasonCodes` (and, when it cannot
be resumed, why not: `PRESENCE_NOT_CONFIGURED`, `ESCALATION_HANDOFF_UNAVAILABLE` or
`HOLD_CAPACITY_EXCEEDED`), `expiresAt`, and `approvalUrl` when the escalation names a page (a
gateway in direct Presence mode does; a managed escalation does not). None of it is authority.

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
- With no key, the local demo authority decides, in this process, on the amount a call names:
  `amountMinor` or `amount_minor` in minor units, or `amount` in major units. Up to 10000 minor
  units (USD 100) is `ALLOW`, up to 100000 is `ESCALATE`, and more is `BLOCK`; a call that names no
  amount is `ALLOW`. It is for trying the proxy, so it refuses to start with `NODE_ENV=production`
  (`MCP_AUTHORITY_REQUIRED`).

`--mode` has no default. A tool in neither the profile nor `--read` is refused in shadow too:
shadow observes the governed tools, it does not open the unsorted ones.

## What the operator sees

stdout is the MCP transport, so everything for the operator is on stderr, one JSON line each:
`MCP_STARTED` (mode, authority, upstream server, governed and read tools, and `escalation`:
`MANAGED` or `NONE`), an `MCP_CALL` line per tool call (tool, `kind`, verdict, `executed`, reason,
intent hash, dossier id, and `"resumed": true` when the call resumed a held one), and the
hash-chained evidence lines (`agent-safe.executor-evidence/1`) that
`agentsafe verify chain` reads, also appended to `--evidence-file` when one is set. With managed escalation, a hold and a refused resume are
`ESCALATION_HELD` and `ESCALATION_REFUSED` lines on a second chain,
`agent-safe.gateway-events/1`, as a gateway writes them. In shadow the `MCP_CALL` line comes when the observation does,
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

## What this does not do

- It does not decide. Decionis evaluates your policy; AgentSafe forwards only what that allows,
  once, and holds the grant.
- It does not isolate the server it starts. On stdio the server runs as the same user as
  AgentSafe, so it could read files AgentSafe reads, such as the stored login. AgentSafe keeps its
  own `DECIONIS_*` and `AGENTSAFE_*` variables from the server's environment; to keep the
  authority's key out of the server's reach entirely, run the proxy on
  [your own gateway](#on-your-own-gateway).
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

## More

[Listings](../reference/listings.md) has where `agentsafe mcp` is listed, what the registry entry
asks for, and how a directory that starts servers runs it. `agentsafe mcp` shipped in
`@decionis/agentsafe` 0.11.0 (release v0.7.1); [ADR 0013](../architecture/decisions/0013-mcp-server.md)
records the decisions. To govern the tools of an MCP server you write yourself, use
[`McpGuard`](./mcp-interception.md) inside it instead.
