# ADR 0013: `agentsafe mcp`, an MCP server in front of the agent's MCP servers

Status: accepted, 2026-12-16 (proposed 2026-12-15). Steps 2 to 5 are built (see each "as built"
section), and steps 2 to 4 shipped in `@decionis/agentsafe` 0.11.0, release v0.7.1, with step 5's
registry entry. This began as a design ahead of its implementation. The [design page](../../authority/mcp-server.md) is written first, as the page a
developer would read; the implementation follows it, and either changes it in the same pull
request or keeps to it.

## Problem

MCP is how most agents reach tools, and the agent's configuration names the servers it connects
to. [`McpGuard`](../../authority/mcp-interception.md) governs a tool only inside a server whose
author imports it, which leaves out every MCP server the agent's owner did not write: a vendor's,
an open-source one, one run by another team. For those, the owner today has no place to stand
between the agent and the tool.

AgentSafe is also absent from the places developers look for MCP tooling, the MCP registries and
server lists, because it is not an MCP server. Listing it as one would be false until it is.

## Existing implementation

- `McpGuard`, `McpIntentBinder` and `McpToolExecutor` (`packages/agentsafe/src/adapters/mcp/`)
  bind a `{ tool, arguments }` call to an intent, ask the authority, claim the grant, hold the
  arguments to their digest and invoke the tool once. They depend on no MCP SDK.
- `agent-safe.profile.mcp/1` describes consequential tools as data, with vectors.
- The gateway (`agentsafe proxy`, `agentsafe host`) already admits a caller by credential, holds
  an upstream credential the agent never sees, runs shadow and enforcement, refuses private
  egress when hosted, and serves each hosted tenant on `{id}.decionisedge.com`.
- `examples/mcp-tool-gate` is a stdio MCP server built on `McpGuard` with the MCP TypeScript SDK.

## Options considered

### What the server is

1. **A governed copy of each tool, written per server.** Rejected. It is `McpGuard` again, and it
   still needs the server's author.
2. **A proxy: an MCP server to the agent, an MCP client to the real server.** **Chosen.** The
   agent's code does not change, the upstream server does not change, and the profile is the only
   new artefact. `McpGuard` is the decision step inside it; the upstream call is the tool's
   `invoke`.

### Where the hosted one lives

1. **`agents.decionis.com/mcp` or `agents.decionis.ai/mcp`.** Rejected. The server relays tenant
   traffic and upstream responses. Tenant traffic runs on its own registrable domain,
   `decionisedge.com`, and not on `decionis.com` or `decionis.ai`, so that nothing a tenant's
   upstream sends (a cookie, a page) can name a parent that reaches our own sites
   ([what changes in a relayed response](../../install/hosted.md)).
2. **`protocol.decionis.com/mcp`.** Rejected. That is the authority. Forwarding calls from the
   service that decides them would join the two parties the design keeps apart: AgentSafe
   decides nothing, and Decionis runs nothing.
3. **`agents.decionisedge.com/mcp`.** Rejected. Every name under `decionisedge.com` is a tenant
   id (`agents` is a valid one), and one shared origin for every tenant is what that domain
   exists to prevent.
4. **The tenant's own hostname, `{id}.decionisedge.com/mcp`.** **Chosen.** It is the gateway the
   tenant already has, with its key, egress rule, rate limit, records and mode.

### How it speaks MCP

1. **The MCP TypeScript SDK.** Rejected for the runtime. The runtime ships as a single
   executable with a small, audited dependency set, and the part of MCP the proxy needs
   (JSON-RPC 2.0 over stdio and streamable HTTP, `initialize`, `tools/list`, `tools/call`,
   `ping`, one notification) is small. The example keeps the SDK, which is where an SDK belongs.
2. **An in-repo implementation of that part.** **Chosen**, with conformance vectors for each
   message and a test against the SDK as a client and as a server, so the two cannot drift
   unseen.

### Tools nobody described

1. **Forward them.** Rejected. A tool added to an upstream server would be an ungoverned path the
   moment it appeared.
2. **Hide and refuse them until a person sorts them** into the profile (governed) or `--read`
   (forwarded without a decision). **Chosen.** `--discover` prints the skeleton to sort.

## Decision

1. **The command.** `agentsafe mcp --mode SHADOW|ENFORCEMENT --profile <file> [--read <tool>]...`
   with the upstream server as `-- <command>` (a child process) or `--upstream <url>` (streamable
   HTTP). The mode has no default, as for `governTool()`.
2. **One upstream server per instance**, with one profile. An agent with three servers has three
   entries.
3. **Only tools.** The proxy advertises the `tools` capability and forwards `initialize`,
   `tools/list`, `tools/call`, `ping` and `notifications/tools/list_changed`. Resources, prompts,
   sampling and elicitation are later, each with its own decision about what in it is
   consequential.
4. **Outcomes.** A refused, escalated or lost call returns a tool result with `isError: true` and
   the same `verdict`, `executed`, `retry` and `reason` fields `governTool()` returns.
5. **Identity.** Actor and tenant come from the command line on stdio, and from the caller's
   credential on a gateway. The hosted gateway takes `AgentSafe-Tenant-Key` as a configured
   header; OAuth for hosted MCP clients, through the Decionis authorization server, is a later
   step with its own ADR.
6. **Credentials.** The upstream server's credential is AgentSafe's, from its environment or a
   mounted file, and never the agent's. Hosted, it follows the hosted rules: forwarded in shadow,
   held by the gateway in enforcement.
7. **Listing.** The official MCP registry as `com.decionis/agentsafe`, the npm package with the
   stdio transport. The hosted form is listed where a listing can carry a per-tenant address.

## Delivery

Each step is one pull request, built to this page:

1. This design and ADR.
2. stdio in front, a child process behind, shadow and enforcement, `--read`, `--discover`, the
   protocol vectors and the SDK interoperability test.
3. Streamable HTTP behind (`--upstream`) and in front (`/mcp` on `agentsafe proxy`).
4. Hosted: `/mcp` on `agentsafe host`, the tenant registry naming an upstream MCP URL, and
   onboarding in `Tenant.py` (Decionis).
5. The registry entry, the listings, and the page marked shipped.

### Step 2, as built (2026-12-16)

Step 2 is on `master`: `agentsafe mcp` with stdio in front and a child process behind. It keeps
to the page except where these notes say, and the page says the same:

- **Upstream reasons.** The page named `MCP_UPSTREAM_UNAVAILABLE` and `MCP_UPSTREAM_PROTOCOL` as
  tool-result reasons. A forwarded call has two different endings, and one reason cannot say
  both: a JSON-RPC error from the server is `MCP_UPSTREAM_ERROR_<code>` (the server refused, it
  did not act: `executed: false`, `retry: "never"`), and an exit or a 60-second silence is
  `MCP_UPSTREAM_CLOSED` or `MCP_UPSTREAM_TIMEOUT` (it may have acted: `executed: null`,
  `retry: "reconcile"`). `MCP_UPSTREAM_UNAVAILABLE` is kept for a read or shadow call whose
  server is gone, as a JSON-RPC error, since no decision was made about either.
  `MCP_UPSTREAM_PROTOCOL` stops the command at start, when the server negotiates a revision the
  proxy does not speak; a server that answers outside the protocol later is treated as gone.
- **Unsorted tools in shadow.** A tool in neither the profile nor `--read` is refused in shadow
  as in enforcement. Shadow observes governed tools; forwarding an unsorted one would open the
  ungoverned path decision 3 of the page closes.
- **`--subject`.** stdio has no caller credential to carry a session subject, so the command
  line does, fixed for the process.
- **Cancellation.** `notifications/cancelled` is not relayed. A governed call that was decided
  and forwarded runs once whether or not the agent stopped waiting; relaying cancellation to the
  upstream server is later work, with its own evidence question.
- **The demo authority** reads an MCP intent's amount from the tool arguments themselves, since
  an MCP intent has no HTTP body.
- **No MCP SDK in the runtime.** The JSON-RPC framing is in `McpJsonRpc.ts` and `McpPeer.ts`,
  with vectors in `conformance/mcp/proxy-v1.json`; the SDK interoperability test lives in
  `examples/mcp-tool-gate`, which already depends on the SDK.

### Step 3, as built (2026-12-16)

Step 3 is on `master`: streamable HTTP behind (`agentsafe mcp --upstream`) and in front (`/mcp` on
`agentsafe proxy`). It keeps to the page except where these notes say, and the page says the same:

- **One rule for upstream URLs and credentials.** `--upstream` and `mcp.upstream` take the
  gateway upstream's URL rule (`checkedUpstreamUrl`: https, or plain http on loopback; the
  gateway's section may opt out with `mcp.upstreamInsecure`, the command line may not), and the
  credential header the gateway's `credentialHeaderAllowed` rule. Both go through the guarded
  egress sealed to the server's origin; on a public-only gateway the MCP server must be https at
  a public host. The gateway opens its credential as the secret
  `AGENTSAFE_MCP_UPSTREAM_CREDENTIAL`, from the file the section names.
- **The mode is the gateway's.** The page said the gateway's section names a mode. It does not:
  `/mcp` runs in `authority.mode`, with the gateway's authority, verifier, capture, boundary and
  evidence, because one gateway decides one way. A gateway that should enforce tools and observe
  HTTP is two gateways.
- **JSON only in front.** `/mcp` answers each request with one JSON message and opens no event
  stream; `GET` is `405` and `initialize` advertises `listChanged: false`, since there is no
  channel to send the notification on. Behind, an answer is read as JSON or as an event stream,
  after the server ends it; the standalone `GET` stream is not opened and `Last-Event-ID`
  resumption is not used.
- **A session per `initialize`.** Each agent session has an upstream session of its own, opened
  on `initialize` and ended on `DELETE` or after `mcp.sessionIdleSeconds` unused; at most
  `mcp.maxSessions`. Sessions live in the process.
- **HTTP outcomes.** A 4xx other than 408 from the upstream server is a refusal
  (`MCP_UPSTREAM_HTTP_<status>`, or `MCP_UPSTREAM_SESSION_EXPIRED` for a 404 on its session): it
  did not act, `executed: false`, `retry: "never"`. A refusal by the egress before a socket is the
  egress code, the same way. A 5xx, a 408, a broken connection or a body that does not carry the
  answer leaves the outcome unknown: `executed: null`, `retry: "reconcile"`.
- **The lost-answer reason.** The page and step 2's notes named `MCP_UPSTREAM_CLOSED` and
  `MCP_UPSTREAM_TIMEOUT` as tool-result reasons. Under a governed call the executor reports an
  outcome nobody can say as `PROVIDER_OUTCOME_UNKNOWN`, on stdio and HTTP alike; the
  `MCP_UPSTREAM_*` codes are the `data.reason` of a read's or shadow call's `-32603`, and the
  detail of a refusal to start. The page now says so; behaviour did not change.
- **Origin and preflight.** A request naming an `Origin` outside `mcp.allowedOrigins` is `403`;
  an allowed origin gets `Access-Control-Allow-Origin` and its preflight is answered before the
  tenant key, since a preflight carries none.
- **Subject per request.** On a gateway the subject is the `AgentSafe-Session` or
  `AgentSafe-Subject-Token` each request carries, resolved as for HTTP, so a session's calls are
  checked against the subject of the request that made them.
- **Hosted is refused.** A hosted gateway refuses an `mcp` section until step 4 adds the tenant
  registry's field and onboarding. (Step 4 replaced this with the session-key rule below.)
- **The gateway still needs `gateway.upstream`.** `/mcp` sits beside the HTTP path; with an `mcp`
  section, `/mcp` is never forwarded to the HTTP upstream.
- **Vectors and interop.** `conformance/mcp/streamable-http-v1.json` holds the HTTP framing; the
  interop run adds the SDK's stdio client to `agentsafe mcp --upstream` over an SDK
  streamable-HTTP server, and the SDK's streamable-HTTP client to `/mcp` on `agentsafe proxy`.
  The runtime still carries no MCP SDK.

### Step 4, as built (2026-12-16)

Step 4 is on `master`: `/mcp` on a hosted tenant's own hostname, from its registry entry. It
keeps to the page except where these notes say, and the page says the same:

- **Sessions any replica serves.** The fleet runs replicas behind a layer-4 balancer that keeps no
  affinity, so a session held in one process fails half the time. With `mcp.sessionKeyFile`
  (`AGENTSAFE_MCP_SESSION_KEY_FILE`), the agent's session id is the session's state (the upstream
  session id and the revision it negotiated, and when it was opened), sealed with AES-256-GCM
  under a key derived by HKDF-SHA256 from the file and bound to the tenant and the MCP server.
  A process that does not hold a session continues it from its id, over the same upstream
  session, with no second `initialize`; its JSON-RPC ids start at a random point so two replicas
  never reuse one on the same upstream session. A sealed session is ended only by the agent's
  `DELETE`: dropped when idle or at shutdown, it goes on elsewhere, so sessions outlive a rolling
  deploy; the upstream server's own expiry ends one nobody deletes, and
  `mcp.sessionMaxAgeSeconds` (a day by default) bounds how long an id can be continued. A hosted
  gateway refuses an `mcp` section without the key. The step 3 note "sessions live in the
  process" holds only without one. The id's format is pinned by a vector sealed in this build,
  so two versions during a deploy share sessions.
- **The server is a path on the proven origin.** The registry entry names `mcp.path`, not a URL:
  the server is that path on the origin of the tenant's `upstream`, which the tenant's ownership
  proof already covers. A server on another origin is another tenant entry, with its own proof.
- **The hosted credential rule, as decision 6 said.** In shadow, `mcp.forwardHeader` passes the
  caller's header on with each request, never kept, and is refused in enforcement, beside the
  gateway's own credential, and for any header the gateway sets or sends to the authority. In
  enforcement, `mcp.upstreamCredential` is the gateway's.
- **A pinned profile.** The profile is a mounted file and the entry carries its SHA-256
  (`mcp.profileSha256`, also available to a self-hosted gateway): the registry edit and the file
  reach a host apart, and a file that is not the one the digest names refuses that tenant's
  gateway (kept as it was, tried again) rather than serving another profile. A profile edit is a
  change to the entry, so it rebuilds that tenant alone.
- **Onboarding** is `Tenant.py set-mcp` and `clear-mcp` in Decionis, which store the profile in the
  fleet's vault, wait for every pod to have it, then write the entry; `Deploy.sh` creates the
  fleet's session key once. An enforcing tenant's MCP credential, which needs the custody vault,
  is not yet onboarded there: it can be written into an entry by hand.
- **OAuth for hosted MCP clients** stays a later step with its own ADR; the tenant key is the
  hosted caller's credential.

### Step 5, as built (2026-12-16)

The entry is on `master`; the registry lists it from the first release that carries
`agentsafe mcp`:

- **The entry.** `packages/agentsafe/server.json`, schema `2025-12-11`, names
  `com.decionis/agentsafe` and the npm package `@decionis/agentsafe` at the runtime's version,
  stdio, started as `npx @decionis/agentsafe mcp` with `--mode` and `--profile` required,
  `--read` repeated, `--upstream` optional (or `-- <command>`), and `DECIONIS_API_KEY` as an
  optional secret: without one, the demo authority decides. The runtime's `package.json` carries
  `mcpName: com.decionis/agentsafe`, which is how the registry ties the npm package to the entry.
  An automation test holds the entry's versions to the runtime's, so a release that bumps one
  without the other fails, and holds every flag it lists to one `agentsafe mcp` reads.
- **Published from the release tag.** `.github/workflows/mcp-registry.yml` checks out a release
  tag, installs `mcp-publisher` at a pinned version, checked against its published SHA-256, waits
  until npm shows the tag's runtime version naming the entry, validates, logs in and publishes,
  then waits for the registry to list the version. A prerelease is not listed, and a version the
  registry already lists is left alone, so a second run is harmless. The release calls it as its
  own job after a run that published the runtime to npm, only with `MCP_REGISTRY_PUBLISH_ENABLED`
  set. A maintainer runs it by hand to list a release that is already out: 0.11.0 shipped before
  the secret and the variable were set, and the first version of this step ran only inside the
  release that created the tag, so it could not list an existing one.
- **The namespace is proven over HTTPS, not DNS.** Decionis already publishes `com.decionis/mcp`
  and `com.decionis/commerce-gate` with `login http`: `decionis.com` serves the Ed25519 key at
  `/.well-known/mcp-registry-auth`. This entry uses the same key, from the secret of the same
  name (`MCP_PRIVATE_KEY`), passed in the environment rather than on the command line.
- **The listings** (directories that take a pull request or a form) follow the first listed
  release; several read the official registry and need nothing.

## Consequences

- A developer governs an MCP server they did not write by changing one entry in the agent's MCP
  configuration, plus a profile.
- AgentSafe becomes an MCP server, so `docs/authority/mcp-interception.md` stops saying it is
  not one, when step 2 ships.
- The runtime carries a second protocol implementation to keep current with MCP's revisions. The
  vectors and the SDK test are what keep it honest.
- Nothing here phones home.

## What this does not do

- It does not govern a server the agent can also reach directly. `agentsafe probe-containment`
  remains the check.
- It does not inspect prompts, tool descriptions or results.
- It does not replace MCP authentication; it holds the upstream credential so the agent does not.
