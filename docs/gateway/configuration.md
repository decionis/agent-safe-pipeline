# Gateway configuration

One schema, read the same way by every distribution: a file, `agentsafe.yaml`, plus environment
variables and command-line flags, in a fixed precedence.

```text
command-line flags
      ↓ over
environment variables
      ↓ over
agentsafe.yaml
      ↓ over
the stored login (agentsafe login), for the Decionis key, organization and endpoint only
      ↓ over
safe defaults
```

Each setting is resolved on its own: a flag for the port and a file value for the upstream give a
gateway with both. A layer that has a setting but cannot parse it is a refusal that names the
setting, never a silent fall-through to the next layer, so a typo cannot land on a default.
`agentsafe config` prints the effective configuration with the layer each setting came from, and
never a secret value.

The full schema is in the [configuration reference](../reference/config.md) and every variable in
the [environment reference](../reference/environment.md). The smallest file:

```yaml
version: 1
gateway:
  listen: "127.0.0.1:8080"
  upstream: "http://localhost:3000"
```

`agentsafe init` writes one, with routes from an OpenAPI document when it finds one and the port
from `package.json` when a script names one.

An `interception.routes` entry may pin a published Decionis bundle with `policyId` (an immutable
UUID), `policyVersion` (an exact version), or both. These operator settings become top-level action
parameters before hashing; body fields cannot override them. See [policy selection](./routes.md#selecting-a-policy).
An entry with `xml:` shows policy the fields of an XML or SOAP body, keyed by the namespace
prefixes it names; see [XML bodies](./xml.md).
The hosted tenant registry uses the same route schema.

## The authority

| Setting                   | Meaning                                                                                   |
| ------------------------- | ----------------------------------------------------------------------------------------- |
| `authority.kind`          | `decionis`, `local` or `edge`; see [the gateway at the edge](./edge-authority.md)         |
| `authority.endpoint`      | `https://api.decionis.com` by default; `local` selects the demo authority explicitly      |
| `authority.mode`          | `shadow` (default with a Decionis key) or `enforcement` (default with the demo authority) |
| `authority.failurePolicy` | `failClosed` (default) or `failOpen`; see [failure policy](./failure-policy.md)           |
| `authority.tenantId`      | the key's organization; `DECIONIS_TENANT_ID` is the usual place                           |
| `authority.timeoutMs`     | the budget for one authority call, 4,000 by default, at most 15,000                       |

The section may also be spelled `decionis:`; both name the same settings, and giving both is
refused. The Decionis key itself never goes in the file: `DECIONIS_API_KEY`, `DECIONIS_API_KEY_FILE`
(the only form accepted in production), or `agentsafe login`.

`authority.kind` is otherwise inferred: `local` from `authority.endpoint: local`, `decionis` from a
key. `edge` is only ever chosen by name, and needs the key and the organization. It decides with
the Decionis policy kernel in this process (or, named and deprecated, the module file at
`AGENTSAFE_EDGE_WASM_PATH`: see [the decision engine](./edge-authority.md#the-decision-engine)) and asks
Decionis only for an escalation or an intent the module cannot decide. A route may override
`authority.failurePolicy` ([per route](./failure-policy.md#per-route)), except that a route that
releases money always fails closed.

Without a key and without `authority.endpoint`, the gateway runs the demo authority: the loopback
double of the Decionis routes from `@decionis/agent-safe-pipeline/testing`, with a synthetic policy,
reached through the same `DecionisGate` as the real one. It is refused under `NODE_ENV=production`
and named `local/demo` on the banner, in every report and in the evidence.

## The upstream

`gateway.upstream` is where authorized requests go. `https://` is the default expectation; a
plain-http upstream is accepted on loopback, and elsewhere only with `gateway.upstreamInsecure:
true` (`AGENTSAFE_UPSTREAM_INSECURE=true`), which is a statement that the network, not TLS,
protects that hop, as it does inside a cluster with a mesh. A path in the upstream URL is a base
path every forwarded request is placed under. `gateway.system` and `gateway.environment` name the
downstream target in the intent; they default to the upstream's host and to `local` (`production`
under `NODE_ENV=production`).

`gateway.upstreamPublicOnly: true` (`AGENTSAFE_UPSTREAM_PUBLIC_ONLY=true`) is for a gateway whose
upstream someone other than its operator chose, as a hosted gateway's tenant does. The upstream
must then be `https://` at a public host, and it is reached through the same guarded egress the
executor uses: the name is resolved once, and if any address it answers with is loopback,
link-local, private (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`), shared (`100.64/10`),
benchmarking (`198.18/15`), NAT64 (`64:ff9b::/96`) or the Azure platform address
(`168.63.129.16`), nothing is sent: the answer is `502` with `UPSTREAM_ADDRESS_REFUSED` and
`NOT_FORWARDED`, and `EGRESS_REFUSED` is on the security stream. An address written as the host is
checked the same way, at start and on every request. Without it, as by default, private addresses
are allowed, because that is where an operator's own services live.

An upstream whose certificate does not verify, or that refuses the handshake, is sent nothing
either: the answer is `502` with `UPSTREAM_TLS_REJECTED`, or `UPSTREAM_CLIENT_CERT_REFUSED` when
the upstream refused the client certificate a gateway never presents, with TLS 1.3's
`certificate_required` or with the `bad_certificate`, `certificate_unknown`, `unknown_ca` or
`access_denied` that some servers send instead; both are `NOT_FORWARDED`. Under TLS 1.2 that
refusal is usually a bare handshake failure, reported as `UPSTREAM_TLS_REJECTED`. The security
stream carries `UPSTREAM_TLS_REFUSED` with the origin and the code, apart from `EGRESS_REFUSED`: an
upstream's TLS is its owner's to fix, not an attack on the gateway. Any other TLS failure after a
verified handshake broke a connection that may have carried the request, and is
`UPSTREAM_TRANSPORT_FAILED` and `INDETERMINATE`, with no security event. The same failure on a
connection to a destination the operator names, such as the gateway's authority, is
`EGRESS_REFUSED` with `EGRESS_TLS_BROKEN`. An API that requires
mutual TLS cannot be fronted by a gateway at all; [shadow mode](../shadow-mode.md#when-the-gateway-cannot-front-your-api-mutual-tls-third-party-saas)
says what to run instead.

`gateway.upstreamCredential: { header, file }` (`AGENTSAFE_UPSTREAM_CREDENTIAL_HEADER` and
`AGENTSAFE_UPSTREAM_CREDENTIAL_FILE`) makes the gateway, not its caller, hold the credential the
upstream accepts. The gateway sets that one header on every request it forwards, with the contents
of the file as its value (`Bearer …` for `authorization`, the bare key for `x-api-key`), and drops
any value of it the caller sent, so an agent behind it never needs, and never sees, the
credential. Both settings or neither; the file is an absolute path, opened as the secret
`DOWNSTREAM_CREDENTIAL` with the same permission checks as every other secret file, watched, so a
rotated file takes effect on the next request, and refused at start when its value cannot travel as
one header (empty, over 8 KiB, or holding a control character). The header must be one the gateway
neither sets nor sends to the authority: not a hop-by-hop or framing header, not `Content-Type` or
`Idempotency-Key` (both bound into the intent), not the principal header, and nothing under
`agentsafe-`, `x-agent-safe-` or `x-forwarded-`. The value never reaches the intent, a report line,
the evidence or `/_agentsafe/status`, which names the header only. The upstream's proof is fetched
without it. The gateway answers only under `/_agentsafe/` itself: every other path it forwards, a
bare `/healthz` included, carries the credential, so a health check belongs on
`/_agentsafe/healthz` or `/_agentsafe/readyz`. The reads an enforcing gateway makes of a profiled write's target are made with it
([the target a write names](./http-interception.md#the-target-a-write-names)), so a gateway that
reads a target should hold it.

### The gateway token

`gateway.gatewayToken: { file }` (`AGENTSAFE_GATEWAY_TOKEN_FILE`) is the gateway's own token. The
gateway sends it as `AgentSafe-Gateway-Token` on every request it forwards, with the contents of
the file as its value, so the upstream can tell a request came through this gateway and not
straight from a client. It is apart from the upstream credential, which stands in for the caller:
an enforcing gateway usually sends both, the credential in the API's own `Authorization` and the
token in its fixed header, and a shadow gateway, whose callers keep their own credential, may send
the token alone. Self-hosted or hosted, in shadow or enforcement.

The gateway drops any `AgentSafe-Gateway-Token` a caller sends, with or without a token of its own,
so the header an upstream reads is only ever the gateway's. The file is an absolute path, opened as
the secret `AGENTSAFE_GATEWAY_TOKEN` with the same rules as the credential's file: permission
checks in production, watched on a hosted gateway, so a rotated file takes effect on the next
request, and refused at start when it is missing, empty, over 8 KiB or holds a control character.
The token never reaches the intent, a report line, the evidence or the authority;
`/_agentsafe/status` says only whether one is sent (`gateway_token`). The upstream's proof is
fetched without it.

The token says a request passed through the gateway, not that it was allowed: in shadow every
request within the gateway's bounds is forwarded, whatever the verdict would have been. In
enforcement, a consequential request the authority allowed also carries
`x-agent-safe-intent-hash`, `x-agent-safe-decision-id` and `x-agent-safe-dossier-id`. Compare the
token in constant time, keep it with your other secrets, and accept two values while it rotates.

## Hosted

`gateway.hosted: true` (`AGENTSAFE_HOSTED_GATEWAY=true`) is for a gateway someone runs on a
tenant's behalf, as Decionis runs its hosted fleet. It changes four things:

- the upstream is public-only, whatever `upstreamPublicOnly` says;
- the mode is shadow unless the tenant has opted in: a hosted gateway set to enforce is refused at
  start unless every control [hosted enforcement](#hosted-enforcement) asks for is on, by the name
  of the first one missing;
- `/_agentsafe/status` and `/_agentsafe/metrics` answer only `Authorization: Bearer
$AGENTSAFE_METRICS_TOKEN`, the operator's token, with `401` for any other, and are not there
  at all (`404`) when no token is set; `healthz` and `readyz` stay open for the platform's probes;
- every `Set-Cookie` the upstream sends is relayed without its `Domain` attribute, so a cookie is
  kept for the exact host it came from and one tenant's upstream cannot set a cookie that the
  client would send to another tenant's host under the same domain;
- the tenant's key is required (below), so a hosted gateway admits only its tenant.

`AGENTSAFE_UPSTREAM_PROOF_REQUIRED=true`, which `agentsafe host --require-upstream-proof` sets for
every tenant, makes a hosted gateway forward nothing until its upstream's origin serves a proof
bound to its tenant ([the upstream's proof](#the-upstreams-proof)). It is refused on a gateway that
is not hosted, has no `AGENTSAFE_HOSTED_TENANT`, or has no Decionis organization in
`DECIONIS_TENANT_ID`, since those are what the proof is bound to. A gateway built before it
ignores the variable, as it ignores every variable it does not know, and forwards with no proof:
set it on a gateway of your own only on an image that has it.

### Hosted enforcement

A hosted gateway enforces only for a tenant that asked to, and only where nothing another tenant
shares can reach what enforcement holds: the tenant's upstream credential and its held requests.
`AGENTSAFE_MODE=enforcement` on a hosted gateway is refused at start (`CONFIG_INVALID` or
`CONFIG_MISSING`, naming the setting) unless all of these hold:

- `AGENTSAFE_HOSTED_DEDICATED=true`: the gateway is the only one its process serves. `agentsafe
host --tenant <id>` sets it; a host shared by many tenants never does, and never builds an
  enforcing tenant at all.
- `AGENTSAFE_HOSTED_TENANT` names the tenant, and the authority is a Decionis organization, never
  the demo authority or a provisional workspace.
- `authority.failurePolicy` is `failClosed`: with the authority unreachable nothing is forwarded.
  Bypassing the gateway is no fallback either, since the agent no longer holds the credential.
- `AGENTSAFE_UPSTREAM_PROOF_REQUIRED=true`: it forwards only to an upstream that proves it is the
  tenant's ([the upstream's proof](#the-upstreams-proof)).
- `gateway.upstreamCredential` is set ([the upstream](#the-upstream)), so the gateway, not the
  agent, holds what the upstream accepts.
- `evidence.enabled` is not `false`: evidence is written before anything executes.

A hosted gateway's escalation routes (`/_agentsafe/v1/escalations/{intent}` and its `resume`) ask
for the tenant key as well as the resume token, so a resume token alone resumes nothing. A held
request lives in the memory of the process that holds it: a resume that reaches another replica,
or comes after a restart, is `404 ESCALATION_NOT_HELD`, and the request never runs.

## Many tenants in one process

`agentsafe host --registry /etc/agentsafe/tenants.yaml` serves every tenant the registry names, each
as its own hosted gateway at `{id}.{domain}`:

```yaml
version: 1
domain: decionisedge.com
evidenceDir: /var/lib/agent-safe/tenants # optional: one directory per tenant, on a volume (below)
tenants:
  - id: acme # a DNS label; www, api, status, admin and console are the operator's
    upstream: https://api.acme.example
    tenantKeyDigests: ["sha256:…"] # one, or two during a rotation
    rateLimit: { requestsPerSecond: 5, burst: 20 } # optional; else the registry's, else 50/100
    upstreamTimeoutMs: 30000 # optional; else AGENTSAFE_UPSTREAM_TIMEOUT_MS, else 10000
    workspace:
      tenantId: 7c0e… # the Decionis workspace the tenant's evaluations run in
      apiKeyFile: /var/run/agent-safe/tenants/acme/decionis-api-key
    gatewayToken: # optional, in any mode: sent to the upstream as AgentSafe-Gateway-Token
      file: /var/run/agent-safe/tenants/acme/gateway-token
    interception: # optional: the tenant's routes, as in agentsafe.yaml
      routes:
        - { path: /payments/**, action: payment.create, methods: [POST] }
    mcp: # optional: its MCP server, served at acme.decionisedge.com/mcp
      path: /mcp # on the upstream's origin, which its proof covers
      profile: /var/run/agent-safe/tenants/acme.mcp-profile
      profileSha256: "3b1f…" # the profile file's SHA-256; an edit rebuilds the tenant
      read: [list_orders] # optional: tools forwarded without a decision
      forwardHeader: authorization # optional, shadow only: the caller's, passed on
  - id: globex
    upstream: https://api.globex.example
    tenantKeyDigests: ["sha256:…"]
    workspace:
      tenantId: 9d41…
      apiKeyFile: /var/run/agent-safe/custody/decionis-api-key
    mode: enforcement # optional; shadow when absent. Served only by `agentsafe host --tenant globex`
    upstreamCredential: # required with mode: enforcement, refused without it
      header: authorization
      file: /var/run/agent-safe/custody/upstream-credential
    presence: { managed: true, approverId: "…" } # optional, enforcement only, as in agentsafe.yaml
```

Each tenant's gateway is built exactly as a hosted gateway configured by hand would be: public-only
upstream, operator-only status and metrics, host-only cookies, its tenant key required, and its
workspace key read from its own mounted file, and, when its entry names one, its
[gateway token](#the-gateway-token) sent from its own mounted file. It shadows unless its entry says `mode:
enforcement`. An enforcing entry is served only by a host started for it alone, `agentsafe host
--tenant <id>` (`AGENTSAFE_HOST_TENANT`), which serves that one entry and nothing else; there its
gateway enforces, fails closed whatever the host's `AGENTSAFE_FAILURE_POLICY` says, presents the
entry's `upstreamCredential`, and is held to every other control of
[hosted enforcement](#hosted-enforcement). A host started without `--tenant` leaves every
enforcing entry to its own host: it does not build it, retires its gateway if it had one, lists it
under `dedicated` in its load line rather than `failed`, and is ready without it. A host started
for a tenant the registry does not name serves nothing, reports `TENANT_NOT_IN_REGISTRY`, and is
not ready. From the host's environment it inherits only
how to reach the authority (`NODE_ENV`, `DECIONIS_API_URL`, `DECIONIS_TIMEOUT_MS`,
`DECIONIS_ALLOW_INSECURE_LOOPBACK`, `AGENTSAFE_UPSTREAM_TIMEOUT_MS`, `AGENTSAFE_FAILURE_POLICY`),
and the file every replica seals `/mcp` sessions with (`AGENTSAFE_MCP_SESSION_KEY_FILE`),
never a credential; a tenant's own `upstreamTimeoutMs` (1 to 120000) replaces the host's timeout
for that tenant. A request is routed to one tenant by its `Host` alone, so nothing about one
tenant is reachable from another's host. Every line a tenant's gateway prints names the tenant:
its chained lines carry it in their envelope (`AGENTSAFE_HOSTED_TENANT`, set by the host), covered by
the hash, and every other line gets it first, so the host's output can be retained and deleted per
tenant and still verifies with `agentsafe verify-chain`.

A tenant's `mcp` entry serves its MCP server at `{id}.{domain}/mcp`, as an
[`mcp` section](#mcp-mcp) would: the server is the entry's `path` on the origin of the tenant's
`upstream`, so the proof the tenant gave for that origin covers it and no other server can be
named; the profile is a mounted file, pinned by `profileSha256`, so a profile edit reaches the
gateway as a change to the entry and rebuilds that tenant alone. `forwardHeader` is for a tenant
in shadow, and passes the caller's credential on; an enforcing tenant's gateway presents
`mcp.upstreamCredential` (`header` and `file`) instead, and never forwards. Without
`AGENTSAFE_MCP_SESSION_KEY_FILE` in the host's environment, a tenant with an `mcp` entry is not
built (`CONFIG_INVALID:mcp.sessionKeyFile`) and the rest are.

The registry is checked whole: a file that cannot be parsed, or breaks a rule (a duplicate id, a
relative key path, more than 1,000 tenants), is refused at start and ignored on reload, and the
tenants already served stay served. A tenant whose own gateway cannot be built (an `http://`
upstream, a missing key file) is reported by code and setting, keeps the gateway it had, and is
tried again every 60 seconds while the registry is unchanged, so a tenant whose key file has not
reached the mount yet is served as soon as it has. A hosted gateway watches its workspace key file,
so a key rotated in a mounted Secret takes effect without a rebuild or a restart, with
`SECRET_ROTATED` on the tenant's security chain; so is its gateway token's file. A
reload rebuilds only the tenants whose entry changed; a replaced or removed tenant's gateway
finishes the requests in flight for 30 seconds before it is closed. Each load is one
`TENANT_REGISTRY_LOADED` or `TENANT_REGISTRY_REFUSED` line naming the registry's `revision`
(`sha256:` and the first 12 hex digits of the SHA-256 of its text, as read) and what was built,
kept, rekeyed, retired, left to a host of its own (`dedicated`) and failed.

The schema is strict, so a host refuses a field it does not know. A tenant's `upstreamTimeoutMs`,
`mode`, `upstreamCredential`, `presence`, `gatewayToken` and `mcp`, and an
`interception.maxEmbeddedBodyBytes` of `0`, came after the first builds of `agentsafe host`.
A host built before them refuses the whole registry over the first (`REGISTRY_INVALID`): on a
reload no later change applies, a key revocation included, and at start the process exits, so a
replica restarted on that host never comes up. It refuses that tenant's gateway over the second
(`CONFIG_INVALID`). Write either only once every replica runs a host that accepts it, and take it
out of the registry before rolling back to a host that does not. Between releases every build
reports the same version, so check the image the replicas run, not the version.

`--require-upstream-proof` and `--tenant` are newer than the first builds too, and they are
arguments, not fields: a host built before either refuses to start over it (`REFUSED_TO_START`
with `UNKNOWN_OPTION: require-upstream-proof` or `UNKNOWN_OPTION: tenant`, exit `2`), so every
replica that restarts on such an image exits. Add them to the host's arguments only on an image
that has them, take them out before rolling back to an image that does not, and check the image,
not the version, here as well. Being refused is the point of a flag: a host that cannot check a
proof does not start, where an environment variable it ignored would have it forward as though
every origin were proven, and a host that cannot serve one tenant alone does not serve them all.

A change to a tenant's `tenantKeyDigests` alone rebuilds nothing: the tenant's gateway admits the
new set at once and goes on as it was, its chains, rate and counts included, and the tenant is
`rekeyed`. A revocation never waits on a build. Digests are read the same way in place as at a
build: split at commas, trimmed, and empty values dropped, so a reload of an entry its gateway was
built from admits the same keys. When the rest of an entry cannot be applied, the
tenant keeps the gateway it had, but that gateway admits only the keys the entry still lists; if
the entry's digests are themselves malformed, it keeps only those it already admits that the entry
still names, and a tenant left with none is not served (`421`) until its entry is fixed. Each
replica reads the registry on its own, so a change reaches replicas at different moments: a
tenant's `/_agentsafe/status`, which answers the operator's token only, carries `hosted`, with the
registry `revision` that replica last loaded, the `entry` (a short digest) its gateway was built
from, and a `sha256:` prefix of 12 hex digits for each tenant key it admits, never the digest; and
whether it is `dedicated` (its host serves it alone), the header its `upstream_credential` is
presented in, never the value, and whether it sends a `gateway_token`, never the token.

Once the listener is bound, each tenant's gateway prints its banner (`GATEWAY_STARTED`, at
`https://{id}.{domain}` when the host terminates TLS) and links `GATEWAY_STARTED` on its own
gateway-events chain, and so does each gateway a reload builds. A replaced or removed gateway, once
it has drained, prints its `SHADOW_REPORT`, counting what settled while it drained, and
`GATEWAY_STOPPED` with `signal: RELOAD`; on `SIGTERM` or `SIGINT` every gateway does the same with
the signal. `readyz` answers `503` until one load has served every tenant the registry names (and,
with `--require-upstream-proof`, each of their gateways has had its first look at its upstream's
proof, or 30 seconds have passed), and `200` from then on: a new process, in a rollout or after a
restart, takes no traffic while it would answer a tenant `421`, and a tenant that fails later is
reported without taking every other tenant out of service.

### The upstream's proof

Without it, a host is a relay from its own address to any public site a registry entry names. With
`agentsafe host --require-upstream-proof`, each tenant's gateway forwards nothing until its
upstream's origin serves a token bound to three things every entry already has: the tenant's `id`,
its `workspace.tenantId` (the Decionis organization it runs under) and the upstream's origin, as
the WHATWG URL spells it (`https`, the host in lower case, no port when it is 443, no path). The
base path is never part of it: the gateway is sealed to the whole origin, so the proof covers the
whole origin. There is no registry field to write.

The token is
`v1.<issued>.<base64url(SHA-256("agentsafe-upstream\nv1\n" + id + "\n" + organization + "\n" + origin + "\n" + issued)[0:16])>`,
where `<issued>` is the ten-digit Unix time it was issued at and the base64url has no padding. It
holds no secret: whoever
asks for one is given it, and what proves control is that only the origin's controller can serve
it there. For `acme`, organization `6f1c1e0e-2a8b-4a35-9c55-0d6f0a3d2b11`, origin
`https://api.acme.example`, issued `1759492800`, it is `v1.1759492800.GCO1YWc5UIsWe8_w9vbzTQ`.
The origin serves it in either of two ways:

- **A file.** `GET https://<host>/.well-known/agentsafe-upstream` answers `200` with UTF-8 text of
  at most 1 KiB, at the origin itself (a redirect is not followed) and without credentials, from
  the fleet's egress address. Any line that, trimmed of white space at its ends, is a token bound
  to the tenant proves it; other lines, `#` comments among them, are ignored, so one file can
  carry several tenants' tokens and a rotation's two. A byte-order mark at the start is allowed;
  a body that is not UTF-8 proves nothing, whatever a line of it holds.
- **A TXT record** at `_agentsafe-challenge.<host>` whose value is the token and nothing else: the
  record's strings are joined, as DNS may split them, and trimmed of white space at its ends. Not
  `agentsafe-upstream=<token>`, and not the token among other words. The first 32 records are
  read, and a record over 1 KiB is ignored. It counts only when the origin also answered the
  file's `GET` over verified TLS, because DNS is not authenticated and only that answer ties the
  name to where traffic goes. An address written as the host has no name to publish one under.

White space here is spaces, tabs and carriage returns, and nothing else, which is how
onboarding's own check reads a proof, so the two never disagree about one.

The check is the gateway's own, apart from its relay: public addresses only, TLS verified against
the public roots, a loopback name refused, no header of the tenant's, and
`User-Agent: agentsafe-upstream-proof/1`. It runs when the gateway is built and every minute until
the proof is seen, then once a day, give or take an hour. The host checks only the binding, never
a token's age; how fresh a token must be is onboarding's rule. What a tenant's request gets:

| Proof                                              | Request with the tenant key                                                                                                  |
| -------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| not seen yet, or not served when first looked for  | `503 UPSTREAM_UNVERIFIED`, `NOT_FORWARDED`, `Retry-After: 60`, and `fallback`, the upstream to call directly in the meantime |
| seen                                               | forwarded                                                                                                                    |
| gone: the origin answered with no bound token      | forwarded with `agentsafe-upstream-proof: missing` for 72 hours, looked for every hour, then `503 UPSTREAM_UNVERIFIED`       |
| no answer at all (a timeout, a refused connection) | whatever it was before                                                                                                       |

A request without the key is refused as before, so only the tenant learns where its proof stands;
the gateway's own routes are unaffected. A redirect or an error status at the proof's path is an
answer without a token. The tenant's security stream carries `UPSTREAM_PROOF_MISSING` (the origin
and `stops_at`), `UPSTREAM_UNVERIFIED` (the origin and `UPSTREAM_PROOF_NOT_SERVED` or
`UPSTREAM_PROOF_GRACE_ENDED`) and `UPSTREAM_PROOF_RESTORED` (the origin and `file` or `dns`); the
proof's text is never written anywhere. The operator's `/_agentsafe/status` carries
`hosted.upstream_proof`: the state, the method, when it was last checked, when a missing proof
stops forwarding, and the code of a check that got no answer.

Where a proof stands is kept per process. A gateway rebuilt for the same tenant, organization and
origin takes it over from the gateway it replaces when the two are swapped, as it stands then: its
state, its last look and when its next look is due, so a change to anything else in an entry never
stops a proven tenant for a check, never moves its next look, and never loses a look the old
gateway finished while the registry was loading. The old gateway looks no more from the swap, and
a look it had in flight is dropped: the new one looks at once instead. A new tenant id, origin or
organization is proved from the start. A new process looks again, so a grace in progress does not
survive a restart. Turn the flag on only once every tenant's origin serves its proof.

### Evidence across reloads, restarts and replicas

A tenant's chains belong to the process. A gateway a reload builds takes up the chains of the one
it replaces, so the tenant's evidence goes on in one sequence, with `CHAIN_RESUMED` on its security
chain naming each stream's head at the rebuild; the drained gateway finishes on the same chains.
The one it replaces is found by the tenant's id, not its host, so the chains also go on when a
change to the registry's `domain` moves every tenant to a new host, and when a tenant is removed
and added back while its old gateway still drains.
Without `evidenceDir`, a process start begins each tenant's chains from genesis, which
`agentsafe verify-chain` counts as a start. With it, each tenant's chain heads are kept under
`<evidenceDir>/<id>/chain/`, beside its `evidence.jsonl`, and the next process goes on from them
(`CHAIN_RESUMED`).

The published image runs Node under its permission model: it reads only `/app`, `/etc/agentsafe`
and `/var/run/agent-safe`, and writes only under `/var/lib/agent-safe`. With a read-only root
filesystem, mount a writable volume at `/var/lib/agent-safe` first, and only then set `evidenceDir`
beneath it: a directory the process cannot create fails every tenant's build
(`TENANT_BUILD_FAILED`), so tenants already served keep the gateways they had and a new process
serves none and never becomes ready. The volume must be one replica's own (an `emptyDir` keeps
the heads across a container restart, a volume claim per replica across a reschedule); two
processes writing one tenant's heads fork its chains.

Each replica runs its own chains for every tenant, from its own start, and nothing in a chained
line names the replica. A log pipeline that merges replicas' output must keep each replica's lines
apart (by pod) and in the order that process wrote them; each part then verifies on its own, with
one start for each process start. Ordered by `seq` alone, or interleaved across replicas, the lines
do not verify.

### TLS at the host

With `--tls-cert` and `--tls-key`, `agentsafe host` terminates TLS itself, with the executor's
listener (TLS 1.3, or 1.2 with AEAD ciphers only, no renegotiation), so a layer-4 load balancer is
the whole edge. The key is watched like any mounted secret: when a certificate manager renews the
certificate and key in a Kubernetes Secret, new connections get the new pair and open ones keep
theirs (`TLS_CONTEXT_ROTATED`); a renewal that does not make a valid pair keeps the one in use
(`TLS_ROTATION_REFUSED`). Every response then carries
`Strict-Transport-Security: max-age=31536000; includeSubDomains`, once: the transport policy of
the host is the operator's, so an upstream's own is not relayed beside it. `--redirect-listen` adds
a plain-HTTP listener that answers only redirects to the same host over HTTPS (`301`, or `308` for a
method other than `GET` and `HEAD`, never acting on the request), for the registry's domain and the
hosts under it; any other host is `421`. `--apex-page` is the HTML the domain itself answers at `/`,
with a policy that allows inline style and nothing else.

## The rate a gateway admits

`gateway.rateLimit: { requestsPerSecond: 5, burst: 20 }` (`AGENTSAFE_RATE_LIMIT_RPS` and
`AGENTSAFE_RATE_LIMIT_BURST`, both or neither) limits the traffic one gateway admits: a token bucket
that starts full at `burst` and refills at `requestsPerSecond`. It is taken after the tenant key, so
only the tenant's own traffic spends the tenant's rate and a flood of requests without the key
cannot exhaust it; the gateway's own routes do not take it. A request over the rate is
`429 RATE_LIMITED` with `Retry-After` in whole seconds, and is counted as
`agentsafe_requests_total{kind="rate_limited"}`. A hosted gateway without a limit gets 50 per second
with a burst of 100; otherwise there is none. The limit is per process: behind several replicas the
total is the limit times the replicas. In a tenant registry, `rateLimit` at the top is every
tenant's default and a tenant's own `rateLimit` replaces it.

## The tenant key

`gateway.tenantKeyDigests` (`AGENTSAFE_TENANT_KEY_DIGESTS`, comma-separated) holds one or two
`sha256:<64 hex>` digests of a tenant's ingress key; two while a rotation overlaps, so an agent can
be redeployed with the new key before the old digest is removed. The key itself is never in the
configuration: the operator issues it to the tenant and keeps only its digest.

When digests are set, every request that is not the gateway's own must carry a key in the
`AgentSafe-Tenant-Key` header that hashes to one of them, compared in constant time against each.
A request without one is `401 TENANT_KEY_MISSING` and one with any other key is
`401 TENANT_KEY_INVALID`, each with `WWW-Authenticate: AgentSafe-Tenant-Key` and
`agentsafe-execution: NOT_FORWARDED`. Nothing is forwarded, the refusal is counted as
`agentsafe_requests_total{kind="tenant_key_refused"}`, and `AUTH_FAILED` with method
`tenant_key` and code `TENANT_KEY_MISSING` or `TENANT_KEY_INVALID` is on the security stream,
never with the value presented. The header is removed before any request is forwarded, whether or
not digests are set, so an upstream never sees it, and it cannot be the
`interception.principalHeader`. The gateway's own routes do not take it: `healthz` and `readyz`
answer platform probes, and `status` and `metrics` answer the operator's token. A hosted gateway
refuses to start without a digest.

Anyone who knows a gateway's host can send requests without the key, so what a refusal writes to the
chained security stream is bounded per gateway, whatever the rate and however many addresses it
comes from. In each 60-second window, opened by the first refusal, the first 10 refusals are each an
`AUTH_FAILED` line; the rest are counted by code, and each count is one `AUTH_FAILED_SUPPRESSED`
line with `method`, `code` and `count` when the window closes, or when the gateway closes first. A
gateway therefore writes at most 12 such lines a minute. Every request is still refused and counted
in `agentsafe_requests_total{kind="tenant_key_refused"}`, and the tenant's own key is admitted as
before: the bound is on the evidence a flood costs, not on the tenant's traffic, which a refusal
never spends.

## MCP: `/mcp`

With an `mcp` section the gateway is also an MCP server, at `/mcp`, in front of one MCP server
reached over MCP's streamable-HTTP transport: the same governing as
[`agentsafe mcp`](../authority/mcp-server.md) on stdio, for agents that connect over HTTP
([ADR 0013](../architecture/decisions/0013-mcp-server.md), step 3).

```yaml
version: 1
gateway:
  upstream: "https://billing.internal.example"
  tenantKeyDigests: ["sha256:..."]
mcp:
  upstream: "https://billing-mcp.internal.example/mcp"
  profile: "/etc/agentsafe/billing.mcp.json"
  read: ["get_payment", "list_refunds"]
  upstreamCredential:
    header: "authorization"
    file: "/run/secrets/billing-mcp"
```

| Setting                    | Meaning                                                                                                                                                                                                     |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mcp.upstream`             | the MCP server's streamable-HTTP endpoint; https, or plain http on loopback, as for `gateway.upstream`; required                                                                                            |
| `mcp.upstreamInsecure`     | `true` lets plain http off loopback through, where the network protects the hop; `false` by default                                                                                                         |
| `mcp.profile`              | the [MCP Tool Profile](../../spec/profiles/mcp/v1/README.md) file of the governed tools, an absolute path; required                                                                                         |
| `mcp.read`                 | the tools forwarded without a decision; a tool also in the profile refuses the gateway at start                                                                                                             |
| `mcp.upstreamCredential`   | `header` and `file`: the header the gateway, never the agent, presents to the MCP server, and the file holding its value; the same header rule as `gateway.upstreamCredential`                              |
| `mcp.allowedOrigins`       | the browser origins (`https://agent.example`) a request may name in `Origin`; a request naming any other is `403 MCP_ORIGIN_REFUSED`. Empty by default                                                      |
| `mcp.maxSessions`          | the agent sessions held at once, 256 by default; past it `initialize` is `503 MCP_SESSIONS_FULL`                                                                                                            |
| `mcp.sessionIdleSeconds`   | how long a session lives unused, 1,800 by default; then its upstream session is ended                                                                                                                       |
| `mcp.sessionKeyFile`       | the file of at least 32 random bytes session ids are sealed with (`AGENTSAFE_MCP_SESSION_KEY_FILE` first), so every replica holding it serves every session; an absolute path. Required on a hosted gateway |
| `mcp.sessionMaxAgeSeconds` | with a session key: how long after `initialize` a session can be continued, 86,400 by default, at most 604,800                                                                                              |
| `mcp.forwardHeader`        | in shadow only: the caller's header passed on to the MCP server on every request, never kept; refused beside `mcp.upstreamCredential` and for a header the gateway sets or sends to the authority           |
| `mcp.profileSha256`        | the SHA-256 the profile file must have, 64 lower-case hex digits; a file that differs refuses the gateway at start                                                                                          |

- **The mode is the gateway's own** (`authority.mode`), and so is the authority: one gateway
  decides one way, for HTTP and for MCP. The intent's actor is `actor`, and its organization is
  the gateway's.
- **Who may call it** is decided as for every other request: the tenant key when digests are set,
  then the rate. A subject session or subject token (`subject`) is resolved per request and
  checked against a governed tool's subject argument; one that does not stand is
  `401 SUBJECT_SESSION_INVALID` or `401 SUBJECT_TOKEN_INVALID`.
- **Origin.** A request that names no `Origin`, as a client outside a browser sends, is admitted;
  one that names an origin is admitted only when it is in `mcp.allowedOrigins`, and its answer
  then carries `Access-Control-Allow-Origin` and exposes `Mcp-Session-Id`. A browser's preflight
  (`OPTIONS /mcp`) is answered for an allowed origin before the tenant key, since it carries none.
- **Sessions.** `initialize` opens a session, named in `Mcp-Session-Id`, with an upstream session
  of its own; every later request names it (`400 MCP_SESSION_REQUIRED` without,
  `404 MCP_SESSION_UNKNOWN` for one the gateway does not hold), and `DELETE /mcp` ends both.
  Without a session key, sessions live in the process: a restart, or another replica, does not
  know them, and the client initializes again on the `404`. With `mcp.sessionKeyFile`, the
  session id is the session's state (the upstream session and the revision it speaks), sealed
  with AES-256-GCM under a key derived from the file and bound to the tenant and the MCP server,
  so any replica holding the same file continues a session another opened, without a second
  `initialize`. A sealed session is then ended only by the agent's `DELETE`: dropped when idle,
  or when the process stops, it goes on elsewhere, and the MCP server's own expiry ends one
  nobody deletes. An id past `mcp.sessionMaxAgeSeconds`, or sealed under another key, is `404`.
- **JSON only.** Each request is answered with one JSON message; the endpoint opens no event
  stream (`GET /mcp` is `405`), so `notifications/tools/list_changed` is not relayed and
  `initialize` advertises `listChanged: false`. An `Accept` that admits no JSON is `406`. Behind,
  the gateway reads the MCP server's answers as JSON or as event streams.
- **What `/mcp` takes over.** With an `mcp` section, `/mcp` is the gateway's and is never
  forwarded to `gateway.upstream`. The gateway still needs `gateway.upstream`.
- **Public-only and hosted.** With `gateway.upstreamPublicOnly`, `mcp.upstream` must be https at a
  public host, and is reached through the guarded egress under the same address check. A hosted
  gateway serves `/mcp` only with a session key (`CONFIG_INVALID mcp.sessionKeyFile` without),
  since its replicas sit behind a balancer that keeps no affinity; a registry entry names its
  MCP server as a path on the tenant's upstream (below).

Every tool call is an `MCP_CALL` line on the gateway's output, beside its `INTERCEPTED` lines, and
every step of a governed call is on its evidence chain.

## Presence

```yaml
presence:
  managed: true
  approverId: cro-principal-id
  approverRole: CRO
  level: high_confidence
  methods: [webauthn, active_liveness]
```

With `presence.managed: true` an `ESCALATE` is orchestrated by Decionis: the gateway holds the
request, Decionis runs the Presence ceremony with the policy's approver, and a resume asks Decionis
again; a fresh `ALLOW` with a grant executes the held request once. It needs the Decionis
authority and enforcement mode, and no Presence credential exists in the gateway. Who approves
is the policy's: `approverId` and `approverRole` are optional and only narrow the approvers the
escalating rule names, and Decionis refuses one the policy does not name. Without `managed`, an
`ESCALATE` is held and reported, and that is the answer.

## Evidence and output

`evidence.journalDir` names a directory for the chained evidence lines (`evidence.jsonl`) and the
chain heads a restart resumes from. Without it, the lines go to the terminal in JSON output or
with `--verbose`, and are otherwise not written; the banner says which. `output.format` is `human`
on a terminal and `json` under `NODE_ENV=production`; `AGENTSAFE_LOG_FORMAT=json` forces one line
of JSON per event, which is what a container's log pipeline wants.

`evidence.observer` is who the effect evidence the gateway sends with a finalization names as its
observer, when it read a profiled write back after the upstream's `2xx`: the boundary id when unset.
The authority records a `CONFIRMED` observation only from an identity on its trusted-observer
allowlist, so set it to that identity to have a matching read-back recorded as confirmed. Beside
it, `interception.observeRefusals` (on by default) and `interception.refusalWindowMs` (1000 by
default, at most 30000) govern the read of a refused write's target, chained as
`REFUSAL_OBSERVATION` ([the target a write names](./http-interception.md#the-target-a-write-names)).
