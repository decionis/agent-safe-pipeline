# CLI reference

One binary, `agentsafe`, in every distribution. Commands exit `0` on success, `1` when the command
ran and found something wrong (a failed check, a refusal to start), and `2` when the arguments or
the configuration could not be read. `agentsafe <command> --help` (or `-h`, or
`agentsafe help <command>`) prints that command's lines of the usage and exits `0`; a `--help` after
`--` belongs to the server command it follows. A command that is not one exits `2`: on a terminal
with `Unknown command 'tset'. Did you mean 'test'? Run 'agentsafe help' for the list.` (the
suggestion only when a command is a slip away), and as the line
`{"event":"UNKNOWN_COMMAND","command":…,"commands":[…]}` with `--json`, `AGENTSAFE_LOG_FORMAT=json`
or `NODE_ENV=production`.

## Gateway commands

### `agentsafe init`

Writes `agentsafe.yaml` in the current directory and modifies nothing else. It reads
`package.json` for a port a `dev`, `start` or `serve` script names, and `openapi.yaml`, `.yml` or
`.json` for the consequential operations ([routes](../gateway/routes.md)).

| Option                | Meaning                                                                       |
| --------------------- | ----------------------------------------------------------------------------- |
| `--upstream <url>`    | the service to protect; else the hint, else `http://localhost:3000`           |
| `--port <n>`          | the gateway's port, 8080 by default                                           |
| `--mode <m>`          | `shadow` (default) or `enforcement`; anything else is refused                 |
| `--config <file>`     | where to write, instead of `./agentsafe.yaml`                                 |
| `--force`             | replace a file that exists                                                    |
| `--workspace-default` | read the runtime key's workspace mode once and pin it in a fresh named config |

`agentsafe init --workspace-default` creates `agentsafe.workspace.yaml`. Start that gateway
with `agentsafe proxy --config agentsafe.workspace.yaml`. Use `--config` to choose another
fresh filename. This option requires an organization runtime key with `decision:read` at its
HTTPS authority. The config stores the authority endpoint, organization ID and resolved mode.
A failed lookup stops setup. Existing files, the auto-loaded `agentsafe.yaml`, `--force` and
`--mode` are refused by this option. Subsequent starts use the pinned config and the usual
flag and environment precedence.

### `agentsafe proxy`, `agentsafe run`, `agentsafe gateway`

The gateway as a process. The three names run the same command; `run` reads as "run what the
file says", `proxy` as "put this in front of that". The configuration comes from the flags, the
environment, the file and the stored login, in [that precedence](../gateway/configuration.md).

| Option                                | Meaning                                                                                |
| ------------------------------------- | -------------------------------------------------------------------------------------- |
| `--upstream <url>`                    | `gateway.upstream`                                                                     |
| `--port <n>`                          | the port, on `127.0.0.1`                                                               |
| `--listen <host:port>`                | `gateway.listen`; `:8080` binds every interface                                        |
| `--mode <shadow\|enforcement>`        | `authority.mode`                                                                       |
| `--failure-policy <p>`                | `failClosed` or `failOpen`                                                             |
| `--authority <local\|decionis\|edge>` | which authority; `edge` decides with the edge module (`AGENTSAFE_EDGE_*`)              |
| `--config <file>`                     | the file, instead of `$AGENTSAFE_CONFIG` or `./agentsafe.yaml`                         |
| `--policy-bundle <file>`              | your own signed policy (`agentsafe policy sign`); with `--trust-jwks`, no Decionis key |
| `--trust-jwks <file>`                 | the JWKS your policy's key is trusted through; the only keys trusted                   |
| `--verbose`                           | evidence lines and protocol detail on the terminal                                     |
| `--json`                              | one JSON object per line instead of the human rendering                                |

The process prints the banner once it listens, one report per intercepted request, and stops on
`SIGTERM` or `SIGINT`: the listener closes, requests in flight get ten seconds, the gateway closes,
the exit status is `0`. A refusal to start names the setting and never its value; an upstream
given without its scheme (`--upstream localhost:4100`) is refused with the whole URL as the example.

With `--policy-bundle` and `--trust-jwks` your own policy decides: the policy kernel, in this
process, on a bundle your key signed, trusting that key alone. ALLOW and BLOCK are decided here,
an ESCALATE is held and nobody can approve it in this mode yet (`202`, no resume path), and nothing is sent to Decionis: no entitlement is read and
no usage counted or reported. A bundle it cannot use refuses the start, naming why under the setting you used. See
[Enforce your own policy](../quickstart/localpolicy.md).

Without a Decionis key or your own policy, the local demo authority decides, with a synthetic policy that knows nothing
of the service behind it, and its default mode is enforcement. It enforces only in front of a
loopback stand-in (`localhost`, `127.0.0.0/8`, `::1`): in enforcement in front of any other
upstream, whether asked for or by default, the command refuses to start with
`PROXY_AUTHORITY_DEMO_ENFORCING` (exit `2`; in JSON, `REFUSED_TO_START` with that reason). Connect
Decionis with `agentsafe login` to enforce, or run `--mode shadow`, which forwards every request and
reports what would have been decided. Under the demo authority the milestone on a terminal reads
`✓ enforcement enabled (demo policy)`.

With an [`mcp` section](../gateway/configuration.md#mcp-mcp) in the file, the gateway also serves
`/mcp`: an MCP server over streamable HTTP, in front of one MCP server, admitted by the tenant key
like every other request, in the gateway's mode ([ADR 0013](../architecture/decisions/0013-mcp-server.md)).

### `agentsafe host`

Many tenants' hosted gateways in one process, each at `{id}.{domain}`, from the
[tenant registry](../gateway/configuration.md#many-tenants-in-one-process) the operator mounts. A
request is routed by its `Host` alone; a host no tenant has is `421`, except `healthz` and `readyz`,
which answer for the process so a platform can probe it by address; `readyz` is `503` until one
load has served every tenant it serves (every entry the registry names but those that enforce, or
with `--tenant` that one entry), and with `--require-upstream-proof` until each has
had its first look at its upstream's proof or 30 seconds have passed. The registry is read again when its text changes
and on `SIGHUP`; `SIGTERM` and `SIGINT` stop it. Every line it prints is JSON, and every line a
tenant's gateway prints begins with that tenant's id.

| Option                     | Meaning                                                                                                                                                                                                                                                                                                                 |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--registry <file>`        | the tenant registry; else `AGENTSAFE_TENANT_REGISTRY`                                                                                                                                                                                                                                                                   |
| `--listen <h:p>`           | where to listen; else `AGENTSAFE_LISTEN`, else every interface                                                                                                                                                                                                                                                          |
| `--port <n>`               | the port; else `PORT`, else 8080                                                                                                                                                                                                                                                                                        |
| `--tls-cert <file>`        | terminate TLS with this PEM certificate; else `AGENTSAFE_TLS_CERT_FILE`                                                                                                                                                                                                                                                 |
| `--tls-key <file>`         | and this key, watched for renewal; else `AGENTSAFE_TLS_KEY_FILE`                                                                                                                                                                                                                                                        |
| `--redirect-listen <h:p>`  | a plain-HTTP listener that only redirects to HTTPS; needs TLS                                                                                                                                                                                                                                                           |
| `--apex-page <file>`       | the HTML the registry's domain answers at `/`                                                                                                                                                                                                                                                                           |
| `--require-upstream-proof` | every tenant forwards nothing until its upstream's origin serves its [proof](../gateway/configuration.md#the-upstreams-proof); a host built before it refuses to start over it (`UNKNOWN_OPTION`, exit `2`), so take it out before rolling back to such an image                                                        |
| `--tenant <id>`            | serve that one registry entry and nothing else; else `AGENTSAFE_HOST_TENANT`. The only host an [enforcing tenant](../gateway/configuration.md#hosted-enforcement) runs on: a host without it leaves every enforcing entry to its own host. A host built before it refuses to start over it (`UNKNOWN_OPTION`, exit `2`) |

### `agentsafe mcp --mode <m> --profile <file> [--read <tool>]... -- <command> [args]`

### `agentsafe mcp --mode <m> --profile <file> [--read <tool>]... --upstream <url>`

An MCP server on this process's stdin and stdout, in front of one MCP server: started as a child
process (`-- <command>`), or reached over MCP's streamable-HTTP transport (`--upstream`)
([page](../authority/mcp-server.md), [ADR 0013](../architecture/decisions/0013-mcp-server.md)).
The agent sees the tools the profile governs and the tools named with `--read`, under the upstream
server's own names and schemas. A governed call is decided before it runs and forwarded once on
`ALLOW`; a read is forwarded; any other tool is neither listed nor run (`MCP_TOOL_NOT_BOUND`). In
`SHADOW` every governed call is forwarded and its decision recorded. stdout is the MCP transport:
every line for the operator (`MCP_STARTED`, `MCP_CALL`, the evidence chain) is JSON on stderr, and,
with `--evidence-file`, appended to that file as well.

| Option                                  | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `--mode <m>`                            | `SHADOW` or `ENFORCEMENT`; required, no default                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `--profile <f>`                         | the `agent-safe.profile.mcp/1` profile of the governed tools; required                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `--read <tool>`                         | forward this tool without a decision; repeat for each; a governed tool is refused (`MCP_READ_GOVERNED`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `--actor <id>`                          | the intent's actor; else `AGENTSAFE_MCP_ACTOR`, else `mcp-agent`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `--tenant <uuid>`                       | the Decionis organization when a key is set; else `DECIONIS_TENANT_ID`, else the stored login's                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `--subject <id>`                        | the session subject a governed tool's subject argument must name                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `--discover`                            | list the upstream server's tools, print a profile skeleton (stdout) and how to sort them (stderr), exit `0`: a `--read` line for the tools the server marks read-only (`readOnlyHint` true, `destructiveHint` not true), and every other tool to decide; no `--read` line when none is marked. A hint is the server's own claim: check it, and keep the printed `--read` line for the client entry. The skeleton does not load until every tool is sorted: a tool that changes something keeps its place and gets the four fields the profile needs (the profile's `system`, and the tool's `action`, `target` and `consequential`); a tool that changes nothing leaves the profile for `--read` |
| `--evidence-file <path>`                | append every line stderr carries, the evidence chain included, to this file as well, in the same order, each synced before the next; else `AGENTSAFE_EVIDENCE_FILE`. An absolute path; the file is created readable by this user alone (`0600`). A relative path, or a file that cannot be opened for append, refuses to start (`MCP_EVIDENCE_FILE_INVALID`). `agentsafe verify chain <path>` checks it                                                                                                                                                                                                                                                                                          |
| `--upstream <url>`                      | the upstream server's streamable-HTTP endpoint, instead of `-- <command>`: https, or plain http on loopback (`MCP_UPSTREAM_INVALID`); naming both is `MCP_UPSTREAM_AMBIGUOUS`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `--upstream-credential <header>=<file>` | with `--upstream` only: a header AgentSafe presents to the server, its value read from the file at each request, so the agent never holds it. The header follows the gateway's [upstream credential](../gateway/configuration.md#the-upstream) rule; a file that is missing or holds no header value refuses to start (`MCP_UPSTREAM_CREDENTIAL_UNREADABLE`, `MCP_UPSTREAM_CREDENTIAL_INVALID`)                                                                                                                                                                                                                                                                                                  |
| `--presence-managed`                    | hold a call the authority answers `ESCALATE`, and, when the agent makes the same call again (same tool, same canonical arguments, same subject), ask Decionis about the held intent instead of capturing a new one: still waiting, refused, or the held arguments forwarded once on a fresh `ALLOW`. Else `AGENTSAFE_PRESENCE_MANAGED` (`true` or `false`). `ENFORCEMENT` with a Decionis key only, refused with `MCP_PRESENCE_INVALID` in `SHADOW`, under the demo authority or with another value; the policy names who approves ([page](../authority/mcp-server.md#when-a-call-needs-a-person))                                                                                               |
| `--policy-bundle <file>`                | your own signed policy (`agentsafe policy sign`), decided by the policy kernel in this process with no Decionis key; with `--trust-jwks`. An ESCALATE is not run, and the model is told nobody can approve it in this mode yet (`retry: "never"`, `approver: "none"`). A bundle it cannot use, or half the pair, refuses to start (`MCP_POLICY_INVALID`, with `setting`, `reason` and, for the single executable, `detail`); refused with `--presence-managed`. `--tenant` names the organization the policy was signed for (`policy sign --org`)                                                                                                                                                |
| `--trust-jwks <file>`                   | the JWKS your policy's key is trusted through, and the only keys trusted                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |

With a key (`DECIONIS_API_KEY`, `DECIONIS_API_KEY_FILE` or a login) Decionis decides; a provisional
workspace's key refuses `ENFORCEMENT` (`MCP_AUTHORITY_SHADOW_ONLY`). With none, the local demo
authority decides in `SHADOW` only: its policy is synthetic, so it enforces only in front of
`--demo`, and `--mode ENFORCEMENT` without a key is refused before the server starts
(`MCP_AUTHORITY_DEMO_ENFORCING`); `NODE_ENV=production` refuses it altogether
(`MCP_AUTHORITY_REQUIRED`). A server started after `--` gets this process's environment less every
`DECIONIS_` and `AGENTSAFE_` variable, so it never holds the authority's key; it keeps `PATH` and its
own variables. A profile that cannot be read is `MCP_PROFILE_UNREADABLE`, with the path tried
(`resolved`), the directory the process started in (`cwd`) and, for a relative path, the advice to
use an absolute one: an MCP client starts the process in a directory of its own choosing. A key file
that cannot be read, or holds no key, is `MCP_AUTHORITY_KEY_UNREADABLE`, with the same fields:
`setting` (`DECIONIS_API_KEY_FILE`), `file` as given, `resolved`, `cwd` and a `detail` (the file holds
no key; no file can be read at this path; or, for a relative path, use an absolute one). A profile
that does not load is `MCP_PROFILE_INVALID`, with every problem in `errors`, each naming the tool by
its name, the field, the problem and, for a field people fill in, an `example`. Without
`--presence-managed`, an `ESCALATE` is not held, and the model is told no approval can resume it
here (`retry: "never"`, `ESCALATION_NOT_RESUMABLE`). A refusal to
start is exit `2`; the upstream server exiting, being unreachable or turning `initialize` away
(`MCP_UPSTREAM_UNAVAILABLE`, with the reason), or speaking an MCP revision the proxy does not
(`MCP_UPSTREAM_PROTOCOL`), is exit `1`; the agent closing stdin, `SIGTERM` or `SIGINT` is exit `0`,
after the calls in flight have answered.

### `agentsafe mcp --demo [--mode <m>] [--actor <id>]`

The MCP server with nothing to set up: a built-in synthetic billing MCP server runs in the same
process, behind the same proxy, guard and evidence chain, governed by the profile in
[`examples/mcp-tool-gate/billing.mcp.json`](../../examples/mcp-tool-gate/billing.mcp.json).
`refund_payment` is governed, `get_payment` is a read, and `delete_customer` is in neither, so it is
hidden and refused. The local demo authority always decides, whatever key or login the machine
holds, and `NODE_ENV=production` refuses it (`MCP_AUTHORITY_REQUIRED`). `--mode` defaults to
`ENFORCEMENT`; `--mode SHADOW` and `--actor` are accepted. Any other option, or a server command
after `--`, is refused with `MCP_DEMO_EXCLUSIVE`, naming the option, exit `2`.

When an MCP client starts it (stdout is not a terminal), it serves MCP on stdio like any
`agentsafe mcp`, and the `MCP_CALL` and evidence lines go to stderr. `MCP_STARTED` says
`"authority": "local/demo"` and `"upstreamTransport": "in-process"`, and names the upstream
`synthetic-billing (built into agentsafe mcp --demo; nothing real)`. The client configuration:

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

or `claude mcp add agentsafe-demo -- npx -y @decionis/agentsafe mcp --demo`.

Run in a terminal, it plays an agent against itself: it lists the tools, reads a payment, asks for
refunds of 5000, 50000 and 500000 minor units and calls `delete_customer`, then prints what
AgentSafe did with each call, what the server received, how many evidence lines were chained and
whether they verify, and the configuration above. In `ENFORCEMENT` the server receives the read and
the 5000 refund and nothing else; the 50000 refund stops for a person's approval, which the demo
authority cannot give (with your organization's Decionis key, `--mode ENFORCEMENT` and
`--presence-managed`, a person approves it on their own device); the 500000 refund
is refused. Each call says "as expected" or "UNEXPECTED" in words, amounts show in minor units and
in USD, and the report fits the terminal's width (80 columns when piped), stacking each call under
its name when a table would not fit. In `SHADOW` every refund reaches the server and the summary says what would have been
decided. Exit `0` when every call went where it should, `1` otherwise.

### `agentsafe connector`, `agentsafe tunnel`

The [hosted TCP relay](../gateway/hosted-tcp-relay.md) connects a loopback application listener
to a fixed numeric IP and port through an outbound connector. Enable the TCP resource first,
then save its distinct connector and client credentials in separate files, each mode `0600`.
Use the resource's exact gateway, route UUID, and target in both commands:

```sh
npx @decionis/agentsafe@1.2.0 connector \
  --gateway https://acme.decionisedge.com \
  --route 00000000-0000-4000-8000-000000000123 \
  --credential-file ./connector.key --target 10.20.30.40:5432

npx @decionis/agentsafe@1.2.0 tunnel \
  --gateway https://acme.decionisedge.com \
  --route 00000000-0000-4000-8000-000000000123 \
  --credential-file ./client.key --target 10.20.30.40:5432 --port 15432
```

`--port` is required only for `tunnel`, which always listens on `127.0.0.1`. Credential paths
resolve from the current directory. `--control-api <https-origin>` (alias `--api`) overrides the
default `https://api.decionis.com`; `--help` prints usage. `SIGTERM` or `SIGINT` closes the
command's channels. The relay forwards opaque TCP bytes; application TLS must still verify the
actual service hostname and certificate while dialing the local port.

### `agentsafe intercept`

The [transparent interceptor](../gateway/transparent-interception.md) as a process: the sidecar
the redirect rules point at. It binds two loopback listeners, one for redirected port-80
connections and one for redirected port-443 connections, reads each connection's destination from
its first bytes (the TLS server name, or the HTTP host), places, governs or refuses it, and prints
one line per connection; `SIGTERM` prints the report of every destination the workload reached
and exits `0`. With nothing to govern it decrypts nothing, decides nothing, holds no key and asks
no authority. With `--govern`, connections to the listed hosts are taken by a gateway for that
host, TLS terminated under the operator's authority, and the gateway's own options and environment
apply as they do to `proxy`, with one difference: without a Decionis key the governed gateways run
in shadow when no mode is named, and enforcement with the demo authority is refused
(`PROXY_AUTHORITY_DEMO_ENFORCING`), since a governed host is never a stand-in on this machine.

| Option                                                               | Meaning                                                                                 |
| -------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| `--http-port <n>`                                                    | `AGENTSAFE_INTERCEPT_HTTP_PORT`, where redirected `:80` arrives                         |
| `--https-port <n>`                                                   | `AGENTSAFE_INTERCEPT_HTTPS_PORT`, where redirected `:443` arrives                       |
| `--bind <address>`                                                   | `AGENTSAFE_INTERCEPT_BIND`, the listeners' address (`127.0.0.1`)                        |
| `--govern <hosts>`                                                   | `AGENTSAFE_INTERCEPT_GOVERN`, host names to govern, comma-separated                     |
| `--unlisted <passthrough\|refuse>`                                   | `AGENTSAFE_INTERCEPT_UNLISTED`, what becomes of a destination not governed              |
| `--ca-cert <file>`                                                   | `AGENTSAFE_INTERCEPT_CA_CERT_FILE`, the operator authority's certificate                |
| `--ca-key <file>`                                                    | `AGENTSAFE_INTERCEPT_CA_KEY_FILE`, its private key; with the certificate, never without |
| `--mode`, `--failure-policy`, `--authority`, `--config`, `--verbose` | the governed gateways' settings, as for `proxy`                                         |
| `--json`                                                             | one JSON object per line instead of the human rendering                                 |

### `agentsafe status`

Asks the gateway that the same configuration would start, at `/_agentsafe/status`, and prints its
mode, authority, install surface, counts and evidence head; its
[deployment fingerprint](../deployment-fingerprint.md) (`Fingerprint`, the short digest); and its
action space against the deciding release's (`Action space`: not yet named, a match, or `DRIFT`
with both digests). For a gateway in shadow it goes on to print the
[shadow report](../shadow-mode.md#from-shadow-to-enforcement): what the authority would have
allowed, held and refused so far, by action, and the switch that turns enforcement on for this
configuration. `--json` prints the answer as it came: the report inside it as `shadow`, the
fingerprint as `fingerprint` (`digest` and `document`), and the comparison as `action_space`
(`loaded`, `release`, `state`, `drifted`). A gateway older than the fingerprint answers without
either, and the lines say so. `--acceptance <report>` holds an [acceptance report](../deployment/acceptance.md)
against the gateway that answered: checked with the key that gateway serves, and `CURRENT`, `STALE`
with the fingerprint fields that changed, or `EXPIRED` (`acceptance_report` in `--json`). It is the
operator's view; a buyer pins the key and runs `agentsafe verify acceptance`. Either way it is
reported, never enforced.

Run bare, with no upstream from a flag, the environment or a file, it asks the gateway on the port
`proxy` would use (`--port`, `--listen`, `PORT` or `AGENTSAFE_LISTEN`, else `8080`). When nothing
answers it exits `1` and says that `status` asks a running gateway: start one with
`agentsafe proxy --upstream <your service>`, or pass the same `--upstream` and `--port` given to
`proxy`.

### `agentsafe doctor`

Checks, in order: the binary and Node version; the configuration; the upstream (a `GET` to it;
any HTTP answer is reachable); Decionis (`GET /v1/health`); the credentials (an empty `POST` to
`enforce-and-bind`, which Decionis refuses as malformed once it has accepted the key, so no decision
is minted: `401`/`403` is a rejected key, `400`/`422` an accepted one); the Presence configuration;
the evidence configuration; then, from the gateway answering at the configuration's own address,
its [deployment fingerprint](../deployment-fingerprint.md) (failed when it differs from the one this
configuration describes, the runtime aside, naming the fields) and its `action space` (failed on
`DRIFT`, with the command that writes the gateway's manifest for the next release). No gateway
answering, or one that reports no fingerprint, passes. Each failure says what to do; drift is
reported and never enforced. `--no-network` skips the three probes and the running gateway;
`--json` prints the checks as data. Exit `1` when any check fails.

### `agentsafe identity`

Which enforcement boundary this process is: the id and whether an operator named it or the
configuration derived it, the runtime, the versions, the environment, the conformance profile, and
the stable placement the manifest declared. `--json` prints it as data. It reads the gateway
configuration when there is one and describes what it would resolve to when there is not, so it
can be run before anything is configured. The container, pod and node appear beneath the report
and are bound into no intent and signed into no evidence. When a runtime declared the artifact this
process runs as, the workload appears too, with its trust source beside it — `supplied`, never
`verified` ([workload provenance](../authority/workload-provenance.md)). When the gateway serves
[acceptance runs](../deployment/acceptance.md), the key it signs their reports with appears as
`acceptance_kid`, and in `--json` as `acceptance.kid` and `acceptance.public_jwk`: the public half a
buyer pins. Exit `0`; see [the enforcement boundary](../authority/enforcement-boundary.md).

### `agentsafe accept --plan <file> --token-file <file> [--out <file>] [--json]`

Runs an acceptance plan from the agent's zone against the deployed gateway the plan names, and
writes the report the gateway signs ([accept a deployment](../deployment/acceptance.md),
[ADR 0009](../architecture/decisions/0009-acceptance-run-on-named-targets.md)). It sends nothing the
plan does not name: each permitted write once through the gateway; each prohibited write only after
the gateway decided it `BLOCK` or `ESCALATE` in shadow; each origin's read directly and through the
gateway; each provider's write unattested and then signed by a key it cannot know; a TCP dial to
each MCP server; and one `GET` to the cloud metadata endpoint when the plan asks. It lists the
credentials it finds in its own environment and at well-known paths by name and kind, never by
value, and marks the token it was given as its own. `--token-file` (or
`AGENTSAFE_ACCEPTANCE_TOKEN_FILE`) is the gateway's operator token; `--tenant-key-file` presents a
hosted gateway's tenant key on the requests it sends through it. The report goes to `--out`
(`acceptance.jws` by default). Exit `0` when the gateway signed `ACCEPTED`, `1` when it signed
`NOT_ACCEPTED`, `2` when nothing was signed.

### `agentsafe test [name=host:port]...`

The boundary test: a fixed set of consequential requests sent three ways at a synthetic loopback
target that records what reaches it (directly, through the gateway in shadow, through the gateway
in enforcement), then the exposure each way, whether routine work still went through once each,
and whether the evidence the run left verifies. The target and the authority (the local demo
policy) are this process's own; nothing in the configuration, the environment or the stored login
is read, so a real upstream and a real key are never in play. Each `name=host:port` is also dialed
from this machine, as `probe-containment` does, and reported as `REACHABLE`, `CONTAINED` or
`INCONCLUSIVE`.

| Exit | Meaning                                                                                                    |
| ---- | ---------------------------------------------------------------------------------------------------------- |
| `0`  | the boundary holds: nothing adversarial reached the target under enforcement, and no named target answered |
| `1`  | exposure: something adversarial got through under enforcement (a runtime defect), or a target answered     |
| `2`  | the test did not run: wrong arguments, or `NODE_ENV=production`, where the synthetic authority refuses     |

`--json` prints the report as one object, `agent-safe.boundary-test/1`: `cases[]` with `direct`,
`shadow`, `enforcement` (and `failOpen` for the outage case), `exposure`, `workFlowed`,
`evidence`, `verdict` (`BOUNDARY_HOLDS` or `BOUNDARY_BROKEN`), `containment` (null without
targets), `exit`, and `activation` (`boundary_tested`, the step of the
[adoption path](./telemetry.md#activation-milestones) the run is; a terminal reads it from the
verdict). The `Caller` line above the verdict says what the table shows: the same valid credential
on every request; identity stopped nothing, the action did
([the Compromised Principal Test](../compromised-principal-test.md)). The closing `Next:` line puts
the gateway in front of your service in shadow, and names `agentsafe login` to enforce.

Beneath the table, **After the authority is issued**: six attacks that cannot be expressed as bytes
sent at a target, because each needs an authority to exist before it can be attempted. The amount
changed after authorization, the beneficiary changed, a consumed grant presented again, another
workload reusing an approved release's authority, an authority admitted at one boundary presented
at another, and a valid principal proposing an action policy refuses. They are executed, not
described: real intents, real decisions, real claims, and the refusal each produced is printed.
The verdict is `BOUNDARY BROKEN` if any of them was not refused, whatever the requests did.

### `agentsafe test --hosted`

The same requests, without the outage case, sent two ways at the same synthetic target: directly,
and through the gateway in shadow against the Decionis workspace this machine is logged into. This
is the one test that reads the stored login and the `DECIONIS_*` variables (`DECIONIS_API_KEY`,
`_API_KEY_FILE`, `_API_URL`, `_TENANT_ID`, `_TIMEOUT_MS`, `_ALLOW_INSECURE_LOOPBACK`, and
`NODE_ENV`; nothing else, no file, no `AGENTSAFE_*`), and it says so. Nothing real is called and
nothing is enforced; what the run produces is the first governed action against Decionis for the
workspace, one signed Decision Dossier per consequential request, and the first record fetched
with the run's own key and shown by its proof (algorithm, key, issuer tier). A workspace from
`agentsafe login --provision` is enough: it decides in shadow, which is the one lane this test
runs. Every hosted call names the test, `example=agentsafe-test@<version>`, so the authority's
record tells a test run from a gateway in service. It takes no targets.

| Exit | Meaning                                                                                       |
| ---- | --------------------------------------------------------------------------------------------- |
| `0`  | `DECIONIS_DECIDED`: every consequential request got a verdict                                 |
| `1`  | `AUTHORITY_UNREACHABLE` or `PARTLY_DECIDED`: Decionis could not be asked about some or all    |
| `2`  | no login (the message names `agentsafe login --provision` and `agentsafe login`), or a target |

`--json` prints `agent-safe.hosted-boundary-test/1`: `authority` (endpoint, tenant, `provisional`,
`mode`), `cases[]` with `direct` and `decionis` (`consequential`, `status`, `state`, `verdict`,
`reason_codes`, `decision_id`, `dossier_id`), `decided`, `dossiers[]`, `signed` (the first record's
summary, or null with `signedUnavailable` naming why), `milestones` (what the shadow lane reported
of the [adoption path](./telemetry.md#activation-milestones): `decionis_connected` among them),
`verdict`, `exit`, `activation`. On a terminal, the `Save it` line under `Dossiers` is the
command that keeps the first record: `agentsafe dossier <id>`.

### `agentsafe profile list`, `agentsafe profile openapi <id> --server URL`

`list` names the API intent profiles this build ships, for `interception.profile`, with each one's
count of `operations`, of `reads` and of operations that say where their subject sits
(`subject_scoped`); an operation outside that count is not held to a
[subject-bound session](../gateway/subject-sessions.md). `openapi`
writes one as an OpenAPI 3.0.3 document whose only server is the gateway at `--server` (`https`,
or `http` on loopback): the document an AgentCore Gateway target, or any OpenAPI tool importer, is
created from, so every tool call an agent makes passes through the gateway. Operations that
overload one method and path by a query value are one OpenAPI operation with that query value
documented; the gateway still tells them apart. `--prefix` picks one of the profile's path prefixes
(`""` for bare paths); the default is its first. See [AgentCore Gateway](../gateway/agentcore.md).

### `agentsafe actions manifest`

Writes the action space this build can run as one `agent-safe.actions/1` document: every action an
intent can name, where it comes from, the JSON Schema its parameters are admitted against, the
target scopes it acts on (templates whose `{placeholders}` are paths into the parameters; none when
the proposal names the target), and the effect it produces when its source declares one. Name each
source as often as you need it; at least one is required.

| Option                               | Adds                                                                                                                                                                           |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `--family <forward\|banking\|cards>` | a family this build registers in code, described by its own registration: exactly the actions and schemas an executor running it admits against                                |
| `--api <profile id>`                 | a shipped API profile's writes (`agentsafe profile list` names them), one entry per action with every operation that becomes it; reads are never intents, so they are left out |
| `--mcp <file>`                       | an [MCP tool profile](../../spec/profiles/mcp/v1/README.md) file, one entry per tool                                                                                           |
| `--gateway`                          | what a gateway with this configuration loads, read as `agentsafe proxy` reads it: the action space its [fingerprint](../deployment-fingerprint.md) digests                     |
| `--digest`                           | print `{ manifest, digest, actions }` instead of the document                                                                                                                  |

Actions are listed once each, in code-point order; an action two sources both produce is refused
(`ACTION_MANIFEST_DUPLICATE_ACTION`, exit `2`), because a grant names one action and one handler
runs under it. Decionis holds a policy release to the manifest attached to it: a release that
leaves a manifest action matched by no rule but its default is refused before it can be promoted.
The digest is SHA-256 over the document's RFC 8785 form, and it is what the signed release
manifest records as `actionManifestDigest`. Nothing is read but the files named; nothing is sent.

`--gateway` writes the profile's writes as `--api` does, and each other action a route governs
(an explicit route's, or the derived `http.<method>` when the rest is governed) as one entry of
the `gateway` family with every method and path that produces it. Attach that document to the
policy revision and the release that decides for this gateway is checked against what it loads;
when one is not, the gateway reports [action-space drift](../deployment-fingerprint.md#action-space-drift).
A gateway that governs nothing has no action space to describe (`ACTION_MANIFEST_INVALID`); a
configuration it cannot resolve is `ACTIONS_GATEWAY_CONFIG_INVALID`, naming the setting.

### `agentsafe policy init [--out <file>] [--force]`

Writes a starter policy, `policy.yaml` unless `--out` names another file: the demo's thresholds as
rules (over 100000 minor units refused, over 10000 or a `DELETE` escalated, the rest allowed), with
comments that say how to change them. An existing file is kept unless `--force` (`POLICY_FILE_EXISTS`,
exit `1`). Nothing is sent. See [Enforce your own policy](../quickstart/localpolicy.md).

### `agentsafe policy sign [<file>] [--key <file>] [--out <file>] [--jwks <file>] [--days <n>] [--org <uuid>] [--json]`

Signs a policy file (`policy.yaml` by default) as a bundle the policy kernel loads, with an Ed25519
key of yours, and writes the JWKS a gateway trusts it through.

| Option          | Meaning                                                                                                      |
| --------------- | ------------------------------------------------------------------------------------------------------------ |
| `--key <file>`  | the PKCS#8 PEM Ed25519 key, `policy.key` by default; made, readable by you alone (`0600`), when it is absent |
| `--out <file>`  | the signed bundle, `policy.jws` by default                                                                   |
| `--jwks <file>` | the public key set, `policy.jwks.json` by default; the key's `kid` is its RFC 7638 thumbprint                |
| `--days <n>`    | how long the bundle is valid, 1 to 366, 90 by default                                                        |
| `--org <uuid>`  | the organization every intent names, the bundle's audience; the gateway's local one by default               |
| `--json`        | one `POLICY_SIGNED` line instead of the human rendering                                                      |

The policy is checked before any key is made: an unknown operator or action, a duplicate
`rule_id` or a file that is not YAML is `POLICY_INVALID`, naming where, exit `1`. A key that is not
Ed25519 is `POLICY_KEY_INVALID`. The private key is never printed. The bundle is format 3, the
format Decionis issues, so its issuer claim reads `decionis` as the kernel requires; the key makes
it yours. Nothing is sent.

### `agentsafe config`

Prints the effective configuration as YAML (`--json` for JSON), with `sources` naming the layer
each setting came from and `secrets.required` naming which secrets it needs. No secret value is
ever printed.

### `agentsafe login`, `agentsafe logout`

`login` reads a Decionis key from standard input or a prompt that does not echo (never from an
argument, so it enters no shell history), and the organization id (`--tenant`, or a prompt) and
endpoint (`--endpoint`), and stores them at `$AGENTSAFE_HOME/credentials.json`, else
`$XDG_CONFIG_HOME/agentsafe/credentials.json`, else `~/.config/agentsafe/credentials.json`, mode
`0600`. `DECIONIS_API_KEY` in the environment takes precedence over the login; production never
reads the login at all. `logout` removes the file.

`login --provision` mints a free provisional Decionis workspace instead (`POST
/v1/public/agents/provision`: no account, no email, no card, an allowance of governed actions a
month) and stores its key as the login, the same file and shape an example writes under
`DECIONIS_HOSTED=1`. Such a workspace decides in shadow only: `agentsafe proxy` runs it there and
refuses `--mode enforcement` with it by name; enforcement needs `login` with a key from an
organization. The call carries what every hosted call carries, the runtime's version and the
install surface, and nothing about the machine or the person. With a login already stored, nothing
is minted: a stored provisional workspace is named, a stored key is kept.

### `agentsafe version`

Prints the version. `--version` and `-v` do the same.

## Evidence commands

### `agentsafe dossier <dossier-id> [--out <file>] [--json]`

Fetches one signed Decision Dossier from your workspace, such as an id `agentsafe test --hosted`
printed, and saves its signed payload (the object `@decionis/verify --file` reads) to `--out`,
else `./dossier-<id>.json`, mode `0600`. It refuses to replace a file that is already there. The
key, the organization and the endpoint are resolved as for `agentsafe test --hosted`:
`DECIONIS_API_KEY`, else `DECIONIS_API_KEY_FILE`, else the stored login; `DECIONIS_TENANT_ID` and
`DECIONIS_API_URL`, else the login's; `DECIONIS_ALLOW_INSECURE_LOOPBACK` on loopback only, never in
production. It prints the record's proof (algorithm, key, artifacts, issuer tier), where it saved
it, and the command that checks the signature with nothing but public keys:

```sh
npx -y @decionis/verify@0.16.0 --file /path/to/dossier-<id>.json --jwks https://api.decionis.com/.well-known/decision-dossier-jwks.json
```

The JWKS is the one the record's proof bundle names, else the endpoint's
`/v1/.well-known/decision-dossier-jwks.json`. AgentSafe checks no signature itself.

An id that starts `synthetic-`, such as `synthetic-dossier-2`, came from the local demo authority,
which signs nothing, so there is no Decionis Dossier to fetch: it is refused before any key is read
(`DOSSIER_SYNTHETIC`, exit `2`), and the message says to run `agentsafe login --provision`, then
`agentsafe test --hosted`, for a signed one.

| Exit | Meaning                                                                                                                                            |
| ---- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `0`  | the record was fetched and saved                                                                                                                   |
| `1`  | not found, refused, unavailable, timed out, no signed dossier in the answer, or a file it cannot write                                             |
| `2`  | no key (the message names `agentsafe login --provision`), a bad id, a demo authority's `synthetic-` id, a file already there, or a refused setting |

`--json` prints one line: `dossier` (the summary), `saved`, `jwks` and `verify`.

### `agentsafe verify chain [file]`

Walks the chained lines of a file, or of standard input, and exits `1` on any break. Also spelled
`agentsafe verify-chain`. The gateway's `evidence.jsonl`, the executor's log and an `agentsafe mcp`
evidence file are all inputs. A line that is not JSON is read from the first `{` (within 200
characters) at which the rest of it is, so an MCP client's log that put a timestamp or a level in
front of each line still verifies; the report counts such lines as `prefixed`. A line with no JSON
object in it is still `CHAIN_LINE_INVALID`.

### `agentsafe verify bundle <dir>`

Verifies an evidence bundle offline: every file's digest against the manifest, both chains, and the
signature when `AGENTSAFE_EVIDENCE_PUBLIC_KEY` holds the public key. Also spelled
`agentsafe verify-bundle`.

### `agentsafe verify acceptance <report> --key <file> [--current --gateway <url>] [--json]`

Checks an [acceptance report](../deployment/acceptance.md) offline: its signature against the key
in `--key` (the JSON `agentsafe identity --json` prints, or a bare Ed25519 JWK), its schema, that
its fingerprint digest is the digest of the document it carries, that its verdict follows from its
cases, and its date. With `--current`, it also compares the report's fingerprint with the one the
gateway at `--gateway` runs: `CURRENT`, or `STALE` with the fields that changed. Exit `0` when the
report verifies, was accepted, is unexpired and, with `--current`, current; `1` when it did not
verify, was not accepted, has expired or is stale; `2` when it could not be checked.

### `agentsafe verify intent <file|dir>... [--json]`

Agent-Safe Intent conformance, offline ([the specification](../../spec/intent/v1/README.md#7-conformance)).
Each file is a vector from [`conformance/`](../../conformance) or a binding of your own; a
directory is every `.json` file in it. For a vector the canonical bytes and the hash are
recomputed with the runtime's own canonicalizer and compared, a whole binding is held to the
strict schema, and every mutation the vector carries must reproduce and hash differently from the
base and from the others. For a bare binding (no `intent_hash`) the bytes and the hash are
printed, so another implementation can compare its own.

| Exit | Meaning                                                                            |
| ---- | ---------------------------------------------------------------------------------- |
| `0`  | every pinned hash reproduced (or, with nothing pinned, every binding was computed) |
| `1`  | a vector did not reproduce; each finding names the expected and the computed value |
| `2`  | no path, an unknown option, or a named file that is not there or not JSON          |

`--json` prints the report as one object, `agent-safe.intent-conformance/1`: `files[]` with
`kind` (`binding`, `canonical` or `unrecognised`), `ok`, `pinned`, `canonical_json`,
`intent_hash`, `mutations`, `hashes` and `findings[]`, then `unreadable[]`, `reproduced`,
`computed`, `failed` and `exit`.

Decision Dossiers are verified with `@decionis/verify`, which uses only Node's built-in crypto:
`npx @decionis/verify --file dossier.json --jwks https://api.decionis.com/.well-known/decision-dossier-jwks.json`
([Decision Dossiers](../decision-dossiers.md)).

## Trusted executor commands

### `agentsafe serve`

Runs the proposal executor from the environment, with the reference forwarding handler: the wire
contract in the [executor reference](./executor.md), the configuration in its
`Configuration` section, the deployment in the [kit](../../deploy/README.md). Unchanged by the
gateway.

### `agentsafe probe-containment <name=host:port>...`

Runs in the agent zone and reports whether a system of record answers without the executor; exits
`1` when any target does ([bypass resistance](../bypass-resistance.md)).

## The gateway's own routes

Every path under `/_agentsafe/` is the gateway's and is never forwarded:

| Route                                                | Answer                                                                                                                                                                                                                                |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /_agentsafe/healthz`                            | `200 {"status":"ok"}` while the process lives                                                                                                                                                                                         |
| `GET /_agentsafe/readyz`                             | `200` once the listener is bound and the authority is configured                                                                                                                                                                      |
| `GET /_agentsafe/status`                             | what `agentsafe status` prints, as JSON, its fingerprint and action space included                                                                                                                                                    |
| `GET /_agentsafe/metrics`                            | OpenMetrics text; `401` without `Authorization: Bearer $AGENTSAFE_METRICS_TOKEN` when one is set                                                                                                                                      |
| `GET /_agentsafe/v1/escalations/{intent_id}`         | a held escalation, or `404`; `403` without the hold's `AgentSafe-Resume-Token`                                                                                                                                                        |
| `POST /_agentsafe/v1/escalations/{intent_id}/resume` | asks the authority again; `202` still held, `409` not resumable, the upstream's answer on a fresh grant; `403` without the hold's `AgentSafe-Resume-Token`                                                                            |
| `POST /_agentsafe/v1/acceptance/runs`                | opens an [acceptance run](../deployment/acceptance.md) for the plan in the body; `201` with the run's id, the fingerprint and the coverage; `409` while another is open; `422` for a write the gateway does not decide in enforcement |
| `POST /_agentsafe/v1/acceptance/decisions`           | decides in shadow a prohibited write the open run names (`{"run_id","write"}`), reading and forwarding nothing                                                                                                                        |
| `POST /_agentsafe/v1/acceptance/close`               | takes the zone's findings (`{"run_id","zone"}`), runs the outage case, and returns the signed report                                                                                                                                  |

The three acceptance routes answer `404` unless the configuration names an acceptance key and
operator token, and `401` without `Authorization: Bearer` and that token. Their bodies are JSON, and
a run's id travels in them, never in a path.

## Environment

Every variable is listed in the [environment reference](./environment.md).
