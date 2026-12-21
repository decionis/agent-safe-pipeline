# AgentSafe, the open-source runtime for Decionis Control

Let your AI agents call real APIs and MCP tools within authority you delegate.

`decionis/agentsafe` is AgentSafe as a container. It sits between your agents, workflows or
pipelines and the APIs and MCP servers they call. Routine actions run under your organization's
policy. Exceptions wait for the person you name. Everything else never reaches the target. Each
decision leaves a record an auditor can check; with Decionis deciding, a signed Decision Dossier
anyone can verify offline, without asking you or us.

AgentSafe decides nothing itself. [Decionis](https://decionis.com) decides under your
organization's policy, bound to the exact action rather than to whoever proposed it. AgentSafe
carries out that decision where the action runs and keeps chained evidence of every outcome.

## Try it in one command

```bash
docker run --rm -e NODE_ENV= decionis/agentsafe:latest test
```

This sends the same requests three ways to a synthetic target that records what reaches it:
directly, through AgentSafe while it only watches, and through AgentSafe while it enforces.
Nothing real is called and nothing of yours is read. The run ends with:

```text
Verdict     BOUNDARY HOLDS
```

`-e NODE_ENV=` is for this test only. It lets the test's synthetic authority decide, which the
image refuses in production.

## What is in the image

The same runtime as the `agentsafe` executable, the Homebrew formula, the Linux packages and the
npm package `@decionis/agentsafe`. The release workflow of
[decionis/agent-safe-pipeline](https://github.com/decionis/agent-safe-pipeline) builds it once
for `linux/amd64` and `linux/arm64`. It is distroless and non-root (`65532`), runs under Node's
permission model, and carries no configuration and no credential.

## Tags

```text
decionis/agentsafe:<version>     immutable: use this in production
decionis/agentsafe:<major>.<minor>
decionis/agentsafe:<major>
decionis/agentsafe:latest        moves; never in production
```

The tag is the runtime version. The
[releases page](https://github.com/decionis/agent-safe-pipeline/releases) lists each one with its
digest. Docker Hub carries the same manifest list as `ghcr.io/decionis/agentsafe`: after each
release the manifest is copied here by digest, and a copy whose digest differs is refused. The
same keyless workflow identity attests both names, so one digest names a release on both
registries.

## Run the gateway

The image's default command is the gateway. It runs with `NODE_ENV=production`, which refuses the
demo authority and a key passed in the environment: the container asks Decionis, and reads its
key from a mounted file.

```bash
mkdir -p secrets && (umask 077; printf '%s' "$DECIONIS_API_KEY" > secrets/decionis-api-key)

docker run --rm -p 8080:8080 \
  -e AGENTSAFE_LISTEN=:8080 \
  -e AGENTSAFE_UPSTREAM=http://host.docker.internal:3000 \
  -e AGENTSAFE_UPSTREAM_INSECURE=true \
  -e DECIONIS_API_KEY_FILE=/var/run/agent-safe/secrets/decionis-api-key \
  -e DECIONIS_TENANT_ID=<your organization id> \
  -v "$PWD/secrets:/var/run/agent-safe/secrets:ro" \
  decionis/agentsafe:<version>
```

`AGENTSAFE_UPSTREAM_INSECURE=true` states that the network protects the hop from the container to
a plain-http upstream, as it does on one host or inside a cluster. An `https://` upstream needs no
such statement. The key file must be readable by the container's user (`65532`): use `chmod 0440`
and `chown :65532`, or a Docker secret. The gateway writes one JSON line per event to standard
output, including the chained evidence. To keep the evidence in files instead, set
`AGENTSAFE_EVIDENCE_DIR` and mount a volume under `/var/lib/agent-safe`.

A configuration file works too, mounted at `/etc/agentsafe`:

```bash
docker run --rm -p 8080:8080 \
  -v "$PWD/agentsafe.yaml:/etc/agentsafe/agentsafe.yaml:ro" \
  -v "$PWD/secrets:/var/run/agent-safe/secrets:ro" \
  -e AGENTSAFE_CONFIG=/etc/agentsafe/agentsafe.yaml \
  -e DECIONIS_API_KEY_FILE=/var/run/agent-safe/secrets/decionis-api-key \
  decionis/agentsafe:<version>
```

The other commands are the same binary: `version`, `doctor`, `config --json`, and `serve` for the
trusted executor the
[deployment kit](https://github.com/decionis/agent-safe-pipeline/blob/master/deploy/README.md)
runs.

## Send your first action through it

With the gateway running and a service on the host at port 3000:

```bash
curl -i -X POST http://127.0.0.1:8080/payments -H 'content-type: application/json' -d '{"amount": 500}'
```

AgentSafe starts by watching: the request goes through, and the container's log says what
Decionis would have decided (`"state":"SHADOW"`). Watch until the decisions match what you
expect, then set `AGENTSAFE_MODE=enforcement` to make them binding:

| What happens to the request                               | Decionis says | HTTP status      |
| --------------------------------------------------------- | ------------- | ---------------- |
| Forwarded once, exactly as decided                        | `ALLOW`       | the target's own |
| Held until the person you name approves that exact action | `ESCALATE`    | `202`            |
| Refused; nothing reaches the target                       | `BLOCK`       | `403`            |

An allowed request runs once and can't be replayed.

## Put an MCP server's tools behind it

From runtime 0.11.0, the gateway also serves `/mcp` in front of one streamable-HTTP MCP server.
Your agent's MCP client connects to `https://<your gateway>/mcp` and sees the same tools. Tools
you list as reads pass straight through, tools you describe in the profile run within the
authority you delegate, and tools you haven't sorted stay hidden. Add an `mcp` section to the
configuration file:

```yaml
mcp:
  upstream: "https://billing-mcp.internal.example/mcp"
  profile: "/etc/agentsafe/billing.mcp.json"
  read: ["get_payment", "list_refunds"]
  upstreamCredential: { header: "authorization", file: "/run/secrets/billing-mcp" }
```

The upstream credential reaches the MCP server through AgentSafe, never through the agent. On a
developer's machine, `npx @decionis/agentsafe mcp` does the same over stdio.
[AgentSafe as an MCP server](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/authority/mcp-server.md)
covers all three placements and how to write the profile.

## Intercept without changing the workload

The gateway is addressed: you point a workload at it. `decionis/agentsafe:<version> intercept`
holds the same boundary without configuring the workload. Its outbound connections to ports 80
and 443 are redirected into AgentSafe beside it, and every destination it reaches is reported by
name and count. To govern some of those destinations, name them in `AGENTSAFE_INTERCEPT_GOVERN`
and give an authority the workload trusts in `AGENTSAFE_INTERCEPT_CA_CERT_FILE` and
`AGENTSAFE_INTERCEPT_CA_KEY_FILE`. The same hop then terminates their TLS, and each request
becomes an action that Decionis decides as above.

The redirect is the `decionis/agentsafe:<version>-init` tag, run once with `NET_ADMIN` and
`NET_RAW` in the shared network namespace. The
[compose recipe](https://github.com/decionis/agent-safe-pipeline/blob/master/deploy/intercept/docker/compose.yaml)
puts the three containers together, and
[transparent interception](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/gateway/transparent-interception.md)
explains what is observed, what is governed, and what the operator authority costs.

## Health, readiness, shutdown

`GET /_agentsafe/healthz` answers while the process lives, and `GET /_agentsafe/readyz` once the
listener is bound. `SIGTERM` (`docker stop`) closes the listener, gives requests in flight ten
seconds, and exits `0`. The last line is `GATEWAY_STOPPED`.

## Verify before you run

```bash
gh attestation verify oci://docker.io/decionis/agentsafe:<version> --repo decionis/agent-safe-pipeline
docker buildx imagetools inspect docker.io/decionis/agentsafe:<version>
```

The manifest carries BuildKit's SBOM and provenance attestations for both architectures. The
digest `inspect` prints must match the one for `ghcr.io/decionis/agentsafe:<version>` and the one
in the release notes. If they differ, stop and
[report it](https://github.com/decionis/agent-safe-pipeline/blob/master/SECURITY.md). In
production, pin that digest (never `latest`) and mirror the image into your own registry before a
cluster pulls it.

To check a decision's record yourself, without an account, run
`npx @decionis/verify <the Decision Dossier's URL>`.

## Kubernetes

The Helm chart deploys this image as one Deployment in front of one Service:

```bash
helm install agentsafe oci://ghcr.io/decionis/charts/agentsafe --version <chart version> \
  --namespace payments \
  --set decionis.tenantId=<your organization id> \
  --set upstream.service=payments --set upstream.port=8080
```

`--set image.repository=docker.io/decionis/agentsafe` pulls from here instead of GHCR. The
[Kubernetes page](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/install/kubernetes.md)
has the values file and the routes.

## On Docker Desktop

The Decionis extension for Docker Desktop shows the decisions your workspace records and the
actions waiting on a person, next to your containers:

```bash
docker extension install decionis/desktop-extension:<version>
```

## Documentation

- [Run in Docker](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/install/docker.md),
  the page this overview follows
- [5-minute quickstart](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/quickstart/README.md)
- [AgentSafe as an MCP server](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/authority/mcp-server.md)
- [The Compromised Principal Test](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/compromised-principal-test.md):
  a real agent with a current credential, asking for something nobody authorized
- [Production checklist](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/deployment/production.md)
- [Security policy](https://github.com/decionis/agent-safe-pipeline/blob/master/SECURITY.md) and
  [threat model](https://github.com/decionis/agent-safe-pipeline/blob/master/THREAT-MODEL.md)
- [Source, issues and releases](https://github.com/decionis/agent-safe-pipeline)

AgentSafe is Apache-2.0. Decionis, AgentSafe and Agent-Safe Pipeline are trademarks of Decionis,
Inc.; `docker.io/decionis/agentsafe` is an official distribution under the
[trademark policy](https://github.com/decionis/agent-safe-pipeline/blob/master/TRADEMARKS.md).
