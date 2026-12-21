# Compatibility

What release `v1.1.0` runs on, and which versions of its specification and tools go together. The
runtime is the same in every distribution; only the packaging differs
([cross-runtime conformance](./conformance/runtime/README.md)). A release that changes a runtime
requirement or a supported configuration updates this page in the same pull request
([maintenance policy](./docs/project/maintenance.md#change-and-documentation-policy)).

## The runtime, `agentsafe` 1.1.0

| Distribution                                    | Runs on                                                     | Needs                                  | Details                                                                                         |
| ----------------------------------------------- | ----------------------------------------------------------- | -------------------------------------- | ----------------------------------------------------------------------------------------------- |
| Executable: Homebrew, the archive, `install.sh` | macOS on Apple silicon and Intel; Linux on x86_64 and arm64 | Nothing else: it carries a pinned Node | [macOS](./docs/install/macos.md), [Linux](./docs/install/linux.md)                              |
| `.deb` and `.rpm`                               | Linux on x86_64 and arm64                                   | Nothing else                           | [Linux](./docs/install/linux.md)                                                                |
| Container image                                 | `linux/amd64` and `linux/arm64`                             | A container runtime                    | [Docker](./docs/install/docker.md)                                                              |
| Helm chart 1.1.0                                | Kubernetes 1.27 or later (`kubeVersion: ">=1.27.0-0"`)      | The container image above              | [Kubernetes](./docs/install/kubernetes.md), [`charts/agentsafe`](./charts/agentsafe/Chart.yaml) |
| npm: `@decionis/agentsafe` 1.1.0                | Node.js                                                     | Node.js 22.14.0 or later               | [`packages/agentsafe`](./packages/agentsafe/package.json)                                       |

There is no Windows build of the runtime. The hosted fleet, `{id}.decionisedge.com`, supports
enforcement for opted-in tenants on dedicated gateways; shared gateways run in shadow. Decionis
onboards tenants, and there is no self-serve sign-up yet ([hosted](./docs/install/hosted.md)).

## Other packages in this repository

| Package                               | Needs                    | Details                                                                                    |
| ------------------------------------- | ------------------------ | ------------------------------------------------------------------------------------------ |
| `@decionis/agent-safe-pipeline` 1.1.0 | Node.js 22.14.0 or later | [`packages/pipeline`](./packages/pipeline/package.json)                                    |
| Released `@decionis/commerce` 0.1.6   | Node.js 20 or later      | [Released-source index](./packages/mcp/README.md); ongoing development belongs to Commerce |

## Govern 2.2.0

| Platform                       | Distribution                                                                           |
| ------------------------------ | -------------------------------------------------------------------------------------- |
| macOS, Apple silicon and Intel | Homebrew, the archive, `govern/install.sh`, `go install …/govern/v2/cmd/govern@v2.2.0` |
| Linux, x86_64 and arm64        | Homebrew, the archive, `govern/install.sh`, `go install`                               |
| Windows x64                    | `govern-2.2.0-windows-x64.zip`, checked against `SHA256SUMS`; no installer             |

The GitHub Action, `uses: decionis/govern@v2`, fetches or builds the binary itself, on Windows
runners too ([govern/README.md](./govern/README.md)).

## Immutable authority evaluation evidence

Deploy the Decionis grant and managed-escalation endpoints that serve
`X-Decionis-Policy-Evidence: 1` before enabling `policyEvidenceVersion: 1` in `DecionisGate`,
`createGate` or `createHostedGate`. The default 1.x client keeps the existing wire shape.
Version 1 requires a bounded evaluation ID and dossier reference bound to the decision, the exact
policy ID, immutable revision, human version and policy SHA-256, and the digest of the evaluated
material inputs. A malformed, incomplete or mismatched snapshot refuses the grant. A managed
reauthorization supplies the new decision's own snapshot. An unsupported version or unavailable
historical dossier also fails closed.

Read the frozen `decision.evaluation` or record the decision with `AuditRecorder`. The recorder
uses the authority snapshot automatically, including for shadow or denied hosted decisions.
Applications reading legacy decisions can continue supplying audit evidence explicitly.

## Specification and verification

- **Agent-Safe Intent v1** ([spec/intent/v1](./spec/intent/v1/README.md)) is published and in
  force. Within `/1` a change can only add an optional property that leaves the bytes and the hash
  of every existing binding unchanged; anything else is `agent-safe.intent/2` (its §9). The change
  process is its §10.
- **`@decionis/verify` 0.4.0 or later** is needed for `npx @decionis/verify intent` against the
  [conformance vectors](./conformance). Up to 0.4.0 it does not know the optional
  `policy_projection` (added 2026-10-20) and reports `conformance/vectors/policy-projection.json`
  as `BINDING_INVALID`; `agentsafe verify intent` with library 0.4.1 accepts it.
- **Framework coverage** is one matrix, capability by framework, for the OpenAI Responses API and
  Agents SDK, the Vercel AI SDK, LangChain and MCP: for each part of the binding, whether the
  framework's own tool-call record carries it (native) or the adapter adds it
  ([frameworks.md](./spec/intent/v1/frameworks.md)). None of the frameworks needs to change for a
  producer built on it to conform.

## Checking a release candidate

Run `pnpm api:compat` from a frozen workspace install, or supply an already packed pipeline tarball
as the sole argument. Pull requests and release dry runs run the gate. The packed consumer matrix
covers the Node 22.14 floor, the latest Node 22 patch and the active Node 26 LTS line with TypeScript
5.9.3 and the compiler pinned by the lockfile.

The registry's integrity-verified published tarball supplies the export map and declarations.
Compare with the newest stable version at or below the candidate and, for its release series, the
newest published prerelease. A stable candidate also checks its last prerelease. Check every
published subpath for runtime export removal and declaration compatibility, including parameter and
return changes, and compile a clean ESM consumer. The metadata check resolves the import and type
targets and the pinned bundler checks the declared side-effect-free import.

A patch or minor cannot waive an incompatible change. An intentional break requires a new major,
a reviewed `Breaking changes in X.0.0` section in this document, and migration steps for affected
consumers. Publishing that major establishes the baseline for its subsequent releases.

## The 1.0 compatibility promise

This promise holds for every `1.x` release of `@decionis/agent-safe-pipeline` and
`@decionis/agentsafe`, from 1.0.0. Both packages follow [Semantic Versioning
2.0.0](https://semver.org/spec/v2.0.0.html): within a major version, a minor release adds and a
patch release fixes, and neither breaks what is listed below.

### What it covers

- **The library's exports.** Every name exported from `@decionis/agent-safe-pipeline` and its
  `./vercel`, `./openai` and `./langchain` entry points, with the types of their parameters and
  results. `./testing` is covered for its names and signatures; what its local doubles answer
  follows the hosted service and can change in a minor release, with a CHANGELOG entry.
- **The command line.** Every `agentsafe` command and option in the
  [CLI reference](./docs/reference/cli.md), and its exit codes: `0`, `1` and `2` keep their
  meaning.
- **Configuration.** An `agentsafe.yaml` that declares `version: 1` and starts on a `1.x` release
  starts on every later `1.x` release and means the same thing
  ([configuration reference](./docs/reference/config.md)). So does every environment variable in
  the [environment reference](./docs/reference/environment.md).
- **The gateway's HTTP surface.** The `AgentSafe-*` response headers, the status code each state
  answers with, and the `/_agentsafe/v1/` endpoints
  ([HTTP interception](./docs/gateway/http-interception.md)).
- **Machine-readable output.** The JSON lines the gateway and `--json` commands print, the metric
  families in the [telemetry reference](./docs/reference/telemetry.md), and their labels. A field
  or a label value can be added; none is removed or changes meaning.
- **Versioned contracts.** Every `agent-safe.<name>/<N>` identifier and every specification under
  [`spec/`](./spec). Within `/N` a change can only add an optional field that leaves every existing
  document valid and, where the contract is hashed, its bytes and hash unchanged; anything else is
  `/N+1`, published alongside `/N`. A `1.x` release keeps reading every contract version a
  previous `1.x` release wrote.
- **The verdicts.** `ALLOW`, `ESCALATE` and `BLOCK` are never renamed, and a request that is not
  allowed is never executed.

### What it does not cover

- Text written for people: terminal output without `--json`, log and error message wording, and
  documentation prose.
- Anything not exported: imports from inside `dist/`, internal modules, and the order of fields in
  JSON output.
- A feature its documentation marks as a preview, until a release makes it stable.
- The hosted Decionis service. Its API is the Decionis OpenAPI contract, and AgentSafe adapts to it
  ([OPEN-CORE.md](./OPEN-CORE.md)).
- Govern, which versions on its own line (`v2`).
- Performance figures, which are measured and published, not promised.

### How something changes

- **Deprecation before removal.** A covered surface is deprecated in a minor release: the
  CHANGELOG says what replaces it, and the runtime warns when it is used, where a warning can be
  shown. It is removed only in the next major release, at least six months after the deprecation.
- **Runtime floors.** The Node.js and Kubernetes versions a `1.x` release needs are raised only in
  a major release, or in a minor release when the upstream version reaches its end of life, with a
  CHANGELOG entry.
- **Security comes first.** When a trust-boundary defect cannot be fixed without breaking a covered
  surface, the fix ships anyway, in the smallest responsible release, with a security advisory and
  migration guidance ([maintenance policy](./docs/project/maintenance.md)).

### Fixture imports in 1.x

Import local authorities and `InMemoryReplayStore` from
`@decionis/agent-safe-pipeline/testing`. The default root preserves its 1.0 names through 1.x.
Configure `node --conditions=production`, the bundler's `production` export condition and
TypeScript's `customConditions: ["production"]` to resolve the production root now.
It exposes the Decionis gate, grant verifier and shared replay-store contract. The fixture
constructors remain development-only, and process-local replay state disappears on restart.
Version 2.0 may remove the deprecated aliases from the default root.
