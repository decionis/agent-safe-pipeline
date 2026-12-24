# AgentSafe documentation

Every page in this directory, grouped by what you came to do. The
[README](../README.md) is the front door; start with the [Quickstart](./quickstart/README.md) if
you have not run anything yet.

## Start

- [Quickstart](./quickstart/README.md): the boundary test, the gateway in front of a stand-in, your
  own service in shadow, Decionis, a signed Decision Dossier and enforcement.
- [How AgentSafe works](./overview.md): the five steps, what a gateway's caller sees, and who
  decides what.
- [Glossary](./glossary.md): each word in a sentence or two, and the outcome words side by side.
- [Examples](./examples.md): the runnable demos and examples, and what each refuses.
- [Onboarding](./onboarding.md): the adopter's journey for six families.
- [Evaluation path](./evaluation.md): what to run, in what order, and what each piece of
  evidence establishes.

## Govern an agent

- [The gateway](./gateway/deployment.md), with its
  [configuration](./gateway/configuration.md), [routes](./gateway/routes.md),
  [HTTP interception](./gateway/http-interception.md) and
  [failure policy](./gateway/failure-policy.md).
- [MCP servers](./authority/mcp-server.md), and [`McpGuard`](./authority/mcp-interception.md) for a
  server you write.
- [Agent frameworks](./frameworks/govern-tool.md) with `governTool()`, and
  [Python agents](./frameworks/python.md).
- [The library](./library.md), in-process TypeScript.
- [The trusted executor](./reference/executor.md), and the [deployment kit](../deploy/README.md).
- [Govern](./govern.md), the gate for CI workflows.
- [Shadow mode](./shadow-mode.md), the rollout path.

## Install and deploy

- [macOS](./install/macos.md), [Linux](./install/linux.md), [Docker](./install/docker.md),
  [Kubernetes](./install/kubernetes.md), [hosted](./install/hosted.md) and the
  [Decionis CLI](./install/decionis-cli.md).
- [Deployment](./deployment/README.md): production, high availability, security, acceptance and the
  [gateway strategies](./deployment/gateway-strategies.md).
- [Reference](./reference/cli.md): the CLI, [configuration](./reference/config.md),
  [environment](./reference/environment.md) and [telemetry](./reference/telemetry.md).

## Evidence and verification

- [Decision Dossiers](./decision-dossiers.md), including how to verify one offline.
- [What each evidence record establishes](./evidence-records.md),
  [execution outcomes](./execution-outcomes.md) and [audit events](./audit-events.md).
- [Production invariants](./production-invariants.md): the protocol the runtime keeps, step by
  step, with the provider-side [verifiers](../verifiers) for Envoy, Kong, Spring and Apigee, Rust
  and ASP.NET Core.
- [Bypass resistance](./bypass-resistance.md) and [incident response](./incident-response.md).
- [Proxy overhead](./benchmarks/overhead.md): what `agentsafe proxy` adds to a request, measured at
  a constant rate by a checked-in benchmark that runs weekly in CI.

## Specifications and research

- [Agent-Safe Intent v1](../spec/intent/v1/README.md) (`agent-safe.intent/1`): the binding, its
  canonical form and hash, a generated JSON Schema, and
  [framework coverage](../spec/intent/v1/frameworks.md) for OpenAI, the Vercel AI SDK and
  LangChain. [`decionis/php-client`](https://packagist.org/packages/decionis/php-client) (PHP 8.1
  or later, Apache-2.0) reproduces the canonical bytes and hash of every vector; Decionis for
  Drupal uses it.
- [The Compromised Principal Test v1](../spec/compromised-principal/v1/README.md)
  (`compromised-principal-test/1`): a valid principal with a valid credential to a permitted API
  proposes what nobody authorized; eight cases any boundary can run, read at the target, and what a
  result must state. Vendor-neutral; AgentSafe is one implementation that passes it.
- [XML projection v1](../spec/xml/v1/README.md) (`agent-safe.xml-projection/1`): how an XML or
  SOAP request body becomes the JSON value policy reads, under namespace prefixes the operator
  names, with what is refused by name; vectors in
  [`conformance/xml/v1/`](../conformance/xml/v1/projection.json).
- [Decision Dossier v1](../spec/dossier/v1): the signed dossier format, written so anyone can build
  their own checker, with vectors in [`conformance/dossier/`](../conformance/dossier/).
- Jejelowo, Festus. "The Execution Verifiability Gap: Why Model Governance Cannot Authorize
  Consequential Actions." Decionis Research, version 1.0, 21 August 2026.
  [Article](https://decionis.com/research/execution-verifiability-gap) ·
  [PDF](https://decionis.com/research/execution-verifiability-gap-v1.0.pdf).

Agent-Safe Intent and the Compromised Principal Test are published by Decionis, not standards
approved by any body.

## Also in this repository

- **Govern**, the gate for CI workflows (GitHub Actions, GitLab CI, Jenkins), one static binary per
  platform from the same releases ([its README](../govern/README.md#install)).
- **The `decionis` command-line tool**, distributed from here; its source is not
  ([install it](./install/decionis-cli.md)).
- **Presence**, for `ESCALATE`: [Presence](https://presence.decionis.com) verifies that a present
  person approves that exact action on their own device. The signed Presence Record is evidence
  that Decionis re-checks before it issues a grant, never authority on its own
  ([Presence](./authority/presence.md)).
- **Banking**: the [Banking Execution Authority Profile (BEAP)](https://banking.decionis.com) v1.0,
  mirrored under [`profiles/beap`](../profiles/beap/v1.0), names `@decionis/agentsafe` as the
  reference Trusted Executor; [BEAP conformance](./beap-conformance.md) lists the executor-side
  subset implemented here. The authority-side half is not in this repository.
- **Commerce**: released-source indexes for the Decionis Commerce (formerly Commerce Gate) MCP
  client and its Claude Desktop wrapper under [`packages/mcp`](../packages/mcp), and a gateway that
  [holds the Fincra key](./gateway/drupal-commerce.md) for a Drupal Commerce store. Historical
  Commerce Gate releases keep the licenses linked from their [runtime](../packages/mcp/README.md)
  and [wrapper](../packages/mcp/extension/claude/README.md) indexes.

## Repository map

- [`packages/pipeline`](../packages/pipeline): the library, `@decionis/agent-safe-pipeline`.
- [`packages/agentsafe`](../packages/agentsafe): the runtime, `@decionis/agentsafe`, with
  `agentsafe proxy` (the gateway) and `agentsafe serve` (the trusted executor).
- [`packages/mcp`](../packages/mcp) and
  [`packages/mcp/extension/claude`](../packages/mcp/extension/claude): released-source indexes for
  the Decionis Commerce (formerly Commerce Gate) MCP client and its Claude Desktop wrapper.
- [`govern/`](../govern): Govern, the workflow gate for GitHub Actions, GitLab CI, Jenkins and
  other runners ([Govern](./govern.md)).
- [`deploy/`](../deploy): the executor image, Kubernetes manifests and runbook.
- [`spec/`](../spec), [`conformance/`](../conformance), [`dossiers/`](../dossiers/),
  [`verifiers/`](../verifiers): specifications, vectors, the dossier corpus and provider-side
  verifiers.
- [Architecture](./architecture/README.md), [`THREAT-MODEL.md`](../THREAT-MODEL.md),
  [`SECURITY-EVIDENCE.md`](../SECURITY-EVIDENCE.md): trust boundary, abuse analysis and the
  control-to-evidence map with published gaps.
- [Dependency licenses](./project/licenses.md): the license of every dependency, generated
  from the lockfile.
- [`docs/project/`](./project): how the project runs: the [roadmap](./project/roadmap.md), the
  [maintenance policy](./project/maintenance.md), the [dependency policy](./project/dependencies.md),
  [fixture provenance](./project/fixtures.md), the [publication sign-offs](./project/signoffs.md)
  (the human decisions automation cannot make), the [rename checklist](./project/rename.md) and the
  coding, security and discovery [rules](./project/rules). Governance, support and the code of conduct are in
  [`.github/`](../.github).

## Releases

Both packages are published on npm, `@next` for prereleases:
[`@decionis/agentsafe`](https://www.npmjs.com/package/@decionis/agentsafe) and
[`@decionis/agent-safe-pipeline`](https://www.npmjs.com/package/@decionis/agent-safe-pipeline).
Archived releases are citable under Zenodo concept DOI
[`10.5281/zenodo.22312955`](https://doi.org/10.5281/zenodo.22312955); see the
[release-metadata contract](./zenodo-release-metadata.md). Every push also runs
[CodeQL](https://github.com/decionis/agent-safe-pipeline/actions/workflows/codeql.yml) and
[secret scanning](https://github.com/decionis/agent-safe-pipeline/actions/workflows/secrets.yml).
The MCP proxy is listed on
[mcpservers.org](https://mcpservers.org/servers/decionis/agent-safe-pipeline) and in the official
MCP Registry as `com.decionis/agentsafe`.

To change any of it, [CONTRIBUTING.md](../CONTRIBUTING.md) has the development loop, the rules and
the public-repository policy.
