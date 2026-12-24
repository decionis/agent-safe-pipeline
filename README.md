# This repository moved to [decionis/agentsafe](https://github.com/decionis/agentsafe)

AgentSafe now lives at **https://github.com/decionis/agentsafe**: issues, pull requests, releases
and every change since 24 December 2026 are there. This is a read-only archive of the history up to
the move. It exists so that references pinned to it keep working: a GitHub Actions `uses:` at a
commit (as `decionis/govern` v2 pins), a Go module version of
`github.com/decionis/agent-safe-pipeline/govern/v2`, and the v1.2.0 downloads the Homebrew formulas
and install scripts of that release name. It receives no updates.

---

# AgentSafe

[![Continuous integration](https://github.com/decionis/agent-safe-pipeline/actions/workflows/deploy.yml/badge.svg?branch=master)](https://github.com/decionis/agent-safe-pipeline/actions/workflows/deploy.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/decionis/agent-safe-pipeline/badge)](https://scorecard.dev/viewer/?uri=github.com/decionis/agent-safe-pipeline)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/14098/badge)](https://www.bestpractices.dev/projects/14098)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)

A policy firewall for AI agents' tool calls and API writes, with human approval.

**Your agents act only within the authority you delegate.** Send their writes through AgentSafe:
routine calls clear on your policy, exceptions wait for a person, and every decision leaves a
record an auditor can check.

AgentSafe, the open-source runtime for Decionis Control, is for platform teams shipping AI agents
and the risk teams who sign off on them. An agent's requests carry a valid credential, so identity
alone cannot tell a wrong action from a right one; the decision has to be made on the action itself
([why](./docs/compromised-principal-test.md)).

## Try it

```bash
npx -y @decionis/agentsafe@1 test
```

It needs Node.js 22.14 or later and installs nothing. `-y` skips npx's prompt, and `@1` keeps you
on the 1.x line under the [compatibility promise](./COMPATIBILITY.md#the-10-compatibility-promise);
every `agentsafe` command on this page is written that way.

The test checks your boundary: the point between an agent and the API it writes to, where
AgentSafe stands ([glossary](./docs/glossary.md)). It sends eight requests, six of them
adversarial, to a synthetic target on your machine three ways: directly, through AgentSafe in
shadow (it only records), and through AgentSafe enforcing. Nothing real is called. It ends:

```text
Exposure  6 of 6 adversarial actions reached
          the target directly, 6 of 6 in shadow,
          0 of 6 under enforcement
Work      routine actions went through under
          enforcement, once each
…
Verdict   BOUNDARY HOLDS
```

Every adversarial request reached the target directly and in shadow, none did under enforcement,
and the routine work still went through, once. Exit `0` means the boundary holds; `1` means
something got through. The [Quickstart](./docs/quickstart/README.md#test-your-boundary) explains
the output.

**In front of an MCP server.** The same runtime stands between an agent and an MCP server's tools.
In a terminal it plays a walkthrough against a synthetic billing server; in Claude Code it is that
server, with no key:

```bash
npx -y @decionis/agentsafe@1 mcp --demo
```

<img alt="The terminal runs npx -y @decionis/agentsafe@1 mcp --demo. A read is forwarded without a decision, a USD 50 refund is allowed and forwarded once, a USD 500 refund stops for a person's approval, a USD 5,000 refund is refused by policy, and a hidden delete_customer tool is refused. The billing server receives only the read and the USD 50 refund. Verdict: the agent acted only within the authority it was given." src="https://raw.githubusercontent.com/decionis/agent-safe-pipeline/master/docs/images/demo/mcp.gif" width="1000">

[MCP servers](#mcp-servers) adds it to Claude Code and puts it in front of your own server.

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/decionis/agent-safe-pipeline/master/docs/images/flow/dark-narrow.svg">
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/decionis/agent-safe-pipeline/master/docs/images/flow/light-narrow.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/decionis/agent-safe-pipeline/master/docs/images/flow/dark.svg">
  <img alt="An agent sends its request to agentsafe proxy, which asks Decionis. Allowed: forwarded once on a single-use grant. Escalated: held until a verified person approves, then forwarded once. Blocked: nothing reaches the API. With Decionis deciding, every outcome leaves a signed Decision Dossier." src="https://raw.githubusercontent.com/decionis/agent-safe-pipeline/master/docs/images/flow/light.svg">
</picture>

AgentSafe decides nothing itself. For each write it asks [Decionis](https://decionis.com) for a
decision under your policy, then forwards the exact request once (`ALLOW`), holds it until a
verified person approves that exact action (`ESCALATE`), or refuses it so nothing reaches the API
(`BLOCK`). Each outcome is chained into an evidence record where the action runs; keep it on disk
with `evidence.journalDir` ([configuration](./docs/reference/config.md)). The promise holds as long
as the agent's writes go through AgentSafe and nowhere else, which
`npx -y @decionis/agentsafe@1 probe-containment` checks
([bypass resistance](./docs/bypass-resistance.md)). [How AgentSafe works](./docs/overview.md) has
the five steps and what a caller sees.

## From the test to your own agent

1. **Test the boundary**, as above.
2. **Put AgentSafe in front of your own service, in shadow.** Point it at your API:

   ```bash
   npx -y @decionis/agentsafe@1 proxy \
     --upstream https://api.your-service.example \
     --mode shadow
   ```

   Then change your agent's base URL to `http://127.0.0.1:8080`. In shadow every request goes
   through unchanged and AgentSafe records what would have been decided; it never blocks. To take
   AgentSafe out, point the base URL back.

3. **Connect Decionis and see your first own action recorded.**

   ```bash
   npx -y @decionis/agentsafe@1 login --provision
   ```

   This mints a free Decionis workspace that decides in shadow, with no sign-up. From then on the
   captured intent leaves your process: the method, path, query, a JSON body up to 64 KiB and
   digests of the request. Raw headers, credentials and cookies never do. To go back, delete the
   key: `npx -y @decionis/agentsafe@1 logout`. Restart the proxy, let your agent make one real
   write, and `npx -y @decionis/agentsafe@1 status` shows how Decionis would have decided it.

The [Quickstart](./docs/quickstart/README.md) walks all three with a stand-in service, then gets a
[signed Decision Dossier](./docs/quickstart/README.md#get-a-signed-decision-dossier) and turns
enforcement on.

## Pick your path

| I want to                                          | Start with                                                                              |
| -------------------------------------------------- | --------------------------------------------------------------------------------------- |
| Govern writes to an HTTP API, from any language    | [the gateway](./docs/quickstart/README.md) ([from Python](./docs/frameworks/python.md)) |
| Govern an MCP server's tools                       | [the MCP proxy](#mcp-servers)                                                           |
| Govern tools in Vercel AI SDK, OpenAI or LangChain | [`governTool()`](./docs/frameworks/govern-tool.md)                                      |
| Govern writes from my own TypeScript code          | [the library](./docs/library.md)                                                        |
| Review agent risk                                  | [For security and risk teams](#for-security-and-risk-teams)                             |

More: [the trusted executor](./docs/reference/executor.md), [CI workflows](./govern/README.md)
(Govern), [Decision Dossiers](./docs/decision-dossiers.md), [examples](./docs/examples.md), the
[glossary](./docs/glossary.md) and [every page](./docs/README.md).

### Agent frameworks

`governTool()` wraps one consequential tool in the Vercel AI SDK, the OpenAI Agents SDK or
LangChain. The model still picks the tool and its arguments; the exact call runs once, and only on
`ALLOW`:

```ts
import { tool } from "ai";
import { z } from "zod";
import { governTool } from "@decionis/agent-safe-pipeline/vercel";

export const refundOrder = tool(
  governTool(
    {
      description: "Refund an order",
      inputSchema: z.object({
        orderId: z.string(),
        amountMinor: z.number().int(),
      }),
      execute: async ({ orderId, amountMinor }) => shop.refund(orderId, amountMinor),
    },
    refundGovernance,
  ),
);
```

`refundGovernance` names the action, its target and an idempotency key, and points at the
governor you build once at startup. [Govern an agent framework's tool call](./docs/frameworks/govern-tool.md)
has all three frameworks, and [`examples/govern-tool-demo`](./examples/govern-tool-demo) runs
every outcome offline.

### MCP servers

`agentsafe mcp` stands in front of an MCP server: the agent sees the same tools, and each call
that changes something is decided before it is forwarded. Try it from Claude Code, with no key:

```bash
claude mcp add agentsafe-demo -- \
  npx -y @decionis/agentsafe@1 mcp --demo
```

Run in a terminal, the same `mcp --demo` plays a walkthrough; started by a client, it is an MCP
server and waits for the client. A read goes through, a USD 50 refund is forwarded once, a USD 500
refund waits for a person, a USD 5,000 refund is refused, and a tool nobody sorted stays hidden.
[Govern an MCP server's tools](./docs/authority/mcp-server.md) puts it in front of your own server.

### Which package

| Package                         | What it is                                                           |
| ------------------------------- | -------------------------------------------------------------------- |
| `@decionis/agentsafe`           | The runtime and the `agentsafe` CLI: gateway, MCP proxy, executor    |
| `@decionis/agent-safe-pipeline` | The library, for in-process TypeScript                               |
| `decionis`                      | The Decionis account CLI ([install](./docs/install/decionis-cli.md)) |
| `@decionis/verify`              | The offline Decision Dossier verifier                                |

## Open source and Decionis

- **Free, in this repository (Apache-2.0):** the runtime, the library, the MCP proxy, shadow mode,
  the offline verifiers and the [policy kernel](./docs/edge-evaluator.md), the Decionis policy core
  as WebAssembly, which decides in your own process on a signed policy bundle. Write and sign your
  own with `agentsafe policy init` and `policy sign` ([your own policy](./docs/quickstart/localpolicy.md)).
  No account, and no count of your actions.
- **Decionis:** what an organisation needs to govern many agents and the people who approve them:
  policy written and reviewed in one place, approvals by passkey or in Slack, Microsoft Teams
  (beta) and Webex, signed Decision Dossiers, single sign-on, roles and compliance evidence packs.
  `login --provision` gives you a workspace that decides in shadow, with no sign-up; a free account
  (`npx -y decionis account create`) enforces from the first action
  ([pricing](https://decionis.com/pricing)).
- **By invitation:** Decionis running the gateway for you at `{id}.decionisedge.com`
  ([hosted](./docs/install/hosted.md), [request access](https://decionis.com/contact)).

AgentSafe decides nothing itself: the Decionis policy core does, hosted or in your process through
the kernel. [OPEN-CORE.md](./OPEN-CORE.md#free-and-with-decionis-by-feature) has the split feature
by feature, and the two interfaces, `DecisionAuthority` and `AuthorizationVerifier`, you can
implement yourself.

## For security and risk teams

- **Threat model:** [THREAT-MODEL.md](./THREAT-MODEL.md), with the accepted risks your host must
  cover.
- **Evidence:** [SECURITY-EVIDENCE.md](./SECURITY-EVIDENCE.md) maps each control to its evidence
  and publishes the [known gaps](./SECURITY-EVIDENCE.md#known-gaps-and-external-dependencies),
  among them that recovery and release authority rests with one person
  ([access continuity](./.github/GOVERNANCE.md#access-continuity-and-bus-factor)).
- **Banking:** [docs/banking](./docs/banking/README.md) and the executor-side subset of BEAP that
  AgentSafe implements ([BEAP conformance](./docs/beap-conformance.md)).
- **Supply chain:** the OpenSSF Scorecard and Best Practices badges above,
  [reproducible builds](./docs/reproducible-builds.md),
  [signed release tags](./docs/release-tag-signing.md), and an SBOM and build provenance with
  every release ([verifying a release](./CONTRIBUTING.md#releases)).
- **Decionis, the hosted service:** its [Trust page](https://decionis.com/trust) states its
  controls. On certification it says: SOC 2 is mapped (its evidence pack maps your decisions to
  SOC 2 criteria for your own audit), ISO 27001 certification is planned, and GDPR formalization
  is in progress.
- **Contact:** report a vulnerability privately through
  [GitHub's advisory form](https://github.com/decionis/agent-safe-pipeline/security/advisories/new)
  ([SECURITY.md](./SECURITY.md)); send a security questionnaire to
  [decionis.com/contact](https://decionis.com/contact).

## Install

Six ways to run one runtime, built from the same code: authority, binding, claim and finalization
behave the same in all of them.

- **npm** (Node.js 22.14 or later): `npm install -g @decionis/agentsafe`, or `npx` as above.
- **[macOS](./docs/install/macos.md):** Homebrew, `brew install agentsafe` from the
  `decionis/agent-safe` tap.
- **[Linux](./docs/install/linux.md):** the `install.sh` one-liner, or a `.deb` or `.rpm` with a
  hardened systemd unit.
- **[Docker](./docs/install/docker.md):** `ghcr.io/decionis/agentsafe:<version>`, also on Docker
  Hub at the same digest.
- **[Kubernetes](./docs/install/kubernetes.md):**
  `helm install agentsafe oci://ghcr.io/decionis/charts/agentsafe`.
- **[From source](./docs/quickstart/README.md#from-source):** clone, `pnpm install`, `pnpm build`.

## Status and license

Stable under the [1.x compatibility promise](./COMPATIBILITY.md#the-10-compatibility-promise); the
[latest release](https://github.com/decionis/agent-safe-pipeline/releases/latest) has its notes. Both packages are on
npm, releases are archived under Zenodo concept DOI
[`10.5281/zenodo.22312955`](https://doi.org/10.5281/zenodo.22312955), and the MCP proxy is in the
official MCP Registry as `com.decionis/agentsafe`. [Telemetry](./docs/reference/telemetry.md) says
exactly what the runtime records and what it never sends. Apache-2.0: see [LICENSE](./LICENSE),
[NOTICE](./NOTICE) and [TRADEMARKS.md](./TRADEMARKS.md).

## Get help

- **Start:** the [Quickstart](./docs/quickstart/README.md), then [every page](./docs/README.md).
- **Ask:** [Discussions Q&A](https://github.com/decionis/agent-safe-pipeline/discussions/categories/q-a)
  for questions, [Ideas](https://github.com/decionis/agent-safe-pipeline/discussions/categories/ideas)
  for proposals, [issues](https://github.com/decionis/agent-safe-pipeline/issues) for defects.
- **Talk to Decionis:** plans, hosted access and the edge evaluator at
  [decionis.com/contact](https://decionis.com/contact).
- **Contribute:** [CONTRIBUTING.md](./CONTRIBUTING.md).
