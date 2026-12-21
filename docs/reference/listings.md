# Listings

Where `agentsafe mcp` is listed, what each listing asks for, and how it was released. To set it
up, see [Govern an MCP server's tools](../authority/mcp-server.md).

## The MCP Registry and directories

`agentsafe mcp` is an MCP server, and is listed as one: the official MCP Registry under
`com.decionis/agentsafe`, as the npm package `@decionis/agentsafe` with the stdio transport. The
package names the entry in its `mcpName`, which is how the registry admits it.

[`packages/agentsafe/server.json`](../../packages/agentsafe/server.json) is the entry. It starts
`npx @decionis/agentsafe mcp`, asks for `--mode` (the command itself has no default), `--profile`
and `--upstream`, and offers `--read`, `--upstream-credential`, the Decionis key (as a file, or
the key itself) and `AGENTSAFE_PRESENCE_MANAGED`. The registry has no form for a flag without a
value, so `--presence-managed` and `--demo` are not offered; the `--profile` description points a
first-time user at `mcp --demo` instead. A registry form cannot express a child process after
`--`, so an entry installed from the registry fronts a server by its URL; to front a local
command, use the configuration in
[Put it in front of your own server](../authority/mcp-server.md#put-it-in-front-of-your-own-server).

[`.github/workflows/mcp-registry.yml`](../../.github/workflows/mcp-registry.yml) publishes the
entry exactly as a release tag has it, once npm carries that runtime version: each release calls
it, and a maintainer can run it by hand with a tag (for example `v0.7.1`) to list a release that
is already out. A version the registry already lists is left alone, and a listed version never
changes, so an entry edited after a release is listed only with the next version. The hosted form
is listed where a listing can name a per-tenant address. It is also listed on
[mcpservers.org](https://mcpservers.org/servers/decionis/agent-safe-pipeline).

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

## History

`agentsafe mcp` shipped in `@decionis/agentsafe` 0.11.0 (release v0.7.1): on stdio, as `/mcp` on
`agentsafe proxy`, and as `/mcp` on a hosted tenant's own hostname once Decionis turns it on for the
tenant, in front of a child process or a streamable-HTTP server, in shadow and enforcement.
[ADR 0013](../architecture/decisions/0013-mcp-server.md) records the decisions and each step as
built. To govern the tools of an MCP server you write yourself, use
[`McpGuard`](../authority/mcp-interception.md) inside it instead.
