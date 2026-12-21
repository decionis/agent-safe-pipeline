# MCP tool gate

A real stdio MCP server exposes `delete_customer`. The tool handler captures the exact invocation, asks the independent authority, and calls `SafeExecutor`; the fixture policy blocks it.

Build it and configure an MCP host to run `node` with the absolute path to `dist/Index.js`:

```bash
pnpm --filter @decionis/agent-safe-example-mcp-tool-gate build
```

The example pins the production-recommended v1 MCP TypeScript SDK line. Replace the fixture authority and synthetic identity with trusted server configuration before production use.

`DECIONIS_HOSTED=1` (or `DECIONIS_API_KEY` with `DECIONIS_TENANT_ID`) has Decionis evaluate the same intent beside the fixture; with no key, the server mints a free provisional workspace at start and stores its key. stdout stays the MCP transport: the operator-facing lines, the signed record included, go to stderr, and the tool result carries the hosted verdict, the dossier identifier, and its record path under `_meta`. Unset, nothing changes.

## The same server behind `agentsafe mcp`

The example also carries a synthetic billing server (`src/Upstream.ts`) and its profile
(`billing.mcp.json`), so the other placement can be seen too: the server stays unchanged and
[`agentsafe mcp`](../../docs/authority/mcp-server.md) governs it from outside. From a checkout:

```bash
pnpm --filter @decionis/agent-safe-example-mcp-tool-gate interop
```

That runs the MCP SDK's own clients and servers on both sides of `agentsafe mcp`, through every
outcome. To front the billing server yourself, in shadow with the local demo authority:

```bash
node packages/agentsafe/dist/Cli.js mcp --mode SHADOW \
  --profile examples/mcp-tool-gate/billing.mcp.json --read get_payment \
  -- node examples/mcp-tool-gate/dist/Upstream.js
```
