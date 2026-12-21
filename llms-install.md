# Installing AgentSafe's MCP server (`agentsafe mcp`)

These steps are for an AI assistant (Cline and others) setting AgentSafe up for a user.

`agentsafe mcp` is an MCP server that stands in front of an MCP server the user already runs. The
assistant connects to AgentSafe instead, and sees the same tools. Tools that change nothing pass
straight through. A call to a tool that changes something runs only within the authority the user
delegates. Routine calls run under their policy, exceptions wait for a person they name, and each
decision leaves a record an auditor can check; with Decionis deciding, a signed Decision Dossier
anyone can verify offline.

It needs Node.js 22.14 or later. There is nothing to clone or build; everything runs through `npx`.

## 1. Ask the user which MCP server to put behind AgentSafe

You need the command that starts it (for example `npx -y @acme/billing-mcp`) or, for a server that
already runs, its streamable-HTTP URL. One `agentsafe mcp` fronts one server. For several servers,
repeat these steps once per server.

Do not guess. If the user has no MCP server in mind, stop here and tell them so.

## 2. List the server's tools

In a directory the user chooses (for example `~/.agentsafe/billing`), run:

```bash
npx -y @decionis/agentsafe mcp --discover -- <the server's command> > profile.json
```

For a server reached by URL, use `--upstream <url>` instead of `-- <command>`.

This writes a profile skeleton to `profile.json` listing every tool, all of them unassigned. On
stderr it prints a `--read ...` line for the tools the server marks read-only, and lists the rest
as tools to decide. The server's marking is a hint; confirm every tool with the user in step 3.

## 3. Sort the tools with the user

Show the user the list and ask, tool by tool, whether calling it changes anything. Do not decide
this yourself.

- **A tool that changes nothing** (a read or a lookup) moves to the `--read` list, and its entry is
  removed from `profile.json`.
- **A tool that changes something** stays in `profile.json`. Fill in with the user:
  - `action`, for example `payment.refund`;
  - `target`, for example `billing:payment:{paymentId}`. Each `{placeholder}` must name an
    argument the tool marks `"required": true`; otherwise the profile is refused
    (`MCP_PROFILE_INVALID`);
  - `system` at the top of the file, for example `billing.example`;
  - `consequential`, the arguments that decide what the call does.

  The profile will not load while any of these is empty.

A tool left in neither place is hidden from the assistant and refused if called. That is
intended: a new tool stays hidden until someone sorts it.

The format is in [the MCP profile spec](https://github.com/decionis/agent-safe-pipeline/blob/master/spec/profiles/mcp/v1/README.md). A filled-in
example is [billing.mcp.json](https://github.com/decionis/agent-safe-pipeline/blob/master/examples/mcp-tool-gate/billing.mcp.json).

## 4. Choose who decides

- **To try it**, use no key. A local demo authority decides, in the process, from an amount
  argument (`amountMinor`, `amount_minor` or `amount`). In front of a real server it runs in
  `SHADOW` only: `--mode ENFORCEMENT` without a key refuses to start
  (`MCP_AUTHORITY_DEMO_ENFORCING`). It also refuses to start when `NODE_ENV=production`.
- **For the user's own policy**, the user runs `npx -y @decionis/agentsafe login --provision` for
  a free Decionis workspace, or `agentsafe login` with an existing one. You never handle the key.
  A free workspace decides in watch-only mode.

## 5. Add the server entry

Replace the user's entry for that server with this one, keeping its name. Use absolute paths.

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
        "/absolute/path/to/profile.json",
        "--read",
        "get_payment",
        "--",
        "npx",
        "-y",
        "@acme/billing-mcp"
      ]
    }
  }
}
```

- Add one `--read <tool>` pair per tool from step 3.
- Everything after `--` is the server's own command.
- Keep the server's own `env` from its old entry. Its credentials reach the server through
  AgentSafe, never through the assistant. AgentSafe removes its own `DECIONIS_*` and
  `AGENTSAFE_*` variables from the server's environment.
- If the client cannot start `npx` (the log shows `spawn npx ENOENT`, or an old Node.js), set
  `"command"` to the absolute path `which npx` prints.

**Start in `SHADOW`.** Every call runs, and the user sees what would have been stopped. Only the
user switches `--mode` to `ENFORCEMENT`, when they are ready. Do not switch it yourself.

## 6. Check it

Restart the MCP server in the client (quit and reopen Claude Desktop). The tools listed should be:

- the tools you kept in `profile.json`;
- the tools you named with `--read`.

On start, AgentSafe prints one JSON line on stderr, `"event":"MCP_STARTED"`. It names the mode,
who decides (`"authority":"local/demo"` without a key), the governed tools and the reads. If
AgentSafe refuses to start, it prints one JSON line naming the reason and exits with code 2. Show
that line to the user.

Full documentation: [AgentSafe as an MCP server](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/authority/mcp-server.md).
