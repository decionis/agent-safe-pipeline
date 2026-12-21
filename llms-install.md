# Installing AgentSafe's MCP server (`agentsafe mcp`)

These steps are for an AI assistant (Cline and others) setting AgentSafe up for a user. Follow them
in order.

`agentsafe mcp` is an MCP server that stands in front of an MCP server the user already runs. The
assistant connects to AgentSafe instead and sees the same tools. Tools that change nothing pass
straight through. A call to a tool that changes something runs only within the authority the user
delegates: routine calls run under their policy, exceptions wait for a person they name, and each
decision leaves a record an auditor can check; with Decionis deciding, a signed Decision Dossier
anyone can verify offline. It needs Node.js 22.14 or later, and everything runs through `npx`.

1. **Offer the demo first.** It needs no key, no network and no server of the user's: a built-in
   synthetic billing server and a local demo authority. Add this entry to the user's MCP
   configuration, or in Claude Code run
   `claude mcp add agentsafe-demo -- npx -y @decionis/agentsafe@1 mcp --demo`:

   ```json
   {
     "mcpServers": {
       "agentsafe-demo": {
         "command": "npx",
         "args": ["-y", "@decionis/agentsafe@1", "mcp", "--demo"]
       }
     }
   }
   ```

   `@1` keeps the entry on the 1.x line; the user changes the pin to move to a new major version.
   Tell the user what to try: a small refund runs once, a larger one stops for a person's approval
   (nobody can give it under the demo), a very large one is refused, and a tool nobody sorted stays
   hidden.

2. **Ask the user which MCP server to put behind AgentSafe.** You need the command that starts it
   or, for a server that already runs, its streamable-HTTP URL. One `agentsafe mcp` fronts one
   server. Do not guess: if the user has no server in mind, stop after the demo and tell them so.

3. **Follow the guide's section on the user's own server**, in
   <https://github.com/decionis/agent-safe-pipeline/blob/master/docs/authority/mcp-server.md>. It
   lists the server's tools into a profile, has the user sort them, and gives the client entry.
   While you follow it:
   - Work in a directory the user chooses, for example
     `mkdir -p ~/.agentsafe/billing && cd ~/.agentsafe/billing`, and write every path in the client
     entry as an absolute path: MCP clients do not start servers in that directory.
   - Ask the user, tool by tool, whether calling it changes anything. Do not decide this yourself.
   - Pin `@decionis/agentsafe@1` in the entry, and keep the server's own `env` from its old entry.
   - Start in `SHADOW`. Only the user switches `--mode` to `ENFORCEMENT`, when they are ready.
   - Never handle a Decionis key. For the user's own policy, the user runs
     `npx -y @decionis/agentsafe login --provision` (a free workspace, which decides in shadow,
     watch-only) or `npx -y @decionis/agentsafe login` with a key their organization has.
   - If the client cannot start `npx` (the log shows `spawn npx ENOENT`, or an old Node.js), set
     `"command"` to the absolute path `which npx` prints.

4. **Check it.** Restart the MCP server in the client (quit and reopen Claude Desktop). It should
   list the tools kept in the profile and the tools named with `--read`. On start, AgentSafe prints
   one JSON line on stderr, `"event":"MCP_STARTED"`, naming the mode and who decides
   (`"authority":"local/demo"` without a key). If it refuses to start, it prints one JSON line
   naming the reason and exits with code 2: show that line to the user.

Full documentation:
[Govern an MCP server's tools](https://github.com/decionis/agent-safe-pipeline/blob/master/docs/authority/mcp-server.md).
