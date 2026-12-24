# The README's recording of `agentsafe mcp --demo`, the real walkthrough of the published runtime.
# Re-render from the repository root after a release changes the walkthrough:
#
#   vhs docs/images/demo/mcp.tape
#
# The hidden setup shortens the output only: everything from "Add the demo to an MCP client"
# on (the install instructions) is cut so the result fits one screen. Nothing else is changed.

Output docs/images/demo/mcp.gif

Set Shell "bash"
Set FontSize 16
Set Width 1000
Set Height 720
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 40ms
Set Framerate 15

Hide
Type `export PS1='$ '; npx() { script -q /dev/null npx "$@" </dev/null | awk '/Add the demo to an MCP client/ { exit } { print }'; }; npx -y @decionis/agentsafe@1 --version >/dev/null 2>&1; clear`
Enter
Sleep 8s
Show

Sleep 500ms
Type "npx -y @decionis/agentsafe@1 mcp --demo"
Sleep 600ms
Enter
Wait+Screen /Verdict/
Sleep 9s
