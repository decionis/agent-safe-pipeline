/** The commands, one line each; the reference page carries the rest. */
export function usage(version: string): string {
  return [
    `agentsafe ${version}`,
    "Your agents act only within the authority you delegate, and every decision leaves a record an auditor can check.",
    "",
    "Usage: agentsafe <command> [options]",
    "",
    "Gateway",
    "  init                 Write agentsafe.yaml for this directory",
    "                       --workspace-default pins the runtime key's workspace mode in a fresh named config",
    "  proxy                Run the gateway (--upstream URL, --port N, --mode SHADOW|ENFORCEMENT)",
    "  run                  Run the gateway from agentsafe.yaml (same command, file first)",
    "  intercept            Run the transparent interceptor: observe every destination, govern the listed ones",
    "  host                 Serve hosted gateways from a registry (--registry FILE, --tenant ID)",
    "  mcp                  Govern an MCP server's tools: an MCP server on stdio in front of it",
    "                       (--mode SHADOW|ENFORCEMENT --profile FILE [--read TOOL]... -- <server command>,",
    "                       or --upstream URL [--upstream-credential HEADER=FILE] for streamable HTTP;",
    "                       --actor ID names the intent's actor (else AGENTSAFE_MCP_ACTOR, else mcp-agent);",
    "                       --tenant UUID names the key's Decionis organization (else DECIONIS_TENANT_ID);",
    "                       --subject ID is the session subject a governed tool's subject argument must name;",
    "                       --presence-managed holds a call a person must approve, and runs it once approved",
    "                       when the agent makes the same call again (else AGENTSAFE_PRESENCE_MANAGED);",
    "                       --evidence-file PATH appends every line for the operator to a file as well",
    "                       (else AGENTSAFE_EVIDENCE_FILE);",
    "                       --discover prints a profile skeleton of the server's tools;",
    "                       --demo fronts a built-in synthetic server: nothing to install or configure)",
    "  connector            Connect one fixed TCP resource outbound (--gateway URL, --route ID, --target IP:port, --credential-file FILE)",
    "  tunnel               Open a TCP resource on 127.0.0.1 (--gateway URL, --route ID, --target IP:port, --credential-file FILE, --port N)",
    "  tcp-broker           Run the internal hosted TCP rendezvous broker (operator only)",
    "  status               Ask a running gateway what it is doing",
    "  doctor               Check the binary, configuration, upstream, Decionis and credentials",
    "  identity             Print which enforcement boundary this process is",
    "  test                 Show what reaches a target without the boundary and what enforcement prevents",
    "  accept --plan FILE   Run an acceptance plan against the deployed gateway, from the agent's zone,",
    "                       and write the report the gateway signs (--token-file FILE [--out FILE])",
    "  config               Print the effective configuration and where each setting came from",
    "  login | logout       Store or remove a Decionis key for this user (--provision mints a free workspace)",
    "  version              Print the version",
    "",
    "Evidence",
    "  dossier <id> [--out FILE] [--json]  Save a signed Decision Dossier and print the command that",
    "                       checks it (--json prints one line)",
    "  verify chain [file]  Verify a log's hash chains offline",
    "  verify bundle <dir>  Verify an evidence bundle offline",
    "  verify intent <path> Check Agent-Safe Intent vectors, or hash a binding, offline",
    "  verify acceptance <report> --key FILE  Check an acceptance report offline",
    "                       ([--current --gateway URL] to compare it with the running gateway)",
    "",
    "API profiles and actions",
    "  profile list         Name the API intent profiles this build governs by",
    "  profile openapi <id> --server URL  Write a profile as the OpenAPI document of an AgentCore",
    "                       Gateway target whose server is this gateway ([--prefix TEMPLATE])",
    "  actions manifest     Write the action space this build runs as agent-safe.actions/1",
    "                       (--family forward|banking|cards|evm, --api ID, --mcp FILE, repeatable;",
    "                       --gateway for what this gateway configuration loads; [--digest])",
    "",
    "Policy authoring",
    "  policy init          Write a starter policy, policy.yaml, for the policy kernel to decide with (--out FILE)",
    "  policy sign [file]   Sign a policy with your own key for the gateway (--key FILE --out FILE --jwks FILE",
    "                       --days N --org UUID); run it with proxy or mcp --policy-bundle FILE --trust-jwks FILE",
    "  records upload <file.jsonl>  Send records for Decionis to author a policy from",
    "                       (--kind transaction|event|audit --platform NAME --from ISO --to ISO",
    "                        [--domain commerce] [--policy ID] [--total N] [--truncated] [--json])",
    "",
    "Trusted executor",
    "  serve                Run the proposal executor from the environment",
    "  probe-containment    Report whether a system of record answers the agent zone",
    "  edge usage-report    Count a month's edge decisions from a log and sign the report (--send)",
    "  edge verify-usage-report <report>  Check a usage report's signature and recount it",
    "  edge usage-key       Print the usage-report key's kid and public JWK (--register registers it)",
    "  edge record-key      Print the native-record key's kid and public JWK (--register registers it)",
    "  edge replay-schema   Print the DDL for the shared Postgres replay store",
    "  cards holds-schema   Print the DDL for the shared Postgres card hold store",
    "",
    "  test [name=host:port]...  also dials each real target: does it answer without the gateway?",
    "  test --hosted        the same requests with Decionis deciding, in shadow, against your workspace",
    "",
    "Options shared by proxy, run, status, doctor and config:",
    "  --config <file>  --upstream <url>  --port <n>  --listen <host:port>",
    "  --mode <SHADOW|ENFORCEMENT>  --failure-policy <failClosed|failOpen>",
    "  --authority <local|decionis|edge>  --verbose  --json",
    "  --policy-bundle <file>  --trust-jwks <file>  (your own signed policy; no Decionis key)",
    "",
    "Precedence: flags, then environment, then the file, then defaults.",
    "",
  ].join("\n");
}

/** The commands spelled two ways, by the name their usage lines use. */
const HELP_ALIASES: Readonly<Record<string, string>> = {
  gateway: "proxy",
  "verify-chain": "verify chain",
  "verify-bundle": "verify bundle",
  "verify-intent": "verify intent",
  "verify-acceptance": "verify acceptance",
};

/** The commands that take the options shared by the gateway commands. */
const SHARED_OPTIONS = new Set(["proxy", "run", "status", "doctor", "config"]);

/** The command line a usage line belongs to: itself, or the line its continuation follows. */
function entryOf(lines: readonly string[], index: number): string {
  let at = index;
  // A command's line starts two spaces in; its continuation lines further.
  while ((lines[at] as string).startsWith("   ")) at -= 1;
  return lines[at] as string;
}

/** Whether a usage line is the command's own line: `login | logout` is both commands'. */
function namesCommand(line: string, command: string): boolean {
  const entry = /^ {2}(\S.*?)(?: {2}|$)/.exec(line);
  return (
    entry !== null &&
    (entry[1] as string)
      .split(" | ")
      .some((name) => name === command || name.startsWith(`${command} `))
  );
}

/**
 * One command's lines of the usage, `words` being the command as typed (`mcp`,
 * `verify chain`, `edge usage-report`), with the shared options where they
 * apply; null when the usage names no such command.
 */
export function commandUsage(version: string, words: string, text = usage(version)): string | null {
  const command = HELP_ALIASES[words] ?? words;
  const lines = text.split("\n");
  const picked = lines.filter((_, index) => namesCommand(entryOf(lines, index), command));
  if (picked.length === 0) return null;
  if (SHARED_OPTIONS.has(command)) {
    const from = lines.findIndex((line) => line.startsWith("Options shared by"));
    picked.push("", ...lines.slice(from, from + 7));
  }
  return [`agentsafe ${version}`, "", ...picked, "", "Every command: agentsafe help", ""].join(
    "\n",
  );
}

/**
 * The usage `agentsafe <command> --help` (or `-h`) prints: the lines of the
 * subcommand named first when the usage has them (`edge usage-report`), else
 * the command's. Null when the arguments do not ask for help before any `--`
 * (what follows `--` is another program's), or the usage names no such command.
 */
export function helpFor(version: string, command: string, argv: readonly string[]): string | null {
  const end = argv.indexOf("--");
  const own = end === -1 ? argv : argv.slice(0, end);
  if (!own.some((argument) => argument === "--help" || argument === "-h")) return null;
  return commandUsage(version, `${command} ${own[0] as string}`) ?? commandUsage(version, command);
}
