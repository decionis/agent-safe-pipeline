import { basename, join } from "node:path";
import { parse as parseYaml } from "yaml";
import {
  ACTION_NAME,
  CONSEQUENTIAL_METHODS,
  renderConfigFile,
  type ConsequentialMethod,
  type GatewayMode,
  type RouteConfig,
} from "../gateway/GatewayConfig.js";
import {
  optionPort,
  optionValue,
  parseArguments,
  ArgumentError,
  type ParsedArguments,
} from "./Arguments.js";
import type { CliProcess } from "./CliProcess.js";
import { DEFAULT_CONFIG_FILE } from "./ConfigFile.js";
import { invocationCommand } from "./Invocation.js";
import { readWorkspaceMode, type WorkspaceMode } from "./WorkspaceMode.js";

export const INIT_ARGUMENTS = {
  valued: ["upstream", "port", "mode", "config"],
  flags: ["force"],
} as const;

const OPENAPI_FILES = ["openapi.yaml", "openapi.yml", "openapi.json"];
const MAX_OPENAPI_BYTES = 4 * 1024 * 1024;
const MAX_ROUTES = 200;
const DEFAULT_UPSTREAM = "http://localhost:3000";
/** What a `package.json` script says about the port the app listens on, when it says. */
const PORT_HINT = /(?:\bPORT=|--port[ =]|\s-p )(\d{2,5})\b/;

/**
 * The mode `init` writes. Shadow unless enforcement is asked for by name:
 * the upstream `init` finds is often the real service, and the demo
 * policy, or a policy not yet tested in shadow, must not refuse its
 * traffic. Any other value is refused rather than read as either.
 */
export function initMode(value: string | undefined): GatewayMode {
  const mode = value?.trim().toUpperCase();
  if (mode === undefined) return "SHADOW";
  if (mode === "SHADOW" || mode === "ENFORCEMENT") return mode;
  throw new ArgumentError("VALUE_INVALID", "--mode");
}

/** What `init` learned about the directory, and wrote. */
export interface InitReport {
  readonly path: string;
  readonly upstream: string;
  readonly routes: readonly RouteConfig[];
  readonly source: "flag" | "package.json" | "default";
  readonly openapi: string | null;
}

/** An OpenAPI operationId as an action name, or a name from the path and method. */
export function actionNameFrom(
  operationId: unknown,
  path: string,
  method: ConsequentialMethod,
): string {
  if (typeof operationId === "string") {
    let candidate = operationId
      .trim()
      .replace(/([a-z0-9])([A-Z])/g, "$1.$2")
      .toLowerCase()
      .replace(/[^a-z0-9._:-]+/g, ".")
      .replace(/^[^a-z]+/, "")
      .slice(0, 120);
    // A trailing separator names nothing; a scan from the end drops them all.
    let end = candidate.length;
    while (end > 0 && "._:-".includes(candidate[end - 1] ?? "")) end -= 1;
    candidate = candidate.slice(0, end);
    if (ACTION_NAME.test(candidate)) return candidate;
  }
  const segments = path
    .split("/")
    .filter((segment) => segment !== "" && !segment.startsWith("{") && !segment.startsWith(":"))
    .map((segment) => segment.toLowerCase().replace(/[^a-z0-9]+/g, "-"))
    .filter((segment) => /^[a-z]/.test(segment));
  const resource = segments.at(-1) ?? "http";
  const verb = method === "POST" ? "create" : method === "DELETE" ? "delete" : "update";
  return `${resource}.${verb}`;
}

/**
 * The consequential operations an OpenAPI document declares, as routes. A
 * document that is not one, or that has none, yields no routes; the file
 * is a hint, never a requirement.
 */
export function routesFromOpenApi(text: string): readonly RouteConfig[] {
  let document: unknown;
  try {
    document = parseYaml(text, { maxAliasCount: 100, uniqueKeys: false });
  } catch {
    return [];
  }
  const paths = (document as { paths?: unknown } | null)?.paths;
  if (paths === null || typeof paths !== "object" || Array.isArray(paths)) return [];
  const routes: RouteConfig[] = [];
  for (const [rawPath, item] of Object.entries(paths as Record<string, unknown>)) {
    if (!rawPath.startsWith("/") || item === null || typeof item !== "object") continue;
    const path = rawPath
      .split("/")
      .map((segment) => (segment.startsWith("{") && segment.endsWith("}") ? "*" : segment))
      .join("/")
      .slice(0, 500);
    for (const method of CONSEQUENTIAL_METHODS) {
      const operation = (item as Record<string, unknown>)[method.toLowerCase()];
      if (operation === undefined || operation === null || typeof operation !== "object") continue;
      routes.push({
        path,
        action: actionNameFrom((operation as { operationId?: unknown }).operationId, path, method),
        methods: [method],
      });
      if (routes.length >= MAX_ROUTES) return routes;
    }
  }
  return routes;
}

/** The upstream a `package.json` script implies, or null. */
export function upstreamFromPackage(text: string | null): string | null {
  if (text === null) return null;
  let manifest: unknown;
  try {
    manifest = JSON.parse(text);
  } catch {
    return null;
  }
  const scripts = (manifest as { scripts?: unknown } | null)?.scripts;
  if (scripts === null || typeof scripts !== "object") return null;
  for (const name of ["dev", "start", "serve"]) {
    const script = (scripts as Record<string, unknown>)[name];
    const port = typeof script === "string" ? PORT_HINT.exec(script)?.[1] : undefined;
    if (port !== undefined) return `http://localhost:${port}`;
  }
  return null;
}

/**
 * `agentsafe init`: writes the smallest working configuration into the
 * current directory, and looks around first. A `package.json` whose scripts
 * name a port gives the upstream; an OpenAPI document gives the routes. It
 * modifies no application code and refuses to overwrite a file it finds.
 */
export function runInit(io: CliProcess, argv: readonly string[]): InitReport | null {
  let parsed;
  try {
    parsed = parseArguments(argv, INIT_ARGUMENTS);
    initMode(optionValue(parsed, "mode"));
  } catch (error) {
    io.stderr(`${error instanceof ArgumentError ? error.message : "ARGUMENTS_INVALID"}\n`);
    io.exit(2);
    return null;
  }
  const target = optionValue(parsed, "config") ?? join(io.cwd, DEFAULT_CONFIG_FILE);
  return writeInit(io, parsed, target);
}

/** The opt-in runs only when creating a new config. Keep the synchronous runInit API intact. */
export async function runInitCommand(
  io: CliProcess,
  argv: readonly string[],
): Promise<InitReport | null> {
  if (!argv.includes("--workspace-default")) return runInit(io, argv);
  let parsed;
  try {
    parsed = parseArguments(argv, {
      valued: INIT_ARGUMENTS.valued,
      flags: [...INIT_ARGUMENTS.flags, "workspace-default"],
    });
    if (!parsed.options.has("workspace-default")) return runInit(io, argv);
    if (parsed.options.has("force") || parsed.options.has("mode"))
      throw new ArgumentError(
        "VALUE_INVALID",
        "--workspace-default cannot be combined with --force or --mode",
      );
    optionPort(parsed, "port");
  } catch (error) {
    io.stderr(`${error instanceof ArgumentError ? error.message : "ARGUMENTS_INVALID"}\n`);
    io.exit(2);
    return null;
  }
  const target = optionValue(parsed, "config") ?? join(io.cwd, "agentsafe.workspace.yaml");
  if (
    !target.trim() ||
    basename(target).toLowerCase() === DEFAULT_CONFIG_FILE ||
    io.files.exists(target) ||
    !io.files.create
  ) {
    io.stderr("Choose a fresh, explicitly loaded config file for --workspace-default.\n");
    io.exit(1);
    return null;
  }
  let workspace: WorkspaceMode;
  try {
    workspace = await readWorkspaceMode(io);
  } catch {
    io.stderr(
      "Could not read the workspace default. Check the runtime key, authority endpoint and tenant.\n",
    );
    io.exit(1);
    return null;
  }
  return writeInit(io, parsed, target, workspace);
}

function writeInit(
  io: CliProcess,
  parsed: ParsedArguments,
  target: string,
  workspace?: WorkspaceMode,
): InitReport | null {
  if (io.files.exists(target) && parsed.options.get("force") !== true) {
    io.stderr(
      workspace
        ? "Choose a fresh config file for --workspace-default.\n"
        : `${target} exists; pass --force to replace it.\n`,
    );
    io.exit(1);
    return null;
  }
  let upstream = optionValue(parsed, "upstream");
  let source: InitReport["source"] = "flag";
  if (upstream === undefined) {
    const hinted = upstreamFromPackage(io.files.read(join(io.cwd, "package.json")));
    upstream = hinted ?? DEFAULT_UPSTREAM;
    source = hinted === null ? "default" : "package.json";
  }
  const port = optionPort(parsed, "port") ?? 8080;
  const mode: GatewayMode = workspace?.mode ?? initMode(optionValue(parsed, "mode"));
  let routes: readonly RouteConfig[] = [];
  let openapi: string | null = null;
  for (const name of OPENAPI_FILES) {
    const text = io.files.read(join(io.cwd, name));
    if (text === null || Buffer.byteLength(text, "utf8") > MAX_OPENAPI_BYTES) continue;
    routes = routesFromOpenApi(text);
    openapi = name;
    break;
  }
  const text = renderConfigFile({
    upstream,
    listen: `127.0.0.1:${port}`,
    mode,
    routes,
    ...(workspace ? { workspace } : {}),
  });
  if (workspace) {
    try {
      if (!io.files.create) throw new Error("EXCLUSIVE_CREATE_UNAVAILABLE");
      io.files.create(target, text);
    } catch {
      io.stderr("Could not create a fresh workspace config at the selected path.\n");
      io.exit(1);
      return null;
    }
  } else {
    io.files.write(target, text);
  }
  const report: InitReport = { path: target, upstream, routes, source, openapi };
  io.stdout(
    [
      `Wrote ${target}`,
      "",
      `Upstream     ${upstream}${source === "package.json" ? " (from package.json)" : source === "default" ? " (default; edit gateway.upstream)" : ""}`,
      `Routes       ${routes.length === 0 ? "none named; every POST, PUT, PATCH and DELETE is governed" : `${routes.length} from ${openapi ?? "the document"}`}`,
      `Mode         ${mode === "SHADOW" ? "SHADOW: every request reaches the upstream; what would have been decided is recorded" : mode}`,
      "",
      "Next:",
      `  ${invocationCommand(io.env)} proxy --config ${target}`,
      `  curl -X POST http://127.0.0.1:${port}/payments -H 'content-type: application/json' -d '{"amount": 500}'`,
      ...(mode === "SHADOW" && !workspace
        ? [
            "",
            "Enforce once the shadow record shows the decisions you expect: set authority.mode to",
            `enforcement in ${basename(target)}, or write it with --mode enforcement.`,
          ]
        : []),
      "",
    ].join("\n"),
  );
  return report;
}
