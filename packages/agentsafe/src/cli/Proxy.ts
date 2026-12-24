import { resolve } from "node:path";
import process from "node:process";
import { Gateway, type GatewayDependencies } from "../gateway/Gateway.js";
import {
  GatewayConfigError,
  GatewayConfigLoader,
  loopbackUpstream,
  type GatewayConfig,
  type GatewayFlags,
} from "../gateway/GatewayConfig.js";
import { GatewayHttpServer } from "../http/GatewayHttpServer.js";
import { packageVersion } from "../Version.js";
import { optionPort, optionValue, parseArguments, type ParsedArguments } from "./Arguments.js";
import type { CliProcess } from "./CliProcess.js";
import { ConfigFileError, loadConfigFile } from "./ConfigFile.js";
import { readCredentials } from "./Credentials.js";

export const PROXY_ARGUMENTS = {
  valued: [
    "upstream",
    "port",
    "listen",
    "mode",
    "failure-policy",
    "authority",
    "config",
    "policy-bundle",
    "trust-jwks",
  ],
  flags: ["verbose", "json"],
} as const;

/**
 * The flags `proxy` and `run` share, in the loader's shape. A policy file's
 * path is resolved against `cwd`, the directory the command was run in.
 */
export function gatewayFlags(parsed: ParsedArguments, cwd: string = process.cwd()): GatewayFlags {
  const upstream = optionValue(parsed, "upstream");
  const port = optionPort(parsed, "port");
  const listen = optionValue(parsed, "listen");
  const mode = optionValue(parsed, "mode");
  const failurePolicy = optionValue(parsed, "failure-policy");
  const authority = optionValue(parsed, "authority");
  const policyBundle = optionValue(parsed, "policy-bundle");
  const trustJwks = optionValue(parsed, "trust-jwks");
  return {
    ...(upstream === undefined ? {} : { upstream }),
    ...(port === undefined ? {} : { port }),
    ...(listen === undefined ? {} : { listen }),
    ...(mode === undefined ? {} : { mode }),
    ...(failurePolicy === undefined ? {} : { failurePolicy }),
    ...(authority === undefined ? {} : { authority }),
    ...(policyBundle === undefined ? {} : { policyBundle: resolve(cwd, policyBundle) }),
    ...(trustJwks === undefined ? {} : { trustJwks: resolve(cwd, trustJwks) }),
    ...(parsed.options.get("verbose") === true ? { verbose: true } : {}),
    ...(parsed.options.get("json") === true ? { json: true } : {}),
  };
}

/** The resolved configuration and the environment the gateway opens its secrets from. */
export interface ResolvedGateway {
  readonly config: GatewayConfig;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly configPath: string | null;
}

/**
 * Resolves the configuration the way every gateway command does: the flags,
 * the environment, the file, the stored login. A stored key is handed to the
 * gateway as if it were in the environment, which is the one place the
 * secret store reads a value from outside production.
 */
export function resolveGateway(io: CliProcess, parsed: ParsedArguments): ResolvedGateway {
  const file = loadConfigFile(io, optionValue(parsed, "config"));
  const credentials = readCredentials(io);
  const config = GatewayConfigLoader.load({
    flags: gatewayFlags(parsed, io.cwd),
    env: io.env,
    file: file.document,
    credentials,
    version: packageVersion(),
  });
  const keyFromLogin =
    credentials !== null &&
    config.authority.kind !== "LOCAL" &&
    !config.authority.ownPolicy &&
    io.env["DECIONIS_API_KEY"] === undefined &&
    io.env["DECIONIS_API_KEY_FILE"] === undefined;
  const env = keyFromLogin ? { ...io.env, DECIONIS_API_KEY: credentials.apiKey } : io.env;
  return { config, env, configPath: file.path };
}

/** The code a gateway refuses to start with when the demo authority would enforce on a real service. */
export const DEMO_ENFORCING = "PROXY_AUTHORITY_DEMO_ENFORCING";

/**
 * The demo authority decides with a synthetic policy that knows nothing of
 * the service behind it, so it enforces only in front of a stand-in on this
 * machine. In front of anything else, in enforcement, whether asked for or by
 * default, the gateway refuses to start; in shadow it changes nothing and
 * starts. The library does not refuse: this is the command's rule.
 */
export function demoEnforcementRefusal(config: GatewayConfig): GatewayConfigError | null {
  if (config.authority.kind !== "LOCAL" || config.authority.mode !== "ENFORCEMENT") return null;
  if (loopbackUpstream(config.upstream.url)) return null;
  return new GatewayConfigError(
    DEMO_ENFORCING,
    "authority.mode",
    "the local demo authority's synthetic policy enforces only in front of a loopback stand-in",
  );
}

/** Whether the process should speak JSON: asked for, or running where a log pipeline listens. */
export function speaksJson(io: CliProcess, argv: readonly string[]): boolean {
  return (
    argv.includes("--json") ||
    io.env["AGENTSAFE_LOG_FORMAT"]?.trim().toLowerCase() === "json" ||
    io.env["NODE_ENV"] === "production"
  );
}

/**
 * A refusal to start as one JSON line, in the executor's own shape, for a
 * container or a service whose logs are lines: the code and the setting,
 * never a value.
 */
export function refusalLine(error: unknown): string {
  const reason =
    error instanceof GatewayConfigError || error instanceof ConfigFileError
      ? error.message
      : error instanceof Error
        ? error.message
        : "UNKNOWN";
  return `${JSON.stringify({ event: "REFUSED_TO_START", reason })}\n`;
}

/** An upstream refused for its form rather than its host: a URL without a scheme reads as one. */
const UPSTREAM_NOT_A_URL =
  /^CONFIG_INVALID: upstream \((?:http or https|an absolute http\(s\) URL)\)$/;

/** A refusal to start, on one line that names the setting and never a value. */
export function explainRefusal(error: unknown): string {
  if (error instanceof GatewayConfigError) {
    const hint =
      error.code === "CONFIG_MISSING" && error.setting === "DECIONIS_API_KEY"
        ? "\n\nRun agentsafe login, set DECIONIS_API_KEY, run without a key for the local demo authority, or decide with your own policy (agentsafe policy init, then policy sign)."
        : error.code === "CONFIG_MISSING" && error.setting === "upstream"
          ? "\n\nName the service to protect: agentsafe proxy --upstream http://localhost:3000"
          : UPSTREAM_NOT_A_URL.test(error.message)
            ? "\n\nGive the whole URL, e.g. --upstream http://localhost:4100"
            : error.code === DEMO_ENFORCING
              ? "\n\nConnect Decionis to enforce (agentsafe login), enforce your own signed policy (agentsafe policy init, then policy sign and --policy-bundle), or run --mode SHADOW to see what it would decide while every request goes through."
              : "";
    return `AgentSafe refused to start.\n\n${error.message}${hint}\n`;
  }
  if (error instanceof ConfigFileError) {
    return `AgentSafe refused to start.\n\n${error.code}: ${error.path}\n`;
  }
  const message = error instanceof Error ? error.message : "UNKNOWN";
  return `AgentSafe refused to start.\n\n${message}\n`;
}

/**
 * `agentsafe proxy` and `agentsafe run`: the gateway as a process. The
 * configuration is resolved, the gateway assembled, the listener bound, the
 * banner printed; `SIGTERM` and `SIGINT` stop the listener with a grace
 * period, close the gateway and exit 0.
 */
export async function runProxy(
  io: CliProcess,
  argv: readonly string[],
  dependencies: GatewayDependencies = {},
): Promise<void> {
  const refuse = (error: unknown): string =>
    speaksJson(io, argv) ? refusalLine(error) : explainRefusal(error);
  let resolved: ResolvedGateway;
  let parsed: ParsedArguments;
  try {
    parsed = parseArguments(argv, PROXY_ARGUMENTS);
    resolved = resolveGateway(io, parsed);
    const demo = demoEnforcementRefusal(resolved.config);
    if (demo !== null) throw demo;
  } catch (error) {
    io.stderr(refuse(error));
    io.exit(2);
    return;
  }
  const { config, env } = resolved;
  let gateway: Gateway;
  try {
    gateway = await Gateway.create(config, {
      env,
      io: {
        stdout: (line) => io.stdout(`${line}\n`),
        stderr: (line) => io.stderr(`${line}\n`),
        color: io.color && config.output.format === "HUMAN",
      },
      version: packageVersion(),
      ...dependencies,
    });
  } catch (error) {
    io.stderr(refuse(error));
    io.exit(1);
    return;
  }
  const server = new GatewayHttpServer(gateway, {
    metricsToken: env["AGENTSAFE_METRICS_TOKEN"] ?? null,
  });
  let address;
  try {
    address = await server.listen(config.listen.port, config.listen.host);
  } catch (error) {
    await gateway.close();
    const code = (error as { code?: string }).code ?? "LISTEN_FAILED";
    io.stderr(
      speaksJson(io, argv)
        ? refusalLine(new Error(`${code}: ${config.listen.host}:${config.listen.port}`))
        : `AgentSafe refused to start.\n\n${code}: ${config.listen.host}:${config.listen.port}${
            code === "EADDRINUSE"
              ? "\n\nAnother process holds the port; choose one with --port."
              : ""
          }\n`,
    );
    io.exit(1);
    return;
  }
  const host = address.address.includes(":") ? `[${address.address}]` : address.address;
  gateway.started(`http://${host}:${address.port}`);
  let stopping = false;
  const stop = (signal: string): void => {
    if (stopping) return;
    stopping = true;
    gateway.stopped(signal);
    void server
      .close()
      .then(() => gateway.close())
      .then(() => io.exit(0));
  };
  io.onSignal("SIGTERM", () => stop("SIGTERM"));
  io.onSignal("SIGINT", () => stop("SIGINT"));
}
