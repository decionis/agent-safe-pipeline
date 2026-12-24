import { isAbsolute, resolve } from "node:path";
import {
  MAX_POLICY_DAYS,
  newPolicyKeyPem,
  PolicyFileInvalid,
  policyJwks,
  policySigningKey,
  readPolicyFile,
  signPolicy,
  starterPolicy,
} from "../edge/PolicyBundle.js";
import { LOCAL_TENANT_ID } from "../gateway/GatewayConfig.js";
import { ArgumentError, optionValue, parseArguments } from "./Arguments.js";
import type { CliProcess } from "./CliProcess.js";

/** The files `policy init` and `policy sign` read and write when none is named. */
export const POLICY_FILE = "policy.yaml";
export const POLICY_KEY_FILE = "policy.key";
export const POLICY_BUNDLE_FILE = "policy.jws";
export const POLICY_JWKS_FILE = "policy.jwks.json";

/** How long a signed bundle is valid when `--days` says nothing. */
export const DEFAULT_POLICY_DAYS = 90;

const INIT_ARGUMENTS = { valued: ["out"], flags: ["force"] } as const;
const SIGN_ARGUMENTS = { valued: ["key", "out", "jwks", "days", "org"], flags: ["json"] } as const;
const UUID = /^[\da-f]{8}-[\da-f]{4}-[1-8][\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/i;

/** One refusal line on stderr, naming the setting and the reason; never a key. */
function refuse(io: CliProcess, event: string, detail: Record<string, unknown>, code = 2): void {
  io.stderr(`${JSON.stringify({ event, ...detail })}\n`);
  io.exit(code);
}

/**
 * `agentsafe policy init` writes a starter policy; `agentsafe policy sign`
 * signs one for the policy kernel with a key of yours, and writes the JWKS a
 * gateway trusts it through. Nothing here talks to Decionis.
 */
export function runPolicy(io: CliProcess, argv: readonly string[]): void {
  const [sub, ...rest] = argv;
  if (sub === "init") {
    policyInit(io, rest);
    return;
  }
  if (sub === "sign") {
    policySign(io, rest);
    return;
  }
  refuse(io, "POLICY_COMMAND_UNKNOWN", { detail: "agentsafe policy init | policy sign <file>" });
}

function policyInit(io: CliProcess, argv: readonly string[]): void {
  let out: string;
  let force: boolean;
  try {
    const parsed = parseArguments(argv, INIT_ARGUMENTS);
    out = resolve(io.cwd, optionValue(parsed, "out") ?? POLICY_FILE);
    force = parsed.options.get("force") === true;
  } catch (error) {
    const failed = error as ArgumentError;
    refuse(io, "POLICY_ARGUMENTS_INVALID", { code: failed.code, option: failed.option });
    return;
  }
  if (io.files.exists(out) && !force) {
    refuse(io, "POLICY_FILE_EXISTS", { file: out, detail: "pass --force to replace it" }, 1);
    return;
  }
  io.files.write(out, starterPolicy());
  io.stdout(
    [
      `Wrote ${out}: the demo's thresholds as rules you can change.`,
      "",
      "Sign it, then run the gateway on it:",
      `  agentsafe policy sign ${optionPath(io, out)}`,
      `  agentsafe proxy --upstream <url> --policy-bundle ${POLICY_BUNDLE_FILE} --trust-jwks ${POLICY_JWKS_FILE}`,
      "",
    ].join("\n"),
  );
  io.exit(0);
}

function policySign(io: CliProcess, argv: readonly string[]): void {
  let source: string;
  let keyPath: string;
  let out: string;
  let jwksPath: string;
  let days = DEFAULT_POLICY_DAYS;
  let orgId = LOCAL_TENANT_ID;
  let json: boolean;
  try {
    const parsed = parseArguments(argv, SIGN_ARGUMENTS);
    if (parsed.positionals.length > 1) throw new ArgumentError("VALUE_INVALID", "file");
    source = resolve(io.cwd, parsed.positionals[0] ?? POLICY_FILE);
    keyPath = resolve(io.cwd, optionValue(parsed, "key") ?? POLICY_KEY_FILE);
    out = resolve(io.cwd, optionValue(parsed, "out") ?? POLICY_BUNDLE_FILE);
    jwksPath = resolve(io.cwd, optionValue(parsed, "jwks") ?? POLICY_JWKS_FILE);
    const daysText = optionValue(parsed, "days");
    if (daysText !== undefined) {
      if (
        !/^\d{1,3}$/.test(daysText) ||
        Number(daysText) < 1 ||
        Number(daysText) > MAX_POLICY_DAYS
      ) {
        throw new ArgumentError("VALUE_INVALID", "days");
      }
      days = Number(daysText);
    }
    const org = optionValue(parsed, "org");
    if (org !== undefined) {
      if (!UUID.test(org)) throw new ArgumentError("VALUE_INVALID", "org");
      orgId = org.toLowerCase();
    }
    json = parsed.options.get("json") === true;
  } catch (error) {
    const failed = error as ArgumentError;
    refuse(io, "POLICY_ARGUMENTS_INVALID", { code: failed.code, option: failed.option });
    return;
  }
  const text = io.files.read(source);
  if (text === null) {
    refuse(io, "POLICY_FILE_UNREADABLE", { file: source }, 1);
    return;
  }
  let policy: ReturnType<typeof readPolicyFile>;
  try {
    policy = readPolicyFile(text);
  } catch (error) {
    if (!(error instanceof PolicyFileInvalid)) throw error;
    refuse(io, "POLICY_INVALID", { file: source, reason: error.reason }, 1);
    return;
  }
  // A key is made once, readable by its owner only, and never printed.
  let pem = io.files.read(keyPath);
  const created = pem === null;
  if (pem === null) {
    pem = newPolicyKeyPem();
    io.files.write(keyPath, pem, 0o600);
  }
  let key: ReturnType<typeof policySigningKey>;
  try {
    key = policySigningKey(pem);
  } catch (error) {
    if (!(error instanceof PolicyFileInvalid)) throw error;
    refuse(io, "POLICY_KEY_INVALID", { file: keyPath, reason: error.reason }, 1);
    return;
  }
  const signed = signPolicy({
    policy,
    key,
    orgId,
    issuedAt: Date.now() / 1_000,
    days,
  });
  io.files.write(out, `${signed.token}\n`);
  io.files.write(jwksPath, `${JSON.stringify(policyJwks(key), null, 2)}\n`);
  const summary = {
    event: "POLICY_SIGNED",
    bundle: out,
    jwks: jwksPath,
    key: keyPath,
    key_created: created,
    kid: signed.kid,
    bundle_id: signed.bundleId,
    policy_version: signed.version,
    org_id: orgId,
    rules: policy.rules.length,
    expires_at: signed.expiresAt,
    bundle_digest: signed.digest,
  };
  if (json) {
    io.stdout(`${JSON.stringify(summary)}\n`);
  } else {
    io.stdout(
      [
        `Signed ${String(policy.rules.length)} rule${policy.rules.length === 1 ? "" : "s"} from ${source}`,
        `  bundle   ${out} (version ${signed.version}, valid until ${signed.expiresAt})`,
        `  trust    ${jwksPath} (kid ${signed.kid})`,
        `  key      ${keyPath}${created ? " (new; keep it private, readable by you only)" : ""}`,
        "",
        "Run the gateway on it; it starts in shadow, so nothing is refused until you add --mode enforcement:",
        `  agentsafe proxy --upstream <url> --policy-bundle ${optionPath(io, out)} --trust-jwks ${optionPath(io, jwksPath)}`,
        "",
      ].join("\n"),
    );
  }
  io.exit(0);
}

/** A path as the next command line should name it: relative to here when it is under here. */
function optionPath(io: CliProcess, path: string): string {
  const prefix = io.cwd.endsWith("/") ? io.cwd : `${io.cwd}/`;
  return path.startsWith(prefix) && !isAbsolute(path.slice(prefix.length))
    ? path.slice(prefix.length)
    : path;
}
