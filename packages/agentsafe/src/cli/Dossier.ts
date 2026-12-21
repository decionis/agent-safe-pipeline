/**
 * `agentsafe dossier <dossier-id> [--out <file>] [--json]`: fetches one
 * signed Decision Dossier with this machine's Decionis key, saves the signed
 * payload, and prints the command that checks its signature with nothing but
 * public keys. The key, the organization and the endpoint are resolved as
 * `agentsafe test --hosted` resolves them: the `DECIONIS_*` variables, else
 * the stored login. The signature check is `@decionis/verify`'s, run by the
 * person who holds the file; this command fetches, saves and shows the
 * proof, and verifies nothing itself.
 */
import { resolve } from "node:path";
import {
  fetchSignedDossier,
  type DossierFetchError,
  printSignedDossier,
  type SignedDossierSummary,
} from "@decionis/agent-safe-pipeline";
import { hostedConfig, type HostedTestError } from "../gateway/HostedBoundaryTest.js";
import { packageVersion } from "../Version.js";
import { ArgumentError, optionValue, parseArguments } from "./Arguments.js";
import type { CliProcess } from "./CliProcess.js";
import { readCredentials } from "./Credentials.js";
import { invocationCommand } from "./Invocation.js";

/** The published verifier the printed command runs; `--file` and `--jwks` are its options. */
export const DOSSIER_VERIFIER = "@decionis/verify@0.16.0";

export const DOSSIER_ARGUMENTS = { valued: ["out"], flags: ["json"] } as const;

/** The path a proof bundle names its keys at, relative to the authority's origin. */
const JWKS_PATH = "/.well-known/decision-dossier-jwks.json";
const DOSSIER_ID = /^[\w-]{1,200}$/;
/** How the local demo authority's dossier ids begin (`synthetic-dossier-2`). */
const SYNTHETIC_PREFIX = "synthetic-";
/** What the configuration needs for an upstream; this command forwards nothing to it. */
const NO_UPSTREAM = "http://127.0.0.1:9";

/** A JSON value read along a path; a step that is not there reads as undefined. */
type Tree = { readonly [key: string]: Tree } | undefined;

/**
 * Where the keys that signed the record are published, as `@decionis/verify`
 * finds them: the bundle's absolute `public_jwks_url`, else its
 * `public_jwks_path` against the authority, else the authority's own path.
 */
export function dossierJwksUrl(payload: unknown, endpoint: string): string {
  const policy = (payload as Tree)?.["integrity"]?.["proof_bundle"]?.["rotation_policy"];
  const absolute: unknown = policy?.["public_jwks_url"];
  if (typeof absolute === "string" && absolute.startsWith("https://")) return absolute;
  if ((policy?.["public_jwks_path"] as unknown) === JWKS_PATH)
    return new URL(JWKS_PATH, `${endpoint}/`).href;
  return `${endpoint}/v1${JWKS_PATH}`;
}

/** A path as one shell word: bare when it is safe, else single-quoted. */
export function shellWord(text: string): string {
  return /^[\w@%+=:,./-]+$/.test(text) ? text : `'${text.replaceAll("'", `'\\''`)}'`;
}

/** The command that checks the saved record's signature with public keys alone. */
export function verifyCommand(path: string, jwks: string): string {
  return `npx -y ${DOSSIER_VERIFIER} --file ${shellWord(path)} --jwks ${shellWord(jwks)}`;
}

function fetchFailure(code: DossierFetchError["code"], id: string, endpoint: string): string {
  switch (code) {
    case "DOSSIER_NOT_FOUND":
      return `no dossier ${id} in this workspace`;
    case "DOSSIER_REFUSED":
      return `this key cannot read dossier ${id}`;
    case "DOSSIER_TIMED_OUT":
      return `Decionis did not answer in time at ${endpoint}`;
    case "DOSSIER_RESPONSE_INVALID":
      return `Decionis's answer for ${id} held no signed dossier`;
    default:
      return `Decionis is unavailable at ${endpoint}`;
  }
}

export async function runDossier(io: CliProcess, argv: readonly string[]): Promise<void> {
  const json = argv.includes("--json");
  const command = invocationCommand(io.env);
  const fail = (exit: 1 | 2, event: string, detail: string): void => {
    io.stderr(json ? `${JSON.stringify({ event, detail })}\n` : `${detail}\n`);
    io.exit(exit);
  };

  let id: string;
  let out: string | undefined;
  try {
    const parsed = parseArguments(argv, DOSSIER_ARGUMENTS);
    if (parsed.positionals.length !== 1) throw new ArgumentError("VALUE_REQUIRED", "dossier-id");
    id = parsed.positionals[0] as string;
    out = optionValue(parsed, "out");
  } catch (error) {
    const { code, option } = error as ArgumentError;
    fail(
      2,
      "DOSSIER_USAGE",
      `${code}: ${option}; usage: ${command} dossier <dossier-id> [--out <file>] [--json]`,
    );
    return;
  }
  if (!DOSSIER_ID.test(id)) {
    fail(
      2,
      "DOSSIER_ID_INVALID",
      `not a dossier id: ${JSON.stringify(id)} (letters, digits, _ and -, up to 200)`,
    );
    return;
  }
  // The local demo authority numbers its records `synthetic-…` and signs none, so no key can fetch one.
  if (id.startsWith(SYNTHETIC_PREFIX)) {
    fail(
      2,
      "DOSSIER_SYNTHETIC",
      `${id} came from the local demo authority, which signs nothing, so it has no Decionis Dossier; for a signed one, run ${command} login --provision, then ${command} test --hosted`,
    );
    return;
  }
  const path = resolve(io.cwd, out ?? `dossier-${id}.json`);
  if (io.files.exists(path)) {
    fail(2, "DOSSIER_FILE_EXISTS", `${path} exists; remove it or name another file with --out`);
    return;
  }

  let authority: {
    endpoint: string;
    tenantId: string;
    allowInsecureLoopback: boolean;
    timeoutMs: number;
  };
  let apiKey: string;
  try {
    const resolved = hostedConfig(
      { credentials: readCredentials(io), env: io.env, version: packageVersion() },
      NO_UPSTREAM,
    );
    authority = resolved.config.authority;
    const keyFile = io.env["DECIONIS_API_KEY_FILE"];
    const fromFile =
      keyFile === undefined ? undefined : io.files.read(resolve(io.cwd, keyFile))?.trim();
    // The environment's key wins over the file, the file over the login, as for `proxy`.
    const key = resolved.env["DECIONIS_API_KEY"] || fromFile;
    if (!key) {
      fail(
        2,
        "DOSSIER_KEY_UNREADABLE",
        keyFile === undefined
          ? "DECIONIS_API_KEY is empty"
          : `cannot read a key from DECIONIS_API_KEY_FILE (${keyFile})`,
      );
      return;
    }
    apiKey = key;
  } catch (error) {
    const refusal = error as HostedTestError;
    fail(
      2,
      `DOSSIER_${refusal.code}`,
      refusal.code === "NO_LOGIN"
        ? `no Decionis key: run ${command} login --provision for a free workspace, or ${command} login with your organization's key`
        : refusal.detail,
    );
    return;
  }

  let fetched: { readonly summary: SignedDossierSummary; readonly body: unknown };
  try {
    fetched = await fetchSignedDossier({
      baseUrl: authority.endpoint,
      apiKey,
      tenantId: authority.tenantId,
      dossierId: id,
      allowInsecureLoopback: authority.allowInsecureLoopback,
      timeoutMs: authority.timeoutMs,
      fetch: io.fetch,
      source: { example: `agentsafe-dossier@${packageVersion()}` },
    });
  } catch (error) {
    // Nothing else is thrown there: the endpoint was normalized when the configuration was read.
    const { code } = error as DossierFetchError;
    fail(1, code, fetchFailure(code, id, authority.endpoint));
    return;
  }

  // The signed payload is what `@decionis/verify --file` reads; the envelope around it is not signed.
  const payload = (fetched.body as { dossier: { dossier_payload: unknown } }).dossier
    .dossier_payload;
  try {
    io.files.write(path, `${JSON.stringify(payload, null, 2)}\n`, 0o600);
  } catch (error) {
    fail(
      1,
      "DOSSIER_WRITE_FAILED",
      `cannot write ${path} (${(error as { code?: string }).code ?? "error"})`,
    );
    return;
  }

  const jwks = dossierJwksUrl(payload, authority.endpoint);
  const verify = verifyCommand(path, jwks);
  if (json) {
    io.stdout(`${JSON.stringify({ dossier: fetched.summary, saved: path, jwks, verify })}\n`);
  } else {
    printSignedDossier(fetched.summary, { out: { write: (text: string) => io.stdout(text) } });
    io.stdout(`  saved: ${path}\n\nCheck its signature with public keys alone:\n  ${verify}\n`);
  }
  io.exit(0);
}
