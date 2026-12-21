import { describe, expect, it } from "vitest";
import { writeCredentials } from "../../src/cli/Credentials.js";
import {
  DOSSIER_VERIFIER,
  dossierJwksUrl,
  runDossier,
  shellWord,
  verifyCommand,
} from "../../src/cli/Dossier.js";
import { commandUsage, helpFor, usage } from "../../src/cli/Help.js";
import { packageVersion } from "../../src/Version.js";
import { fakeProcess } from "../support/GatewayHarness.js";

const LOOPBACK_ORIGIN = "http://127.0.0.1";
const BASE = `${LOOPBACK_ORIGIN}:8443`;
const ORG = "00000000-0000-4000-8000-000000000003";
const ID = "fixture_dossier_7";
const JWKS = `${BASE}/.well-known/decision-dossier-jwks.json`;
const SAVED = `/work/dossier-${ID}.json`;

const ENV = {
  DECIONIS_API_KEY: "synthetic-key-0001",
  DECIONIS_TENANT_ID: ORG,
  DECIONIS_API_URL: BASE,
  DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
};

const PAYLOAD = {
  dossier_id: ID,
  generated_at: "2026-09-18T00:00:00.000Z",
  routing_decision: { outcome: "ALLOW" },
  portable_artifact: { issuer_context: { tier: "provisional_anonymous" } },
  integrity: {
    proof_bundle: {
      algorithm: "Ed25519",
      key_id: "synthetic-proof-key-1",
      issued_at: "2026-09-18T00:00:01.000Z",
      artifacts: [{}, {}, {}],
      rotation_policy: { public_jwks_path: "/.well-known/decision-dossier-jwks.json" },
    },
  },
};
const BODY = JSON.stringify({ service: "decionis", dossier: { dossier_payload: PAYLOAD } });

interface Call {
  readonly url: string;
  readonly headers: Record<string, string>;
}

function answering(status: number, body = BODY): { fetch: typeof fetch; calls: Call[] } {
  const calls: Call[] = [];
  const fetch: typeof globalThis.fetch = ((url: string, init: RequestInit) => {
    calls.push({ url, headers: init.headers as Record<string, string> });
    return Promise.resolve(new Response(body, { status }));
  }) as unknown as typeof globalThis.fetch;
  return { fetch, calls };
}

async function run(
  argv: readonly string[],
  options: Parameters<typeof fakeProcess>[0] = {},
): Promise<ReturnType<typeof fakeProcess>> {
  const io = fakeProcess({ env: ENV, ...options });
  await runDossier(io, argv);
  return io;
}

describe("agentsafe dossier", () => {
  it("saves the signed payload, readable by this user alone, and prints the command that checks it", async () => {
    const { fetch, calls } = answering(200);
    const io = await run([ID], { fetch });
    expect(io.exits).toEqual([0]);
    expect(io.err).toEqual([]);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(`${BASE}/v1/protocol/dossiers/${ID}?org_id=${ORG}`);
    expect(calls[0]?.headers["authorization"]).toBe("Bearer synthetic-key-0001");
    expect(calls[0]?.headers["user-agent"]).toContain(
      `example=agentsafe-dossier@${packageVersion()}`,
    );
    expect(io.stored.get(SAVED)).toEqual({
      text: `${JSON.stringify(PAYLOAD, null, 2)}\n`,
      mode: 0o600,
    });
    expect(io.out.join("")).toBe(
      [
        `signed dossier: ${ID} (${String(Buffer.byteLength(BODY))} bytes, ALLOW)`,
        "  Ed25519 by key synthetic-proof-key-1 at 2026-09-18T00:00:01.000Z, 3 signed artifact(s)",
        "  issuer: provisional_anonymous (a workspace without an account; claim it to keep it)",
        `  saved: ${SAVED}`,
        "",
        "Check its signature with public keys alone:",
        `  npx -y @decionis/verify@0.16.0 --file ${SAVED} --jwks ${JWKS}`,
        "",
      ].join("\n"),
    );
  });

  it("prints one line with --json", async () => {
    const io = await run([ID, "--json"], answering(200));
    expect(io.exits).toEqual([0]);
    expect(io.out).toHaveLength(1);
    expect(io.out[0]?.endsWith("}\n")).toBe(true);
    expect(JSON.parse(io.out[0] as string)).toEqual({
      dossier: {
        dossierId: ID,
        outcome: "ALLOW",
        generatedAt: "2026-09-18T00:00:00.000Z",
        algorithm: "Ed25519",
        keyId: "synthetic-proof-key-1",
        issuedAt: "2026-09-18T00:00:01.000Z",
        artifacts: 3,
        issuerTier: "provisional_anonymous",
        bytes: Buffer.byteLength(BODY),
      },
      saved: SAVED,
      jwks: JWKS,
      verify: `npx -y @decionis/verify@0.16.0 --file ${SAVED} --jwks ${JWKS}`,
    });
  });

  it("saves where --out says, relative to where it ran or absolute", async () => {
    const relative = await run([ID, "--out", "records/d.json"], answering(200));
    expect(relative.stored.get("/work/records/d.json")?.mode).toBe(0o600);
    expect(relative.out.join("")).toContain("--file /work/records/d.json --jwks");
    const absolute = await run([`--out=/srv/evidence/d.json`, ID], answering(200));
    expect(absolute.stored.get("/srv/evidence/d.json")?.mode).toBe(0o600);
    expect(absolute.out.join("")).toContain("  saved: /srv/evidence/d.json\n");
  });

  it("names each failure to fetch in one line and exits 1", async () => {
    const cases: [number, string, string][] = [
      [404, "DOSSIER_NOT_FOUND", `no dossier ${ID} in this workspace`],
      [403, "DOSSIER_REFUSED", `this key cannot read dossier ${ID}`],
      [401, "DOSSIER_REFUSED", `this key cannot read dossier ${ID}`],
      [503, "DOSSIER_UNAVAILABLE", `Decionis is unavailable at ${BASE}`],
      [200, "DOSSIER_RESPONSE_INVALID", `Decionis's answer for ${ID} held no signed dossier`],
    ];
    for (const [status, event, line] of cases) {
      const body = status === 200 ? "{}" : BODY;
      const text = await run([ID], answering(status, body));
      expect(text.exits).toEqual([1]);
      expect(text.err).toEqual([`${line}\n`]);
      expect(text.out).toEqual([]);
      expect(text.stored.size).toBe(0);
      const json = await run([ID, "--json"], answering(status, body));
      expect(json.err).toEqual([`${JSON.stringify({ event, detail: line })}\n`]);
    }
  });

  it("names an authority that did not answer, or not in time", async () => {
    const unreachable = await run([ID], {
      fetch: (() => Promise.reject(new Error("ECONNREFUSED"))) as unknown as typeof fetch,
    });
    expect(unreachable.err).toEqual([`Decionis is unavailable at ${BASE}\n`]);
    expect(unreachable.exits).toEqual([1]);
    const hanging = ((_url: string, init: RequestInit) =>
      new Promise((_resolve, reject) => {
        init.signal?.addEventListener("abort", () => reject(new Error("aborted")));
      })) as unknown as typeof fetch;
    const late = await run([ID], {
      env: { ...ENV, DECIONIS_TIMEOUT_MS: "5" },
      fetch: hanging,
    });
    expect(late.err).toEqual([`Decionis did not answer in time at ${BASE}\n`]);
    expect(late.exits).toEqual([1]);
  });

  it("refuses without a key, naming both ways to get one, and asks nothing", async () => {
    const { fetch, calls } = answering(200);
    const io = await run([ID], { env: {}, fetch });
    expect(io.exits).toEqual([2]);
    expect(io.err).toEqual([
      "no Decionis key: run agentsafe login --provision for a free workspace, or agentsafe login with your organization's key\n",
    ]);
    expect(calls).toEqual([]);
    const json = await run([ID, "--json"], { env: {}, fetch });
    expect(JSON.parse(json.err[0] as string)).toMatchObject({ event: "DOSSIER_NO_LOGIN" });
  });

  it("refuses a configuration it cannot use, by the setting", async () => {
    const io = await run([ID], { env: { ...ENV, DECIONIS_TENANT_ID: "not-a-uuid" } });
    expect(io.exits).toEqual([2]);
    expect(io.err).toEqual(["CONFIG_INVALID: DECIONIS_TENANT_ID (a UUID)\n"]);
    const json = await run([ID, "--json"], { env: { ...ENV, DECIONIS_TENANT_ID: "x" } });
    expect(JSON.parse(json.err[0] as string)).toMatchObject({ event: "DOSSIER_CONFIG_INVALID" });
  });

  it("reads the key from the stored login, with its organization and endpoint", async () => {
    const { fetch, calls } = answering(200);
    const io = fakeProcess({ env: { DECIONIS_ALLOW_INSECURE_LOOPBACK: "true" }, fetch });
    writeCredentials(io, { apiKey: "synthetic-login-key", tenantId: ORG, endpoint: BASE });
    await runDossier(io, [ID]);
    expect(io.exits).toEqual([0]);
    expect(calls[0]?.url).toBe(`${BASE}/v1/protocol/dossiers/${ID}?org_id=${ORG}`);
    expect(calls[0]?.headers["authorization"]).toBe("Bearer synthetic-login-key");
  });

  it("reads the key from DECIONIS_API_KEY_FILE, and refuses one it cannot read", async () => {
    const env = { ...ENV, DECIONIS_API_KEY: undefined, DECIONIS_API_KEY_FILE: "secrets/key" };
    const { fetch, calls } = answering(200);
    const io = await run([ID], {
      env,
      fetch,
      files: { "/work/secrets/key": "synthetic-file-key\n" },
    });
    expect(io.exits).toEqual([0]);
    expect(calls[0]?.headers["authorization"]).toBe("Bearer synthetic-file-key");
    const empty = await run([ID], { env, fetch, files: { "/work/secrets/key": " \n" } });
    expect(empty.exits).toEqual([2]);
    expect(empty.err).toEqual(["cannot read a key from DECIONIS_API_KEY_FILE (secrets/key)\n"]);
    const missing = await run([ID, "--json"], { env, fetch });
    expect(missing.exits).toEqual([2]);
    expect(missing.err).toEqual([
      `${JSON.stringify({ event: "DOSSIER_KEY_UNREADABLE", detail: "cannot read a key from DECIONIS_API_KEY_FILE (secrets/key)" })}\n`,
    ]);
    const blank = await run([ID], { env: { ...ENV, DECIONIS_API_KEY: "" }, fetch });
    expect(blank.err).toEqual(["DECIONIS_API_KEY is empty\n"]);
    const both = await run([ID], {
      env: { ...env, DECIONIS_API_KEY: "synthetic-env-key" },
      fetch,
      files: { "/work/secrets/key": "synthetic-file-key\n" },
    });
    expect(both.exits).toEqual([0]);
    expect(calls[1]?.headers["authorization"]).toBe("Bearer synthetic-env-key");
    expect(calls).toHaveLength(2);
  });

  it("refuses a dossier id that is not one before any request", async () => {
    const { fetch, calls } = answering(200);
    for (const id of ["../etc", "a b", "x".repeat(201), ""]) {
      const io = await run([id], { fetch });
      expect(io.exits).toEqual([2]);
      expect(io.err).toEqual([
        `not a dossier id: ${JSON.stringify(id)} (letters, digits, _ and -, up to 200)\n`,
      ]);
    }
    expect((await run(["x".repeat(200)], { fetch })).exits).toEqual([0]);
    const json = await run(["a b", "--json"], { fetch });
    expect(JSON.parse(json.err[0] as string)).toMatchObject({ event: "DOSSIER_ID_INVALID" });
    expect(calls).toHaveLength(1);
  });

  it("refuses an id the local demo authority printed before looking for a key", async () => {
    const { fetch, calls } = answering(200);
    const refusal =
      "synthetic-dossier-2 came from the local demo authority, which signs nothing, so it has no Decionis Dossier; for a signed one, run agentsafe login --provision, then agentsafe test --hosted";
    // No key at all: the refusal is about the id, not the missing login.
    const io = await run(["synthetic-dossier-2"], { env: {}, fetch });
    expect(io.exits).toEqual([2]);
    expect(io.out).toEqual([]);
    expect(io.err).toEqual([`${refusal}\n`]);
    const json = await run(["synthetic-dossier-2", "--json"], { fetch });
    expect(json.exits).toEqual([2]);
    expect(json.err).toEqual([
      `${JSON.stringify({ event: "DOSSIER_SYNTHETIC", detail: refusal })}\n`,
    ]);
    const npx = await run(["synthetic-x"], { env: { npm_command: "exec" }, fetch });
    expect(npx.err[0]).toContain(
      "run npx @decionis/agentsafe login --provision, then npx @decionis/agentsafe test --hosted",
    );
    // Only the prefix: an id that merely holds the word is fetched.
    expect((await run(["dsr-synthetic-1"], { fetch })).exits).toEqual([0]);
    expect(calls).toHaveLength(1);
  });

  it("refuses no id, two ids, or an option it does not know, with the usage", async () => {
    for (const argv of [[], [ID, "other"], [ID, "--force"], [ID, "--out"]]) {
      const io = await run(argv);
      expect(io.exits).toEqual([2]);
      expect(io.err[0]).toMatch(
        /^(VALUE_REQUIRED|UNKNOWN_OPTION): (dossier-id|force|out); usage: agentsafe dossier <dossier-id> \[--out <file>\] \[--json\]\n$/,
      );
    }
    const json = await run(["--json"]);
    expect(JSON.parse(json.err[0] as string)).toMatchObject({ event: "DOSSIER_USAGE" });
  });

  it("refuses to overwrite a file, and asks nothing", async () => {
    const { fetch, calls } = answering(200);
    const io = await run([ID], { fetch, files: { [SAVED]: "kept" } });
    expect(io.exits).toEqual([2]);
    expect(io.err).toEqual([`${SAVED} exists; remove it or name another file with --out\n`]);
    expect(io.stored.get(SAVED)?.text).toBe("kept");
    expect(calls).toEqual([]);
    const json = await run([ID, "--json"], { fetch, files: { [SAVED]: "kept" } });
    expect(JSON.parse(json.err[0] as string)).toMatchObject({ event: "DOSSIER_FILE_EXISTS" });
  });

  it("names a file it cannot write, and exits 1", async () => {
    const io = fakeProcess({ env: ENV, ...answering(200) });
    const refused = Object.assign(new Error("denied"), { code: "EACCES" });
    io.files.write = () => {
      throw refused;
    };
    await runDossier(io, [ID]);
    expect(io.exits).toEqual([1]);
    expect(io.err).toEqual([`cannot write ${SAVED} (EACCES)\n`]);
    const bare = fakeProcess({ env: ENV, ...answering(200) });
    bare.files.write = () => {
      throw new Error("denied");
    };
    await runDossier(bare, [ID, "--json"]);
    expect(bare.err).toEqual([
      `${JSON.stringify({ event: "DOSSIER_WRITE_FAILED", detail: `cannot write ${SAVED} (error)` })}\n`,
    ]);
  });
});

describe("the JWKS a dossier names", () => {
  const bundle = (policy: unknown) => ({
    integrity: { proof_bundle: { rotation_policy: policy } },
  });

  it("is the bundle's absolute https URL, else its path against the authority, else the authority's own", () => {
    expect(
      dossierJwksUrl(bundle({ public_jwks_url: "https://keys.example/jwks.json" }), BASE),
    ).toBe("https://keys.example/jwks.json");
    expect(
      dossierJwksUrl(
        bundle({
          public_jwks_url: "http://keys.example/jwks.json",
          public_jwks_path: "/.well-known/decision-dossier-jwks.json",
        }),
        "https://authority.example/prefix",
      ),
    ).toBe("https://authority.example/.well-known/decision-dossier-jwks.json");
    expect(dossierJwksUrl(bundle({ public_jwks_path: "/elsewhere.json" }), BASE)).toBe(
      `${BASE}/v1/.well-known/decision-dossier-jwks.json`,
    );
    for (const payload of [null, {}, { integrity: {} }, { integrity: { proof_bundle: {} } }]) {
      expect(dossierJwksUrl(payload, BASE)).toBe(
        `${BASE}/v1/.well-known/decision-dossier-jwks.json`,
      );
    }
  });
});

describe("the verify command", () => {
  it("pins one verifier release and quotes a path a shell would split", () => {
    expect(DOSSIER_VERIFIER).toBe("@decionis/verify@0.16.0");
    expect(verifyCommand("/a/b.json", "https://keys.example/j.json")).toBe(
      "npx -y @decionis/verify@0.16.0 --file /a/b.json --jwks https://keys.example/j.json",
    );
    expect(shellWord("/home/synthetic/my records/it's.json")).toBe(
      `'/home/synthetic/my records/it'\\''s.json'`,
    );
    expect(shellWord("a@b%c+d=e:f,g.h/i-j_K9")).toBe("a@b%c+d=e:f,g.h/i-j_K9");
    expect(shellWord("a$b")).toBe("'a$b'");
    expect(shellWord("$b")).toBe("'$b'");
  });
});

describe("agentsafe dossier --help", () => {
  it("prints its own line", () => {
    const lines = [
      "  dossier <id> [--out FILE] [--json]  Save a signed Decision Dossier and print the command that",
      "                       checks it (--json prints one line)",
    ];
    expect(usage("1")).toContain(lines.join("\n"));
    expect(helpFor("1", "dossier", ["--help"])).toBe(commandUsage("1", "dossier"));
    expect(helpFor("1", "dossier", [ID, "-h"])).toBe(
      ["agentsafe 1", "", ...lines, "", "Every command: agentsafe help", ""].join("\n"),
    );
  });
});
