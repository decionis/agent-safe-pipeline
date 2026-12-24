import { PolicyKernel } from "@decionis/policy-kernel";
import { describe, expect, it } from "vitest";
import { runGatewayCommand } from "../../src/cli/Commands.js";
import { DEFAULT_POLICY_DAYS, runPolicy } from "../../src/cli/Policy.js";
import { newPolicyKeyPem, policySigningKey, starterPolicy } from "../../src/edge/PolicyBundle.js";
import { LOCAL_TENANT_ID } from "../../src/gateway/GatewayConfig.js";
import { fakeProcess, type FakeProcess } from "../support/GatewayHarness.js";

/**
 * `agentsafe policy init` and `agentsafe policy sign`: a starter policy, then
 * a bundle signed with a key of the operator's that the published kernel
 * loads with the JWKS written beside it. Nothing reaches the network: the
 * process's fetch rejects every call.
 */
const CWD = "/work";

function events(lines: readonly string[]): Record<string, unknown>[] {
  return lines.map((line) => JSON.parse(line) as Record<string, unknown>);
}

function claimsOf(token: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString("utf8")) as Record<
    string,
    unknown
  >;
}

function stored(io: FakeProcess, path: string): string {
  const file = io.stored.get(path);
  if (file === undefined) throw new Error(`no ${path}`);
  return file.text;
}

describe("agentsafe policy init", () => {
  it("writes the starter policy and names the next commands", async () => {
    const io = fakeProcess({ cwd: CWD });
    await runGatewayCommand("policy", ["init"], io);
    expect(io.exits).toEqual([0]);
    expect(stored(io, "/work/policy.yaml")).toBe(starterPolicy());
    expect(io.out.join("")).toContain("agentsafe policy sign policy.yaml");
    expect(io.out.join("")).toContain("--policy-bundle policy.jws --trust-jwks policy.jwks.json");
  });

  it("writes where --out says, and names that path absolutely when it is elsewhere", () => {
    const io = fakeProcess({ cwd: CWD });
    runPolicy(io, ["init", "--out", "/elsewhere/rules.yaml"]);
    expect(io.exits).toEqual([0]);
    expect(io.stored.has("/elsewhere/rules.yaml")).toBe(true);
    expect(io.out.join("")).toContain("agentsafe policy sign /elsewhere/rules.yaml");
  });

  it("refuses to replace a policy unless --force says so", () => {
    const io = fakeProcess({ cwd: CWD, files: { "/work/policy.yaml": "mine" } });
    runPolicy(io, ["init"]);
    expect(io.exits).toEqual([1]);
    expect(events(io.err)[0]).toMatchObject({
      event: "POLICY_FILE_EXISTS",
      file: "/work/policy.yaml",
    });
    expect(stored(io, "/work/policy.yaml")).toBe("mine");
    runPolicy(io, ["init", "--force"]);
    expect(io.exits).toEqual([1, 0]);
    expect(stored(io, "/work/policy.yaml")).toBe(starterPolicy());
  });

  it("refuses an unknown option", () => {
    const io = fakeProcess({ cwd: CWD });
    runPolicy(io, ["init", "--nope"]);
    expect(io.exits).toEqual([2]);
    expect(events(io.err)[0]).toMatchObject({ event: "POLICY_ARGUMENTS_INVALID", option: "nope" });
  });
});

describe("agentsafe policy sign", () => {
  it("makes a key readable by its owner only, signs, and writes the JWKS; the key is never printed", () => {
    const io = fakeProcess({ cwd: CWD, files: { "/work/policy.yaml": starterPolicy() } });
    runPolicy(io, ["sign"]);
    expect(io.exits).toEqual([0]);
    const key = io.stored.get("/work/policy.key");
    expect(key?.mode).toBe(0o600);
    expect(key?.text).toContain("BEGIN PRIVATE KEY");
    const kid = policySigningKey(key?.text ?? "").kid;
    const jwks = JSON.parse(stored(io, "/work/policy.jwks.json")) as {
      keys: Record<string, unknown>[];
    };
    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0]).toMatchObject({ kty: "OKP", crv: "Ed25519", kid, alg: "EdDSA" });
    expect(jwks.keys[0]).not.toHaveProperty("d");
    const token = stored(io, "/work/policy.jws").trim();
    expect(claimsOf(token)).toMatchObject({ aud: LOCAL_TENANT_ID, policy_version: "starter-1" });
    const claims = claimsOf(token);
    expect(Number(claims["exp"]) - Number(claims["iat"])).toBe(DEFAULT_POLICY_DAYS * 86_400);
    const printed = io.out.join("") + io.err.join("");
    expect(printed).not.toContain("PRIVATE KEY");
    expect(printed).toContain("(new; keep it private, readable by you only)");
    expect(printed).toContain("--policy-bundle policy.jws --trust-jwks policy.jwks.json");
    expect(printed).toContain("--mode enforcement");

    // The published kernel, trusting this JWKS and nothing else, loads it.
    const kernel = PolicyKernel.create({ trustAnchors: jwks });
    expect(kernel.load(token, jwks, { orgId: LOCAL_TENANT_ID })).toMatchObject({ kid });
    kernel.unload();
  });

  it("keeps an existing key, so the JWKS a gateway trusts does not change", () => {
    const pem = newPolicyKeyPem();
    const io = fakeProcess({
      cwd: CWD,
      files: { "/work/rules.yaml": starterPolicy(), "/work/keys/mine.pem": pem },
    });
    runPolicy(io, [
      "sign",
      "rules.yaml",
      "--key",
      "keys/mine.pem",
      "--out",
      "out/bundle.jws",
      "--jwks",
      "/trust/jwks.json",
      "--days",
      "7",
      "--org",
      "00000000-0000-4000-8000-00000000000D",
      "--json",
    ]);
    expect(io.exits).toEqual([0]);
    expect(stored(io, "/work/keys/mine.pem")).toBe(pem);
    const summary = events(io.out)[0];
    expect(summary).toMatchObject({
      event: "POLICY_SIGNED",
      bundle: "/work/out/bundle.jws",
      jwks: "/trust/jwks.json",
      key: "/work/keys/mine.pem",
      key_created: false,
      kid: policySigningKey(pem).kid,
      policy_version: "starter-1",
      org_id: "00000000-0000-4000-8000-00000000000d",
      rules: 4,
      bundle_digest: expect.stringMatching(/^sha256:[0-9a-f]{64}$/),
    });
    const claims = claimsOf(stored(io, "/work/out/bundle.jws").trim());
    expect(claims["aud"]).toBe("00000000-0000-4000-8000-00000000000d");
    expect(Number(claims["exp"]) - Number(claims["iat"])).toBe(7 * 86_400);
    expect(JSON.stringify(summary)).not.toContain("PRIVATE");
  });

  it("says rule, not rules, for one rule, and names no key as new when it was not", () => {
    const one =
      "rules:\n  - { rule_id: a, name: A, when: { all: [] }, then: { action: AUTO_APPROVE }, priority: 1 }\n";
    const io = fakeProcess({
      cwd: CWD,
      files: { "/work/policy.yaml": one, "/work/policy.key": newPolicyKeyPem() },
    });
    runPolicy(io, ["sign"]);
    expect(io.exits).toEqual([0]);
    expect(io.out.join("")).toContain("Signed 1 rule from /work/policy.yaml");
    expect(io.out.join("")).not.toContain("(new;");
  });

  it.each([
    [["--days", "0"], "days"],
    [["--days", "367"], "days"],
    [["--days", "1.5"], "days"],
    [["--days", "1000"], "days"],
    [["--org", "not-a-uuid"], "org"],
    [["a.yaml", "b.yaml"], "file"],
    [["--key"], "key"],
  ])("refuses %j before reading anything", (args, option) => {
    const io = fakeProcess({ cwd: CWD, files: { "/work/policy.yaml": starterPolicy() } });
    runPolicy(io, ["sign", ...args]);
    expect(io.exits).toEqual([2]);
    expect(events(io.err)[0]).toMatchObject({ event: "POLICY_ARGUMENTS_INVALID", option });
    expect(io.stored.has("/work/policy.key")).toBe(false);
  });

  it("refuses a missing policy file", () => {
    const io = fakeProcess({ cwd: CWD });
    runPolicy(io, ["sign"]);
    expect(io.exits).toEqual([1]);
    expect(events(io.err)[0]).toMatchObject({
      event: "POLICY_FILE_UNREADABLE",
      file: "/work/policy.yaml",
    });
  });

  it("refuses an invalid policy before it makes a key", () => {
    const io = fakeProcess({ cwd: CWD, files: { "/work/policy.yaml": "rules: []\n" } });
    runPolicy(io, ["sign"]);
    expect(io.exits).toEqual([1]);
    expect(events(io.err)[0]).toMatchObject({
      event: "POLICY_INVALID",
      reason: expect.stringContaining("rules"),
    });
    expect(io.stored.has("/work/policy.key")).toBe(false);
    expect(io.stored.has("/work/policy.jws")).toBe(false);
  });

  it("refuses a key that is not Ed25519, and writes nothing", () => {
    const io = fakeProcess({
      cwd: CWD,
      files: { "/work/policy.yaml": starterPolicy(), "/work/policy.key": "not a key" },
    });
    runPolicy(io, ["sign"]);
    expect(io.exits).toEqual([1]);
    expect(events(io.err)[0]).toMatchObject({
      event: "POLICY_KEY_INVALID",
      file: "/work/policy.key",
    });
    expect(io.err.join("")).not.toContain('not a key"');
    expect(io.stored.has("/work/policy.jws")).toBe(false);
  });

  it.each([[[]], [["verify"]]])("refuses an unknown subcommand %j", (argv) => {
    const io = fakeProcess({ cwd: CWD });
    runPolicy(io, argv);
    expect(io.exits).toEqual([2]);
    expect(events(io.err)[0]).toMatchObject({ event: "POLICY_COMMAND_UNKNOWN" });
  });
});
