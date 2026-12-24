import { createPrivateKey, generateKeyPairSync } from "node:crypto";
import { PolicyKernel } from "@decionis/policy-kernel";
import { PolicyKernelTesting } from "@decionis/policy-kernel/testing";
import { describe, expect, it } from "vitest";
import {
  coreAbiFor,
  MAX_POLICY_DAYS,
  newPolicyKeyPem,
  PolicyFileInvalid,
  policyJwks,
  policySigningKey,
  readPolicyFile,
  signPolicy,
  starterPolicy,
  type PolicySigningKey,
} from "../../src/edge/PolicyBundle.js";

/**
 * Your own policy, signed: the file a person writes, checked; a key of
 * theirs; and a bundle the published policy kernel (never its test build)
 * loads with that key as its only trust anchor, and refuses otherwise.
 */
const ORG = "00000000-0000-4000-8000-00000000000b";
const NOW = Math.floor(Date.now() / 1_000);

function keyOf(): PolicySigningKey {
  return policySigningKey(newPolicyKeyPem());
}

function decoded(token: string): {
  header: Record<string, unknown>;
  claims: Record<string, unknown>;
} {
  const [header = "", claims = ""] = token.split(".");
  return {
    header: JSON.parse(Buffer.from(header, "base64url").toString("utf8")) as Record<
      string,
      unknown
    >,
    claims: JSON.parse(Buffer.from(claims, "base64url").toString("utf8")) as Record<
      string,
      unknown
    >,
  };
}

function kernelRefusal(load: () => unknown): string {
  try {
    load();
  } catch (error) {
    return String((error as { code?: unknown }).code);
  }
  return "LOADED";
}

describe("readPolicyFile", () => {
  it("reads the starter policy: four rules, defaults filled", () => {
    const policy = readPolicyFile(starterPolicy());
    expect(policy.version).toBe("starter-1");
    expect(policy.rules.map((rule) => rule["rule_id"])).toEqual([
      "block-over-human-limit",
      "escalate-over-autonomous-limit",
      "escalate-delete",
      "allow-the-rest",
    ]);
    expect(policy.rules[0]).toMatchObject({ decision_domain: "*", enabled: true, priority: 400 });
  });

  it("reads JSON, which is YAML, and leaves the version null when absent", () => {
    const policy = readPolicyFile(
      JSON.stringify({
        rules: [
          {
            rule_id: "r",
            name: "R",
            when: { field: "context.agent_safe.action.type", operator: "EQ", value: "x" },
            then: { action: "AUTO_APPROVE", note: "kept" },
            priority: 1,
            enabled: false,
          },
        ],
      }),
    );
    expect(policy.version).toBeNull();
    expect(policy.rules[0]).toMatchObject({ enabled: false, then: { note: "kept" } });
  });

  it.each([
    ["not YAML", "rules: [", "not YAML"],
    ["no rules", "rules: []", "rules: "],
    ["an unknown top-level key", `${starterPolicy()}extra: 1\n`, "the file: "],
    ["a scalar", "42", "the file: "],
    [
      "an unknown operator",
      "rules:\n  - { rule_id: a, name: A, when: { field: f, operator: LIKE }, then: { action: AUTO_APPROVE }, priority: 1 }",
      "rules.0.when",
    ],
    [
      "an unknown action",
      "rules:\n  - { rule_id: a, name: A, when: { all: [] }, then: { action: ALLOW }, priority: 1 }",
      "rules.0.then.action",
    ],
    [
      "a fractional priority",
      "rules:\n  - { rule_id: a, name: A, when: { all: [] }, then: { action: ESCALATE }, priority: 1.5 }",
      "rules.0.priority",
    ],
    [
      "an empty condition group",
      "rules:\n  - { rule_id: a, name: A, when: {}, then: { action: ESCALATE }, priority: 1 }",
      "rules.0.when",
    ],
    [
      "a duplicate rule_id",
      "rules:\n  - { rule_id: a, name: A, when: { all: [] }, then: { action: ESCALATE }, priority: 1 }\n  - { rule_id: a, name: B, when: { all: [] }, then: { action: ESCALATE }, priority: 2 }",
      "rule a: duplicate rule_id",
    ],
    ["a duplicate key", "rules: []\nrules: []", "not YAML"],
  ])("refuses %s, naming where", (_name, text, reason) => {
    let refused: unknown;
    try {
      readPolicyFile(text);
    } catch (error) {
      refused = error;
    }
    expect(refused).toBeInstanceOf(PolicyFileInvalid);
    expect((refused as PolicyFileInvalid).reason).toContain(reason);
    expect((refused as PolicyFileInvalid).name).toBe("PolicyFileInvalid");
  });

  it("reads nested all and any groups", () => {
    const policy = readPolicyFile(
      "rules:\n  - rule_id: a\n    name: A\n    when:\n      all:\n        - any:\n            - { field: f, operator: IN, values: [1, 2] }\n        - { field: g, operator: EXISTS }\n    then: { action: AUTO_REJECT }\n    priority: 3\n",
    );
    expect(policy.rules).toHaveLength(1);
  });
});

describe("policySigningKey", () => {
  it("names the key by its RFC 7638 thumbprint and exports the public half only", () => {
    const key = keyOf();
    expect(key.kid).toMatch(/^[\w-]{43}$/);
    expect(key.publicJwk).toEqual({
      kty: "OKP",
      crv: "Ed25519",
      x: expect.stringMatching(/^[\w-]{43}$/),
      kid: key.kid,
      use: "sig",
      alg: "EdDSA",
    });
    expect(policyJwks(key)).toEqual({ keys: [key.publicJwk] });
    expect(JSON.stringify(policyJwks(key))).not.toContain('"d"');
  });

  it("is stable for one key", () => {
    const pem = newPolicyKeyPem();
    expect(pem).toContain("BEGIN PRIVATE KEY");
    expect(policySigningKey(pem).kid).toBe(policySigningKey(pem).kid);
  });

  it("refuses text that is not a key, and a key that is not Ed25519", () => {
    expect(() => policySigningKey("not a key")).toThrow("not a PKCS#8 PEM private key");
    const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
      .privateKey.export({ format: "pem", type: "pkcs8" })
      .toString();
    expect(createPrivateKey(ec).asymmetricKeyType).toBe("ec");
    expect(() => policySigningKey(ec)).toThrow("not an Ed25519 key");
  });
});

describe("coreAbiFor", () => {
  const rule = (operator: string) => [{ when: { all: [{ field: "f", operator }] } }];

  it("names the oldest ABI that reads the rules and payload", () => {
    expect(coreAbiFor(rule("EQ"), {})).toBe(3);
    expect(coreAbiFor(rule("EQ_FACT"), {})).toBe(7);
    expect(coreAbiFor(rule(" NEQ_FACT "), {})).toBe(7);
    expect(coreAbiFor(rule("EQ"), { allowed_transitions: [{ from: "a" }] })).toBe(8);
    expect(coreAbiFor(rule("EQ"), { allowed_transitions: [] })).toBe(3);
    expect(coreAbiFor(rule("EQ"), { allowed_transitions: null })).toBe(3);
    expect(coreAbiFor(rule("STRICT_EQ"), { allowed_transitions: [{}] })).toBe(12);
    expect(coreAbiFor(rule("STRICT_NEQ"), {})).toBe(12);
    expect(coreAbiFor(null, null)).toBe(3);
  });
});

describe("signPolicy", () => {
  const policy = readPolicyFile(starterPolicy());

  it("signs format 3 as the kernel loads it", () => {
    const key = keyOf();
    const signed = signPolicy({ policy, key, orgId: ORG, issuedAt: NOW, days: 2, bundleId: "b-1" });
    const { header, claims } = decoded(signed.token);
    expect(header).toEqual({ alg: "EdDSA", typ: "decionis-policy-bundle+jwt", kid: key.kid });
    expect(claims).toMatchObject({
      iss: "decionis",
      aud: ORG,
      iat: NOW,
      nbf: NOW,
      exp: NOW + 2 * 86_400,
      bundle_id: "b-1",
      policy_version: "starter-1",
      bundle_digest: signed.digest,
      core_abi: 3,
      vertical_pack: null,
      max_mode: "ENFORCEMENT",
      max_mode_reason: null,
      bundle: { bundle_id: "b-1", version: "starter-1", payload: {} },
    });
    expect(signed).toMatchObject({
      bundleId: "b-1",
      version: "starter-1",
      kid: key.kid,
      expiresAt: new Date((NOW + 2 * 86_400) * 1_000).toISOString(),
      digest: expect.stringMatching(/^sha256:[0-9a-f]{64}$/),
    });
  });

  it("names a version and a bundle id when the file does not", () => {
    const signed = signPolicy({
      policy: { version: null, rules: policy.rules },
      key: keyOf(),
      orgId: ORG,
      issuedAt: NOW + 0.7,
      days: 1,
    });
    expect(signed.version).toBe(`local-${new Date(NOW * 1_000).toISOString()}`);
    expect(signed.bundleId).toMatch(/^[0-9a-f-]{36}$/);
    expect(decoded(signed.token).claims["iat"]).toBe(NOW);
  });

  it.each([0, -1, 1.5, MAX_POLICY_DAYS + 1, Number.NaN])("refuses %s days", (days) => {
    expect(() => signPolicy({ policy, key: keyOf(), orgId: ORG, issuedAt: NOW, days })).toThrow(
      PolicyFileInvalid,
    );
  });

  it("allows a year at most", () => {
    const signed = signPolicy({
      policy,
      key: keyOf(),
      orgId: ORG,
      issuedAt: NOW,
      days: MAX_POLICY_DAYS,
    });
    expect(decoded(signed.token).claims["exp"]).toBe(NOW + MAX_POLICY_DAYS * 86_400);
  });
});

describe("the published policy kernel, trusting the operator's key only", () => {
  const policy = readPolicyFile(starterPolicy());

  it("loads a bundle signed with that key", () => {
    const key = keyOf();
    const jwks = policyJwks(key) as { keys: Record<string, unknown>[] };
    const signed = signPolicy({ policy, key, orgId: ORG, issuedAt: NOW - 60, days: 1 });
    const kernel = PolicyKernel.create({ trustAnchors: jwks });
    expect(kernel.trustSource()).toEqual({ source: "trust_anchors", kids: [key.kid] });
    expect(kernel.load(signed.token, jwks, { orgId: ORG })).toMatchObject({
      bundle_id: signed.bundleId,
      policy_version: "starter-1",
      kid: key.kid,
      expires_at: signed.expiresAt.replace(/\.\d{3}Z$/, ".000Z"),
    });
    kernel.unload();
  });

  it("refuses a bundle signed with another key", () => {
    const trusted = policyJwks(keyOf()) as { keys: Record<string, unknown>[] };
    const foreign = signPolicy({ policy, key: keyOf(), orgId: ORG, issuedAt: NOW - 60, days: 1 });
    const kernel = PolicyKernel.create({ trustAnchors: trusted });
    expect(kernelRefusal(() => kernel.load(foreign.token, trusted, { orgId: ORG }))).toBe(
      "bundle_key_unknown",
    );
  });

  it("refuses an unsigned bundle", () => {
    const key = keyOf();
    const jwks = policyJwks(key) as { keys: Record<string, unknown>[] };
    const signed = signPolicy({ policy, key, orgId: ORG, issuedAt: NOW - 60, days: 1 });
    const [header = "", claims = ""] = signed.token.split(".");
    const kernel = PolicyKernel.create({ trustAnchors: jwks });
    expect(kernelRefusal(() => kernel.load(`${header}.${claims}.`, jwks, { orgId: ORG }))).toBe(
      "bundle_malformed",
    );
    const none = Buffer.from(JSON.stringify({ alg: "none", kid: key.kid })).toString("base64url");
    expect(kernelRefusal(() => kernel.load(`${none}.${claims}.`, jwks, { orgId: ORG }))).toBe(
      "bundle_malformed",
    );
    // The signature of one bundle under the claims of another: the key is known, the signature is not.
    const other = signPolicy({ policy, key, orgId: ORG, issuedAt: NOW - 120, days: 1 });
    const signature = other.token.split(".")[2] ?? "";
    expect(
      kernelRefusal(() => kernel.load(`${header}.${claims}.${signature}`, jwks, { orgId: ORG })),
    ).not.toBe("LOADED");
  });

  it("refuses an expired bundle", () => {
    const key = keyOf();
    const jwks = policyJwks(key) as { keys: Record<string, unknown>[] };
    const signed = signPolicy({ policy, key, orgId: ORG, issuedAt: NOW - 3 * 86_400, days: 1 });
    const kernel = PolicyKernel.create({ trustAnchors: jwks });
    expect(kernelRefusal(() => kernel.load(signed.token, jwks, { orgId: ORG }))).toBe(
      "bundle_expired",
    );
  });

  it("refuses a bundle for another organisation", () => {
    const key = keyOf();
    const jwks = policyJwks(key) as { keys: Record<string, unknown>[] };
    const signed = signPolicy({ policy, key, orgId: ORG, issuedAt: NOW - 60, days: 1 });
    const kernel = PolicyKernel.create({ trustAnchors: jwks });
    expect(
      kernelRefusal(() =>
        kernel.load(signed.token, jwks, { orgId: "00000000-0000-4000-8000-00000000000c" }),
      ),
    ).toBe("bundle_audience_mismatch");
  });

  it("refuses a bundle signed with the public test keys, with or without the pinned keys", () => {
    const testSigned = PolicyKernelTesting.signRulesBundle({
      orgId: ORG,
      rules: policy.rules as unknown as Record<string, unknown>[],
      iat: NOW - 60,
      exp: NOW + 3_600,
    });
    const testJwks = PolicyKernelTesting.jwks() as { keys: Record<string, unknown>[] };
    const operator = policyJwks(keyOf()) as { keys: Record<string, unknown>[] };
    const anchored = PolicyKernel.create({ trustAnchors: operator });
    expect(kernelRefusal(() => anchored.load(testSigned, testJwks, { orgId: ORG }))).toBe(
      "bundle_key_unknown",
    );
    const pinned = PolicyKernel.create();
    expect(kernelRefusal(() => pinned.load(testSigned, testJwks, { orgId: ORG }))).toBe(
      "bundle_key_unknown",
    );
  });
});
