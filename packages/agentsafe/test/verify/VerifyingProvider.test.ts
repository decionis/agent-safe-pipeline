import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { jcsDigest } from "../../src/adapters/JcsDigest.js";
import { SignedRequestCredential } from "../../src/credential/SignedRequestCredential.js";
import { SecretHandle } from "../../src/secrets/SecretHandle.js";
import {
  ATTESTATION_TYPE,
  DELEGATION_DETAILS_TYPE,
  JCS_PROFILE,
  MemoryReplayStore,
  parseIJson,
  refusalBody,
  verifyProviderRequest,
  type ExecutorKey,
  type ProviderVerdict,
  type ReceivedRequest,
  type VerifyingProviderOptions,
} from "../../src/verify/VerifyingProvider.js";

/**
 * The vectors live at the repository root, found by walking up from this
 * file: the mutation runner copies the package into a sandbox four levels
 * deeper, and the walk finds the same vectors from there.
 */
function vectorsDirectory(): string {
  let directory = dirname(fileURLToPath(import.meta.url));
  for (;;) {
    const candidate = join(directory, "conformance", "provider", "vectors");
    if (existsSync(candidate)) return candidate;
    const parent = dirname(directory);
    if (parent === directory)
      throw new Error("conformance/provider/vectors not found above this test");
    directory = parent;
  }
}
const VECTORS = vectorsDirectory();

interface Vector {
  readonly profile: string;
  readonly version: string;
  readonly vector: string;
  readonly level: "VP-1" | "VP-2";
  readonly provider: {
    readonly effects: boolean;
    readonly clock_window_seconds: number;
    readonly now: string;
    readonly authority_issuer: string;
    /** The environment the provider runs in, for step 7a; absent, it states none. */
    readonly environment?: string;
    /** Whether it effects delegated grants, for step 7a; absent, it does. */
    readonly delegation?: "accept" | "refuse";
  };
  readonly executor_keys: ReadonlyArray<
    | { readonly keyid: string; readonly alg: "ed25519"; readonly public_pem: string }
    | { readonly keyid: string; readonly alg: "hmac-sha256"; readonly shared_material_utf8: string }
  >;
  readonly authority_jwks: { readonly keys: ReadonlyArray<Readonly<Record<string, unknown>>> };
  readonly requests: ReadonlyArray<
    ReceivedRequest & {
      /** The provider's own read of the target, for step 9; null when it no longer exists. */
      readonly target_version?: string | null;
      /** The resource the request would change, as the provider names it, for step 7a. */
      readonly target_resource?: string;
      readonly expect: {
        readonly outcome: "ACCEPT" | "REFUSE";
        readonly reason_code?: string;
        /** The version the attestation names, handed back on an acceptance or a step 9 refusal. */
        readonly expected_state_version?: string;
      };
    }
  >;
}

function executorKey(key: Vector["executor_keys"][number]): ExecutorKey {
  return key.alg === "ed25519"
    ? { keyId: key.keyid, algorithm: "ed25519", publicKeyPem: key.public_pem }
    : {
        keyId: key.keyid,
        algorithm: "hmac-sha256",
        secret: new TextEncoder().encode(key.shared_material_utf8),
      };
}

function optionsFor(vector: Vector): VerifyingProviderOptions {
  const now = Date.parse(vector.provider.now);
  return {
    effects: vector.provider.effects,
    executorKeys: vector.executor_keys.map(executorKey),
    authorityJwks: vector.authority_jwks,
    authorityIssuer: vector.provider.authority_issuer,
    clockWindowSeconds: vector.provider.clock_window_seconds,
    ...(vector.provider.environment === undefined
      ? {}
      : { environment: vector.provider.environment }),
    ...(vector.provider.delegation === undefined ? {} : { delegation: vector.provider.delegation }),
    replay: new MemoryReplayStore(() => now),
    now: () => now,
  };
}

describe("agent-safe.verifying-provider/1 conformance", () => {
  const files = readdirSync(VECTORS).filter((name) => name.endsWith(".json"));

  it("finds the vectors", () => {
    expect(files.length).toBeGreaterThanOrEqual(56);
  });

  for (const file of files) {
    const vector = JSON.parse(readFileSync(join(VECTORS, file), "utf8")) as Vector;
    it(`${vector.vector} (${vector.level}) reaches the outcomes it names`, () => {
      expect(vector.profile).toBe("agent-safe.verifying-provider/1");
      expect(vector.version).toBe("0.1");
      const options = optionsFor(vector);
      for (const request of vector.requests) {
        const target =
          request.target_version === undefined && request.target_resource === undefined
            ? undefined
            : {
                ...(request.target_version === undefined
                  ? {}
                  : { version: request.target_version }),
                ...(request.target_resource === undefined
                  ? {}
                  : { resource: request.target_resource }),
              };
        const verdict = verifyProviderRequest(request, options, target);
        if (request.expect.outcome === "ACCEPT") {
          expect(verdict).toMatchObject({ accepted: true, reasonCode: null });
          expect(verdict.attestation?.binding.expected_state_version).toBe(
            request.expect.expected_state_version,
          );
        } else if (request.expect.reason_code === "TARGET_STATE_CHANGED") {
          expect(verdict).toMatchObject({ accepted: false, reasonCode: "TARGET_STATE_CHANGED" });
          expect(verdict.attestation?.binding.expected_state_version).toBe(
            request.expect.expected_state_version,
          );
        } else {
          expect(verdict).toEqual({
            accepted: false,
            reasonCode: request.expect.reason_code,
            attestation: null,
          });
        }
      }
    });
  }
});

// What the vectors cannot express: a clock, a store, an attestation of every
// wrong shape signed under a valid request signature, and the exact shape of
// an accepted verdict. Built with the executor's own signer and an authority
// key of this test's own.
const NOW = 1_789_819_200_000;
const authority = generateKeyPairSync("ed25519");
const decoy = generateKeyPairSync("ed25519");
const executor = generateKeyPairSync("ed25519");
const executorPem = executor.privateKey.export({ type: "pkcs8", format: "pem" }) as string;
const jwkOf = (key: typeof authority, kid: string): Record<string, unknown> => ({
  ...(key.publicKey.export({ format: "jwk" }) as Record<string, unknown>),
  kid,
});
const JWK = jwkOf(authority, "test-grant-key");
const GRANT = "test-grant-1";
const DECISION = "test-decision-1";
const INTENT = `sha256:${"a".repeat(64)}`;
const body = '{"amountMinor":5000,"currency":"USD"}';
const bodyDigest = `sha256:${createHash("sha256").update(body).digest("hex")}`;

const encode = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString("base64url");

function attestation(
  claims: unknown,
  header: Record<string, unknown> = {},
  key = authority.privateKey,
): string {
  const head = encode({ alg: "EdDSA", kid: "test-grant-key", typ: ATTESTATION_TYPE, ...header });
  const payload = encode(claims);
  const signature = sign(null, Buffer.from(`${head}.${payload}`, "ascii"), key);
  return `${head}.${payload}.${signature.toString("base64url")}`;
}

const DOSSIER = "test-dossier-1";
const CLAIM_TOKEN_DIGEST = `sha256:${"c".repeat(64)}`;
const ATTESTATION_JTI = "test-attestation-1";
const claims = {
  iss: "https://authority.example",
  sub: GRANT,
  decision_id: DECISION,
  dossier_id: DOSSIER,
  binding: {
    intent_hash: INTENT,
    execution_payload_digest: bodyDigest,
    execution_payload_canonicalization_profile: JCS_PROFILE,
  },
  claim_token_digest: CLAIM_TOKEN_DIGEST,
  jti: ATTESTATION_JTI,
  exp: NOW / 1_000 + 25,
};

/** A dispatch the executor signed, over the body and attestation given. */
async function dispatch({
  claimAttestation = attestation(claims),
  requestBody = body as string | null,
  method = "POST" as "GET" | "POST",
  createdAt = NOW - 5_000,
}: {
  claimAttestation?: string;
  requestBody?: string | null;
  method?: "GET" | "POST";
  createdAt?: number;
} = {}): Promise<ReceivedRequest> {
  const credential = new SignedRequestCredential(
    { algorithm: "ed25519", keyId: "test-executor" },
    () => SecretHandle.fromString("DOWNSTREAM_SIGNING_KEY", executorPem),
    () => createdAt,
  );
  const headers = await credential.headersFor({
    method,
    url: "https://provider.invalid/v1/payouts",
    body: requestBody,
    idempotencyKey: "test-1",
    intentHash: INTENT,
    grant: { id: GRANT, decisionId: DECISION, claimAttestation },
  });
  return { method, path: "/v1/payouts", body: requestBody, headers };
}

function options(
  overrides: Partial<VerifyingProviderOptions> = {},
  clock: (() => number) | null = () => NOW,
): VerifyingProviderOptions {
  return {
    ...(clock === null ? {} : { now: clock }),
    effects: true,
    executorKeys: [
      {
        keyId: "test-executor",
        algorithm: "ed25519",
        publicKeyPem: executor.publicKey.export({ type: "spki", format: "pem" }) as string,
      },
    ],
    authorityJwks: { keys: [JWK] },
    authorityIssuer: "https://authority.example",
    clockWindowSeconds: 300,
    replay: new MemoryReplayStore(() => NOW),
    ...overrides,
  };
}

const code = (verdict: ProviderVerdict): string | null => verdict.reasonCode;

describe("verifyProviderRequest", () => {
  it("accepts a dispatch and hands the provider the claims it acted on", async () => {
    expect(verifyProviderRequest(await dispatch(), options())).toEqual({
      accepted: true,
      reasonCode: null,
      attestation: {
        iss: "https://authority.example",
        sub: GRANT,
        decision_id: DECISION,
        dossier_id: DOSSIER,
        binding: {
          intent_hash: INTENT,
          execution_payload_digest: bodyDigest,
          execution_payload_canonicalization_profile: JCS_PROFILE,
        },
        claim_token_digest: CLAIM_TOKEN_DIGEST,
        jti: ATTESTATION_JTI,
        exp: NOW / 1_000 + 25,
      },
    } satisfies ProviderVerdict);
  });

  it("uses the wall clock when none is given, and refuses a signature made years ago against it", async () => {
    expect(code(verifyProviderRequest(await dispatch(), options({}, null)))).toBe(
      "SIGNATURE_INVALID_OR_INCOMPLETE",
    );
  });

  it("holds `created` to the window from both sides, and refuses one that is not a number", async () => {
    // At VP-1 the verdict is the signature's alone, so only the window moves it.
    const request = await dispatch();
    const at = (now: number): boolean =>
      verifyProviderRequest(request, options({ effects: false, now: () => now })).accepted;
    expect(at(NOW + 295_000)).toBe(true);
    expect(at(NOW + 296_000)).toBe(false);
    expect(at(NOW - 305_000)).toBe(true);
    expect(at(NOW - 306_000)).toBe(false);
    const input = request.headers["signature-input"] as string;
    const rewritten = (signatureInput: string): ReceivedRequest => ({
      ...request,
      headers: { ...request.headers, "signature-input": signatureInput },
    });
    expect(
      code(
        verifyProviderRequest(rewritten(input.replace(/created=\d+/, "created=soon")), options()),
      ),
    ).toBe("SIGNATURE_INVALID_OR_INCOMPLETE");
    expect(
      code(verifyProviderRequest(rewritten(input.replace(/;created=\d+/, "")), options())),
    ).toBe("SIGNATURE_INVALID_OR_INCOMPLETE");
  });

  it("refuses a signature-input with no keyid, and a key the signature's algorithm is not for", async () => {
    const request = await dispatch();
    const input = request.headers["signature-input"] as string;
    expect(
      code(
        verifyProviderRequest(
          {
            ...request,
            headers: { ...request.headers, "signature-input": input.replace(/;keyid="[^"]*"/, "") },
          },
          options(),
        ),
      ),
    ).toBe("SIGNATURE_INVALID_OR_INCOMPLETE");
    expect(
      code(
        verifyProviderRequest(
          request,
          options({
            executorKeys: [
              { keyId: "test-executor", algorithm: "hmac-sha256", secret: new Uint8Array(32) },
            ],
          }),
        ),
      ),
    ).toBe("SIGNATURE_INVALID_OR_INCOMPLETE");
  });

  it("verifies a read at VP-1 alone for a provider that effects nothing, and never records a grant for it", async () => {
    const replay = new MemoryReplayStore(() => NOW);
    const verdict = verifyProviderRequest(await dispatch(), options({ effects: false, replay }));
    expect(verdict).toEqual({ accepted: true, reasonCode: null, attestation: null });
    expect(replay.size).toBe(0);
  });

  it("refuses the second presentation of a grant, and records the first before effecting", async () => {
    const replay = new MemoryReplayStore(() => NOW);
    const request = await dispatch();
    expect(verifyProviderRequest(request, options({ replay })).accepted).toBe(true);
    expect(replay.size).toBe(1);
    expect(verifyProviderRequest(request, options({ replay }))).toEqual({
      accepted: false,
      reasonCode: "GRANT_REPLAYED",
      attestation: null,
    });
  });

  it("refuses an attestation of the wrong form, each signed into a valid request", async () => {
    const valid = attestation(claims);
    const [head, payload, signature] = valid.split(".") as [string, string, string];
    for (const compact of [
      `${head}.${payload}`,
      `${valid}.extra`,
      `${Buffer.from("{").toString("base64url")}.${payload}.${signature}`,
      `${head}.${Buffer.from("[").toString("base64url")}.${signature}`,
      `${encode("EdDSA")}.${payload}.${signature}`,
      `${encode(null)}.${payload}.${signature}`,
      attestation(claims, { alg: "ES256" }),
      attestation(claims, { typ: "JWT" }),
      attestation(claims, { kid: "unknown" }),
      attestation(claims, {}, decoy.privateKey),
      attestation("claims"),
      attestation({ ...claims, iss: "https://other-authority.example" }),
      attestation({ ...claims, iss: 7 }),
    ]) {
      expect(
        code(verifyProviderRequest(await dispatch({ claimAttestation: compact }), options())),
      ).toBe("ATTESTATION_INVALID");
    }
  });

  it("looks the key up by kid, not position, and refuses a JWKS entry that is not a key", async () => {
    const request = await dispatch();
    expect(
      verifyProviderRequest(
        request,
        options({ authorityJwks: { keys: [jwkOf(decoy, "other"), JWK] } }),
      ).accepted,
    ).toBe(true);
    expect(
      code(
        verifyProviderRequest(
          request,
          options({ authorityJwks: { keys: [{ kid: "test-grant-key", kty: "?" }] } }),
        ),
      ),
    ).toBe("ATTESTATION_INVALID");
  });

  it("refuses claims of the wrong shape as no attestation at all, under the authority's own signature", async () => {
    // Step 6: the claims a provider compares, and the ones a receipt is built
    // from, must be there in the right type before anything is compared.
    for (const wrong of [
      { ...claims, binding: "none" },
      { ...claims, binding: null },
      { ...claims, sub: 7 },
      { ...claims, decision_id: null },
      { ...claims, dossier_id: undefined },
      { ...claims, claim_token_digest: 5 },
      { ...claims, jti: undefined },
      { ...claims, binding: { ...claims.binding, intent_hash: 1 } },
      { ...claims, binding: { ...claims.binding, execution_payload_digest: undefined } },
      {
        ...claims,
        binding: { ...claims.binding, execution_payload_canonicalization_profile: 1 },
      },
      { ...claims, exp: "later" },
    ]) {
      expect(
        code(
          verifyProviderRequest(
            await dispatch({ claimAttestation: attestation(wrong) }),
            options(),
          ),
        ),
        JSON.stringify(wrong),
      ).toBe("ATTESTATION_INVALID");
    }
  });

  it("refuses well-formed claims of another request, or another profile, or another time", async () => {
    for (const wrong of [
      {
        ...claims,
        binding: { ...claims.binding, execution_payload_canonicalization_profile: "JCS" },
      },
      { ...claims, exp: NOW / 1_000 },
    ]) {
      expect(
        code(
          verifyProviderRequest(
            await dispatch({ claimAttestation: attestation(wrong) }),
            options(),
          ),
        ),
      ).toBe("ATTESTATION_DOES_NOT_DESCRIBE_THIS_REQUEST");
    }
    expect(
      verifyProviderRequest(
        await dispatch({ claimAttestation: attestation({ ...claims, exp: NOW / 1_000 + 1 }) }),
        options(),
      ).accepted,
    ).toBe(true);
  });

  it("refuses a body that is not JSON, not I-JSON, or absent, whatever the attestation digests", async () => {
    const digestOf = (value: unknown): string => jcsDigest(value as never);
    const withDigest = (digest: string): string =>
      attestation({ ...claims, binding: { ...claims.binding, execution_payload_digest: digest } });
    for (const claimAttestation of [attestation(claims), withDigest(digestOf(null))]) {
      expect(
        code(
          verifyProviderRequest(
            await dispatch({ requestBody: "not json", claimAttestation }),
            options(),
          ),
        ),
      ).toBe("ATTESTATION_DOES_NOT_DESCRIBE_THIS_REQUEST");
    }
    const surrogate = '{"amountMinor":5000,"currency":"\\udc00"}';
    expect(
      code(
        verifyProviderRequest(
          await dispatch({
            requestBody: surrogate,
            claimAttestation: withDigest(`sha256:${"b".repeat(64)}`),
          }),
          options(),
        ),
      ),
    ).toBe("ATTESTATION_DOES_NOT_DESCRIBE_THIS_REQUEST");
    for (const [requestBody, digested] of [
      [null, null],
      ["5", 5],
      ['"a"', "a"],
      ["[1]", [1]],
    ] as const) {
      expect(
        code(
          verifyProviderRequest(
            await dispatch({ requestBody, claimAttestation: withDigest(digestOf(digested)) }),
            options(),
          ),
        ),
      ).toBe("ATTESTATION_DOES_NOT_DESCRIBE_THIS_REQUEST");
    }
  });

  it("holds the write to the target's version the grant was decided on, after recording the presentation", async () => {
    const versioned = {
      ...claims,
      binding: { ...claims.binding, expected_state_version: '"7"' },
    };
    const claimed = {
      iss: "https://authority.example",
      sub: GRANT,
      decision_id: DECISION,
      dossier_id: DOSSIER,
      binding: {
        intent_hash: INTENT,
        execution_payload_digest: bodyDigest,
        execution_payload_canonicalization_profile: JCS_PROFILE,
        expected_state_version: '"7"',
      },
      claim_token_digest: CLAIM_TOKEN_DIGEST,
      jti: ATTESTATION_JTI,
      exp: NOW / 1_000 + 25,
    };
    const request = await dispatch({ claimAttestation: attestation(versioned) });
    expect(verifyProviderRequest(request, options(), { version: '"7"' })).toEqual({
      accepted: true,
      reasonCode: null,
      attestation: claimed,
    });
    expect(verifyProviderRequest(request, options())).toEqual({
      accepted: true,
      reasonCode: null,
      attestation: claimed,
    });
    for (const version of ['"8"', 'W/"7"', null]) {
      const replay = new MemoryReplayStore(() => NOW);
      expect(verifyProviderRequest(request, options({ replay }), { version })).toEqual({
        accepted: false,
        reasonCode: "TARGET_STATE_CHANGED",
        attestation: claimed,
      });
      expect(replay.size).toBe(1);
    }
  });

  it("states no precondition when the attestation names no version, whatever the target's", async () => {
    const verdict = verifyProviderRequest(await dispatch(), options(), { version: '"8"' });
    expect(verdict.accepted).toBe(true);
    expect(Object.keys(verdict.attestation!.binding)).not.toContain("expected_state_version");
  });

  it("names the refusal body the profile gives", () => {
    expect(refusalBody("GRANT_REPLAYED")).toBe(
      '{"status":"REJECTED","reason_code":"GRANT_REPLAYED"}',
    );
  });
});

describe("step 7a, the delegation", () => {
  const TYPE = DELEGATION_DETAILS_TYPE;
  const ROOT = "delegation-root";
  const SUB = "delegation-sub";
  const link = (identifier: string, overrides: Record<string, unknown> = {}) => ({
    type: TYPE,
    identifier,
    actions: ["payments.wire.*"],
    locations: ["wires/vendor-*"],
    environments: ["production"],
    ...overrides,
  });
  const vendor = { sub: "agent:vendor", org_id: "org-vendor", delegation_id: ROOT };
  const oneLink = {
    action: "payments.wire.send",
    act: vendor,
    authorization_details: [link(ROOT)],
  };
  const twoLinks = {
    action: "payments.wire.send",
    act: { sub: "agent:sub", org_id: "org-sub", delegation_id: SUB, act: vendor },
    authorization_details: [link(SUB, { parent: ROOT, locations: ["wires/vendor-1"] }), link(ROOT)],
  };
  const under = (chain: Record<string, unknown>): Promise<ReceivedRequest> =>
    dispatch({ claimAttestation: attestation({ ...claims, ...chain }) });
  const verdictOf = async (
    chain: Record<string, unknown>,
    overrides: Partial<VerifyingProviderOptions> = {},
    resource: string | undefined = "wires/vendor-1",
  ): Promise<ProviderVerdict> => {
    const replay = new MemoryReplayStore(() => NOW);
    const verdict = verifyProviderRequest(
      await under(chain),
      options({ environment: "production", replay, ...overrides }),
      resource === undefined ? undefined : { resource },
    );
    // A refusal at step 7a is not a presentation; an acceptance is.
    expect(replay.size).toBe(verdict.accepted ? 1 : 0);
    return verdict;
  };

  it("accepts a chain the request is inside, and hands back who acted under which links", async () => {
    const verdict = await verdictOf(twoLinks);
    expect(verdict).toMatchObject({ accepted: true, reasonCode: null });
    expect(verdict.attestation?.delegation).toEqual({
      action: "payments.wire.send",
      delegationId: SUB,
      agent: "agent:sub",
      agentOrgId: "org-sub",
      chain: [SUB, ROOT],
    });
    expect((await verdictOf(oneLink, { delegation: "accept" })).attestation?.delegation).toEqual({
      action: "payments.wire.send",
      delegationId: ROOT,
      agent: "agent:vendor",
      agentOrgId: "org-vendor",
      chain: [ROOT],
    });
  });

  it("hands back no delegation for the customer's own grant, even at a provider that refuses them", async () => {
    for (const delegation of ["accept", "refuse"] as const) {
      const verdict = verifyProviderRequest(await dispatch(), options({ delegation }), {
        resource: "anything",
      });
      expect(verdict.accepted).toBe(true);
      expect(Object.keys(verdict.attestation!)).not.toContain("delegation");
    }
  });

  it("refuses any part of a chain at a provider that effects none, before reading its form", async () => {
    for (const chain of [oneLink, { action: "x" }, { act: 1 }, { authorization_details: [] }]) {
      expect(code(await verdictOf(chain, { delegation: "refuse" }))).toBe(
        "DELEGATION_NOT_ACCEPTED",
      );
    }
  });

  it("refuses a chain the authority does not issue", async () => {
    const { act: _act, ...noActor } = oneLink;
    const { action: _action, ...noAction } = oneLink;
    const { authorization_details: _details, ...noDetails } = oneLink;
    void [_act, _action, _details];
    const five = ["d1", "d2", "d3", "d4", "d5"];
    let deep: Record<string, unknown> | undefined;
    for (const id of [...five].reverse()) {
      deep = { sub: "agent:a", org_id: "o", delegation_id: id, ...(deep ? { act: deep } : {}) };
    }
    const malformed: Record<string, unknown>[] = [
      noActor,
      noAction,
      noDetails,
      { ...oneLink, action: "" },
      { ...oneLink, action: 7 },
      { ...oneLink, authorization_details: link(ROOT) },
      { ...oneLink, authorization_details: [] },
      {
        action: "payments.wire.send",
        act: deep,
        authorization_details: five.map((id, index) =>
          link(id, index < 4 ? { parent: five[index + 1] } : {}),
        ),
      },
      { ...oneLink, authorization_details: ["link"] },
      { ...oneLink, authorization_details: [null] },
      { ...twoLinks, authorization_details: [link(SUB, { parent: ROOT }), null] },
      { ...twoLinks, authorization_details: [link(SUB, { parent: ROOT }), ["root"]] },
      { action: "payments.wire.send", authorization_details: [] },
      { action: "payments.wire.send", act: vendor, authorization_details: [] },
      { ...oneLink, act: "agent:vendor" },
      { ...oneLink, act: { ...vendor, sub: "user:vendor" } },
      { ...oneLink, act: { ...vendor, sub: 5 } },
      { ...oneLink, act: { ...vendor, org_id: "" } },
      { ...oneLink, act: { ...vendor, delegation_id: SUB } },
      { ...oneLink, act: { ...vendor, act: { ...vendor, delegation_id: SUB } } },
      { ...oneLink, act: { ...vendor, act: null } },
      { ...oneLink, authorization_details: [link(ROOT, { type: "other" })] },
      { ...oneLink, authorization_details: [link("", {})], act: { ...vendor, delegation_id: "" } },
      { ...oneLink, authorization_details: [link(ROOT, { actions: [] })] },
      { ...oneLink, authorization_details: [link(ROOT, { actions: "payments.wire.*" })] },
      { ...oneLink, authorization_details: [link(ROOT, { actions: ["payments.wire.*", ""] })] },
      { ...oneLink, authorization_details: [link(ROOT, { actions: undefined })] },
      { ...oneLink, authorization_details: [link(ROOT, { locations: "wires/*" })] },
      { ...oneLink, authorization_details: [link(ROOT, { locations: [3] })] },
      { ...oneLink, authorization_details: [link(ROOT, { environments: "production" })] },
      { ...oneLink, authorization_details: [link(ROOT, { parent: SUB })] },
      { ...twoLinks, authorization_details: [link(SUB), link(ROOT)] },
      { ...twoLinks, authorization_details: [link(SUB, { parent: 1 }), link(ROOT)] },
      { ...twoLinks, authorization_details: [link(SUB, { parent: "elsewhere" }), link(ROOT)] },
      { ...twoLinks, authorization_details: [link(SUB, { parent: ROOT }), "root"] },
      { ...twoLinks, act: { sub: "agent:sub", org_id: "org-sub", delegation_id: SUB } },
    ];
    for (const chain of malformed) {
      expect(code(await verdictOf(chain))).toBe("DELEGATION_INVALID");
    }
  });

  it("accepts a chain of four links, the customer's delegation and three below it", async () => {
    const ids = ["d1", "d2", "d3", "d4"];
    let act: Record<string, unknown> | undefined;
    for (const id of [...ids].reverse()) {
      act = { sub: `agent:${id}`, org_id: `org-${id}`, delegation_id: id, ...(act ? { act } : {}) };
    }
    const verdict = await verdictOf({
      action: "payments.wire.send",
      act,
      authorization_details: ids.map((id, index) =>
        link(id, index < 3 ? { parent: ids[index + 1] } : {}),
      ),
    });
    expect(verdict.attestation?.delegation).toEqual({
      action: "payments.wire.send",
      delegationId: "d1",
      agent: "agent:d1",
      agentOrgId: "org-d1",
      chain: ids,
    });
  });

  it("reads a link without locations or environments as allowing any", async () => {
    const open = {
      ...oneLink,
      authorization_details: [link(ROOT, { locations: undefined, environments: undefined })],
    };
    expect((await verdictOf(open, { environment: "staging" }, "ledger/other")).accepted).toBe(true);
  });

  it("matches the action exactly or under a prefix, without regard to case", async () => {
    const actions = (list: string[], action: string) => ({
      ...oneLink,
      action,
      authorization_details: [link(ROOT, { actions: list })],
    });
    expect((await verdictOf(actions(["Payments.Wire.Send"], "payments.wire.SEND"))).accepted).toBe(
      true,
    );
    expect((await verdictOf(actions(["PAYMENTS.WIRE.*"], "payments.wire.send"))).accepted).toBe(
      true,
    );
    expect((await verdictOf(actions(["other", "payments.*"], "Payments.wire.send"))).accepted).toBe(
      true,
    );
    for (const [list, action] of [
      [["payments.wire.*"], "payments.wirex.send"],
      [["payments.wire.*"], "payments.wire"],
      [["payments.wire.send"], "payments.wire.sends"],
      [["payments.wire.send"], "payments.wire"],
      [["payments.wire"], "payments.wire.send"],
      [["payments.wire*"], "payments.wirex"],
    ] as const) {
      expect(code(await verdictOf(actions([...list], action)))).toBe("DELEGATION_OUT_OF_SCOPE");
    }
  });

  it("matches the resource exactly or under a prefix, with case", async () => {
    const at = (locations: string[], resource: string) =>
      verdictOf({ ...oneLink, authorization_details: [link(ROOT, { locations })] }, {}, resource);
    expect((await at(["wires/vendor-1"], "wires/vendor-1")).accepted).toBe(true);
    expect((await at(["other", "wires/*"], "wires/vendor-1")).accepted).toBe(true);
    expect((await at(["*"], "anything")).accepted).toBe(true);
    for (const [locations, resource] of [
      [["wires/vendor-1"], "wires/vendor-12"],
      [["wires/vendor-1"], "wires/vendor-"],
      [["wires/vendor-1"], "Wires/vendor-1"],
      [["wires/vendor-*"], "wires/other"],
      [["wires/vendor-*"], "WIRES/vendor-1"],
    ] as const) {
      expect(code(await at([...locations], resource))).toBe("DELEGATION_OUT_OF_SCOPE");
    }
  });

  it("matches the environment without regard to case, and checks none the provider does not state", async () => {
    const within = (environments: string[], environment: string | undefined) =>
      verdictOf(
        { ...oneLink, authorization_details: [link(ROOT, { environments })] },
        environment === undefined ? {} : { environment },
      );
    expect((await within(["staging", "Production"], "PRODUCTION")).accepted).toBe(true);
    expect(
      verifyProviderRequest(await under(oneLink), options(), { resource: "wires/vendor-1" })
        .accepted,
    ).toBe(true);
    expect(code(await within(["production"], "staging"))).toBe("DELEGATION_OUT_OF_SCOPE");
    expect(code(await within(["production"], "productions"))).toBe("DELEGATION_OUT_OF_SCOPE");
  });

  it("holds the action, resource and environment inside every link, not only the one acted under", async () => {
    const outsideRoot = {
      ...twoLinks,
      authorization_details: [
        link(SUB, { parent: ROOT, actions: ["payments.*"], locations: [], environments: [] }),
        link(ROOT, { actions: ["payments.ach.*"] }),
      ],
    };
    expect(code(await verdictOf(outsideRoot))).toBe("DELEGATION_OUT_OF_SCOPE");
    const resourceOutsideRoot = {
      ...twoLinks,
      authorization_details: [
        link(SUB, { parent: ROOT, locations: [] }),
        link(ROOT, { locations: ["wires/other-*"] }),
      ],
    };
    expect(code(await verdictOf(resourceOutsideRoot))).toBe("DELEGATION_OUT_OF_SCOPE");
    const environmentOutsideRoot = {
      ...twoLinks,
      authorization_details: [
        link(SUB, { parent: ROOT, environments: [] }),
        link(ROOT, { environments: ["staging"] }),
      ],
    };
    expect(code(await verdictOf(environmentOutsideRoot))).toBe("DELEGATION_OUT_OF_SCOPE");
    expect(code(await verdictOf(twoLinks, {}, "wires/vendor-2"))).toBe("DELEGATION_OUT_OF_SCOPE");
  });

  it("leaves the resource to the authority when the provider names none, and step 9 to the write when it states no version", async () => {
    expect((await verdictOf(twoLinks, {}, undefined)).accepted).toBe(true);
    const versioned = {
      ...claims,
      ...oneLink,
      binding: { ...claims.binding, expected_state_version: '"3"' },
    };
    const verdict = verifyProviderRequest(
      await dispatch({ claimAttestation: attestation(versioned) }),
      options({ environment: "production" }),
      { resource: "wires/vendor-1" },
    );
    expect(verdict).toMatchObject({ accepted: true, reasonCode: null });
    expect(verdict.attestation?.binding.expected_state_version).toBe('"3"');
  });

  it("checks the delegation only after the attestation describes the request", async () => {
    const request = await dispatch({
      claimAttestation: attestation({ ...claims, ...oneLink, sub: "another-grant" }),
    });
    expect(code(verifyProviderRequest(request, options({ delegation: "refuse" })))).toBe(
      "ATTESTATION_DOES_NOT_DESCRIBE_THIS_REQUEST",
    );
  });
});

describe("MemoryReplayStore", () => {
  it("forgets a grant once its attestation expired, and not before", () => {
    let now = NOW;
    const store = new MemoryReplayStore(() => now);
    expect(store.record("g", NOW + 1_000)).toBe(true);
    expect(store.record("g", NOW + 1_000)).toBe(false);
    now = NOW + 999;
    expect(store.record("g", NOW + 5_000)).toBe(false);
    now = NOW + 1_000;
    expect(store.record("g", NOW + 5_000)).toBe(true);
    expect(store.size).toBe(1);
  });

  it("reads the wall clock when given none", () => {
    const store = new MemoryReplayStore();
    expect(store.record("expired", Date.now() - 1)).toBe(true);
    expect(store.record("live", Date.now() + 60_000)).toBe(true);
    expect(store.record("live", Date.now() + 60_000)).toBe(false);
    expect(store.record("expired", Date.now() + 60_000)).toBe(true);
  });
});

describe("parseIJson", () => {
  it("accepts JSON whose names are unique within each object, wherever they repeat elsewhere", () => {
    expect(parseIJson('{"a":1,"b":{"a":2},"c":[{"a":3},{"a":4}],"d":[],"e":{}}')).toEqual({
      a: 1,
      b: { a: 2 },
      c: [{ a: 3 }, { a: 4 }],
      d: [],
      e: {},
    });
    expect(parseIJson('{"a":1,"b":{"a":2}}')).not.toBeNull();
    expect(parseIJson('[{"a":1},{"a":1}]')).not.toBeNull();
    expect(parseIJson('{"x":["a","a"],"b":"}{"}')).not.toBeNull();
    expect(parseIJson("5")).not.toBeNull();
    expect(parseIJson('"a"')).not.toBeNull();
  });

  it("refuses a repeated name at the top, nested, in an object inside an array, or spelled with an escape", () => {
    expect(parseIJson('{"a":1,"a":2}')).toBeNull();
    expect(parseIJson('{"x":{"a":1,"b":2,"a":3}}')).toBeNull();
    expect(parseIJson('{"x":[1,{"a":1,"a":2}]}')).toBeNull();
    expect(parseIJson('{"\\u0061":1,"a":2}')).toBeNull();
    expect(parseIJson('{"a\\"":1,"a\\"":2}')).toBeNull();
  });

  it("reads names through each kind of whitespace", () => {
    for (const space of [" ", "\n", "\r", "\t"]) {
      expect(
        parseIJson(`{${space}"a"${space}:${space}1${space},${space}"a"${space}:2}`),
      ).toBeNull();
      expect(parseIJson(`{"a":[${space}1${space}]${space},"b":{${space}}}`)).not.toBeNull();
    }
  });

  it("closes an object or array only at its own bracket, so a name after a nested value still counts", () => {
    expect(parseIJson('{"x":{"a":1},"x":2}')).toBeNull();
    expect(parseIJson('{"x":[1],"x":2}')).toBeNull();
    expect(parseIJson('{"x":"\\"","x":1}')).toBeNull();
    expect(parseIJson('{"x":true,"y":null,"x":1}')).toBeNull();
  });

  it("does not mistake a string value for a name, even when it looks like one", () => {
    expect(parseIJson('{"a":"a","b":"a:","c":"\\"a\\":"}')).not.toBeNull();
  });

  it("returns null for text that is not JSON", () => {
    expect(parseIJson("{")).toBeNull();
  });
});
