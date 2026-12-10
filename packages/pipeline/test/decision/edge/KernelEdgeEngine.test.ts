import { PolicyKernel, PolicyKernelError } from "@decionis/policy-kernel";
import { PolicyKernelTesting } from "@decionis/policy-kernel/testing";
import { describe, expect, it } from "vitest";
import { EdgeModuleError } from "../../../src/decision/edge/EdgeModule.js";
import {
  KERNEL_ENGINE_ABI,
  KernelEdgeEngine,
  type PolicyKernelLike,
} from "../../../src/decision/edge/KernelEdgeEngine.js";
import { PAYMENTS, paymentsRead, testKey, signBundle } from "../../support/EdgeCorpus.js";

const NOW = Date.parse("2026-10-01T12:00:00.000Z");
const nowIso = new Date(NOW).toISOString();

function testing(): KernelEdgeEngine {
  return new KernelEdgeEngine({
    create: () => PolicyKernelTesting.create(),
    jwks: PolicyKernelTesting.jwks(),
  });
}

function load(engine: KernelEdgeEngine, jti = "kernel-1") {
  const read = paymentsRead(NOW, jti);
  if (!read.ok) throw new Error("unsigned");
  return engine.loadBundle({
    signed_bundle: read.signedBundle,
    org_id: PAYMENTS.org_id,
    now: nowIso,
  });
}

/** A kernel that answers as told, for the paths a real kernel does not take. */
function scripted(answers: {
  abi?: number;
  decide?: () => unknown;
  unload?: () => void;
}): PolicyKernelLike {
  return {
    abiVersion: () => answers.abi ?? KERNEL_ENGINE_ABI,
    load: () => ({
      handle: 7,
      bundle_id: "b",
      policy_version: "v",
      kid: "k",
      not_before: "2026-10-01T00:00:00.000Z",
      expires_at: "2026-10-02T00:00:00.000Z",
    }),
    decide: answers.decide ?? (() => ({ verdict: "ALLOW" })),
    unload: answers.unload ?? (() => undefined),
  };
}

function scriptedEngine(answers: Parameters<typeof scripted>[0]): KernelEdgeEngine {
  return new KernelEdgeEngine({ create: () => scripted(answers), jwks: { keys: [] } });
}

describe("KernelEdgeEngine", () => {
  it("starts on the kernel's ABI 12 and refuses any other", () => {
    expect(testing().abiVersion).toBe(12);
    for (const abi of [3, 11, 13]) {
      expect(() => scriptedEngine({ abi })).toThrow(
        new EdgeModuleError("EDGE_MODULE_ABI_UNSUPPORTED"),
      );
    }
  });

  it("refuses to start on a kernel it cannot make", () => {
    const broken = () =>
      new KernelEdgeEngine({
        create: () => {
          throw new Error("no module");
        },
        jwks: { keys: [] },
      });
    expect(broken).toThrow(new EdgeModuleError("EDGE_MODULE_INVALID"));
    const older = () =>
      new KernelEdgeEngine({
        create: () => {
          throw new PolicyKernelError("kernel_abi_unsupported", "ABI 11");
        },
        jwks: { keys: [] },
      });
    expect(older).toThrow(new EdgeModuleError("EDGE_MODULE_ABI_UNSUPPORTED"));
  });

  it("loads each bundle into its own kernel under the host's handle", () => {
    const engine = testing();
    const first = load(engine, "kernel-1");
    const second = load(engine, "kernel-2");
    expect(first).toMatchObject({
      ok: true,
      result: {
        handle: 1,
        bundle_id: PAYMENTS.bundle.bundle_id,
        policy_version: PAYMENTS.bundle.version,
        kid: "decionis-policy-bundle-test-1",
      },
    });
    expect(second).toMatchObject({ ok: true, result: { handle: 2 } });
    expect(engine.unloadBundle(1)).toBe(true);
    expect(engine.unloadBundle(1)).toBe(false);
    expect(engine.decide(1, {})).toEqual({ ok: false, code: "bundle_handle_unknown" });
    // The other bundle still decides.
    expect(engine.decide(2, { binding: {}, mode: "ENFORCEMENT", now: nowIso })).toMatchObject({
      ok: false,
    });
    expect(engine.isFaulted).toBe(false);
  });

  it("answers a kernel refusal with its code only", () => {
    const engine = testing();
    const read = paymentsRead(NOW);
    if (!read.ok) throw new Error("unsigned");
    expect(
      engine.loadBundle({ signed_bundle: read.signedBundle, org_id: "another", now: nowIso }),
    ).toEqual({ ok: false, code: "bundle_audience_mismatch" });
    expect(
      engine.loadBundle({ signed_bundle: "not a bundle", org_id: PAYMENTS.org_id, now: nowIso }),
    ).toEqual({ ok: false, code: "bundle_malformed" });
    const handle = (load(engine) as { result: { handle: number } }).result.handle;
    const refused = engine.decide(handle, {
      binding: { tenant_id: PAYMENTS.org_id },
      mode: "ENFORCEMENT",
      now: nowIso,
    });
    expect(refused.ok).toBe(false);
    expect(Object.keys(refused)).toEqual(["ok", "code"]);
    expect(engine.isFaulted).toBe(false);
  });

  it("refuses a malformed token as malformed, as Core does, before its key is looked up", () => {
    // The kernel's loader looks the kid up first; Core reads the header first.
    const keyUnknown = (): PolicyKernelLike => ({
      ...scripted({}),
      load: () => {
        throw new PolicyKernelError("bundle_key_unknown", "kid not in the JWKS");
      },
    });
    const engine = new KernelEdgeEngine({ create: keyUnknown, jwks: { keys: [] } });
    const header = (fields: unknown): string =>
      Buffer.from(JSON.stringify(fields), "utf8").toString("base64url");
    const good = { alg: "EdDSA", typ: "decionis-policy-bundle+jwt", kid: "unknown-kid" };
    const answer = (signed_bundle: string) =>
      engine.loadBundle({ signed_bundle, org_id: PAYMENTS.org_id, now: nowIso });
    // A well-formed token whose kid is unknown: the kernel's own refusal.
    expect(answer(`${header(good)}.e30.c2ln`)).toEqual({ ok: false, code: "bundle_key_unknown" });
    // The payload and the signature are read only after the key, as in Core.
    expect(answer(`${header(good)}.e30.c2ln==`)).toEqual({
      ok: false,
      code: "bundle_key_unknown",
    });
    for (const token of [
      `${header(good)}.e30`,
      `${header(good)}.e30.`,
      `${header(good)}.e30.c2ln.c2ln`,
      `${header(good)}=.e30.c2ln`,
      `${header({ ...good, kid: undefined })}.e30.c2ln`,
      `${header({ ...good, kid: "" })}.e30.c2ln`,
      `${header({ ...good, kid: 7 })}.e30.c2ln`,
      `${header({ ...good, alg: "none" })}.e30.c2ln`,
      `${header({ ...good, typ: "JWT" })}.e30.c2ln`,
      `${header({ ...good, crit: null })}.e30.c2ln`,
      `${header(["unknown-kid"])}.e30.c2ln`,
      `${header(null)}.e30.c2ln`,
      // Not the canonical encoding: the unused low bits of the last group are set.
      "eyJ.e30.c2ln",
      `${Buffer.from("{kid", "utf8").toString("base64url")}.e30.c2ln`,
      `${Buffer.from([0xff, 0xfe]).toString("base64url")}.e30.c2ln`,
    ]) {
      expect(answer(token), token).toEqual({ ok: false, code: "bundle_malformed" });
    }
    // Any other refusal keeps its code, malformed token or not.
    const expired = new KernelEdgeEngine({
      create: () => ({
        ...scripted({}),
        load: () => {
          throw new PolicyKernelError("bundle_expired", "past exp");
        },
      }),
      jwks: { keys: [] },
    });
    expect(
      expired.loadBundle({ signed_bundle: "not a bundle", org_id: PAYMENTS.org_id, now: nowIso }),
    ).toEqual({ ok: false, code: "bundle_expired" });
    expect(engine.isFaulted).toBe(false);
  });

  it("trusts only the JWKS it is given, and the production kernel only Decionis's keys", () => {
    const empty = new KernelEdgeEngine({
      create: () => PolicyKernelTesting.create(),
      jwks: { keys: [] },
    });
    expect(load(empty)).toEqual({ ok: false, code: "bundle_key_unknown" });
    const production = new KernelEdgeEngine({
      create: () => PolicyKernel.create(),
      jwks: PolicyKernelTesting.jwks(),
    });
    // The test key is in the JWKS handed over, but the production build pins only production keys.
    expect(load(production).ok).toBe(false);
    // A bundle signed with a key outside any JWKS never loads.
    const foreign = signBundle(
      PAYMENTS.bundle,
      { orgId: PAYMENTS.org_id, jti: "foreign", nbf: NOW / 1_000 - 60, exp: NOW / 1_000 + 60 },
      "decionis-policy-bundle-test-1",
      testKey("someone-else"),
    );
    expect(
      testing().loadBundle({ signed_bundle: foreign, org_id: PAYMENTS.org_id, now: nowIso }).ok,
    ).toBe(false);
  });

  it("names the kids it checks a load against: the pinned set, or trust anchors that replace it", () => {
    expect(testing().trustedKids).toEqual(PolicyKernelTesting.jwks().keys.map((key) => key["kid"]));
    const operator = PolicyKernelTesting.signer("operator-policy-bundle-1", "operator key 1");
    const anchors = { keys: [operator.jwk] };
    const anchored = new KernelEdgeEngine({
      create: () => PolicyKernelTesting.create({ trustAnchors: anchors }),
      jwks: anchors,
    });
    expect(anchored.trustedKids).toEqual([operator.kid]);
    // Test key 1, pinned by the testing build, no longer verifies once the anchors replace it.
    expect(load(anchored)).toEqual({ ok: false, code: "bundle_key_unknown" });
    const signed = signBundle(
      PAYMENTS.bundle,
      { orgId: PAYMENTS.org_id, jti: "anchored", nbf: NOW / 1_000 - 60, exp: NOW / 1_000 + 60 },
      operator.kid,
      operator.privateKey,
    );
    expect(
      anchored.loadBundle({ signed_bundle: signed, org_id: PAYMENTS.org_id, now: nowIso }),
    ).toMatchObject({ ok: true, result: { kid: operator.kid } });
  });

  it("maps a kernel word onto the wire before the host reads it", () => {
    const answers = ["PROCEED", "HOLD", "ESCALATE", "BLOCK", "ALLOW", "MAYBE"];
    const engine = scriptedEngine({
      decide: () => ({ verdict: answers.shift(), reason_codes: [] }),
    });
    const handle = (
      engine.loadBundle({ signed_bundle: "x", org_id: "o", now: nowIso }) as {
        result: { handle: number };
      }
    ).result.handle;
    const verdicts = [1, 2, 3, 4, 5, 6].map(
      () => (engine.decide(handle, {}) as { result: { verdict: unknown } }).result.verdict,
    );
    // An unknown word is left as it is, for the host to refuse as an unreadable result.
    expect(verdicts).toEqual(["ALLOW", "ESCALATE", "ESCALATE", "BLOCK", "ALLOW", "MAYBE"]);
  });

  it("faults on anything but a kernel refusal, and answers nothing after", () => {
    const engine = scriptedEngine({
      decide: () => {
        throw new RangeError("unreachable");
      },
    });
    const loaded = engine.loadBundle({ signed_bundle: "x", org_id: "o", now: nowIso });
    expect(loaded).toMatchObject({ ok: true, result: { handle: 1 } });
    expect(() => engine.decide(1, {})).toThrow(new EdgeModuleError("EDGE_MODULE_FAULTED"));
    expect(engine.isFaulted).toBe(true);
    expect(() => engine.decide(1, {})).toThrow(new EdgeModuleError("EDGE_MODULE_FAULTED"));
    expect(() => engine.loadBundle({ signed_bundle: "x", org_id: "o", now: nowIso })).toThrow(
      new EdgeModuleError("EDGE_MODULE_FAULTED"),
    );
    expect(engine.unloadBundle(1)).toBe(false);
  });

  it("faults when a kernel cannot be released or made", () => {
    const stuck = scriptedEngine({
      unload: () => {
        throw new Error("trap");
      },
    });
    stuck.loadBundle({ signed_bundle: "x", org_id: "o", now: nowIso });
    expect(stuck.unloadBundle(1)).toBe(false);
    expect(stuck.isFaulted).toBe(true);
    let made = 0;
    const once = new KernelEdgeEngine({
      create: () => {
        made += 1;
        if (made > 1) throw new Error("out of memory");
        return scripted({});
      },
      jwks: { keys: [] },
    });
    expect(once.loadBundle({ signed_bundle: "x", org_id: "o", now: nowIso }).ok).toBe(true);
    expect(() => once.loadBundle({ signed_bundle: "x", org_id: "o", now: nowIso })).toThrow(
      new EdgeModuleError("EDGE_MODULE_FAULTED"),
    );
    expect(once.isFaulted).toBe(true);
  });
});
