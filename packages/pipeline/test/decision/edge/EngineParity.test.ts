import { sign } from "node:crypto";
import { PolicyKernelTesting, TESTING_WASM_PATH } from "@decionis/policy-kernel/testing";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DecionisGate } from "../../../src/decision/DecionisGate.js";
import {
  FailClosedDecision,
  type DecisionAuthority,
  type DecisionGate,
} from "../../../src/decision/DecisionAuthority.js";
import { EdgeBundleManager } from "../../../src/decision/edge/EdgeBundleManager.js";
import {
  EdgeDecisionAuthority,
  type EdgeDecisionRecord,
} from "../../../src/decision/edge/EdgeDecisionAuthority.js";
import type { EdgeEngine } from "../../../src/decision/edge/EdgeEngine.js";
import { EdgeModule, EdgeModuleError } from "../../../src/decision/edge/EdgeModule.js";
import { KernelEdgeEngine } from "../../../src/decision/edge/KernelEdgeEngine.js";
import { LocalGrants } from "../../../src/execution/LocalAuthorizationVerifier.js";
import type { CapturedIntent } from "../../../src/intent/ExecutionIntent.js";
import { IntentCapture } from "../../../src/intent/IntentCapture.js";
import type { JsonObject } from "../../../src/intent/JsonValue.js";
import {
  corpus,
  corpusAvailable,
  DecideCorpusSchema,
  FixedSource,
  PAYMENTS,
  paymentsRead,
  signBundle,
  SignedBundlesSchema,
  testKey,
} from "../../support/EdgeCorpus.js";

/**
 * Engine parity: the same bundles and the same actions through both edge
 * engines, compared answer for answer.
 *
 * - `agentsafe`: AgentSafe's own host (`EdgeModule`) on the kernel package's
 *   test build (`policy_kernel_testing.wasm`): the Decionis policy core, ABI
 *   12, with the public test keys compiled in. It has the exports and the
 *   envelope `EdgeModule` hosts, so the module is the same on both sides and
 *   any difference is the host's.
 * - `kernel`: `KernelEdgeEngine` on `PolicyKernelTesting`, the same module
 *   behind the kernel's own loader.
 *
 * Compared: every load envelope (the loaded bundle, or the refusal code), every
 * decide envelope (verdict, reason codes and the whole result), and, through
 * `EdgeDecisionAuthority`, the decision gate and the `EDGE_DECISION` /
 * `EDGE_UNAVAILABLE` record. A handle is the host's own address for a bundle,
 * not part of its answer, so it is left out of a load comparison.
 *
 * With `AGENTSAFE_EDGE_CONFORMANCE` (a Core checkout's `conformance/policy-core`)
 * every issuer-signed bundle and every structured `decide` vector runs too.
 */
const NOW = Date.parse("2026-10-01T12:00:00.000Z");
const NOW_ISO = new Date(NOW).toISOString();

type Outcome = { readonly threw: string } | Readonly<Record<string, unknown>>;

interface Pair {
  readonly agentsafe: EdgeEngine;
  readonly kernel: EdgeEngine;
}

function engines(): Pair {
  return {
    agentsafe: EdgeModule.fromFile(TESTING_WASM_PATH),
    kernel: new KernelEdgeEngine({
      create: () => PolicyKernelTesting.create(),
      jwks: PolicyKernelTesting.jwks(),
    }),
  };
}

/** What an engine answered, or the code it threw. */
function outcome(call: () => unknown): Outcome {
  try {
    return call() as Outcome;
  } catch (error) {
    return { threw: error instanceof EdgeModuleError ? error.code : String(error) };
  }
}

/** A load envelope without the host's handle. */
function withoutHandle(answer: Outcome): Outcome {
  if (!("ok" in answer) || answer["ok"] !== true) return answer;
  const result = Object.entries(answer["result"] as Record<string, unknown>).filter(
    ([key]) => key !== "handle",
  );
  return { ok: true, result: Object.fromEntries(result) };
}

function handleOf(answer: Outcome): number | null {
  if (!("ok" in answer) || answer["ok"] !== true) return null;
  return (answer["result"] as { handle: number }).handle;
}

/** One difference per case that did not match, with both answers. */
class Differences {
  public readonly found: string[] = [];
  public compared = 0;

  public check(id: string, agentsafe: Outcome, kernel: Outcome): void {
    this.compared += 1;
    const a = JSON.stringify(agentsafe);
    const k = JSON.stringify(kernel);
    if (a !== k) this.found.push(`${id}\n  agentsafe: ${a}\n  kernel:    ${k}`);
  }
}

/** Loads the same bundle in both; the handles each host gave it. */
function load(
  pair: Pair,
  differences: Differences,
  id: string,
  input: { signed_bundle: string; org_id: string; now: string },
): { agentsafe: number | null; kernel: number | null } {
  const a = outcome(() => pair.agentsafe.loadBundle(input));
  const k = outcome(() => pair.kernel.loadBundle(input));
  differences.check(`load ${id}`, withoutHandle(a), withoutHandle(k));
  return { agentsafe: handleOf(a), kernel: handleOf(k) };
}

function decide(
  pair: Pair,
  differences: Differences,
  id: string,
  handles: { agentsafe: number | null; kernel: number | null },
  input: unknown,
): Outcome {
  const a = outcome(() => pair.agentsafe.decide(handles.agentsafe ?? 9_999, input));
  const k = outcome(() => pair.kernel.decide(handles.kernel ?? 9_999, input));
  differences.check(`decide ${id}`, a, k);
  return a;
}

function capture(amount: number, options: { currency?: string; context?: JsonObject } = {}) {
  return new IntentCapture({ ttlSeconds: 120 }).capture(
    {
      action: "payments.transfer",
      target: "acct:ops-01",
      parameters: { amount, currency: options.currency ?? "USD" },
    },
    {
      tenantId: PAYMENTS.org_id,
      actor: { id: "synthetic-payments-agent", type: "agent", runtime: "agentsafe" },
      downstreamTarget: { system: "core-banking", operation: "transfer" },
      idempotencyKey: `transfer-${amount}-${options.currency ?? "USD"}`,
      context: options.context ?? {},
    },
  );
}

const exp = NOW / 1_000 + 86_400;
const nbf = NOW / 1_000 - 3_600;

function payments(overrides: { kid?: string; seed?: string; orgId?: string } = {}): string {
  return signBundle(
    PAYMENTS.bundle,
    { orgId: overrides.orgId ?? PAYMENTS.org_id, jti: "parity-1", nbf, exp },
    overrides.kid ?? "decionis-policy-bundle-test-1",
    testKey(overrides.seed ?? "decionis-policy-bundle-test-key/1"),
  );
}

function segments(token: string): string[] {
  return token.split(".");
}

function b64(value: unknown): string {
  return Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
}

describe("engine parity: agentsafe (EdgeModule) and kernel (KernelEdgeEngine) on the same core", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(NOW);
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("both engines start on the same module, at the same ABI", () => {
    const pair = engines();
    expect(pair.agentsafe.abiVersion).toBe(12);
    expect(pair.kernel.abiVersion).toBe(pair.agentsafe.abiVersion);
  });

  it("loads and refuses the same bundles with the same answer", () => {
    const pair = engines();
    const differences = new Differences();
    const good = payments();
    const [header, payload, signature] = segments(good);
    const cases: Record<string, { signed_bundle: string; org_id: string; now: string }> = {
      "payments, test key 1": { signed_bundle: good, org_id: PAYMENTS.org_id, now: NOW_ISO },
      "payments, test key 2": {
        signed_bundle: payments({
          kid: "decionis-policy-bundle-test-2",
          seed: "decionis-policy-bundle-test-key/2",
        }),
        org_id: PAYMENTS.org_id,
        now: NOW_ISO,
      },
      "rules bundle (PolicyKernelTesting)": {
        signed_bundle: PolicyKernelTesting.signRulesBundle({
          orgId: PAYMENTS.org_id,
          rules: [...PAYMENTS.bundle.rules],
          iat: nbf,
          exp,
        }),
        org_id: PAYMENTS.org_id,
        now: NOW_ISO,
      },
      "another organisation": { signed_bundle: good, org_id: "another-org", now: NOW_ISO },
      "an empty organisation": { signed_bundle: good, org_id: "", now: NOW_ISO },
      expired: {
        signed_bundle: good,
        org_id: PAYMENTS.org_id,
        now: new Date((exp + 1) * 1_000).toISOString(),
      },
      "not yet valid": {
        signed_bundle: good,
        org_id: PAYMENTS.org_id,
        now: new Date((nbf - 600) * 1_000).toISOString(),
      },
      "now not a time": { signed_bundle: good, org_id: PAYMENTS.org_id, now: "yesterday" },
      "unknown kid": {
        signed_bundle: payments({ kid: "unknown-kid", seed: "unknown" }),
        org_id: PAYMENTS.org_id,
        now: NOW_ISO,
      },
      "known kid, another key": {
        signed_bundle: payments({ seed: "decionis-policy-bundle-test-key/2" }),
        org_id: PAYMENTS.org_id,
        now: NOW_ISO,
      },
      "payload changed after signing": {
        signed_bundle: `${header}.${b64({ ...JSON.parse(Buffer.from(payload ?? "", "base64url").toString("utf8")), aud: "x" })}.${signature}`,
        org_id: PAYMENTS.org_id,
        now: NOW_ISO,
      },
      "signature changed": {
        signed_bundle: `${header}.${payload}.${(signature ?? "").slice(0, -4)}AAAA`,
        org_id: PAYMENTS.org_id,
        now: NOW_ISO,
      },
      "empty token": { signed_bundle: "", org_id: PAYMENTS.org_id, now: NOW_ISO },
      "not a JWS": { signed_bundle: "not-a-jws", org_id: PAYMENTS.org_id, now: NOW_ISO },
      "segments not base64url JSON": {
        signed_bundle: "a.b.c",
        org_id: PAYMENTS.org_id,
        now: NOW_ISO,
      },
    };
    // Core refuses a malformed token before it looks at the key
    // (`crates/policy-core` README, "What load_bundle checks, in order"): each
    // with the pinned kid, with a kid no JWKS holds, and with none.
    const headers: Record<string, (kid: unknown) => Record<string, unknown>> = {
      "an EdDSA header": (kid) => ({ alg: "EdDSA", typ: "decionis-policy-bundle+jwt", kid }),
      "alg none": (kid) => ({ alg: "none", typ: "decionis-policy-bundle+jwt", kid }),
      "another typ": (kid) => ({ alg: "EdDSA", typ: "JWT", kid }),
      "a crit header": (kid) => ({
        alg: "EdDSA",
        typ: "decionis-policy-bundle+jwt",
        kid,
        crit: ["exp"],
      }),
    };
    const kids: Record<string, unknown> = {
      "the pinned kid": "decionis-policy-bundle-test-1",
      "an unknown kid": "unknown-kid",
      "no kid": undefined,
      "an empty kid": "",
      "a numeric kid": 1,
    };
    for (const [shape, make] of Object.entries(headers)) {
      for (const [which, kid] of Object.entries(kids)) {
        const forged = b64(make(kid));
        cases[`${shape}, ${which}`] = {
          signed_bundle: `${forged}.${payload}.${signature}`,
          org_id: PAYMENTS.org_id,
          now: NOW_ISO,
        };
        cases[`${shape}, ${which}, two parts`] = {
          signed_bundle: `${forged}.${payload}`,
          org_id: PAYMENTS.org_id,
          now: NOW_ISO,
        };
        cases[`${shape}, ${which}, an empty signature`] = {
          signed_bundle: `${forged}.${payload}.`,
          org_id: PAYMENTS.org_id,
          now: NOW_ISO,
        };
        cases[`${shape}, ${which}, a padded signature`] = {
          signed_bundle: `${forged}.${payload}.${signature}==`,
          org_id: PAYMENTS.org_id,
          now: NOW_ISO,
        };
        cases[`${shape}, ${which}, a padded header`] = {
          signed_bundle: `${forged}==.${payload}.${signature}`,
          org_id: PAYMENTS.org_id,
          now: NOW_ISO,
        };
        cases[`${shape}, ${which}, four parts`] = {
          signed_bundle: `${forged}.${payload}.${signature}.${signature}`,
          org_id: PAYMENTS.org_id,
          now: NOW_ISO,
        };
      }
    }
    cases["a header that is an array"] = {
      signed_bundle: `${b64(["decionis-policy-bundle-test-1"])}.${payload}.${signature}`,
      org_id: PAYMENTS.org_id,
      now: NOW_ISO,
    };
    cases["a header that is not JSON"] = {
      signed_bundle: `${Buffer.from("{kid", "utf8").toString("base64url")}.${payload}.${signature}`,
      org_id: PAYMENTS.org_id,
      now: NOW_ISO,
    };
    for (const [id, input] of Object.entries(cases)) load(pair, differences, id, input);
    expect(differences.found).toEqual([]);
    expect(differences.compared).toBe(Object.keys(cases).length);
  });

  it("refuses a bundle its digest does not cover whole, on both engines (kernel 0.3.1)", () => {
    // The digest's canonical form drops a `__proto__` member and writes a
    // non-finite number as null, so it would not cover either: the module
    // refuses both as malformed before it compares digests.
    const resign = (token: string, edit: (payload: string) => string): string => {
      const [header, payload] = token.split(".");
      const edited = Buffer.from(
        edit(Buffer.from(payload ?? "", "base64url").toString("utf8")),
        "utf8",
      ).toString("base64url");
      const input = `${header}.${edited}`;
      return `${input}.${sign(null, Buffer.from(input, "ascii"), testKey()).toString("base64url")}`;
    };
    const signedWith = (payload: Record<string, unknown>): string =>
      signBundle({ ...PAYMENTS.bundle, payload } as typeof PAYMENTS.bundle, {
        orgId: PAYMENTS.org_id,
        jti: "parity-digest",
        nbf,
        exp,
      });
    const proto = signedWith(JSON.parse('{"__proto__": {"limit": 1}}') as Record<string, unknown>);
    const infinite = resign(signedWith({ limit: null }), (payload) =>
      payload.replace('"limit":null', '"limit":1e400'),
    );
    const pair = engines();
    const differences = new Differences();
    for (const [id, signed_bundle] of Object.entries({ proto, infinite })) {
      const input = { signed_bundle, org_id: PAYMENTS.org_id, now: NOW_ISO };
      load(pair, differences, id, input);
      expect(
        outcome(() => pair.kernel.loadBundle(input)),
        id,
      ).toEqual({
        ok: false,
        code: "bundle_malformed",
      });
    }
    expect(differences.found).toEqual([]);
    // The same bundle without either loads: the refusal is the content's.
    expect(
      outcome(() =>
        pair.kernel.loadBundle({
          signed_bundle: signedWith({ limit: 1 }),
          org_id: PAYMENTS.org_id,
          now: NOW_ISO,
        }),
      ),
    ).toMatchObject({ ok: true });
  });

  it("decides the same actions with the same verdict, reason codes and result", () => {
    const pair = engines();
    const differences = new Differences();
    const handles = load(pair, differences, "payments", {
      signed_bundle: payments(),
      org_id: PAYMENTS.org_id,
      now: NOW_ISO,
    });
    expect(handles.agentsafe).not.toBeNull();
    const verdicts: Record<string, CapturedIntent> = {
      allow: capture(250),
      escalate: capture(50_000),
      block: capture(250, { context: { risk_band: "high" } }),
      review: capture(250, { currency: "GBP" }),
    };
    const seen = new Set<string>();
    for (const [id, captured] of Object.entries(verdicts)) {
      const binding = DecionisGate.binding(captured);
      for (const mode of ["ENFORCEMENT", "SHADOW", "PARALLEL"]) {
        const answer = decide(pair, differences, `${id} ${mode}`, handles, {
          binding,
          mode,
          now: NOW_ISO,
        });
        const verdict = (answer as { result?: { verdict?: string } }).result?.verdict;
        if (verdict !== undefined) seen.add(verdict);
      }
    }
    // Every wire verdict is among the compared answers.
    expect([...seen].sort()).toEqual(["ALLOW", "BLOCK", "ESCALATE"]);
    const binding = DecionisGate.binding(verdicts["allow"] as CapturedIntent);
    const refusals: Record<string, unknown> = {
      "no mode": { binding, now: NOW_ISO },
      "an unknown mode": { binding, mode: "AUDIT", now: NOW_ISO },
      "no now": { binding, mode: "ENFORCEMENT" },
      "now not a time": { binding, mode: "ENFORCEMENT", now: "soon" },
      "after the intent expired": {
        binding,
        mode: "ENFORCEMENT",
        now: new Date(NOW + 600_000).toISOString(),
      },
      "another tenant": {
        binding: { ...binding, tenant_id: "another-tenant" },
        mode: "ENFORCEMENT",
        now: NOW_ISO,
      },
      "a hash that is not the binding's": {
        binding: { ...binding, intent_hash: `sha256:${"0".repeat(64)}` },
        mode: "ENFORCEMENT",
        now: NOW_ISO,
      },
      "a binding without an action": {
        binding: { ...binding, action: undefined },
        mode: "ENFORCEMENT",
        now: NOW_ISO,
      },
      "a null binding": { binding: null, mode: "ENFORCEMENT", now: NOW_ISO },
      "an empty input": {},
      "an extra member": { binding, mode: "ENFORCEMENT", now: NOW_ISO, extra: 1 },
      "an array": [{ binding, mode: "ENFORCEMENT", now: NOW_ISO }],
      null: null,
      "a string": "decide",
    };
    for (const [id, input] of Object.entries(refusals)) {
      decide(pair, differences, id, handles, input);
    }
    decide(
      pair,
      differences,
      "an unknown handle",
      { agentsafe: 9_999, kernel: 9_999 },
      {
        binding,
        mode: "ENFORCEMENT",
        now: NOW_ISO,
      },
    );
    differences.check(
      "unload",
      { released: pair.agentsafe.unloadBundle(handles.agentsafe ?? 0) },
      { released: pair.kernel.unloadBundle(handles.kernel ?? 0) },
    );
    decide(pair, differences, "after unload", handles, {
      binding,
      mode: "ENFORCEMENT",
      now: NOW_ISO,
    });
    differences.check(
      "unload twice",
      { released: pair.agentsafe.unloadBundle(handles.agentsafe ?? 0) },
      { released: pair.kernel.unloadBundle(handles.kernel ?? 0) },
    );
    expect(differences.found).toEqual([]);
    expect(differences.compared).toBe(1 + 12 + Object.keys(refusals).length + 4);
  });

  /**
   * The one difference by construction, and documented as intended: a module
   * refuses a 17th bundle held at once (`too_many_bundles`), while the kernel
   * engine makes one kernel per bundle. The runtime never reaches it:
   * `EdgeBundleManager` holds at most two bundles at once (the current one and
   * the one being verified), and releases the old one on a swap.
   */
  describe("by construction", () => {
    it("bundles held at once: one module holds 16, the kernel engine one kernel each", () => {
      const pair = engines();
      const input = { signed_bundle: payments(), org_id: PAYMENTS.org_id, now: NOW_ISO };
      const agentsafe: Outcome[] = [];
      const kernel: Outcome[] = [];
      for (let index = 0; index < 17; index += 1) {
        agentsafe.push(withoutHandle(outcome(() => pair.agentsafe.loadBundle(input))));
        kernel.push(withoutHandle(outcome(() => pair.kernel.loadBundle(input))));
      }
      expect(agentsafe.slice(0, 16)).toEqual(kernel.slice(0, 16));
      expect(agentsafe[16]).toEqual({ ok: false, code: "too_many_bundles" });
      expect(kernel[16]).toEqual(kernel[0]);
    });
  });

  describe("through EdgeDecisionAuthority: the same gate and the same record", () => {
    const unreachable: DecisionAuthority = {
      evaluationMode: "ENFORCEMENT",
      evaluate: async (captured) =>
        FailClosedDecision.create(captured.intentHash, "AUTHORITY_UNAVAILABLE"),
    };

    async function host(engine: EdgeEngine, onUnavailable: "hosted" | "block", orgId: string) {
      const bundles = new EdgeBundleManager({
        module: engine,
        source: new FixedSource(paymentsRead(NOW, "parity-host-1")),
        orgId,
      });
      await bundles.refresh();
      const records: EdgeDecisionRecord[] = [];
      const authority = new EdgeDecisionAuthority({
        module: engine,
        bundles,
        hosted: unreachable,
        grants: new LocalGrants(),
        onUnavailable,
        record: (record) => records.push(record),
      });
      return { authority, records };
    }

    /** A gate as compared: the token is random per grant, so only its presence and expiry. */
    function gate(decision: DecisionGate): Record<string, unknown> {
      return {
        ...decision,
        authorization:
          decision.authorization === null
            ? null
            : { token: "(issued)", expiresAt: decision.authorization.expiresAt },
      };
    }

    it.each([
      ["hosted", PAYMENTS.org_id],
      ["block", PAYMENTS.org_id],
      ["block", "another-org"],
    ] as const)("on %s, for bundles issued to %s", async (onUnavailable, orgId) => {
      const pair = engines();
      const a = await host(pair.agentsafe, onUnavailable, orgId);
      const k = await host(pair.kernel, onUnavailable, orgId);
      const differences = new Differences();
      const intents: Record<string, CapturedIntent> = {
        allow: capture(250),
        escalate: capture(50_000),
        block: capture(250, { context: { risk_band: "high" } }),
        review: capture(250, { currency: "GBP" }),
        // The module answers that only Decionis can decide a presence claim.
        presence: capture(250, { context: { presence: { verified: true } } }),
      };
      for (const [id, captured] of Object.entries(intents)) {
        differences.check(
          `gate ${id}`,
          gate(await a.authority.evaluate(captured)),
          gate(await k.authority.evaluate(captured)),
        );
      }
      differences.check("records", { records: a.records }, { records: k.records });
      expect(differences.found).toEqual([]);
      expect(a.records).toHaveLength(5);
    });
  });

  describe.skipIf(!corpusAvailable)(
    "on the Core conformance corpus (AGENTSAFE_EDGE_CONFORMANCE)",
    () => {
      it("every issuer-signed bundle loads, and its vectors decide, alike", () => {
        const signed = corpus("signed-bundles.json", SignedBundlesSchema);
        const vectors = new Map(
          corpus("decide.json", DecideCorpusSchema).vectors.map((vector) => [vector.id, vector]),
        );
        const pair = engines();
        const differences = new Differences();
        for (const bundle of signed.bundles) {
          const handles = load(pair, differences, bundle.jti, {
            signed_bundle: bundle.signed_bundle,
            org_id: bundle.org_id ?? signed.meta.org_id,
            now: "2026-10-02T00:00:00.000Z",
          });
          for (const id of bundle.corpus === "decide.json" ? bundle.vector_ids : []) {
            const input = vectors.get(id)?.input;
            if (input !== undefined)
              decide(pair, differences, `${bundle.jti} ${id}`, handles, input);
          }
          pair.agentsafe.unloadBundle(handles.agentsafe ?? 0);
          pair.kernel.unloadBundle(handles.kernel ?? 0);
        }
        expect(differences.found).toEqual([]);
        expect(differences.compared).toBeGreaterThan(signed.bundles.length + 100);
      });

      it("every structured decide vector gets the same answer, and the corpus's", () => {
        const { bundles, vectors } = corpus("decide.json", DecideCorpusSchema);
        const differences = new Differences();
        const wrong: string[] = [];
        let pair = engines();
        let currentBundle: number | null = null;
        let handles: { agentsafe: number | null; kernel: number | null } = {
          agentsafe: null,
          kernel: null,
        };
        for (const vector of [...vectors].sort((a, b) => a.bundle - b.bundle)) {
          if (vector.input === undefined) continue; // raw text: the module's parser, which only EdgeModule can reach
          if (currentBundle !== vector.bundle) {
            pair = engines();
            const entry = bundles[vector.bundle];
            if (entry === undefined) throw new Error(`${vector.id}: no bundle ${vector.bundle}`);
            currentBundle = vector.bundle;
            handles = load(pair, differences, `bundle ${vector.bundle}`, {
              signed_bundle: signBundle(entry.bundle, {
                orgId: entry.org_id,
                jti: entry.jti,
                nbf: entry.nbf,
                exp: entry.exp,
                organisation: entry.core_abi === 3 ? entry : undefined,
              }),
              org_id: entry.org_id,
              now: new Date(entry.nbf * 1_000).toISOString(),
            });
          }
          const answer = decide(pair, differences, vector.id, handles, vector.input);
          const expected = vector.expected.ok
            ? { ok: true, result: vector.expected.result }
            : { ok: false, code: vector.expected.code };
          if (JSON.stringify(answer) !== JSON.stringify(expected)) wrong.push(vector.id);
        }
        expect(differences.found).toEqual([]);
        expect(wrong).toEqual([]);
        expect(differences.compared).toBeGreaterThan(700);
      });
    },
  );
});
