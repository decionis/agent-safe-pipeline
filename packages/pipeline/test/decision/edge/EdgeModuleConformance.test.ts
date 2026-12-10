import { existsSync } from "node:fs";
import { PolicyKernelTesting, TESTING_WASM_PATH } from "@decionis/policy-kernel/testing";
import { z } from "zod";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { DecisionAuthority } from "../../../src/decision/DecisionAuthority.js";
import { immutableDecisionGate } from "../../../src/decision/ImmutableDecisionGate.js";
import { EdgeBundleManager } from "../../../src/decision/edge/EdgeBundleManager.js";
import {
  EdgeDecisionAuthority,
  type EdgeDecisionRecord,
} from "../../../src/decision/edge/EdgeDecisionAuthority.js";
import type { EdgeEngine } from "../../../src/decision/edge/EdgeEngine.js";
import { EDGE_MODULE_ABI, EdgeModule } from "../../../src/decision/edge/EdgeModule.js";
import { KernelEdgeEngine } from "../../../src/decision/edge/KernelEdgeEngine.js";
import { ActionRegistry } from "../../../src/execution/ActionRegistry.js";
import {
  LocalAuthorizationVerifier,
  LocalGrants,
} from "../../../src/execution/LocalAuthorizationVerifier.js";
import { InMemoryReplayStore } from "../../../src/execution/ReplayStore.js";
import { SafeExecutor } from "../../../src/execution/SafeExecutor.js";
import { IntentCapture } from "../../../src/intent/IntentCapture.js";
import {
  corpus,
  corpusAvailable,
  DecideCorpusSchema,
  FixedSource,
  PAYMENTS,
  paymentsRead,
  signBundle,
  SignedBundlesSchema,
  withKid,
} from "../../support/EdgeCorpus.js";

/**
 * The host against the real Decionis edge module, through each engine:
 *
 * - `agentsafe`: AgentSafe's own host (`EdgeModule`) on a module file:
 *   `AGENTSAFE_EDGE_WASM` when it names an edge build with the public test
 *   keys (`cargo build --release --target wasm32-unknown-unknown
 *   --no-default-features --features test-keys` in `crates/policy-core`),
 *   otherwise the kernel package's test build, which is such a module. So it
 *   always runs, on the same core as the kernel engine.
 * - `kernel`: `@decionis/policy-kernel`'s test build (the same core, ABI 12,
 *   with the public test keys pinned), through `KernelEdgeEngine`. It ships
 *   with the package, so it always runs.
 *
 * The corpus suites also need `AGENTSAFE_EDGE_CONFORMANCE`: a Core checkout's
 * `conformance/policy-core`, for the issuer-signed bundles and the `decide`
 * parity vectors. Without what it needs, a suite is skipped and says why.
 */
const WASM = process.env["AGENTSAFE_EDGE_WASM"] || TESTING_WASM_PATH;
const wasmAvailable = existsSync(WASM);

interface Engine {
  readonly name: string;
  readonly available: boolean;
  readonly open: () => EdgeEngine;
}

const ENGINES: readonly Engine[] = [
  {
    name: "agentsafe (EdgeModule on AGENTSAFE_EDGE_WASM, or the kernel test build)",
    available: wasmAvailable,
    open: () => EdgeModule.fromFile(WASM),
  },
  {
    name: "kernel (@decionis/policy-kernel/testing)",
    available: true,
    open: () =>
      new KernelEdgeEngine({
        create: () => PolicyKernelTesting.create(),
        jwks: PolicyKernelTesting.jwks(),
      }),
  },
];

const NOW = Date.parse("2026-10-01T12:00:00.000Z");

describe.each(ENGINES)("the Decionis edge module through the $name engine", (engine) => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(NOW);
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it.skipIf(!engine.available)("is a module the host starts on, at an ABI it speaks", () => {
    const module = engine.open();
    expect(module.isFaulted).toBe(false);
    expect(module.abiVersion).toBeGreaterThanOrEqual(EDGE_MODULE_ABI.minimum);
    expect(module.abiVersion).toBeLessThanOrEqual(EDGE_MODULE_ABI.maximum);
  });

  describe.skipIf(!engine.available || !corpusAvailable)(
    "on the conformance corpus (needs AGENTSAFE_EDGE_CONFORMANCE)",
    () => {
      it("still carries the payments bundle the host suites use", () => {
        const { bundles } = corpus("decide.json", DecideCorpusSchema);
        expect(bundles[0]).toMatchObject({ org_id: PAYMENTS.org_id, bundle: PAYMENTS.bundle });
      });

      it("loads every bundle the Decionis issuer signed (test key decionis-policy-bundle-test-v1)", () => {
        const signed = corpus("signed-bundles.json", SignedBundlesSchema);
        const decideVectors = new Map(
          corpus("decide.json", DecideCorpusSchema).vectors.map((vector) => [vector.id, vector]),
        );
        const module = engine.open();
        let decided = 0;
        for (const bundle of signed.bundles) {
          const loaded = module.loadBundle({
            signed_bundle: bundle.signed_bundle,
            org_id: bundle.org_id ?? signed.meta.org_id,
            now: "2026-10-02T00:00:00.000Z",
          });
          expect(loaded, bundle.jti).toMatchObject({
            ok: true,
            result: { kid: "decionis-policy-bundle-test-v1" },
          });
          const handle = (loaded as { result: { handle: number } }).result.handle;
          // Issued for the decide corpus: its vectors get hosted's answer, under the issuer's kid.
          for (const id of bundle.corpus === "decide.json" ? bundle.vector_ids : []) {
            const vector = decideVectors.get(id);
            if (vector?.input === undefined)
              throw new Error(`${bundle.jti}: no decide input ${id}`);
            const expected = vector.expected.ok
              ? {
                  ok: true,
                  result: withKid(vector.expected.result, "decionis-policy-bundle-test-v1"),
                }
              : { ok: false, code: vector.expected.code };
            expect(JSON.stringify(module.decide(handle, vector.input)), id).toBe(
              JSON.stringify(expected),
            );
            decided += 1;
          }
          expect(module.unloadBundle(handle)).toBe(true);
        }
        expect(decided).toBeGreaterThanOrEqual(100);
        expect(
          module.loadBundle({
            signed_bundle: signed.bundles[0]?.signed_bundle ?? "",
            org_id: "another-organisation",
            now: "2026-10-02T00:00:00.000Z",
          }),
        ).toEqual({ ok: false, code: "bundle_audience_mismatch" });
      });

      it("decides every parity vector exactly as the hosted contract does", () => {
        const { bundles, vectors } = corpus("decide.json", DecideCorpusSchema);
        const module = engine.open();
        const failures: string[] = [];
        let decided = 0;
        // At most 16 bundles fit in a module at once: one is loaded at a time.
        let current: { readonly bundle: number; readonly handle: number } | null = null;
        const ordered = [...vectors].sort((a, b) => a.bundle - b.bundle);
        for (const vector of ordered) {
          if (vector.input === undefined) continue; // raw-text inputs test the module's parser, not the host
          let handle: number | undefined =
            current?.bundle === vector.bundle ? current.handle : undefined;
          if (handle === undefined) {
            if (current !== null) module.unloadBundle(current.handle);
            const entry = bundles[vector.bundle];
            if (entry === undefined) throw new Error(`${vector.id}: no bundle ${vector.bundle}`);
            const loaded = module.loadBundle({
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
            if (!loaded.ok) throw new Error(`${vector.id}: load refused ${loaded.code}`);
            handle = (loaded.result as { handle: number }).handle;
            current = { bundle: vector.bundle, handle };
          }
          const answer = module.decide(handle, vector.input);
          decided += 1;
          const expected = vector.expected.ok
            ? { ok: true, result: vector.expected.result }
            : { ok: false, code: vector.expected.code };
          if (JSON.stringify(answer) !== JSON.stringify(expected)) {
            failures.push(`${vector.id}: ${JSON.stringify(answer)}`);
          }
        }
        expect(failures).toEqual([]);
        expect(decided).toBeGreaterThan(500);
      });
    },
  );

  describe.skipIf(!engine.available)("through the host", () => {
    function payments(jti = "edge-host-1", exp = NOW / 1_000 + 86_400) {
      return { orgId: PAYMENTS.org_id, read: paymentsRead(NOW, jti, exp) };
    }

    async function setup(options: { onUnavailable?: "hosted" | "block"; exp?: number } = {}) {
      const module = engine.open();
      const bundle = payments("edge-host-1", options.exp);
      const source = new FixedSource(bundle.read);
      const bundles = new EdgeBundleManager({ module, source, orgId: bundle.orgId });
      expect(await bundles.refresh()).toBeNull();
      const records: EdgeDecisionRecord[] = [];
      const hostedEvaluate = vi.fn(async (captured: { intentHash: string }) =>
        immutableDecisionGate({
          verdict: "ESCALATE",
          decisionId: "hosted-1",
          dossierId: "hosted-dossier-1",
          intentHash: captured.intentHash,
          reasonCodes: ["HOSTED_ESCALATE"],
          authorization: null,
          failClosed: false,
        }),
      );
      const hosted: DecisionAuthority = {
        evaluationMode: "ENFORCEMENT",
        evaluate: hostedEvaluate as unknown as DecisionAuthority["evaluate"],
      };
      const grants = new LocalGrants();
      const authority = new EdgeDecisionAuthority({
        module,
        bundles,
        hosted,
        grants,
        ...(options.onUnavailable === undefined ? {} : { onUnavailable: options.onUnavailable }),
        record: (record) => records.push(record),
      });
      const execute = vi.fn(async () => ({ posted: true }));
      const registry = new ActionRegistry()
        .register("payments.transfer", {
          parametersSchema: z.object({}).passthrough(),
          execute,
        })
        .seal();
      const executor = new SafeExecutor(
        registry,
        new LocalAuthorizationVerifier({
          grants,
          replay: new InMemoryReplayStore(),
          record: () => undefined,
        }),
      );
      return { module, source, bundles, records, hostedEvaluate, authority, execute, executor };
    }

    function transfer(amount: number) {
      return new IntentCapture({ ttlSeconds: 120 }).capture(
        {
          action: "payments.transfer",
          target: "acct:ops-01",
          parameters: { amount, currency: "USD", beneficiary: "synthetic-beneficiary-77" },
        },
        {
          tenantId: payments().orgId,
          actor: { id: "synthetic-payments-agent", type: "agent", runtime: "agentsafe" },
          downstreamTarget: { system: "core-banking", operation: "transfer" },
          idempotencyKey: `transfer-${amount}`,
          context: {},
        },
      );
    }

    it("ALLOW executes once, and a replay is refused", async () => {
      const { authority, executor, execute, hostedEvaluate, records } = await setup();
      const captured = transfer(250);
      const decision = await authority.evaluate(captured);
      expect(decision).toMatchObject({ verdict: "ALLOW", failClosed: false });
      expect(hostedEvaluate).not.toHaveBeenCalled();
      expect((await executor.run(captured, decision)).outcome).toBe("COMPLETED");
      expect((await executor.run(captured, decision)).outcome).toBe("BLOCKED");
      const again = await authority.evaluate(captured);
      expect((await executor.run(captured, again)).outcome).toBe("BLOCKED");
      expect(execute).toHaveBeenCalledTimes(1);
      expect(records[0]).toMatchObject({
        event: "EDGE_DECISION",
        verdict: "ALLOW",
        kid: "decionis-policy-bundle-test-1",
        jti: "edge-host-1",
        evaluation_digest: expect.stringMatching(/^sha256:[0-9a-f]{64}$/),
        // The digest the module checked the bundle against, as the signed claim states it.
        bundle_digest: expect.stringMatching(/^sha256:[0-9a-f]{64}$/),
        action_type: captured.intent.action,
      });
      const text = JSON.stringify(records);
      expect(text).not.toContain("synthetic-beneficiary-77");
      expect(text).not.toContain('"amount"');
    });

    it("ESCALATE goes to the hosted gate with the same intent", async () => {
      const { authority, hostedEvaluate, records } = await setup();
      const captured = transfer(50_000);
      const decision = await authority.evaluate(captured);
      expect(hostedEvaluate).toHaveBeenCalledWith(captured, undefined, {});
      expect(decision.decisionId).toBe("hosted-1");
      expect(records[0]).toMatchObject({ verdict: "ESCALATE", delegated: true });
    });

    it("BLOCK refuses locally", async () => {
      const { authority, executor, execute, hostedEvaluate } = await setup();
      const captured = new IntentCapture({ ttlSeconds: 120 }).capture(
        {
          action: "payments.transfer",
          target: "acct:ops-01",
          parameters: { amount: 250, currency: "USD" },
        },
        {
          tenantId: payments().orgId,
          actor: { id: "synthetic-payments-agent", type: "agent" },
          downstreamTarget: { system: "core-banking", operation: "transfer" },
          idempotencyKey: "transfer-high-risk",
          context: { risk_band: "high" },
        },
      );
      const decision = await authority.evaluate(captured);
      expect(decision).toMatchObject({ verdict: "BLOCK", authorization: null });
      expect(hostedEvaluate).not.toHaveBeenCalled();
      expect((await executor.run(captured, decision)).outcome).toBe("BLOCKED");
      expect(execute).not.toHaveBeenCalled();
    });

    it("on expiry, asks Decionis or refuses, as configured", async () => {
      const exp = NOW / 1_000 + 60;
      const hostedWay = await setup({ exp });
      const blockWay = await setup({ exp, onUnavailable: "block" });
      vi.setSystemTime((exp + 1) * 1_000);
      const hosted = await hostedWay.authority.evaluate(transfer(250));
      expect(hosted.decisionId).toBe("hosted-1");
      const blocked = await blockWay.authority.evaluate(transfer(250));
      expect(blocked).toMatchObject({
        verdict: "BLOCK",
        failClosed: true,
        reasonCodes: ["EDGE_BUNDLE_UNAVAILABLE"],
      });
    });

    it("a refresh swaps in the new bundle and releases the old one", async () => {
      const { authority, source, bundles, records, module } = await setup();
      await authority.evaluate(transfer(250));
      source.answer = payments("edge-host-2").read;
      expect(await bundles.refresh()).toBeNull();
      await authority.evaluate(transfer(260));
      expect(records.map((record) => (record as { jti: string }).jti)).toEqual([
        "edge-host-1",
        "edge-host-2",
      ]);
      expect(module.unloadBundle(1)).toBe(false);
    });
  });
});
