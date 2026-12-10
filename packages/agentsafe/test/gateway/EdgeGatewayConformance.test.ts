import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { TESTING_WASM_PATH } from "@decionis/policy-kernel/testing";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Gateway } from "../../src/gateway/Gateway.js";
import type { InterceptedRequest } from "../../src/gateway/InterceptedRequest.js";
import { closedPort } from "../support/Environment.js";
import { signTestBundle } from "../support/EdgeTestBundle.js";
import {
  collectedIo,
  testConfig,
  UpstreamDouble,
  type CollectedIo,
  LOOPBACK_ORIGIN,
} from "../support/GatewayHarness.js";

/**
 * The gateway against the real Decionis edge module, on the `agentsafe`
 * engine, as the pipeline's conformance suite runs it:
 *
 * - `AGENTSAFE_EDGE_WASM`: an edge build with the public test keys, or by
 *   default the kernel package's test build, which is one;
 * - `AGENTSAFE_EDGE_CONFORMANCE`: a Core checkout's `conformance/policy-core`.
 *
 * Without the corpus it is skipped, and says why in its name.
 */
const WASM = process.env["AGENTSAFE_EDGE_WASM"] || TESTING_WASM_PATH;
const CORPUS = process.env["AGENTSAFE_EDGE_CONFORMANCE"] ?? "";
const available = WASM !== "" && CORPUS !== "" && existsSync(WASM) && existsSync(CORPUS);

interface DecideCorpus {
  readonly bundles: readonly {
    readonly bundle: { readonly bundle_id: string; readonly version: string };
    readonly org_id: string;
  }[];
}

function payment(amount: number): InterceptedRequest {
  return {
    method: "POST",
    path: "/payments",
    search: "",
    headers: { host: "gateway.example", "content-type": "application/json" },
    body: Buffer.from(JSON.stringify({ amount, currency: "USD" }), "utf8"),
    remoteAddress: "127.0.0.1",
    encrypted: false,
  };
}

function lines(io: CollectedIo, event: string): Record<string, unknown>[] {
  return io.out
    .filter((line) => line.includes(`"event":"${event}"`))
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

describe.skipIf(!available)(
  "the gateway on the Decionis edge module (needs AGENTSAFE_EDGE_WASM and AGENTSAFE_EDGE_CONFORMANCE)",
  () => {
    const upstream = new UpstreamDouble();
    let gateway: Gateway;
    let io: CollectedIo;
    let bundleId = "";

    beforeAll(async () => {
      await upstream.start();
      const corpus = JSON.parse(readFileSync(join(CORPUS, "decide.json"), "utf8")) as DecideCorpus;
      const entry = corpus.bundles[0];
      if (entry === undefined) throw new Error("no payments bundle in the corpus");
      bundleId = entry.bundle.bundle_id;
      const now = Math.floor(Date.now() / 1_000);
      const file = join(mkdtempSync(join(tmpdir(), "gateway-edge-real-")), "bundle.jws");
      writeFileSync(
        file,
        signTestBundle(entry.bundle, {
          orgId: entry.org_id,
          jti: "gateway-edge-real-1",
          nbf: now - 3_600,
          exp: now + 86_400,
        }),
      );
      // Decionis cannot be reached: an answer here is the module's own.
      const env = {
        DECIONIS_API_KEY: "synthetic-authority-key",
        DECIONIS_API_URL: `${LOOPBACK_ORIGIN}:${await closedPort()}`,
        DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
        // The corpus organization: every intent names it, as the module requires.
        DECIONIS_TENANT_ID: entry.org_id,
        DECIONIS_TIMEOUT_MS: "500",
        AGENTSAFE_AUTHORITY: "edge",
        AGENTSAFE_EDGE_ENGINE: "agentsafe",
        AGENTSAFE_EDGE_WASM_PATH: WASM,
        AGENTSAFE_EDGE_BUNDLE_SOURCE: "file",
        AGENTSAFE_EDGE_BUNDLE_FILE: file,
        AGENTSAFE_EDGE_SINGLE_REPLICA: "true",
      };
      io = collectedIo();
      gateway = await Gateway.create(
        testConfig(upstream.baseUrl, { env, flags: { mode: "enforcement" } }),
        { env, io, version: "0.0.0-test" },
      );
    });
    afterAll(async () => {
      await gateway?.close();
      await upstream.stop();
    });

    it("loads the issuer-signed bundle and decides with the network to Decionis cut", async () => {
      const before = upstream.seen.length;
      const answer = await gateway.govern(payment(250), "http.post");
      const decided = lines(io, "EDGE_DECISION").at(-1);
      expect(decided).toMatchObject({
        mode: "ENFORCEMENT",
        bundle_id: bundleId,
        kid: "decionis-policy-bundle-test-1",
      });
      expect(String(decided?.["evaluation_digest"])).toMatch(/^sha256:[0-9a-f]{64}$/);
      const verdict = decided?.["verdict"];
      expect(["ALLOW", "ESCALATE", "BLOCK"]).toContain(verdict);
      // Only an escalation is handed to Decionis, which cannot be reached here.
      expect(decided?.["delegated"]).toBe(verdict === "ESCALATE");
      // What the module said is what the gateway did: forwarded once on ALLOW, never otherwise.
      expect(upstream.seen.length).toBe(before + (verdict === "ALLOW" ? 1 : 0));
      expect(Object.fromEntries(answer.headers)["agentsafe-execution"]).toBe(
        verdict === "ALLOW" ? "FORWARDED" : "NOT_FORWARDED",
      );
    });
  },
);
