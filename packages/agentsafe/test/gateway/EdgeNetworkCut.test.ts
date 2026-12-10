import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { nativeRecordDigest } from "../../src/edge/NativeRecord.js";
import { OUTBOX_FILE } from "../../src/edge/NativeRecordOutbox.js";
import { Gateway } from "../../src/gateway/Gateway.js";
import type { InterceptedRequest } from "../../src/gateway/InterceptedRequest.js";
import { DecionisEdgeDouble } from "../support/DecionisEdgeDouble.js";
import { edgeModuleDouble } from "../support/EdgeModuleDouble.js";
import { RECORD_KEY_PEM } from "../support/EdgeRecords.js";
import {
  collectedIo,
  testConfig,
  UpstreamDouble,
  type CollectedIo,
} from "../support/GatewayHarness.js";

/**
 * Infrastructure P1's exit: the gateway decides with the network to Decionis
 * cut. It starts connected, takes its signed bundle, and then loses Decionis
 * altogether (the listener closes: every call is refused). From then on:
 *
 * - an ALLOW and a BLOCK are decided here, and only an ALLOW is forwarded;
 * - an ESCALATE needs Decionis, so it is refused on every route, even one
 *   left on the gateway's failOpen: failOpen never overrides a verdict;
 * - a route that releases money fails closed, even under a gateway-wide
 *   failOpen, because its exposure ledger is Decionis;
 * - each local decision is queued on disk as a signed native record, and sent
 *   once Decionis can be reached again, in order and chained.
 *
 * The module is the JavaScript double of the edge evaluator; the real module
 * runs the same path in EdgeGatewayConformance when it is supplied.
 */
const TENANT_ID = "00000000-0000-4000-8000-000000000009";
const BUNDLE_DIGEST = `sha256:${"d".repeat(64)}`;
const INTERVAL_SECONDS = 10;

const exposure = { amount: "/body/amount_minor", currency: "/body/currency" };
const routes = {
  version: 1,
  interception: {
    routes: [
      { path: "/orders", action: "orders.create", methods: ["POST"], failurePolicy: "failClosed" },
      { path: "/notes", action: "notes.create", methods: ["POST"] },
      { path: "/payments", action: "payment.release", methods: ["POST"], exposure },
    ],
  },
};

/** A request on one of the routes; the edge double decides by amount. */
function post(path: string, amountMinor: number): InterceptedRequest {
  return {
    method: "POST",
    path,
    search: "",
    headers: { host: "gateway.example", "content-type": "application/json" },
    body: Buffer.from(
      JSON.stringify({ amountMinor, amount_minor: amountMinor, currency: "USD" }),
      "utf8",
    ),
    remoteAddress: "127.0.0.1",
    encrypted: false,
  };
}

const json = (body: Buffer): Record<string, unknown> =>
  JSON.parse(body.toString("utf8")) as Record<string, unknown>;

function lines(io: CollectedIo, event: string): Record<string, unknown>[] {
  return io.out
    .filter((line) => line.includes(`"event":"${event}"`))
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

describe("the gateway at the edge with the network to Decionis cut", () => {
  const upstream = new UpstreamDouble();
  const decionis = new DecionisEdgeDouble(TENANT_ID, BUNDLE_DIGEST);
  const journal = join(mkdtempSync(join(tmpdir(), "gateway-edge-cut-")), "j");
  let gateway: Gateway;
  let io: CollectedIo;

  /** What one request did: the gateway's answer, and whether the upstream saw it. */
  async function send(path: string, amountMinor: number, action: string) {
    const before = upstream.seen.length;
    const answer = await gateway.govern(post(path, amountMinor), action);
    const headers = Object.fromEntries(answer.headers);
    return {
      status: answer.status,
      decision: headers["agentsafe-decision"] ?? null,
      execution: headers["agentsafe-execution"] ?? null,
      body: json(answer.body),
      forwarded: upstream.seen.length - before,
    };
  }

  beforeAll(async () => {
    await upstream.start();
    await decionis.start();
    const env = {
      DECIONIS_API_KEY: "synthetic-runtime-key",
      DECIONIS_API_URL: decionis.baseUrl,
      DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      DECIONIS_TENANT_ID: TENANT_ID,
      DECIONIS_TIMEOUT_MS: "500",
      AGENTSAFE_AUTHORITY: "edge",
      AGENTSAFE_EDGE_ENGINE: "agentsafe",
      AGENTSAFE_EDGE_WASM_PATH: "/opt/decionis/policy_core_edge.wasm",
      AGENTSAFE_EDGE_SINGLE_REPLICA: "true",
      AGENTSAFE_EVIDENCE_DIR: journal,
      AGENTSAFE_EDGE_RECORDS: "federate",
      AGENTSAFE_EDGE_INSTALLATION_ID: "branch-7.gateway-0",
      AGENTSAFE_EDGE_RECORDS_TENANT: "tenant-synthetic",
      AGENTSAFE_EDGE_RECORDS_COMPANY: "company-synthetic",
      AGENTSAFE_EDGE_RECORDS_SIGNING_KEY: RECORD_KEY_PEM,
      AGENTSAFE_EDGE_RECORDS_INTERVAL_SECONDS: String(INTERVAL_SECONDS),
    };
    io = collectedIo();
    gateway = await Gateway.create(
      testConfig(upstream.baseUrl, {
        env,
        file: routes,
        // The operator opened the gateway; money still fails closed.
        flags: { mode: "enforcement", failurePolicy: "failOpen" },
      }),
      { env, io, version: "0.0.0-test", loadEdgeModule: () => edgeModuleDouble() },
    );
    // Connected long enough to take the bundle, then Decionis is gone.
    await decionis.cut();
  });
  afterAll(async () => {
    await gateway?.close();
    await decionis.stop();
    await upstream.stop();
  });

  it("decides an ALLOW here and forwards it once", async () => {
    const answer = await send("/orders", 500, "orders.create");
    expect(answer).toMatchObject({ decision: "ALLOW", execution: "FORWARDED", forwarded: 1 });
    expect(lines(io, "EDGE_DECISION").at(-1)).toMatchObject({
      verdict: "ALLOW",
      delegated: false,
    });
    // The local grant is used here, once, and its outcome recorded where it was decided.
    expect(lines(io, "EDGE_EXECUTION_FINALIZED").at(-1)).toMatchObject({
      outcome: "COMMITTED",
    });
  });

  it("decides a BLOCK here and forwards nothing", async () => {
    const answer = await send("/orders", 500_000, "orders.create");
    expect(answer.forwarded).toBe(0);
    expect(answer.body).toMatchObject({ verdict: "BLOCK", execution: "NOT_FORWARDED" });
    expect(lines(io, "EDGE_DECISION").at(-1)).toMatchObject({
      verdict: "BLOCK",
      delegated: false,
    });
  });

  it("forwards no ESCALATE on a fail-closed route: only Decionis could resolve it", async () => {
    const answer = await send("/orders", 50_000, "orders.create");
    expect(lines(io, "EDGE_DECISION").at(-1)).toMatchObject({
      verdict: "ESCALATE",
      delegated: true,
    });
    expect(answer).toMatchObject({ status: 503, execution: "NOT_FORWARDED", forwarded: 0 });
    expect(answer.body).toMatchObject({
      reason_codes: ["EDGE_ESCALATION_UNAVAILABLE", "AUTHORITY_UNAVAILABLE"],
    });
  });

  it("refuses an ESCALATE on a route left on failOpen: failOpen never overrides a verdict", async () => {
    const ungoverned = lines(io, "EXECUTION_UNGOVERNED").length;
    const answer = await send("/notes", 50_000, "notes.create");
    expect(lines(io, "EDGE_DECISION").at(-1)).toMatchObject({ verdict: "ESCALATE" });
    expect(answer).toMatchObject({ status: 503, execution: "NOT_FORWARDED", forwarded: 0 });
    expect(answer.body).toMatchObject({
      verdict: null,
      reason_codes: ["EDGE_ESCALATION_UNAVAILABLE", "AUTHORITY_UNAVAILABLE"],
    });
    expect(lines(io, "EXECUTION_UNGOVERNED")).toHaveLength(ungoverned);
  });

  it("fails a route that releases money closed, even under a gateway-wide failOpen", async () => {
    // Allowed here, but its exposure cannot be reserved without Decionis.
    const allowed = await send("/payments", 500, "payment.release");
    expect(allowed).toMatchObject({ status: 503, execution: "NOT_FORWARDED", forwarded: 0 });
    expect(allowed.body).toMatchObject({ state: "EXPOSURE_UNAVAILABLE", verdict: "ALLOW" });
    // An escalation on it cannot be handed over either.
    const escalated = await send("/payments", 50_000, "payment.release");
    expect(escalated).toMatchObject({ status: 503, execution: "NOT_FORWARDED", forwarded: 0 });
    expect(escalated.body).toMatchObject({ state: "AUTHORITY_UNAVAILABLE", verdict: null });
  });

  it("queues each local decision as a signed record while Decionis is gone", () => {
    const queued = readFileSync(join(journal, "edge", OUTBOX_FILE), "utf8")
      .split("\n")
      .filter((line) => line !== "");
    expect(queued.length).toBeGreaterThanOrEqual(5);
    expect(decionis.records).toEqual([]);
    expect(gateway.metricsText()).not.toContain("agentsafe_edge_records_backlog 0");
  });

  it(
    "sends what it queued, in order and chained, once Decionis can be reached again",
    async () => {
      await decionis.restore();
      await vi.waitFor(() => expect(decionis.records.length).toBeGreaterThanOrEqual(5), {
        timeout: (INTERVAL_SECONDS + 5) * 1_000,
        interval: 250,
      });
      const records = decionis.records;
      expect(records[0]).toMatchObject({
        schema: "decionis.native-record/1",
        platform: "edge",
        kernel_output: { verdict: "ALLOW" },
        prev_record_digest: null,
      });
      for (let index = 1; index < records.length; index += 1) {
        expect(records[index]?.["prev_record_digest"]).toBe(
          nativeRecordDigest(records[index - 1] as Record<string, unknown>),
        );
      }
      await vi.waitFor(() =>
        expect(gateway.metricsText()).toContain("agentsafe_edge_records_backlog 0"),
      );
    },
    (INTERVAL_SECONDS + 10) * 1_000,
  );
});
