import { createPublicKey, verify } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  nativeRecordCanonical,
  nativeRecordDigest,
  nativeRecordKey,
} from "../../src/edge/NativeRecord.js";
import { OUTBOX_FILE } from "../../src/edge/NativeRecordOutbox.js";
import { Gateway } from "../../src/gateway/Gateway.js";
import {
  GatewayConfigError,
  GatewayConfigLoader,
  type GatewayConfigInput,
} from "../../src/gateway/GatewayConfig.js";
import type { InterceptedRequest } from "../../src/gateway/InterceptedRequest.js";
import { edgeBundle, edgeModuleDouble } from "../support/EdgeModuleDouble.js";
import { RECORD_KEY_PEM } from "../support/EdgeRecords.js";
import {
  collectedIo,
  LOOPBACK_ORIGIN,
  testConfig,
  UpstreamDouble,
} from "../support/GatewayHarness.js";

const TENANT_ID = "00000000-0000-4000-8000-000000000009";
const WASM = "/opt/decionis/policy_core_edge.wasm";
const INSTALLATION = "branch-7.gateway-0";
const BUNDLE_DIGEST = `sha256:${"d".repeat(64)}`;

interface Batch {
  readonly installation_id: string;
  readonly records: Record<string, unknown>[];
}

/**
 * The Decionis routes a federating edge gateway calls: the current bundle
 * (with its digest claim) and the native records it seals. Everything else
 * is 404, so the licence check warns and nothing else is asked.
 */
class DecionisDouble {
  public readonly batches: Batch[] = [];
  private server: Server | null = null;
  private port = 0;

  public get baseUrl(): string {
    return `${LOOPBACK_ORIGIN}:${this.port}`;
  }

  public async start(): Promise<void> {
    const server = createServer((request, response) => void this.handle(request, response));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const address = server.address();
    this.port = typeof address === "object" && address !== null ? address.port : 0;
    this.server = server;
  }

  public async stop(): Promise<void> {
    const server = this.server;
    if (server === null) return;
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    this.server = null;
  }

  private async handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk as Buffer);
    const path = new URL(request.url ?? "/", this.baseUrl).pathname;
    const reply = (status: number, body: unknown): void => {
      response.writeHead(status, { "content-type": "application/json" });
      response.end(JSON.stringify(body));
    };
    if (request.method === "GET" && path === "/v1/edge/policy-bundles/current") {
      return reply(200, {
        signed_bundle: edgeBundle({ aud: TENANT_ID, bundle_digest: BUNDLE_DIGEST }),
      });
    }
    if (request.method === "POST" && path === "/v1/native/records") {
      const batch = JSON.parse(Buffer.concat(chunks).toString("utf8")) as Batch;
      this.batches.push(batch);
      return reply(200, {
        results: batch.records.map((record) => ({
          record_id: record["record_id"],
          status: "sealed",
        })),
      });
    }
    return reply(404, { error: "not_found" });
  }
}

/** An edge gateway federating its decisions, its evidence and queue under `journal`. */
function federating(
  authorityUrl: string,
  journal: string,
  overrides: Record<string, string | undefined> = {},
): Record<string, string> {
  const env: Record<string, string | undefined> = {
    DECIONIS_API_KEY: "synthetic-runtime-key",
    DECIONIS_API_URL: authorityUrl,
    DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
    DECIONIS_TENANT_ID: TENANT_ID,
    DECIONIS_TIMEOUT_MS: "500",
    AGENTSAFE_AUTHORITY: "edge",
    AGENTSAFE_EDGE_WASM_PATH: WASM,
    AGENTSAFE_EDGE_SINGLE_REPLICA: "true",
    AGENTSAFE_EVIDENCE_DIR: journal,
    AGENTSAFE_EDGE_RECORDS: "federate",
    AGENTSAFE_EDGE_INSTALLATION_ID: INSTALLATION,
    AGENTSAFE_EDGE_RECORDS_TENANT: "tenant-synthetic",
    AGENTSAFE_EDGE_RECORDS_COMPANY: "company-synthetic",
    AGENTSAFE_EDGE_RECORDS_SIGNING_KEY: RECORD_KEY_PEM,
    ...overrides,
  };
  return Object.fromEntries(
    Object.entries(env).filter((entry): entry is [string, string] => entry[1] !== undefined),
  );
}

const journal = (): string => join(mkdtempSync(join(tmpdir(), "gateway-edge-records-")), "j");

const refusal = (input: Partial<GatewayConfigInput>): GatewayConfigError => {
  try {
    GatewayConfigLoader.load({ env: {}, version: "1.2.3", ...input });
  } catch (error) {
    if (error instanceof GatewayConfigError) return error;
    throw error;
  }
  throw new Error("expected a refusal");
};

function payment(amountMinor: number): InterceptedRequest {
  return {
    method: "POST",
    path: "/payments",
    search: "",
    headers: { host: "gateway.example", "content-type": "application/json" },
    body: Buffer.from(JSON.stringify({ amountMinor, currency: "USD" }), "utf8"),
    remoteAddress: "127.0.0.1",
    encrypted: false,
  };
}

describe("the edge gateway's native-record settings", () => {
  const upstream = "https://api.example";

  it("federates when asked by name, and names the record key as a secret", () => {
    const dir = journal();
    const config = GatewayConfigLoader.load({
      flags: { upstream },
      env: federating("https://decionis.example", dir),
      version: "1.2.3",
    });
    expect(config.authority.edge?.records).toEqual({
      mode: "federate",
      installationId: INSTALLATION,
      tenant: "tenant-synthetic",
      company: "company-synthetic",
      keyId: null,
      intervalSeconds: 60,
    });
    expect(config.secrets.required).toContain("AGENTSAFE_EDGE_RECORDS_SIGNING_KEY");
  });

  it("is off by default, and refuses its settings without the switch", () => {
    const env = federating("https://decionis.example", journal(), {
      AGENTSAFE_EDGE_RECORDS: undefined,
    });
    const error = refusal({ flags: { upstream }, env });
    expect(error.setting).toContain("AGENTSAFE_EDGE_RECORDS_TENANT");
    expect(error.message).toContain("only with AGENTSAFE_EDGE_RECORDS=federate");
    const off = GatewayConfigLoader.load({
      flags: { upstream },
      env: federating("https://decionis.example", journal(), {
        AGENTSAFE_EDGE_RECORDS: undefined,
        AGENTSAFE_EDGE_INSTALLATION_ID: undefined,
        AGENTSAFE_EDGE_RECORDS_TENANT: undefined,
        AGENTSAFE_EDGE_RECORDS_COMPANY: undefined,
        AGENTSAFE_EDGE_RECORDS_SIGNING_KEY: undefined,
      }),
      version: "1.2.3",
    });
    expect(off.authority.edge?.records).toEqual({ mode: "off" });
    expect(off.secrets.required).not.toContain("AGENTSAFE_EDGE_RECORDS_SIGNING_KEY");
  });

  it("refuses federation without the evidence directory to queue in, or with a bundle file", () => {
    const base = federating("https://decionis.example", journal());
    const noJournal = refusal({
      flags: { upstream },
      env: { ...base, AGENTSAFE_EVIDENCE_DIR: "" },
    });
    expect(noJournal.setting).toContain("AGENTSAFE_EVIDENCE_DIR");
    expect(noJournal.message).toContain("required with AGENTSAFE_EDGE_RECORDS=federate");
    const missing = refusal({
      flags: { upstream },
      env: { ...base, AGENTSAFE_EDGE_RECORDS_SIGNING_KEY: "", AGENTSAFE_EDGE_RECORDS_COMPANY: "" },
    });
    expect(missing.setting).toBeDefined();
    const file = refusal({
      flags: { upstream },
      env: {
        ...base,
        AGENTSAFE_EDGE_BUNDLE_SOURCE: "file",
        AGENTSAFE_EDGE_BUNDLE_FILE: "/run/bundle.jws",
      },
    });
    expect(file.setting).toBe("AGENTSAFE_EDGE_RECORDS");
    expect(file.message).toContain("the url source only");
  });

  it("refuses a record setting beside another authority rather than ignoring it", () => {
    const error = refusal({
      flags: { upstream },
      env: {
        DECIONIS_API_KEY: "synthetic",
        DECIONIS_TENANT_ID: TENANT_ID,
        AGENTSAFE_EDGE_RECORDS: "federate",
      },
    });
    expect(error.setting).toBe("authority.kind");
    expect(error.message).toContain("decionis with AGENTSAFE_EDGE_RECORDS");
  });

  it("refuses an installation id Decionis would not register", () => {
    const error = refusal({
      flags: { upstream },
      env: federating("https://decionis.example", journal(), {
        AGENTSAFE_EDGE_INSTALLATION_ID: "branch:7",
      }),
    });
    expect(error.setting).toBe("AGENTSAFE_EDGE_INSTALLATION_ID");
  });
});

describe("the edge gateway federating its decisions", () => {
  const upstream = new UpstreamDouble();
  const decionis = new DecionisDouble();
  const dir = journal();

  beforeAll(async () => {
    await upstream.start();
    await decionis.start();
  });
  afterAll(async () => {
    await decionis.stop();
    await upstream.stop();
  });

  async function gateway(): Promise<Gateway> {
    const env = federating(decionis.baseUrl, dir);
    return await Gateway.create(
      testConfig(upstream.baseUrl, { env, flags: { mode: "enforcement" } }),
      { env, io: collectedIo(), version: "0.0.0-test", loadEdgeModule: () => edgeModuleDouble() },
    );
  }

  it("queues each local decision as a signed record, chained on the last", async () => {
    const first = await gateway();
    const allowed = await first.govern(payment(500), "http.post");
    expect(Object.fromEntries(allowed.headers)["agentsafe-decision"]).toBe("ALLOW");
    const blocked = await first.govern(payment(500_000), "http.post");
    expect(blocked.status).toBeGreaterThanOrEqual(400);
    await first.close();
    const queued = readFileSync(join(dir, "edge", OUTBOX_FILE), "utf8")
      .trim()
      .split("\n")
      .filter((line) => line !== "");
    expect(queued).toHaveLength(2);
  });

  it("sends what it queued to Decionis in order once it starts again, and counts it", async () => {
    const second = await gateway();
    await vi.waitFor(() => expect(decionis.batches.length).toBeGreaterThan(0), {
      timeout: 5_000,
    });
    const batch = decionis.batches[0];
    expect(batch?.installation_id).toBe(INSTALLATION);
    const [allow, block] = batch?.records ?? [];
    expect(batch?.records).toHaveLength(2);
    expect(allow).toMatchObject({
      schema: "decionis.native-record/1",
      platform: "edge",
      tenant: "tenant-synthetic",
      company: "company-synthetic",
      kernel_output: { decision: "PROCEED", verdict: "ALLOW" },
      bundle: { digest: BUNDLE_DIGEST },
      mode: "enforce",
      prev_record_digest: null,
    });
    expect(block).toMatchObject({
      kernel_output: { decision: "BLOCK", verdict: "BLOCK" },
      prev_record_digest: nativeRecordDigest(allow as Record<string, unknown>),
    });
    const key = nativeRecordKey(RECORD_KEY_PEM);
    for (const record of [allow, block] as Record<string, unknown>[]) {
      const signature = (record["signature"] as { value: string }).value;
      expect(
        verify(
          null,
          Buffer.from(nativeRecordCanonical(record), "utf8"),
          createPublicKey({ key: key.publicJwk, format: "jwk" }),
          Buffer.from(signature, "base64url"),
        ),
      ).toBe(true);
    }
    await vi.waitFor(() =>
      expect(second.metricsText()).toContain('agentsafe_edge_records_total{result="SEALED"} 2'),
    );
    expect(second.metricsText()).toContain("agentsafe_edge_records_backlog 0");
    await second.close();
  });

  it("queues nothing when federation is off", async () => {
    const quiet = journal();
    const env = federating(decionis.baseUrl, quiet, {
      AGENTSAFE_EDGE_RECORDS: undefined,
      AGENTSAFE_EDGE_INSTALLATION_ID: undefined,
      AGENTSAFE_EDGE_RECORDS_TENANT: undefined,
      AGENTSAFE_EDGE_RECORDS_COMPANY: undefined,
      AGENTSAFE_EDGE_RECORDS_SIGNING_KEY: undefined,
    });
    const off = await Gateway.create(
      testConfig(upstream.baseUrl, { env, flags: { mode: "enforcement" } }),
      { env, io: collectedIo(), version: "0.0.0-test", loadEdgeModule: () => edgeModuleDouble() },
    );
    await off.govern(payment(500), "http.post");
    await off.close();
    expect(existsSync(join(quiet, "edge", OUTBOX_FILE))).toBe(false);
  });

  it("refuses to start with a record key that is not an Ed25519 key", async () => {
    const env = federating(decionis.baseUrl, journal(), {
      AGENTSAFE_EDGE_RECORDS_SIGNING_KEY:
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
    });
    await expect(
      Gateway.create(testConfig(upstream.baseUrl, { env, flags: { mode: "enforcement" } }), {
        env,
        io: collectedIo(),
        loadEdgeModule: () => edgeModuleDouble(),
      }),
    ).rejects.toThrow("CONFIG_INVALID: AGENTSAFE_EDGE_RECORDS_SIGNING_KEY (not an Ed25519 key)");
  });
});
