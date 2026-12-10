import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LOCAL_AUTHORITY_API_KEY, LocalAuthority } from "@decionis/agent-safe-pipeline/testing";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { EVIDENCE_STREAM } from "../../src/audit/HashChainedAuditSink.js";
import { Gateway } from "../../src/gateway/Gateway.js";
import {
  GATEWAY_ENVIRONMENT,
  GatewayConfigError,
  GatewayConfigLoader,
  type GatewayConfigInput,
} from "../../src/gateway/GatewayConfig.js";
import type { InterceptedRequest } from "../../src/gateway/InterceptedRequest.js";
import { SHARED_ENVIRONMENT } from "../../src/hosted/TenantHost.js";
import { verifyAuditChain } from "../../src/verify/VerifyAuditChain.js";
import { closedPort } from "../support/Environment.js";
import { edgeBundle, edgeModuleDouble } from "../support/EdgeModuleDouble.js";
import {
  collectedIo,
  testConfig,
  UpstreamDouble,
  type CollectedIo,
  LOOPBACK_ORIGIN,
  TENANT_KEY_DIGEST,
} from "../support/GatewayHarness.js";

const TENANT_ID = "00000000-0000-4000-8000-000000000009";
const WASM = "/opt/decionis/policy_core_edge.wasm";

function bundleFile(contents = edgeBundle({ aud: TENANT_ID })): string {
  const path = join(mkdtempSync(join(tmpdir(), "gateway-edge-bundle-")), "bundle.jws");
  writeFileSync(path, contents);
  return path;
}

/** A Decionis key and organization, and the edge module deciding from a bundle file. */
function edgeEnvironment(
  authorityUrl: string,
  overrides: Record<string, string | undefined> = {},
): Record<string, string> {
  const env: Record<string, string> = {
    DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
    DECIONIS_API_URL: authorityUrl,
    DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
    DECIONIS_TENANT_ID: TENANT_ID,
    DECIONIS_TIMEOUT_MS: "500",
    AGENTSAFE_AUTHORITY: "edge",
    AGENTSAFE_EDGE_ENGINE: "agentsafe",
    AGENTSAFE_EDGE_WASM_PATH: WASM,
    AGENTSAFE_EDGE_BUNDLE_SOURCE: "file",
    AGENTSAFE_EDGE_BUNDLE_FILE: bundleFile(),
    AGENTSAFE_EDGE_SINGLE_REPLICA: "true",
  };
  for (const [key, value] of Object.entries(overrides)) {
    if (value === undefined) delete env[key];
    else env[key] = value;
  }
  return env;
}

const load = (input: Partial<GatewayConfigInput>) =>
  GatewayConfigLoader.load({ env: {}, version: "1.2.3", ...input });
const refusal = (input: Partial<GatewayConfigInput>): GatewayConfigError => {
  try {
    load(input);
  } catch (error) {
    if (error instanceof GatewayConfigError) return error;
    throw error;
  }
  throw new Error("expected a refusal");
};

function payment(amountMinor: number, path = "/payments"): InterceptedRequest {
  return {
    method: "POST",
    path,
    search: "",
    headers: { host: "gateway.example", "content-type": "application/json" },
    body: Buffer.from(JSON.stringify({ amountMinor, currency: "USD" }), "utf8"),
    remoteAddress: "127.0.0.1",
    encrypted: false,
  };
}

const json = (body: Buffer): Record<string, unknown> =>
  JSON.parse(body.toString("utf8")) as Record<string, unknown>;

/** The gateway's evidence lines of one event, as written. */
function lines(io: CollectedIo, event: string): Record<string, unknown>[] {
  return io.out
    .filter((line) => line.includes(`"event":"${event}"`))
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

describe("the edge authority's configuration", () => {
  const upstream = "https://api.example";

  it("is chosen by flag, environment or file, with the Decionis key and organization", () => {
    const env = edgeEnvironment("https://decionis.example", { AGENTSAFE_AUTHORITY: undefined });
    const byFlag = load({ flags: { upstream, authority: "edge" }, env });
    expect(byFlag.authority.kind).toBe("EDGE");
    expect(byFlag.sources["authority.kind"]).toBe("flag");
    const byEnvironment = load({
      flags: { upstream },
      env: { ...env, AGENTSAFE_AUTHORITY: "EDGE" },
    });
    expect(byEnvironment.authority.kind).toBe("EDGE");
    const byFile = load({
      flags: { upstream },
      env,
      file: { version: 1, authority: { kind: "edge" } },
    });
    expect(byFile.authority.kind).toBe("EDGE");
    expect(byFile.sources["authority.kind"]).toBe("file");
    expect(byFile.authority.edge).toEqual({
      engine: "agentsafe",
      engineInferred: false,
      wasmPath: WASM,
      bundleJwksPath: null,
      // The bundles are issued to the key's organization unless another is named.
      orgId: TENANT_ID,
      bundle: { source: "file", file: env["AGENTSAFE_EDGE_BUNDLE_FILE"] },
      refreshSeconds: 3_600,
      onUnavailable: "hosted",
      replay: { store: "memory", singleReplica: true },
      usage: { installationId: null, signing: false, keyId: null, reportDir: null },
      records: { mode: "off" },
      entitlement: { file: null, jwksFile: null },
    });
    expect(byFile.secrets.required).toEqual(["DECIONIS_API_KEY"]);
    expect(byFile.authority.mode).toBe("SHADOW");
  });

  it("runs in production, and names its shared stores' secrets", () => {
    const env = edgeEnvironment("https://decionis.example", {
      NODE_ENV: "production",
      DECIONIS_ALLOW_INSECURE_LOOPBACK: undefined,
      AGENTSAFE_EDGE_SINGLE_REPLICA: undefined,
      AGENTSAFE_EDGE_REPLAY_STORE: "postgres",
      AGENTSAFE_EDGE_REPLAY_DATABASE_URL_FILE: "/run/secrets/replay",
      AGENTSAFE_EDGE_BUNDLE_SOURCE: undefined,
      AGENTSAFE_EDGE_BUNDLE_FILE: undefined,
      AGENTSAFE_EDGE_USAGE_SIGNING_KEY_FILE: "/run/secrets/usage",
      AGENTSAFE_EDGE_ORG_ID: TENANT_ID,
    });
    const config = load({ flags: { upstream, mode: "enforcement" }, env });
    expect(config.production).toBe(true);
    expect(config.authority.edge).toMatchObject({
      orgId: TENANT_ID,
      bundle: { source: "url" },
      replay: { store: "postgres", table: "agentsafe_edge_replay" },
      usage: { signing: true },
    });
    expect(config.secrets.required).toEqual([
      "DECIONIS_API_KEY",
      "AGENTSAFE_EDGE_REPLAY_DATABASE_URL",
      "AGENTSAFE_EDGE_USAGE_SIGNING_KEY",
    ]);
    expect(GATEWAY_ENVIRONMENT).toEqual(
      expect.arrayContaining(["AGENTSAFE_EDGE_WASM_PATH", "AGENTSAFE_EDGE_ON_UNAVAILABLE"]),
    );
  });

  it("refuses an edge authority without its module, key, organization or a stated replica count", () => {
    const base = edgeEnvironment("https://decionis.example");
    expect(
      refusal({ flags: { upstream }, env: { ...base, AGENTSAFE_EDGE_WASM_PATH: undefined } })
        .setting,
    ).toBe("AGENTSAFE_EDGE_WASM_PATH");
    expect(
      refusal({ flags: { upstream }, env: { ...base, DECIONIS_API_KEY: undefined } }).setting,
    ).toBe("DECIONIS_API_KEY");
    expect(
      refusal({ flags: { upstream }, env: { ...base, DECIONIS_TENANT_ID: undefined } }).setting,
    ).toBe("DECIONIS_TENANT_ID");
    const replicas = refusal({
      flags: { upstream },
      env: { ...base, AGENTSAFE_EDGE_SINGLE_REPLICA: undefined },
    });
    expect(replicas.setting).toBe("AGENTSAFE_EDGE_REPLAY_STORE");
    expect(replicas.message).toContain("AGENTSAFE_EDGE_SINGLE_REPLICA=true");
    expect(
      refusal({ flags: { upstream }, env: { ...base, AGENTSAFE_EDGE_REFRESH_SECONDS: "5" } })
        .setting,
    ).toBe("AGENTSAFE_EDGE_REFRESH_SECONDS");
    expect(refusal({ flags: { upstream, authority: "elsewhere" }, env: base }).message).toContain(
      "local, decionis or edge",
    );
  });

  it("refuses bundles issued to an organization other than the one every intent names", () => {
    const error = refusal({
      flags: { upstream },
      env: { ...edgeEnvironment("https://decionis.example"), AGENTSAFE_EDGE_ORG_ID: "org-other" },
    });
    expect(error.setting).toBe("AGENTSAFE_EDGE_ORG_ID");
    expect(error.message).toContain("DECIONIS_TENANT_ID");
  });

  it("refuses edge settings beside another authority rather than ignoring them", () => {
    const error = refusal({
      flags: { upstream },
      env: {
        DECIONIS_API_KEY: "synthetic",
        DECIONIS_TENANT_ID: TENANT_ID,
        AGENTSAFE_EDGE_ON_UNAVAILABLE: "block",
      },
    });
    expect(error.setting).toBe("authority.kind");
    expect(error.message).toContain("decionis with AGENTSAFE_EDGE_ON_UNAVAILABLE");
  });

  it("is refused for a hosted gateway, in shadow and in enforcement", () => {
    const env = {
      ...edgeEnvironment("https://decionis.example"),
      AGENTSAFE_HOSTED_GATEWAY: "true",
      AGENTSAFE_HOSTED_TENANT: "tenant-1",
      AGENTSAFE_TENANT_KEY_DIGESTS: TENANT_KEY_DIGEST,
    };
    for (const mode of ["shadow", "enforcement"]) {
      const error = refusal({ flags: { upstream, mode }, env });
      expect(error.setting).toBe("authority.kind");
      expect(error.message).toContain("hosted gateway decides with Decionis");
    }
    // A tenant host never hands a tenant the choice: no authority or edge variable is shared.
    expect(
      (SHARED_ENVIRONMENT as readonly string[]).filter(
        (name) => name === "AGENTSAFE_AUTHORITY" || name.startsWith("AGENTSAFE_EDGE_"),
      ),
    ).toEqual([]);
  });
});

describe("the gateway deciding at the edge", () => {
  const upstream = new UpstreamDouble();
  const authority = new LocalAuthority({ policy: () => "ESCALATE" });
  let gateway: Gateway;
  let io: CollectedIo;
  const loadEdgeModule = vi.fn(() => edgeModuleDouble());

  beforeAll(async () => {
    await upstream.start();
    await authority.start();
    io = collectedIo();
    const env = edgeEnvironment(authority.baseUrl);
    gateway = await Gateway.create(
      testConfig(upstream.baseUrl, { env, flags: { mode: "enforcement" } }),
      { env, io, version: "0.0.0-test", loadEdgeModule },
    );
  });
  afterAll(async () => {
    await gateway.close();
    await authority.stop();
    await upstream.stop();
  });

  it("loads the configured module once, and says it decides here", () => {
    expect(loadEdgeModule).toHaveBeenCalledTimes(1);
    expect(loadEdgeModule).toHaveBeenCalledWith(WASM);
    expect(gateway.authorityLabel).toContain("edge (decides here; escalations to decionis");
  });

  it("forwards a local ALLOW exactly once, without asking Decionis", async () => {
    const asked = authority.requests.length;
    const before = upstream.seen.length;
    const answer = await gateway.govern(payment(500), "http.post");
    expect(answer.status).toBe(201);
    const headers = Object.fromEntries(answer.headers);
    expect(headers["agentsafe-decision"]).toBe("ALLOW");
    expect(headers["agentsafe-execution"]).toBe("FORWARDED");
    expect(headers["agentsafe-dossier-id"]).toMatch(/^edge:sha256:/);
    expect(upstream.seen.length).toBe(before + 1);
    expect(authority.requests.length).toBe(asked);
    expect(lines(io, "EDGE_DECISION").at(-1)).toMatchObject({
      mode: "ENFORCEMENT",
      verdict: "ALLOW",
      delegated: false,
      bundle_id: "bundle-1",
    });
    // The local grant is consumed here, once, and its outcome recorded where it was decided.
    expect(lines(io, "EDGE_EXECUTION_FINALIZED").at(-1)).toMatchObject({
      outcome: "COMMITTED",
    });
  });

  it("refuses a local BLOCK without forwarding or asking Decionis", async () => {
    const asked = authority.requests.length;
    const before = upstream.seen.length;
    const answer = await gateway.govern(payment(500_000), "http.post");
    expect(json(answer.body)).toMatchObject({ verdict: "BLOCK", execution: "NOT_FORWARDED" });
    expect(upstream.seen.length).toBe(before);
    expect(authority.requests.length).toBe(asked);
  });

  it("hands an ESCALATE to Decionis, which holds it, and forwards nothing", async () => {
    const asked = authority.requests.length;
    const before = upstream.seen.length;
    const answer = await gateway.govern(payment(50_000), "http.post");
    expect(answer.status).toBe(202);
    expect(json(answer.body)).toMatchObject({ verdict: "ESCALATE", execution: "HELD" });
    expect(upstream.seen.length).toBe(before);
    expect(authority.requests.length).toBeGreaterThan(asked);
    expect(lines(io, "EDGE_DECISION").at(-1)).toMatchObject({
      verdict: "ESCALATE",
      delegated: true,
    });
  });

  it("links every edge record on the gateway's one evidence chain, which verifies", () => {
    const evidence = io.out.filter((line) => line.includes(`"stream":"${EVIDENCE_STREAM}"`));
    expect(evidence.some((line) => line.includes('"event":"EDGE_DECISION"'))).toBe(true);
    expect(evidence.some((line) => line.includes('"event":"EXECUTION_COMPLETED"'))).toBe(true);
    expect(verifyAuditChain(evidence).ok).toBe(true);
  });
});

describe("the gateway at the edge when it cannot decide", () => {
  const upstream = new UpstreamDouble();
  afterAll(() => upstream.stop());

  async function edge(
    overrides: Record<string, string | undefined>,
    flags: Record<string, string> = {},
    file: unknown = null,
  ): Promise<{ gateway: Gateway; io: CollectedIo }> {
    await upstream.start();
    // Decionis cannot be reached: whatever is decided is decided here.
    const env = edgeEnvironment(`${LOOPBACK_ORIGIN}:${await closedPort()}`, overrides);
    const io = collectedIo();
    const gateway = await Gateway.create(
      testConfig(upstream.baseUrl, { env, flags: { mode: "enforcement", ...flags }, file }),
      { env, io, version: "0.0.0-test", loadEdgeModule: () => edgeModuleDouble() },
    );
    return { gateway, io };
  }

  it("still decides an ALLOW with the network to Decionis cut", async () => {
    const { gateway } = await edge({});
    const before = upstream.seen.length;
    const answer = await gateway.govern(payment(500), "http.post");
    expect(Object.fromEntries(answer.headers)["agentsafe-decision"]).toBe("ALLOW");
    expect(upstream.seen.length).toBe(before + 1);
    await gateway.close();
  });

  it("fails closed when the bundle is unusable and the edge is told to block", async () => {
    const { gateway, io } = await edge({
      AGENTSAFE_EDGE_BUNDLE_FILE: bundleFile(edgeBundle({ aud: "another-organisation" })),
      AGENTSAFE_EDGE_ON_UNAVAILABLE: "block",
    });
    const before = upstream.seen.length;
    const answer = await gateway.govern(payment(500), "http.post");
    expect(answer.status).toBe(503);
    expect(json(answer.body)).toMatchObject({
      state: "AUTHORITY_UNAVAILABLE",
      verdict: null,
      execution: "NOT_FORWARDED",
      reason_codes: ["EDGE_BUNDLE_UNAVAILABLE"],
    });
    expect(upstream.seen.length).toBe(before);
    expect(lines(io, "EDGE_UNAVAILABLE").at(-1)).toMatchObject({ fallback: "BLOCK" });
    await gateway.close();
  });

  it("under failOpen, refuses an escalation it decided but forwards when it reached no verdict", async () => {
    const { gateway, io } = await edge({}, { failurePolicy: "failOpen" });
    const before = upstream.seen.length;
    const escalated = await gateway.govern(payment(50_000), "http.post");
    expect(escalated.status).toBe(503);
    expect(json(escalated.body)).toMatchObject({
      execution: "NOT_FORWARDED",
      reason_codes: ["EDGE_ESCALATION_UNAVAILABLE", "AUTHORITY_UNAVAILABLE"],
    });
    expect(upstream.seen.length).toBe(before);
    expect(lines(io, "EXECUTION_UNGOVERNED")).toHaveLength(0);
    await gateway.close();
    // No usable bundle and Decionis unreachable: nothing was decided, so failOpen opens it.
    const blind = await edge(
      {
        AGENTSAFE_EDGE_BUNDLE_FILE: bundleFile(edgeBundle({ aud: "another-organisation" })),
      },
      { failurePolicy: "failOpen" },
    );
    const opened = await blind.gateway.govern(payment(50_000), "http.post");
    expect(Object.fromEntries(opened.headers)["agentsafe-execution"]).toBe("FORWARDED_UNGOVERNED");
    expect(upstream.seen.length).toBe(before + 1);
    expect(lines(blind.io, "EXECUTION_UNGOVERNED").at(-1)).toMatchObject({
      failure_policy: "FAIL_OPEN",
      reason_codes: ["AUTHORITY_UNAVAILABLE"],
    });
    await blind.gateway.close();
  });

  it("fails an escalation closed when Decionis cannot be asked", async () => {
    const { gateway } = await edge({});
    const before = upstream.seen.length;
    const answer = await gateway.govern(payment(50_000), "http.post");
    expect(answer.status).toBe(503);
    expect(json(answer.body)).toMatchObject({ state: "AUTHORITY_UNAVAILABLE" });
    expect(upstream.seen.length).toBe(before);
    await gateway.close();
  });

  it("observes in shadow: decides here, records the verdict, and forwards everything", async () => {
    const { gateway, io } = await edge({}, { mode: "shadow" });
    const before = upstream.seen.length;
    const answer = await gateway.govern(payment(500_000), "http.post");
    expect(answer.status).toBe(201);
    expect(upstream.seen.length).toBe(before + 1);
    expect(lines(io, "EDGE_DECISION").at(-1)).toMatchObject({ mode: "SHADOW", verdict: "BLOCK" });
    await gateway.close();
  });

  it("refuses to start when the shared single-use store cannot be reached", async () => {
    await upstream.start();
    const env = edgeEnvironment(`${LOOPBACK_ORIGIN}:${await closedPort()}`, {
      AGENTSAFE_EDGE_SINGLE_REPLICA: undefined,
      AGENTSAFE_EDGE_REPLAY_STORE: "postgres",
      AGENTSAFE_EDGE_REPLAY_DATABASE_URL: "postgres://synthetic@127.0.0.1:1/replay",
    });
    const unreachable = (): never => {
      throw new Error("ECONNREFUSED");
    };
    // Nothing could be run once without it: no gateway rather than one that might run twice.
    await expect(
      Gateway.create(testConfig(upstream.baseUrl, { env, flags: { mode: "enforcement" } }), {
        env,
        io: collectedIo(),
        loadEdgeModule: () => edgeModuleDouble(),
        loadPg: async () => ({
          Pool: class {
            public query = unreachable;
            public on = (): void => undefined;
            public end = async (): Promise<void> => undefined;
          },
        }),
      }),
    ).rejects.toThrow(
      "CONFIG_INVALID: AGENTSAFE_EDGE_REPLAY_DATABASE_URL (REPLAY_STORE_UNAVAILABLE)",
    );
  });

  it("refuses to start on a module it cannot load, naming the variable", async () => {
    await upstream.start();
    const env = edgeEnvironment(`${LOOPBACK_ORIGIN}:${await closedPort()}`);
    await expect(
      Gateway.create(testConfig(upstream.baseUrl, { env, flags: { mode: "enforcement" } }), {
        env,
        io: collectedIo(),
        loadEdgeModule: () => {
          throw new Error("ENOENT");
        },
      }),
    ).rejects.toThrow("CONFIG_INVALID: AGENTSAFE_EDGE_WASM_PATH (EDGE_MODULE_INVALID)");
  });
});
