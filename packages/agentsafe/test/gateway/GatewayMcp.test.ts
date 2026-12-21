import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { exportJWK, generateKeyPair, SignJWT, type CryptoKey } from "jose";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  LOCAL_AUTHORITY_API_KEY,
  LocalAuthority,
  LocalPresence,
} from "@decionis/agent-safe-pipeline/testing";
import { demoPolicy } from "../../src/gateway/DemoAuthority.js";
import { Gateway } from "../../src/gateway/Gateway.js";
import { GatewayConfigError, type GatewayConfig } from "../../src/gateway/GatewayConfig.js";
import { renderHuman } from "../../src/gateway/GatewayReport.js";
import { GatewayHttpServer } from "../../src/http/GatewayHttpServer.js";
import { SecretError } from "../../src/secrets/SecretStore.js";
import {
  collectedIo,
  LOOPBACK_ORIGIN,
  TENANT_KEY,
  TENANT_KEY_DIGEST,
  testConfig,
  type CollectedIo,
} from "../support/GatewayHarness.js";
import { startHttpUpstream, UPSTREAM_SESSION } from "../adapters/mcp/McpHttpUpstream.js";

const ISSUER = "https://login.example/synthetic";
const AUDIENCE = "agentsafe-gateway";
const CUSTOMER = "C-10000";
const CREDENTIAL_HEADER = "x-billing-credential";
const CREDENTIAL_VALUE = "synthetic-billing-credential";
const ALLOWED_ORIGIN = "https://agent.example";
const UPSTREAM = `${LOOPBACK_ORIGIN}:1`;
const MCP_ENDPOINT = `${LOOPBACK_ORIGIN}:2/mcp`;

const PROFILE = {
  profile: "agent-safe.profile.mcp/1",
  id: "billing/mcp/v1",
  title: "Synthetic billing MCP server",
  system: "billing.example",
  tools: [
    {
      tool: "refund_payment",
      action: "payment.refund",
      operation: "payments.refund",
      summary: "Refund a payment.",
      target: "billing:payment:{paymentId}",
      subject: "customerId",
      consequential: ["paymentId", "amountMinor"],
      arguments: {
        paymentId: { type: "string", required: true, maxLength: 64 },
        amountMinor: { type: "integer", required: true },
        customerId: { type: "string", required: true },
      },
    },
  ],
};

let directory = "";
let profileFile = "";
/** The same profile, its refund bound to the customer a subject session names. */
let subjectProfileFile = "";
let credentialFile = "";

beforeAll(() => {
  directory = mkdtempSync(join(tmpdir(), "agentsafe-gateway-mcp-"));
  profileFile = join(directory, "billing.mcp.json");
  const { subject: _subject, ...unbound } = PROFILE.tools[0] as Record<string, unknown>;
  void _subject;
  writeFileSync(profileFile, JSON.stringify({ ...PROFILE, tools: [unbound] }));
  subjectProfileFile = join(directory, "billing-subject.mcp.json");
  writeFileSync(subjectProfileFile, JSON.stringify(PROFILE));
  credentialFile = join(directory, "billing.credential");
  writeFileSync(credentialFile, CREDENTIAL_VALUE);
  chmodSync(credentialFile, 0o600);
});
afterAll(() => {
  rmSync(directory, { recursive: true, force: true });
});

function mcpSection(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { upstream: MCP_ENDPOINT, profile: profileFile, read: ["get_payment"], ...overrides };
}

function refused(file: Record<string, unknown>, env: Record<string, string> = {}): string {
  try {
    testConfig(UPSTREAM, { file: { version: 1, ...file }, env });
  } catch (error) {
    if (error instanceof GatewayConfigError) return `${error.code} ${error.setting}`;
    throw error;
  }
  throw new Error("expected a refusal");
}

describe("the mcp section of the gateway's configuration", () => {
  it("is off by default, and reads the upstream, profile, reads, credential, origins and bounds", () => {
    expect(testConfig(UPSTREAM).mcp).toBeNull();
    const config = testConfig(UPSTREAM, {
      file: {
        version: 1,
        mcp: mcpSection({
          read: ["get_payment", "get_payment"],
          upstreamCredential: { header: "X-Billing-Credential", file: credentialFile },
          allowedOrigins: [ALLOWED_ORIGIN],
          maxSessions: 8,
          sessionIdleSeconds: 60,
        }),
      },
    });
    expect(config.mcp).toEqual({
      upstream: MCP_ENDPOINT,
      profile: profileFile,
      reads: ["get_payment"],
      credential: { header: CREDENTIAL_HEADER, file: credentialFile },
      allowedOrigins: [ALLOWED_ORIGIN],
      maxSessions: 8,
      sessionIdleMs: 60_000,
      sessionKeyFile: null,
      sessionMaxAgeMs: 86_400_000,
      forwardHeader: null,
      profileSha256: null,
    });
    expect(config.sources["mcp"]).toBe("file");
    expect(config.secrets.required).toContain("AGENTSAFE_MCP_UPSTREAM_CREDENTIAL");
    expect(testConfig(UPSTREAM, { file: { version: 1, mcp: mcpSection() } }).mcp).toMatchObject({
      credential: null,
      allowedOrigins: [],
      maxSessions: 256,
      sessionIdleMs: 1_800_000,
    });
  });

  it("takes plain http off loopback only when told the network protects the hop", () => {
    const remote = "http://billing.example/mcp";
    expect(refused({ mcp: mcpSection({ upstream: remote }) })).toBe("CONFIG_INVALID mcp.upstream");
    expect(
      testConfig(UPSTREAM, {
        file: { version: 1, mcp: mcpSection({ upstream: remote, upstreamInsecure: true }) },
      }).mcp?.upstream,
    ).toBe(remote);
  });

  it.each([
    [{ profile: "billing.mcp.json" }, "CONFIG_INVALID mcp.profile"],
    [
      { upstreamCredential: { header: "host", file: "/run/secrets/b" } },
      "CONFIG_INVALID mcp.upstreamCredential.header",
    ],
    [
      { upstreamCredential: { header: "x-api-key", file: "b" } },
      "CONFIG_INVALID mcp.upstreamCredential.file",
    ],
    [{ allowedOrigins: ["https://agent.example/path"] }, "CONFIG_INVALID mcp.allowedOrigins"],
    [{ allowedOrigins: ["not an origin"] }, "CONFIG_INVALID mcp.allowedOrigins"],
    [{ allowedOrigins: ["file:///tmp"] }, "CONFIG_INVALID mcp.allowedOrigins"],
  ])("refuses %j", (overrides, expected) => {
    expect(refused({ mcp: mcpSection(overrides) })).toBe(expected);
  });

  it("refuses a credential header the gateway's principal header already names", () => {
    expect(
      refused({
        interception: { principalHeader: "x-principal" },
        mcp: mcpSection({ upstreamCredential: { header: "x-principal", file: credentialFile } }),
      }),
    ).toBe("CONFIG_INVALID mcp.upstreamCredential.header");
  });

  it("holds a public-only gateway's MCP server to the same rule as its upstream", () => {
    const publicOnly = { upstreamPublicOnly: true };
    const upstream = "https://api.example";
    const refusedPublic = (mcpUpstream: string): string => {
      try {
        testConfig(upstream, {
          file: { version: 1, gateway: publicOnly, mcp: mcpSection({ upstream: mcpUpstream }) },
        });
      } catch (error) {
        if (error instanceof GatewayConfigError) return `${error.code} ${error.setting}`;
        throw error;
      }
      return "accepted";
    };
    expect(refusedPublic(MCP_ENDPOINT)).toBe("CONFIG_INVALID mcp.upstream");
    expect(refusedPublic("https://10.0.0.8/mcp")).toBe("CONFIG_INVALID mcp.upstream");
    expect(refusedPublic("http://billing.example/mcp")).toBe("CONFIG_INVALID mcp.upstream");
    expect(refusedPublic("https://billing.example/mcp")).toBe("accepted");
  });

  it("reads a session key, from the environment before the file, and a profile digest", () => {
    const fromFile = testConfig(UPSTREAM, {
      file: {
        version: 1,
        mcp: mcpSection({
          sessionKeyFile: "/run/keys/file.key",
          sessionMaxAgeSeconds: 600,
          profileSha256: "a".repeat(64),
        }),
      },
    });
    expect(fromFile.mcp).toMatchObject({
      sessionKeyFile: "/run/keys/file.key",
      sessionMaxAgeMs: 600_000,
      profileSha256: "a".repeat(64),
    });
    expect(fromFile.secrets.required).toContain("AGENTSAFE_MCP_SESSION_KEY");
    expect(
      testConfig(UPSTREAM, {
        file: { version: 1, mcp: mcpSection({ sessionKeyFile: "/run/keys/file.key" }) },
        env: { AGENTSAFE_MCP_SESSION_KEY_FILE: " /run/keys/env.key " },
      }).mcp?.sessionKeyFile,
    ).toBe("/run/keys/env.key");
    expect(
      testConfig(UPSTREAM, { file: { version: 1, mcp: mcpSection() } }).secrets.required,
    ).not.toContain("AGENTSAFE_MCP_SESSION_KEY");
    expect(refused({ mcp: mcpSection({ sessionKeyFile: "session.key" }) })).toBe(
      "CONFIG_INVALID mcp.sessionKeyFile",
    );
    expect(refused({ mcp: mcpSection({ profileSha256: "A".repeat(64) }) })).toBe(
      "CONFIG_INVALID mcp.profileSha256",
    );
  });

  it("forwards a caller's header in shadow only, never beside its own, and never one it owns", () => {
    const shadow = (section: Record<string, unknown>) =>
      testConfig(UPSTREAM, {
        flags: { mode: "shadow" },
        file: { version: 1, mcp: mcpSection(section) },
      });
    expect(shadow({ forwardHeader: "X-Caller-Credential" }).mcp?.forwardHeader).toBe(
      "x-caller-credential",
    );
    const refusal = (run: () => unknown): string => {
      try {
        run();
      } catch (error) {
        if (error instanceof GatewayConfigError) return `${error.setting}: ${error.message}`;
        throw error;
      }
      throw new Error("expected a refusal");
    };
    expect(refused({ mcp: mcpSection({ forwardHeader: "x-caller-credential" }) })).toBe(
      "CONFIG_INVALID mcp.forwardHeader",
    );
    expect(
      refusal(() =>
        shadow({
          forwardHeader: "x-caller-credential",
          upstreamCredential: { header: CREDENTIAL_HEADER, file: credentialFile },
        }),
      ),
    ).toMatch(/^mcp\.forwardHeader: .*not both/);
    expect(refusal(() => shadow({ forwardHeader: "agentsafe-tenant-key" }))).toMatch(
      /^mcp\.forwardHeader: .*neither sets nor sends/,
    );
  });

  it("serves /mcp on a hosted gateway only with a session key every replica shares", () => {
    const hosted = (env: Record<string, string>) =>
      testConfig("https://api.example", {
        flags: { mode: "shadow" },
        file: {
          version: 1,
          gateway: { tenantKeyDigests: [TENANT_KEY_DIGEST] },
          mcp: mcpSection({ upstream: "https://api.example/mcp" }),
        },
        env: { AGENTSAFE_HOSTED_GATEWAY: "true", ...env },
      });
    expect(() => hosted({})).toThrow(
      /^CONFIG_INVALID: mcp\.sessionKeyFile \(.*AGENTSAFE_MCP_SESSION_KEY_FILE/,
    );
    expect(
      hosted({ AGENTSAFE_MCP_SESSION_KEY_FILE: "/run/keys/mcp.key" }).mcp?.sessionKeyFile,
    ).toBe("/run/keys/mcp.key");
  });
});

describe("a gateway with an mcp section, at start", () => {
  const start = async (section: Record<string, unknown>): Promise<Gateway> =>
    await Gateway.create(testConfig(UPSTREAM, { file: { version: 1, mcp: mcpSection(section) } }), {
      env: {},
      io: collectedIo(),
    });

  it("refuses a profile it cannot read or parse, and a tool both governed and read", async () => {
    const invalid = join(directory, "invalid.mcp.json");
    writeFileSync(invalid, JSON.stringify({ ...PROFILE, profile: "other/1" }));
    for (const [section, detail] of [
      [{ profile: join(directory, "absent.json") }, "a readable agent-safe.profile.mcp/1 file"],
      [{ profile: invalid }, ""],
      [{ read: ["refund_payment"] }, "not both"],
    ] as const) {
      const error = await start(section).then(
        () => null,
        (thrown: unknown) => thrown,
      );
      expect(error).toBeInstanceOf(GatewayConfigError);
      expect((error as Error).message).toContain(detail);
    }
  });

  it("refuses a credential file that is missing or holds no header value", async () => {
    await expect(
      start({ upstreamCredential: { header: CREDENTIAL_HEADER, file: join(directory, "absent") } }),
    ).rejects.toBeInstanceOf(SecretError);
    const broken = join(directory, "broken.credential");
    writeFileSync(broken, "one\ntwo");
    chmodSync(broken, 0o600);
    await expect(
      start({ upstreamCredential: { header: CREDENTIAL_HEADER, file: broken } }),
    ).rejects.toMatchObject({ code: "CONFIG_SECRET_INVALID" });
  });

  it("refuses when its secrets were handed in without the MCP server's credential", async () => {
    const config = testConfig(UPSTREAM, {
      file: {
        version: 1,
        mcp: mcpSection({
          upstreamCredential: { header: CREDENTIAL_HEADER, file: credentialFile },
        }),
      },
    });
    const secrets = {
      has: () => false,
      get: () => {
        throw new Error("SECRET_UNKNOWN");
      },
      onRotate: () => () => undefined,
      reload: () => Promise.resolve({ reason: "OPERATOR" as const, rotated: [], refused: [] }),
      close: () => undefined,
    };
    await expect(
      Gateway.create(config, { env: {}, io: collectedIo(), secrets }),
    ).rejects.toMatchObject({ code: "CONFIG_SECRET_MISSING" });
  });

  it("loads a profile only as the file its digest names", async () => {
    const digest = createHash("sha256").update(readFileSync(profileFile)).digest("hex");
    const pinned = await start({ profileSha256: digest });
    expect(pinned.mcp).not.toBeNull();
    await pinned.close();
    await expect(start({ profileSha256: "0".repeat(64) })).rejects.toMatchObject({
      code: "CONFIG_INVALID",
      setting: "mcp.profile",
      message: expect.stringContaining("not the file mcp.profileSha256 names") as unknown,
    });
  });

  it("refuses a session key under 32 bytes, and one handed in secrets that lack it", async () => {
    const short = join(directory, "short.key");
    writeFileSync(short, "k".repeat(31));
    chmodSync(short, 0o600);
    await expect(start({ sessionKeyFile: short })).rejects.toMatchObject({
      code: "CONFIG_SECRET_INVALID",
    });
    const secrets = {
      has: () => false,
      get: () => {
        throw new Error("SECRET_UNKNOWN");
      },
      onRotate: () => () => undefined,
      reload: () => Promise.resolve({ reason: "OPERATOR" as const, rotated: [], refused: [] }),
      close: () => undefined,
    };
    await expect(
      Gateway.create(
        testConfig(UPSTREAM, {
          file: { version: 1, mcp: mcpSection({ sessionKeyFile: short }) },
        }),
        { env: {}, io: collectedIo(), secrets },
      ),
    ).rejects.toMatchObject({ code: "CONFIG_SECRET_MISSING" });
  });
});

describe("/mcp on the gateway", () => {
  let upstream: Awaited<ReturnType<typeof startHttpUpstream>>;
  let gateway: Gateway;
  let server: GatewayHttpServer;
  let io: CollectedIo;
  let origin = "";
  let key: CryptoKey;

  async function build(
    file: Record<string, unknown>,
    config?: GatewayConfig,
    env: Record<string, string> = {},
  ): Promise<void> {
    io = collectedIo();
    gateway = await Gateway.create(
      config ??
        testConfig(UPSTREAM, {
          file: {
            version: 1,
            gateway: { tenantKeyDigests: [TENANT_KEY_DIGEST] },
            mcp: mcpSection({
              upstream: upstream.url,
              upstreamCredential: { header: CREDENTIAL_HEADER, file: credentialFile },
              allowedOrigins: [ALLOWED_ORIGIN],
            }),
            ...file,
          },
        }),
      { env, io },
    );
    server = new GatewayHttpServer(gateway);
    origin = `${LOOPBACK_ORIGIN}:${(await server.listen(0, "127.0.0.1")).port}`;
  }

  async function mcp(
    message: unknown,
    headers: Record<string, string> = {},
    method = "POST",
  ): Promise<Response> {
    return await fetch(`${origin}/mcp`, {
      method,
      headers: {
        "agentsafe-tenant-key": TENANT_KEY,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...headers,
      },
      ...(method === "POST" ? { body: JSON.stringify(message) } : {}),
    });
  }

  async function initialize(headers: Record<string, string> = {}): Promise<string> {
    const answer = await mcp(
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } },
      headers,
    );
    expect(answer.status).toBe(200);
    return answer.headers.get("mcp-session-id") ?? "";
  }

  async function token(customer: string): Promise<string> {
    return await new SignJWT({ customer_number: customer })
      .setProtectedHeader({ alg: "ES256", kid: "synthetic-idp-1" })
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setSubject("synthetic-agent-session")
      .setIssuedAt()
      .setExpirationTime("10m")
      .sign(key);
  }

  const refund = (amountMinor: number, customerId = CUSTOMER) => ({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: {
      name: "refund_payment",
      arguments: { paymentId: "p-1", amountMinor, customerId },
    },
  });

  beforeAll(async () => {
    const pair = await generateKeyPair("ES256");
    key = pair.privateKey;
    const jwk = { ...(await exportJWK(pair.publicKey)), kid: "synthetic-idp-1", alg: "ES256" };
    writeFileSync(join(directory, "jwks.json"), JSON.stringify({ keys: [jwk] }));
  });

  afterEach(async () => {
    await server.close(10);
    await gateway.close();
    await upstream.close();
  });

  it("serves MCP to a caller with the tenant key, and holds the server's credential for it", async () => {
    upstream = await startHttpUpstream({
      stream: true,
      required: { header: CREDENTIAL_HEADER, value: CREDENTIAL_VALUE },
    });
    await build({});
    const missing = await fetch(`${origin}/mcp`, { method: "POST", body: "{}" });
    expect(missing.status).toBe(401);
    expect(missing.headers.get("www-authenticate")).toBe("AgentSafe-Tenant-Key");
    const session = await initialize();
    expect(session).toMatch(/^[0-9a-f-]{36}$/);
    const within = { "mcp-session-id": session, "mcp-protocol-version": "2025-06-18" };
    const listed = (await (
      await mcp({ jsonrpc: "2.0", id: 3, method: "tools/list" }, within)
    ).json()) as { result: { tools: { name: string }[] } };
    expect(listed.result.tools.map((tool) => tool.name)).toEqual(["refund_payment", "get_payment"]);
    const allowed = (await (await mcp(refund(500), within)).json()) as { result: unknown };
    expect(allowed.result).toEqual({ content: [{ type: "text", text: "done" }] });
    const blocked = (await (await mcp(refund(500_000), within)).json()) as {
      result: { structuredContent: Record<string, unknown> };
    };
    expect(blocked.result.structuredContent).toMatchObject({ verdict: "BLOCK", executed: false });
    expect(upstream.calls).toHaveLength(1);
    // Every request upstream carried the credential, and none of it reached the operator's lines.
    expect(
      upstream.requests.every((seen) => seen.headers[CREDENTIAL_HEADER] === CREDENTIAL_VALUE),
    ).toBe(true);
    expect(
      upstream.requests.some((seen) => seen.headers["mcp-session-id"] === UPSTREAM_SESSION),
    ).toBe(true);
    expect(io.out.join("\n")).not.toContain(CREDENTIAL_VALUE);
    const calls = io.out
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .filter((line) => line["event"] === "MCP_CALL");
    expect(calls).toEqual([
      expect.objectContaining({ tool: "refund_payment", verdict: "ALLOW", executed: true }),
      expect.objectContaining({ tool: "refund_payment", verdict: "BLOCK", executed: false }),
    ]);
    const ended = await mcp(null, within, "DELETE");
    expect(ended.status).toBe(204);
    await vi.waitFor(() => expect(upstream.requests.at(-1)?.method).toBe("DELETE"));
  });

  it("answers an allowed origin's preflight without the key, and refuses any other origin", async () => {
    upstream = await startHttpUpstream({
      required: { header: CREDENTIAL_HEADER, value: CREDENTIAL_VALUE },
    });
    await build({});
    const preflight = await fetch(`${origin}/mcp`, {
      method: "OPTIONS",
      headers: { origin: ALLOWED_ORIGIN, "access-control-request-method": "POST" },
    });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("access-control-allow-headers")).toContain("agentsafe-tenant-key");
    expect(
      (
        await fetch(`${origin}/mcp`, {
          method: "OPTIONS",
          headers: { origin: "https://elsewhere.example" },
        })
      ).status,
    ).toBe(403);
    const allowed = await mcp(
      { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
      { origin: ALLOWED_ORIGIN },
    );
    expect(allowed.headers.get("access-control-allow-origin")).toBe(ALLOWED_ORIGIN);
    const foreign = await mcp(
      { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
      { origin: "https://elsewhere.example" },
    );
    expect(foreign.status).toBe(403);
    // A body over the bound of one message is refused before it is read.
    const large = await fetch(`${origin}/mcp`, {
      method: "POST",
      headers: { "agentsafe-tenant-key": TENANT_KEY, "content-type": "application/json" },
      body: Buffer.alloc(4 * 1024 * 1024 + 1, 0x20),
    }).catch(() => null);
    expect(large === null || large.status === 413).toBe(true);
  });

  it("checks a governed call against the subject the caller's token names", async () => {
    upstream = await startHttpUpstream({
      required: { header: CREDENTIAL_HEADER, value: CREDENTIAL_VALUE },
    });
    await build({
      subject: {
        issuer: ISSUER,
        audience: AUDIENCE,
        jwksFile: join(directory, "jwks.json"),
        claim: "customer_number",
      },
      mcp: mcpSection({
        upstream: upstream.url,
        profile: subjectProfileFile,
        upstreamCredential: { header: CREDENTIAL_HEADER, file: credentialFile },
      }),
    });
    const mine = { "agentsafe-subject-token": await token(CUSTOMER) };
    const session = await initialize(mine);
    const within = { ...mine, "mcp-session-id": session };
    expect(((await (await mcp(refund(500), within)).json()) as { result: unknown }).result).toEqual(
      {
        content: [{ type: "text", text: "done" }],
      },
    );
    const other = (await (await mcp(refund(500, "C-20000"), within)).json()) as {
      result: { structuredContent: Record<string, unknown> };
    };
    expect(other.result.structuredContent).toMatchObject({ reason: "SUBJECT_MISMATCH" });
    const invalid = await mcp(refund(500), {
      "mcp-session-id": session,
      "agentsafe-subject-token": "not.a.token",
    });
    expect(invalid.status).toBe(401);
    expect(await invalid.json()).toEqual({ code: "SUBJECT_TOKEN_INVALID" });
    expect(upstream.calls).toHaveLength(1);
  });

  it("tells the model a held call cannot be resumed when the gateway has no managed escalation", async () => {
    upstream = await startHttpUpstream({
      required: { header: CREDENTIAL_HEADER, value: CREDENTIAL_VALUE },
    });
    await build({});
    const within = { "mcp-session-id": await initialize(), "mcp-protocol-version": "2025-06-18" };
    const held = (await (await mcp(refund(50_000), within)).json()) as {
      result: { structuredContent: Record<string, unknown> };
    };
    expect(held.result.structuredContent).toMatchObject({
      verdict: "ESCALATE",
      retry: "never",
      reason: "ESCALATION_NOT_RESUMABLE",
      hold: { resumable: false, reasonCodes: expect.arrayContaining(["PRESENCE_NOT_CONFIGURED"]) },
    });
    expect(upstream.calls).toHaveLength(0);
    expect(io.out.join("\n")).not.toContain("ESCALATION_HELD");
  });

  it("holds an escalated call in its session, and runs it once when the same call is made after approval", async () => {
    upstream = await startHttpUpstream({
      required: { header: CREDENTIAL_HEADER, value: CREDENTIAL_VALUE },
    });
    const presence = new LocalPresence({
      pendingLookups: 1,
      roles: { "synthetic-policy-approver": "FINANCE_LEAD" },
    });
    const authority = new LocalAuthority({
      presence,
      policy: demoPolicy,
      managedApproverId: "synthetic-policy-approver",
    });
    await presence.start();
    await authority.start();
    try {
      const env = {
        DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
        DECIONIS_API_URL: authority.baseUrl,
        DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
        DECIONIS_TENANT_ID: "00000000-0000-4000-8000-000000000004",
        AGENTSAFE_PRESENCE_MANAGED: "true",
      };
      await build(
        {},
        testConfig(UPSTREAM, {
          env,
          flags: { mode: "enforcement" },
          file: {
            version: 1,
            gateway: { tenantKeyDigests: [TENANT_KEY_DIGEST] },
            mcp: mcpSection({
              upstream: upstream.url,
              upstreamCredential: { header: CREDENTIAL_HEADER, file: credentialFile },
            }),
          },
        }),
        env,
      );
      const within = {
        "mcp-session-id": await initialize(),
        "mcp-protocol-version": "2025-06-18",
      };
      type Answer = { result: { isError?: boolean; structuredContent?: Record<string, unknown> } };
      const held = (await (await mcp(refund(50_000), within)).json()) as Answer;
      expect(held.result.structuredContent).toMatchObject({
        verdict: "ESCALATE",
        retry: "after-approval",
        hold: { resumable: true },
      });
      let answer = held;
      for (let attempt = 0; attempt < 8 && answer.result.isError === true; attempt += 1) {
        await new Promise((resolve) => setTimeout(resolve, 30));
        answer = (await (await mcp(refund(50_000), within)).json()) as Answer;
      }
      expect(answer.result).toEqual({ content: [{ type: "text", text: "done" }] });
      expect(upstream.calls).toHaveLength(1);
      const lines = io.out.map((line) => JSON.parse(line) as Record<string, unknown>);
      expect(lines.find((line) => line["event"] === "ESCALATION_HELD")).toMatchObject({
        stream: "agent-safe.gateway-events/1",
        resumable: true,
        held: true,
      });
      expect(lines.filter((line) => line["event"] === "MCP_CALL").at(-1)).toMatchObject({
        verdict: "ALLOW",
        executed: true,
        resumed: true,
      });
    } finally {
      await authority.stop();
      await presence.stop();
    }
  }, 30_000);

  it("observes in shadow: a call that would be blocked still reaches the server", async () => {
    upstream = await startHttpUpstream({
      required: { header: CREDENTIAL_HEADER, value: CREDENTIAL_VALUE },
    });
    await build(
      {},
      testConfig(UPSTREAM, {
        flags: { mode: "shadow" },
        file: {
          version: 1,
          mcp: mcpSection({
            upstream: upstream.url,
            upstreamCredential: { header: CREDENTIAL_HEADER, file: credentialFile },
          }),
        },
      }),
    );
    const session = await fetch(`${origin}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    }).then((answer) => answer.headers.get("mcp-session-id") ?? "");
    const answer = await fetch(`${origin}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", "mcp-session-id": session },
      body: JSON.stringify(refund(500_000)),
    });
    expect(((await answer.json()) as { result: unknown }).result).toEqual({
      content: [{ type: "text", text: "done" }],
    });
    expect(upstream.calls).toHaveLength(1);
    await vi.waitFor(() =>
      expect(io.out.join("\n")).toMatch(/"event":"MCP_CALL".*"mode":"SHADOW".*"verdict":"BLOCK"/),
    );
  });
});

describe("the MCP_CALL report, for a terminal", () => {
  const base = {
    event: "MCP_CALL" as const,
    at: "2026-12-16T00:00:00.000Z",
    tool: "refund_payment",
    kind: "governed" as const,
    mode: "ENFORCEMENT" as const,
    verdict: "BLOCK" as const,
    executed: false,
    reason: "POLICY_HARD_LIMIT_EXCEEDED",
    intentHash: null,
    dossierId: null,
  };

  it.each([
    [base, "BLOCK, not run (POLICY_HARD_LIMIT_EXCEEDED)"],
    [{ ...base, mode: "SHADOW" as const, executed: true, reason: null }, "would decide BLOCK, ran"],
    [
      { ...base, verdict: "ALLOW" as const, executed: null, reason: null },
      "ALLOW, outcome unknown",
    ],
    [{ ...base, verdict: null, reason: "AUTHORITY_UNAVAILABLE" }, "no decision, not run"],
    [{ ...base, kind: "read" as const, verdict: null, executed: true, reason: null }, "read, ran"],
    [
      { ...base, verdict: "ALLOW" as const, executed: true, reason: null, resumed: true as const },
      "ALLOW, ran on resume",
    ],
    [
      { ...base, verdict: "ESCALATE" as const, reason: "PRESENCE_PENDING", resumed: true as const },
      "ESCALATE, not run on resume (PRESENCE_PENDING)",
    ],
  ])("renders %j", (report, text) => {
    const line = renderHuman(report, { color: false });
    expect(line).toContain("MCP");
    expect(line).toContain("refund_payment");
    expect(line).toContain(text);
  });
});

describe("/mcp on replicas that share a session key", () => {
  const CALLER_HEADER = "x-caller-credential";
  const CALLER_VALUE = "synthetic-caller-credential";
  let upstream: Awaited<ReturnType<typeof startHttpUpstream>>;
  const running: { gateway: Gateway; server: GatewayHttpServer }[] = [];
  let sessionKey = "";

  beforeAll(() => {
    sessionKey = join(directory, "session.key");
    writeFileSync(sessionKey, "s".repeat(32));
    chmodSync(sessionKey, 0o600);
  });

  afterEach(async () => {
    for (const { gateway, server } of running.splice(0)) {
      await server.close(10);
      await gateway.close();
    }
    await upstream.close();
  });

  /** One replica: a gateway and its listener, over `section`; its origin. */
  async function replica(section: Record<string, unknown>, mode = "enforcement"): Promise<string> {
    const gateway = await Gateway.create(
      testConfig(UPSTREAM, {
        flags: { mode },
        file: {
          version: 1,
          gateway: { tenantKeyDigests: [TENANT_KEY_DIGEST] },
          mcp: mcpSection({ upstream: upstream.url, ...section }),
        },
      }),
      { env: {}, io: collectedIo() },
    );
    const server = new GatewayHttpServer(gateway);
    running.push({ gateway, server });
    return `${LOOPBACK_ORIGIN}:${(await server.listen(0, "127.0.0.1")).port}`;
  }

  async function post(
    at: string,
    message: unknown,
    headers: Record<string, string> = {},
    method = "POST",
  ): Promise<Response> {
    return await fetch(`${at}/mcp`, {
      method,
      headers: {
        "agentsafe-tenant-key": TENANT_KEY,
        "content-type": "application/json",
        accept: "application/json",
        ...headers,
      },
      ...(method === "POST" ? { body: JSON.stringify(message) } : {}),
    });
  }

  const initialize = { jsonrpc: "2.0", id: 1, method: "initialize", params: {} };
  const read = {
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name: "get_payment", arguments: { paymentId: "p-1" } },
  };
  const initializes = () =>
    upstream.requests.filter((seen) => seen.body.includes('"method":"initialize"')).length;

  it("continues on one replica a session another opened, over the same upstream session", async () => {
    upstream = await startHttpUpstream({});
    const first = await replica({ sessionKeyFile: sessionKey });
    const second = await replica({ sessionKeyFile: sessionKey });
    const opened = await post(first, initialize);
    const session = opened.headers.get("mcp-session-id") ?? "";
    expect(session).toMatch(/^s1\.[\w-]+$/);
    const within = { "mcp-session-id": session, "mcp-protocol-version": "2025-06-18" };
    const answer = (await (await post(second, read, within)).json()) as { result: unknown };
    expect(answer.result).toEqual({ content: [{ type: "text", text: "done" }] });
    // No second initialize: the second replica continued the upstream session the first opened.
    expect(initializes()).toBe(1);
    expect(upstream.requests.at(-1)?.headers["mcp-session-id"]).toBe(UPSTREAM_SESSION);
    // A replica sealing with another key cannot open it.
    const otherKey = join(directory, "other.key");
    writeFileSync(otherKey, "o".repeat(32));
    chmodSync(otherKey, 0o600);
    const stranger = await replica({ sessionKeyFile: otherKey });
    expect((await post(stranger, read, within)).status).toBe(404);
    // The agent's DELETE, on either replica, ends the upstream session.
    expect((await post(second, null, within, "DELETE")).status).toBe(204);
    await vi.waitFor(() => expect(upstream.requests.at(-1)?.method).toBe("DELETE"));
  });

  it("lets a sealed session go when a replica stops, for another to continue", async () => {
    upstream = await startHttpUpstream({});
    const first = await replica({ sessionKeyFile: sessionKey });
    const session = (await post(first, initialize)).headers.get("mcp-session-id") ?? "";
    const stopping = running.splice(0, 1)[0] as { gateway: Gateway; server: GatewayHttpServer };
    await stopping.server.close(10);
    await stopping.gateway.close();
    expect(upstream.requests.some((seen) => seen.method === "DELETE")).toBe(false);
    const second = await replica({ sessionKeyFile: sessionKey });
    const answer = await post(second, read, { "mcp-session-id": session });
    expect(((await answer.json()) as { result: unknown }).result).toEqual({
      content: [{ type: "text", text: "done" }],
    });
  });

  it("in shadow, passes the caller's header on to the server on every request", async () => {
    upstream = await startHttpUpstream({
      required: { header: CALLER_HEADER, value: CALLER_VALUE },
    });
    const at = await replica({ forwardHeader: CALLER_HEADER }, "shadow");
    const caller = { [CALLER_HEADER]: CALLER_VALUE };
    const session = (await post(at, initialize, caller)).headers.get("mcp-session-id") ?? "";
    const within = { "mcp-session-id": session };
    const answer = (await (await post(at, read, { ...within, ...caller })).json()) as {
      result: unknown;
    };
    expect(answer.result).toEqual({ content: [{ type: "text", text: "done" }] });
    expect(upstream.requests.every((seen) => seen.headers[CALLER_HEADER] === CALLER_VALUE)).toBe(
      true,
    );
    // Without it, the server turns the call away: nothing ran, and it was never the gateway's to supply.
    const without = (await (await post(at, read, within)).json()) as { error: unknown };
    expect(without.error).toEqual({
      code: -32_603,
      message: "MCP_UPSTREAM_UNAVAILABLE",
      data: { reason: "MCP_UPSTREAM_HTTP_401" },
    });
  });
});
