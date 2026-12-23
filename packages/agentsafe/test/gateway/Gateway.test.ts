import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  LOCAL_AUTHORITY_API_KEY,
  LocalAuthority,
  LocalPresence,
} from "@decionis/agent-safe-pipeline/testing";
import { EgressError } from "../../src/egress/EgressError.js";
import { demoPolicy } from "../../src/gateway/DemoAuthority.js";
import {
  Gateway,
  GATEWAY_PREFIX,
  SHADOW_REPORT_INTERVAL_MS,
  SHADOW_REPORT_MILESTONES,
} from "../../src/gateway/Gateway.js";
import type { InterceptedRequest } from "../../src/gateway/InterceptedRequest.js";
import { REFUSAL_LINES_PER_WINDOW } from "../../src/gateway/RefusalSampler.js";
import { verifyAuditChain } from "../../src/verify/VerifyAuditChain.js";
import { closedPort } from "../support/Environment.js";
import {
  collectedIo,
  testConfig,
  UpstreamDouble,
  type CollectedIo,
  LOOPBACK_ORIGIN,
  TENANT_KEY,
  TENANT_KEY_DIGEST,
} from "../support/GatewayHarness.js";

const TENANT_ID = "00000000-0000-4000-8000-000000000009";

function request(
  method: string,
  path: string,
  body: unknown = undefined,
  headers: Record<string, string> = {},
  search = "",
): InterceptedRequest {
  const bytes = body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body), "utf8");
  return {
    method,
    path,
    search,
    headers: {
      host: "gateway.example",
      ...(body === undefined ? {} : { "content-type": "application/json" }),
      ...headers,
    },
    body: bytes,
    remoteAddress: "127.0.0.1",
    encrypted: false,
  };
}

const json = (body: Buffer): Record<string, unknown> =>
  JSON.parse(body.toString("utf8")) as Record<string, unknown>;
const reports = (io: CollectedIo): Record<string, unknown>[] =>
  io.out
    .map((line) => JSON.parse(line) as Record<string, unknown>)
    .filter((line) => line["event"] === "INTERCEPTED");
const settle = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 30));

describe("the gateway in enforcement with the demo authority", () => {
  const upstream = new UpstreamDouble();
  let gateway: Gateway;
  let io: CollectedIo;

  beforeAll(async () => {
    await upstream.start();
    io = collectedIo();
    gateway = await Gateway.create(testConfig(upstream.baseUrl), {
      env: {},
      io,
      version: "0.0.0-test",
    });
  });
  afterAll(async () => {
    await gateway.close();
    await upstream.stop();
  });

  it("forwards an ALLOW exactly once, with the bytes the intent bound, the client's headers, and the evidence headers", async () => {
    const answer = await gateway.govern(
      request(
        "POST",
        "/payments",
        { amount: 50 },
        {
          authorization: "Bearer synthetic-client",
          "idempotency-key": "pay-1",
          "x-correlation-id": "run-1",
          connection: "keep-alive, x-hop",
          "x-hop": "dropped",
        },
      ),
      "http.post",
    );
    expect(answer.status).toBe(201);
    const headers = Object.fromEntries(answer.headers);
    expect(headers["agentsafe-decision"]).toBe("ALLOW");
    expect(headers["agentsafe-execution"]).toBe("FORWARDED");
    expect(headers["agentsafe-dossier-id"]).toMatch(/^synthetic-dossier-/);
    expect(headers["x-upstream"]).toBe("double");
    expect(answer.headers.filter(([name]) => name === "set-cookie")).toHaveLength(2);
    expect(answer.headers.filter(([name]) => name === "agentsafe-decision")).toEqual([
      ["agentsafe-decision", "ALLOW"],
    ]);
    expect(headers["connection"]).toBeUndefined();
    const seen = upstream.seen.at(-1);
    expect(seen?.method).toBe("POST");
    expect(seen?.url).toBe("/payments");
    expect(seen?.body).toBe('{"amount":50}');
    expect(seen?.headers["authorization"]).toBe("Bearer synthetic-client");
    expect(seen?.headers["idempotency-key"]).toBe("pay-1");
    expect(seen?.headers["x-agent-safe-dossier-id"]).toMatch(/^synthetic-dossier-/);
    expect(seen?.headers["x-agent-safe-intent-hash"]).toMatch(/^sha256:/);
    expect(seen?.headers["x-forwarded-for"]).toBe("127.0.0.1");
    expect(seen?.headers["x-forwarded-host"]).toBe("gateway.example");
    expect(seen?.headers["accept-encoding"]).toBe("identity");
    expect(seen?.headers["x-hop"]).toBeUndefined();
    expect(seen?.headers["host"]).not.toBe("gateway.example");
    const report = reports(io).at(-1);
    expect(report).toMatchObject({
      state: "ALLOW",
      verdict: "ALLOW",
      execution: "FORWARDED",
      upstream_status: 201,
      finalization: "RECORDED",
      action: "http.post",
      authority: "local/demo",
      reason_codes: ["PROTOCOL_OUTCOME_APPROVE", "POLICY_MATCHED", "POLICY_ACTION_AUTO_APPROVE"],
    });
    expect(gateway.status().counts).toMatchObject({ allows: 1, interceptions: 1 });
  });

  it("holds an ESCALATE without forwarding, and reports the hold as resumable only with Presence", async () => {
    const before = upstream.seen.length;
    const answer = await gateway.govern(request("POST", "/payments", { amount: 500 }), "http.post");
    expect(answer.status).toBe(202);
    expect(Object.fromEntries(answer.headers)).toMatchObject({
      "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
      "x-frame-options": "DENY",
      "x-content-type-options": "nosniff",
    });
    const body = json(answer.body);
    expect(body).toMatchObject({
      state: "ESCALATE",
      verdict: "ESCALATE",
      execution: "HELD",
      reason_codes: ["PROTOCOL_OUTCOME_ESCALATE", "POLICY_MATCHED", "POLICY_ACTION_ESCALATE"],
      escalation: null,
    });
    expect(String(body["resume"])).toBe(
      `${GATEWAY_PREFIX}/v1/escalations/${String(body["intent_id"])}`,
    );
    expect(String(body["resume_token"])).toMatch(/^[\w-]{43}$/);
    expect(upstream.seen.length).toBe(before);
    const token = String(body["resume_token"]);
    const held = gateway.escalation(String(body["intent_id"]), token);
    expect(held).toMatchObject({ execution: "HELD", resumable: false });
    expect(held).not.toHaveProperty("resume_token");
    const resumed = await gateway.resume(String(body["intent_id"]), token);
    expect(resumed.status).toBe(409);
    expect(json(resumed.body)["reason_codes"]).toEqual([
      "ESCALATION_NOT_RESUMABLE",
      "PRESENCE_NOT_CONFIGURED",
    ]);
    expect(upstream.seen.length).toBe(before);
    expect(reports(io).at(-1)).toMatchObject({ state: "ESCALATE", execution: "HELD" });
  });

  it("refuses a BLOCK without forwarding and names the dossier", async () => {
    const before = upstream.seen.length;
    const answer = await gateway.govern(
      request("POST", "/payments", { amount: 5000 }),
      "http.post",
    );
    expect(answer.status).toBe(403);
    expect(json(answer.body)).toMatchObject({
      state: "BLOCK",
      verdict: "BLOCK",
      execution: "NOT_FORWARDED",
      reason_codes: ["PROTOCOL_OUTCOME_REJECT", "POLICY_MATCHED", "POLICY_ACTION_AUTO_REJECT"],
    });
    expect(String(json(answer.body)["dossier_id"])).toMatch(/^synthetic-dossier-/);
    expect(Object.fromEntries(answer.headers)["agentsafe-state"]).toBe("BLOCK");
    expect(upstream.seen.length).toBe(before);
    expect(reports(io).at(-1)).toMatchObject({ state: "BLOCK", execution: "NOT_FORWARDED" });
  });

  it("relays the upstream's own refusal as a failed execution, finalized", async () => {
    const answer = await gateway.govern(request("POST", "/refuse", { amount: 1 }), "http.post");
    expect(answer.status).toBe(422);
    expect(Object.fromEntries(answer.headers)["agentsafe-execution"]).toBe("FAILED");
    expect(json(answer.body)["ok"]).toBe(false);
    expect(reports(io).at(-1)).toMatchObject({
      state: "EXECUTION_FAILED",
      execution: "FAILED",
      upstream_status: 422,
      reason_codes: ["UPSTREAM_STATUS_422"],
      finalization: "RECORDED",
    });
  });

  it("relays a server error as an indeterminate execution, finalized as such", async () => {
    const answer = await gateway.govern(request("POST", "/fail", { amount: 1 }), "http.post");
    expect(answer.status).toBe(500);
    expect(Object.fromEntries(answer.headers)["agentsafe-execution"]).toBe("INDETERMINATE");
    expect(reports(io).at(-1)).toMatchObject({
      state: "EXECUTION_INDETERMINATE",
      execution: "INDETERMINATE",
      upstream_status: 500,
      reason_codes: ["PROVIDER_OUTCOME_UNKNOWN", "UPSTREAM_ERROR"],
    });
    expect(gateway.status().counts["indeterminate"]).toBe(1);
  });

  it("passes a safe method through unchanged, says so, and counts it", async () => {
    const answer = await gateway.passthrough(request("GET", "/health", undefined, {}, "?x=1&x=2"));
    expect(answer.status).toBe(200);
    expect(upstream.seen.at(-1)?.url).toBe("/health?x=1&x=2");
    expect(Object.fromEntries(answer.headers)["agentsafe-decision"]).toBeUndefined();
    // Relayed through the gateway, and not observed: the mode header is the
    // mark of a request the authority was asked about in shadow.
    expect(answer.headers.filter(([name]) => name.startsWith("agentsafe-"))).toEqual([
      ["agentsafe-execution", "PASSTHROUGH"],
    ]);
    expect(gateway.metricsText()).toContain('agentsafe_requests_total{kind="passthrough"} 1');
  });

  it("escalates a body it cannot read and a DELETE, under the demo policy", async () => {
    const unreadable: InterceptedRequest = {
      ...request("POST", "/payments"),
      body: Buffer.from("{not json", "utf8"),
      headers: { "content-type": "application/json" },
    };
    expect(json((await gateway.govern(unreadable, "http.post")).body)["verdict"]).toBe("ESCALATE");
    expect(
      json((await gateway.govern(request("DELETE", "/orders/7"), "http.delete")).body)["verdict"],
    ).toBe("ESCALATE");
  });

  it("allows a write that names no amount with the codes Decionis gives any allowed write", async () => {
    const answer = await gateway.govern(
      request("PUT", "/settings/theme", { theme: "dark" }),
      "http.put",
    );
    expect(answer.status).toBe(201);
    expect(reports(io).at(-1)).toMatchObject({
      verdict: "ALLOW",
      execution: "FORWARDED",
      reason_codes: ["PROTOCOL_OUTCOME_APPROVE", "POLICY_MATCHED", "POLICY_ACTION_AUTO_APPROVE"],
    });
  });

  it("refuses an intent it cannot bound before asking anyone", async () => {
    const long = request("POST", `/${"a".repeat(600)}`, { amount: 1 });
    const answer = await gateway.govern(long, "http.post");
    expect(answer.status).toBe(400);
    expect(json(answer.body)["reason_codes"]).toEqual(["TARGET_TOO_LONG"]);
  });

  it("renders metrics with the gateway families and reports status counts", () => {
    const text = gateway.metricsText();
    for (const family of [
      "agentsafe_requests_total",
      "agentsafe_interceptions_total",
      "agentsafe_decisions_total",
      "agentsafe_allows_total",
      "agentsafe_blocks_total",
      "agentsafe_escalations_total",
      "agentsafe_authority_latency_ms_sum",
      "agentsafe_forward_latency_ms_count",
      "agentsafe_execution_indeterminate_total",
      "agentsafe_escalations_held",
    ]) {
      expect(text).toContain(family);
    }
    const status = gateway.status();
    expect(status).toMatchObject({
      status: "ready",
      mode: "ENFORCEMENT",
      authority: "local/demo",
      failure_policy: "FAIL_CLOSED",
      routes: 0,
    });
    expect(status.held).toBeGreaterThanOrEqual(3);
    expect(gateway.readiness()).toEqual({
      ready: true,
      body: { ready: true, mode: "ENFORCEMENT", authority: "local/demo" },
    });
    expect(gateway.authorityLabel).toContain("local/demo");
    expect(gateway.evidenceLabel).toBe("terminal");
  });

  it("prints the banner and the stop line, and the milestones the funnel reached", () => {
    gateway.started("http://127.0.0.1:1");
    gateway.stopped("SIGTERM");
    const events = io.out.map((line) => (JSON.parse(line) as { event: string }).event);
    expect(events).toContain("GATEWAY_STARTED");
    expect(events.at(-1)).toBe("GATEWAY_STOPPED");
    expect(events).not.toContain("SHADOW_REPORT");
    expect(gateway.status().shadow).toBeNull();
    const milestones = io.out
      .map((line) => JSON.parse(line) as { event: string; milestone?: string })
      .filter((line) => line.event === "ACTIVATION")
      .map((line) => line.milestone);
    expect(milestones).toEqual([
      "first_interception",
      "first_governed_action",
      "gateway_started",
      "enforcement_enabled",
    ]);
    const activation = gateway.status().activation;
    expect(activation.first_governed_action).not.toBeNull();
    expect(activation.decionis_connected).toBeNull();
    expect(activation.shadow_enabled).toBeNull();
  });
});

describe("the gateway's evidence", () => {
  const upstream = new UpstreamDouble();
  const directory = mkdtempSync(join(tmpdir(), "agentsafe-gateway-"));
  afterAll(async () => {
    await upstream.stop();
    rmSync(directory, { recursive: true, force: true });
  });

  it("writes chained lines that verify offline, to the journal directory and not the terminal", async () => {
    await upstream.start();
    const io = collectedIo();
    const config = testConfig(upstream.baseUrl, {
      flags: { json: false },
      file: { version: 1, evidence: { journalDir: join(directory, "evidence") } },
    });
    const gateway = await Gateway.create(config, { env: {}, io });
    gateway.started("http://127.0.0.1:1");
    await gateway.govern(request("POST", "/payments", { amount: 10 }), "http.post");
    await gateway.govern(request("POST", "/payments", { amount: 50_000 }), "http.post");
    const held = json(
      (await gateway.govern(request("POST", "/payments", { amount: 500 }), "http.post")).body,
    );
    const token = String(held["resume_token"]);
    await gateway.resume(String(held["intent_id"]), "not-the-token");
    await gateway.close();
    const lines = readFileSync(join(directory, "evidence", "evidence.jsonl"), "utf8")
      .trim()
      .split("\n");
    const report = verifyAuditChain(lines);
    expect(report.ok).toBe(true);
    expect(lines.some((line) => line.includes('"event":"GATEWAY_STARTED"'))).toBe(true);
    expect(lines.some((line) => line.includes('"event":"EXECUTION_COMPLETED"'))).toBe(true);
    expect(lines.some((line) => line.includes('"event":"EXECUTION_BLOCKED"'))).toBe(true);
    expect(lines.some((line) => line.includes('"event":"ESCALATION_RESUME_REFUSED"'))).toBe(true);
    // The token is a capability: it reaches the caller and nothing that is written down.
    expect(token).toMatch(/^[\w-]{43}$/);
    expect(lines.some((line) => line.includes(token))).toBe(false);
    expect(io.out.some((line) => line.includes(token))).toBe(false);
    expect(io.out.some((line) => line.startsWith("{"))).toBe(false);
    expect(io.out.join("\n")).toContain("ALLOW");
    expect(gateway.evidenceLabel).toContain("evidence.jsonl");
  });

  it("names the terminal only when verbose, and says when nothing is written", async () => {
    const quiet = await Gateway.create(testConfig(upstream.baseUrl, { flags: { json: false } }), {
      env: {},
      io: collectedIo(),
    });
    expect(quiet.evidenceLabel).toBe(
      "chained in memory only; keep it with AGENTSAFE_EVIDENCE_DIR or evidence.journalDir",
    );
    await quiet.close();
    const verbose = await Gateway.create(
      testConfig(upstream.baseUrl, { flags: { json: false, verbose: true } }),
      { env: {}, io: collectedIo() },
    );
    expect(verbose.evidenceLabel).toBe("terminal");
    await verbose.close();
  });

  it("says on a terminal where the evidence is, and whose policy the enforcement is", async () => {
    const io = collectedIo();
    const gateway = await Gateway.create(testConfig(upstream.baseUrl, { flags: { json: false } }), {
      env: {},
      io,
    });
    gateway.started("http://127.0.0.1:1");
    const text = io.out.join("");
    expect(text).toContain(
      "Evidence     chained in memory only; keep it with AGENTSAFE_EVIDENCE_DIR or evidence.journalDir\n",
    );
    expect(text).toContain("✓ enforcement enabled (demo policy)\n");
    await gateway.close();
  });
});

describe("the gateway's shadow verdict header", () => {
  const upstream = new UpstreamDouble();
  const authority = new LocalAuthority({ policy: demoPolicy });
  afterAll(async () => {
    await authority.stop();
    await upstream.stop();
  });
  const env = (): Record<string, string> => ({
    DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
    DECIONIS_API_URL: authority.baseUrl,
    DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
    DECIONIS_TENANT_ID: TENANT_ID,
  });
  const shadowGateway = async (verdictWaitMs: number, io = collectedIo()): Promise<Gateway> =>
    await Gateway.create(
      testConfig(upstream.baseUrl, {
        env: env(),
        flags: { mode: "shadow" },
        file: { version: 1, shadow: { verdictWaitMs } },
      }),
      { env: env(), io },
    );

  it("never waits by default: an observation still running is PENDING, and still reported", async () => {
    await upstream.start();
    await authority.start();
    const io = collectedIo();
    const gateway = await shadowGateway(0, io);
    authority.scriptOnce("enforce", { delayMs: 400 });
    const startedAt = Date.now();
    const answer = await gateway.govern(request("POST", "/payments", { amount: 5 }), "http.post");
    expect(Date.now() - startedAt).toBeLessThan(350);
    expect(answer.status).toBe(201);
    const headers = Object.fromEntries(answer.headers);
    expect(headers["agentsafe-shadow-verdict"]).toBe("PENDING");
    expect(headers["agentsafe-decision-id"]).toBeUndefined();
    await new Promise((resolve) => setTimeout(resolve, 500));
    expect(reports(io).at(-1)).toMatchObject({ state: "SHADOW", execution: "PASSTHROUGH" });
    expect(reports(io).at(-1)?.["verdict"]).not.toBeNull();
    await gateway.close();
  }, 15_000);

  it("names the verdict and the decision when they settle within the wait it allows", async () => {
    const io = collectedIo();
    const gateway = await shadowGateway(1_000, io);
    authority.scriptOnce("enforce", { delayMs: 200 });
    const answer = await gateway.govern(request("POST", "/payments", { amount: 5 }), "http.post");
    expect(answer.status).toBe(201);
    const headers = Object.fromEntries(answer.headers);
    await settle();
    const report = reports(io).at(-1)!;
    expect(["ALLOW", "ESCALATE", "BLOCK"]).toContain(headers["agentsafe-shadow-verdict"]);
    expect(headers["agentsafe-shadow-verdict"]).toBe(report["verdict"]);
    expect(headers["agentsafe-decision-id"]).toBe(report["decision_id"]);
    // The answer is still the upstream's own, forwarded unchanged.
    expect(headers["agentsafe-execution"]).toBe("PASSTHROUGH");
    expect(upstream.seen.at(-1)?.body).toBe('{"amount":5}');
    await gateway.close();
  }, 15_000);

  it("refuses a wait that is not whole milliseconds up to two seconds", () => {
    const refused = (overrides: {
      env?: Record<string, string>;
      file?: unknown;
    }): string | null => {
      try {
        testConfig("https://api.example", { flags: { mode: "shadow" }, ...overrides });
        return null;
      } catch (error) {
        return (error as { setting?: string }).setting ?? String(error);
      }
    };
    expect(refused({ env: { AGENTSAFE_SHADOW_VERDICT_WAIT_MS: "soon" } })).toBe(
      "AGENTSAFE_SHADOW_VERDICT_WAIT_MS",
    );
    expect(refused({ env: { AGENTSAFE_SHADOW_VERDICT_WAIT_MS: "2001" } })).toBe(
      "AGENTSAFE_SHADOW_VERDICT_WAIT_MS",
    );
    expect(refused({ file: { version: 1, shadow: { verdictWaitMs: 2_001 } } })).not.toBeNull();
    expect(refused({ env: { AGENTSAFE_SHADOW_VERDICT_WAIT_MS: "1500" } })).toBeNull();
  });

  it("says enforcement is enabled, and no demo, when Decionis decides", async () => {
    const io = collectedIo();
    const gateway = await Gateway.create(
      testConfig(upstream.baseUrl, { env: env(), flags: { mode: "enforcement", json: false } }),
      { env: env(), io },
    );
    gateway.started("http://127.0.0.1:1");
    const text = io.out.join("");
    expect(text).toContain("✓ enforcement enabled\n");
    expect(text).not.toContain("demo policy");
    await gateway.close();
  });
});

describe("the gateway in shadow", () => {
  const upstream = new UpstreamDouble();
  afterAll(() => upstream.stop());

  it("forwards unchanged, and reports what would have been decided as an observation", async () => {
    await upstream.start();
    const io = collectedIo();
    const gateway = await Gateway.create(
      testConfig(upstream.baseUrl, {
        flags: { mode: "shadow" },
        file: { version: 1, gateway: { upstreamTimeoutMs: 300 } },
      }),
      { env: {}, io },
    );
    const answer = await gateway.govern(
      request("POST", "/payments", { amount: 5000 }),
      "http.post",
    );
    expect(answer.status).toBe(201);
    expect(Object.fromEntries(answer.headers)).toMatchObject({
      "agentsafe-mode": "SHADOW",
      "agentsafe-execution": "PASSTHROUGH",
    });
    expect(upstream.seen.at(-1)?.body).toBe('{"amount":5000}');
    await settle();
    expect(reports(io).at(-1)).toMatchObject({
      state: "SHADOW",
      verdict: "BLOCK",
      execution: "PASSTHROUGH",
      upstream_status: 201,
      reason_codes: ["PROTOCOL_OUTCOME_REJECT", "POLICY_MATCHED", "POLICY_ACTION_AUTO_REJECT"],
    });
    expect(gateway.metricsText()).toContain('agentsafe_shadow_decisions_total{verdict="BLOCK"} 1');
    // The request was written and the upstream never answered: it may have
    // acted, so the timeout is never reported as a request not forwarded.
    const failed = await gateway.govern(request("POST", "/hang", { amount: 1 }), "http.post");
    expect(failed.status).toBe(502);
    expect(json(failed.body)).toMatchObject({
      reason_codes: ["UPSTREAM_TIMEOUT"],
      execution: "INDETERMINATE",
    });
    expect(Object.fromEntries(failed.headers)["agentsafe-execution"]).toBe("INDETERMINATE");
    expect(upstream.seen.at(-1)?.url).toBe("/hang");
    // The ledger counts every settled observation by verdict and action (the
    // upstream that hung was still observed: the authority would have allowed
    // it), and the status carries it; in enforcement there is no ledger.
    await gateway.govern(request("POST", "/payments", { amount: 5 }), "http.post");
    await settle();
    const status = gateway.status();
    expect(status.shadow).toMatchObject({
      observed: 3,
      would: { ALLOW: 2, ESCALATE: 0, BLOCK: 1, NONE: 0 },
      by_action: { "http.post": { ALLOW: 2, ESCALATE: 0, BLOCK: 1, NONE: 0 } },
    });
    expect(status.shadow?.since).not.toBeNull();
    // Stopping a shadow gateway prints its report, then the stop line.
    gateway.stopped("SIGINT");
    const tail = io.out.slice(-2).map((line) => JSON.parse(line) as Record<string, unknown>);
    expect(tail[0]).toMatchObject({
      event: "SHADOW_REPORT",
      shadow: { observed: 3 },
      enforce: expect.stringContaining("--mode enforcement") as unknown,
    });
    expect(tail[1]).toMatchObject({ event: "GATEWAY_STOPPED", signal: "SIGINT" });
    expect(gateway.enforcementSwitch).toContain("AGENTSAFE_MODE=enforcement");
    await gateway.close();
  }, 20_000);

  it("prints its report on its own cadence: at each milestone of observations, and daily", async () => {
    await upstream.start();
    const io = collectedIo();
    let now = Date.UTC(2026, 8, 20, 9, 0, 0);
    const gateway = await Gateway.create(
      testConfig(upstream.baseUrl, { flags: { mode: "shadow" } }),
      { env: {}, io, clock: () => now },
    );
    const shadowReports = (): Record<string, unknown>[] =>
      io.out
        .map((line) => JSON.parse(line) as Record<string, unknown>)
        .filter((line) => line["event"] === "SHADOW_REPORT");
    expect(SHADOW_REPORT_MILESTONES[0]).toBe(10);
    // Nine observations: no report. The tenth: one, with the counts so far,
    // after the line that settled it.
    for (let index = 0; index < 9; index += 1) {
      await gateway.govern(request("POST", "/payments", { amount: 5000 }), "http.post");
    }
    await settle();
    expect(shadowReports()).toEqual([]);
    await gateway.govern(request("POST", "/payments", { amount: 1 }), "http.post");
    await settle();
    const [first] = shadowReports();
    expect(first).toMatchObject({
      event: "SHADOW_REPORT",
      at: new Date(now).toISOString(),
      shadow: {
        observed: 10,
        would: { ALLOW: 1, ESCALATE: 0, BLOCK: 9, NONE: 0 },
        // Every refusal the upstream accepted as sent: the test, observed.
        accepted: { ESCALATE: 0, BLOCK: 9 },
      },
      enforce: expect.stringContaining("agentsafe login --provision") as unknown,
    });
    const lines = io.out.map((line) => JSON.parse(line) as Record<string, unknown>);
    const reportIndex = lines.findIndex((line) => line["event"] === "SHADOW_REPORT");
    expect(lines[reportIndex - 1]).toMatchObject({ event: "INTERCEPTED", verdict: "ALLOW" });
    // The eleventh is no milestone, and a day has not passed.
    await gateway.govern(request("POST", "/payments", { amount: 1 }), "http.post");
    await settle();
    expect(shadowReports()).toHaveLength(1);
    // A day later, the next observation carries a report; the one after does not.
    now += SHADOW_REPORT_INTERVAL_MS;
    await gateway.govern(request("POST", "/payments", { amount: 500 }), "http.post");
    await settle();
    expect(shadowReports()).toHaveLength(2);
    expect(shadowReports()[1]).toMatchObject({
      shadow: { observed: 12, would: { ALLOW: 2, ESCALATE: 1, BLOCK: 9, NONE: 0 } },
    });
    await gateway.govern(request("POST", "/payments", { amount: 1 }), "http.post");
    await settle();
    expect(shadowReports()).toHaveLength(2);
    // The stop reports as it always did, and resets nothing that matters.
    gateway.stopped("SIGTERM");
    expect(shadowReports()).toHaveLength(3);
    await gateway.close();
  }, 20_000);
});

describe("the gateway when the authority cannot be reached", () => {
  const upstream = new UpstreamDouble();
  afterAll(() => upstream.stop());

  async function unreachable(
    failurePolicy: string,
    upstreamUrl: string = upstream.baseUrl,
  ): Promise<{ gateway: Gateway; io: CollectedIo }> {
    const port = await closedPort();
    const env = {
      DECIONIS_API_KEY: "synthetic-authority-key",
      DECIONIS_API_URL: `${LOOPBACK_ORIGIN}:${port}`,
      DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      DECIONIS_TENANT_ID: TENANT_ID,
      DECIONIS_TIMEOUT_MS: "500",
    };
    const io = collectedIo();
    const gateway = await Gateway.create(
      testConfig(upstreamUrl, { env, flags: { mode: "enforcement", failurePolicy } }),
      { env, io },
    );
    return { gateway, io };
  }

  it("fails closed as AUTHORITY_UNAVAILABLE, which is not a BLOCK", async () => {
    await upstream.start();
    const { gateway, io } = await unreachable("failClosed");
    const before = upstream.seen.length;
    const answer = await gateway.govern(request("POST", "/payments", { amount: 1 }), "http.post");
    expect(answer.status).toBe(503);
    expect(Object.fromEntries(answer.headers)["retry-after"]).toBe("5");
    expect(json(answer.body)).toMatchObject({
      state: "AUTHORITY_UNAVAILABLE",
      verdict: null,
      execution: "NOT_FORWARDED",
      reason_codes: ["AUTHORITY_UNAVAILABLE"],
    });
    expect(upstream.seen.length).toBe(before);
    expect(reports(io).at(-1)).toMatchObject({ state: "AUTHORITY_UNAVAILABLE", verdict: null });
    expect(gateway.metricsText()).toContain(
      'agentsafe_authority_errors_total{code="AUTHORITY_UNAVAILABLE"} 1',
    );
    expect(gateway.authorityLabel).toContain("decionis http://127.0.0.1:");
    await gateway.close();
  });

  it("forwards ungoverned only under an explicit fail-open policy, and says so on every surface", async () => {
    const { gateway, io } = await unreachable("failOpen");
    const answer = await gateway.govern(request("POST", "/payments", { amount: 1 }), "http.post");
    expect(answer.status).toBe(201);
    expect(answer.headers.filter(([name]) => name.startsWith("agentsafe-"))).toEqual([
      ["agentsafe-state", "AUTHORITY_UNAVAILABLE"],
      ["agentsafe-execution", "FORWARDED_UNGOVERNED"],
    ]);
    expect(reports(io).at(-1)).toMatchObject({
      state: "AUTHORITY_UNAVAILABLE",
      execution: "FORWARDED_UNGOVERNED",
      upstream_status: 201,
    });
    expect(io.out.some((line) => line.includes('"event":"EXECUTION_UNGOVERNED"'))).toBe(true);
    expect(gateway.metricsText()).toContain("agentsafe_ungoverned_forwards_total 1");
    await gateway.close();
  });

  it("answers a fail-open forward that failed with the gateway's own response alone", async () => {
    const { gateway } = await unreachable("failOpen", `${LOOPBACK_ORIGIN}:${await closedPort()}`);
    const answer = await gateway.govern(request("POST", "/payments", { amount: 1 }), "http.post");
    expect(answer.status).toBe(502);
    expect(answer.headers.filter(([name]) => name.startsWith("agentsafe-"))).toEqual([
      ["agentsafe-state", "ERROR"],
      ["agentsafe-execution", "NOT_FORWARDED"],
    ]);
    await gateway.close();
  });
});

describe("the gateway with a managed escalation", () => {
  const upstream = new UpstreamDouble();
  const presence = new LocalPresence({ pendingLookups: 1, roles: { "synthetic-approver": "CRO" } });
  const authority = new LocalAuthority({ presence, policy: demoPolicy });
  afterAll(async () => {
    await authority.stop();
    await presence.stop();
    await upstream.stop();
  });

  it("resumes a held intent through the authority and executes once on the fresh grant", async () => {
    await upstream.start();
    await presence.start();
    await authority.start();
    const env = {
      DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
      DECIONIS_API_URL: authority.baseUrl,
      DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      DECIONIS_TENANT_ID: TENANT_ID,
      AGENTSAFE_PRESENCE_MANAGED: "true",
      PRESENCE_APPROVER_ID: "synthetic-approver",
      PRESENCE_APPROVER_ROLE: "CRO",
    };
    const io = collectedIo();
    const gateway = await Gateway.create(
      testConfig(upstream.baseUrl, { env, flags: { mode: "enforcement" } }),
      { env, io },
    );
    expect(gateway.config.escalation.mode).toBe("MANAGED");
    const held = await gateway.govern(
      request("POST", "/payments", { amount: 500 }, { "idempotency-key": "pay-managed" }),
      "http.post",
    );
    expect(held.status).toBe(202);
    const body = json(held.body);
    expect(body["escalation"]).toMatchObject({ mode: "MANAGED" });
    const intentId = String(body["intent_id"]);
    const token = String(body["resume_token"]);
    expect(gateway.escalation(intentId, token)).toMatchObject({ resumable: true });
    const before = upstream.seen.length;
    // The first lookup finds the person still deciding; the hold stays a hold.
    const pending = await gateway.resume(intentId, token);
    expect(pending.status).toBe(202);
    expect(json(pending.body)).toMatchObject({ execution: "HELD", state: "ESCALATE" });
    expect(upstream.seen.length).toBe(before);
    let resumed = pending;
    for (let attempt = 0; attempt < 5 && resumed.status === 202; attempt += 1) {
      await settle();
      resumed = await gateway.resume(intentId, token);
    }
    expect(resumed.status).toBe(201);
    expect(Object.fromEntries(resumed.headers)["agentsafe-execution"]).toBe("FORWARDED");
    expect(upstream.seen.length).toBe(before + 1);
    expect(upstream.seen.at(-1)?.body).toBe('{"amount":500}');
    expect(upstream.seen.at(-1)?.headers["idempotency-key"]).toBe("pay-managed");
    expect(gateway.escalation(intentId, token)).toBe("ESCALATION_NOT_HELD");
    expect((await gateway.resume(intentId, token)).status).toBe(404);
    expect(reports(io).at(-1)).toMatchObject({
      state: "ALLOW",
      execution: "FORWARDED",
      reason_codes: ["PRESENCE_RECEIPT_VERIFIED"],
    });
    await gateway.close();
  }, 30_000);

  it("resumes an approved hold only for the caller whose request it is", async () => {
    await authority.start();
    const env = {
      DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
      DECIONIS_API_URL: authority.baseUrl,
      DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      DECIONIS_TENANT_ID: TENANT_ID,
      AGENTSAFE_PRESENCE_MANAGED: "true",
      PRESENCE_APPROVER_ID: "synthetic-approver",
      PRESENCE_APPROVER_ROLE: "CRO",
    };
    const gateway = await Gateway.create(
      testConfig(upstream.baseUrl, { env, flags: { mode: "enforcement" } }),
      { env, io: collectedIo() },
    );
    // Caller A's request is held; A alone was handed the token.
    const held = await gateway.govern(
      request("POST", "/payments", { amount: 500 }, { "idempotency-key": "pay-owner" }),
      "http.post",
    );
    const body = json(held.body);
    const intentId = String(body["intent_id"]);
    const token = String(body["resume_token"]);
    const before = upstream.seen.length;
    let owner = await gateway.resume(intentId, token);
    for (let attempt = 0; attempt < 5 && owner.status === 202; attempt += 1) {
      await settle();
      // Caller B read the intent id from a log line. The person has approved
      // by now, and B still gets nothing: not the hold, not the upstream answer.
      for (const other of [null, "", "not-the-token", `${token}x`]) {
        expect(gateway.escalation(intentId, other)).toBe("RESUME_TOKEN_INVALID");
        const refused = await gateway.resume(intentId, other);
        expect(refused.status).toBe(403);
        expect(json(refused.body)).toMatchObject({
          reason_codes: ["RESUME_TOKEN_INVALID"],
          execution: "NOT_FORWARDED",
        });
      }
      expect(upstream.seen.length).toBe(before);
      owner = await gateway.resume(intentId, token);
    }
    expect(owner.status).toBe(201);
    expect(upstream.seen.length).toBe(before + 1);
    expect(upstream.seen.at(-1)?.headers["idempotency-key"]).toBe("pay-owner");
    await gateway.close();
  }, 30_000);
});

describe("the gateway with a managed escalation the policy routes", () => {
  const upstream = new UpstreamDouble();
  const presence = new LocalPresence({
    pendingLookups: 1,
    roles: { "synthetic-policy-approver": "FINANCE_LEAD" },
  });
  const authority = new LocalAuthority({
    presence,
    policy: demoPolicy,
    managedApproverId: "synthetic-policy-approver",
  });
  afterAll(async () => {
    await authority.stop();
    await presence.stop();
    await upstream.stop();
  });

  it("leaves who approves to the policy and releases on its passkey", async () => {
    await upstream.start();
    await presence.start();
    await authority.start();
    // A hosted gateway's tenant entry: `presence: { managed: true }` and nothing else.
    const env = {
      DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
      DECIONIS_API_URL: authority.baseUrl,
      DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      DECIONIS_TENANT_ID: TENANT_ID,
      AGENTSAFE_PRESENCE_MANAGED: "true",
    };
    const gateway = await Gateway.create(
      testConfig(upstream.baseUrl, { env, flags: { mode: "enforcement" } }),
      { env, io: collectedIo() },
    );
    expect(gateway.config.escalation).toMatchObject({
      mode: "MANAGED",
      approverId: null,
      approverRole: null,
    });
    const held = await gateway.govern(
      request("POST", "/payments", { amount: 500 }, { "idempotency-key": "pay-policy-routed" }),
      "http.post",
    );
    expect(held.status).toBe(202);
    const asked = authority.requests.find(
      (entry) =>
        entry.method === "POST" &&
        (entry.body as { escalation?: unknown } | null)?.escalation !== undefined,
    );
    // The gateway asks for a managed ceremony and leaves who approves to the policy.
    expect((asked?.body as { escalation: Record<string, unknown> }).escalation).toEqual({
      mode: "MANAGED",
      verification_requirements: { methods: ["WEBAUTHN"], level: "STANDARD" },
    });
    const body = json(held.body);
    const intentId = String(body["intent_id"]);
    const token = String(body["resume_token"]);
    const before = upstream.seen.length;
    let resumed = await gateway.resume(intentId, token);
    for (let attempt = 0; attempt < 6 && resumed.status === 202; attempt += 1) {
      await settle();
      resumed = await gateway.resume(intentId, token);
    }
    expect(resumed.status).toBe(201);
    expect(upstream.seen.length).toBe(before + 1);
    await gateway.close();
  }, 30_000);
});

describe("the gateway with durable holds", () => {
  const upstream = new UpstreamDouble();
  const presence = new LocalPresence({
    pendingLookups: 1,
    roles: { "synthetic-policy-approver": "FINANCE_LEAD" },
  });
  const authority = new LocalAuthority({
    presence,
    policy: demoPolicy,
    managedApproverId: "synthetic-policy-approver",
  });
  const root = mkdtempSync(join(tmpdir(), "agentsafe-gateway-holds-"));
  afterAll(async () => {
    await authority.stop();
    await presence.stop();
    await upstream.stop();
    rmSync(root, { recursive: true, force: true });
  });

  it("holds for a day, and any replica, or a restarted one, runs the held request once", async () => {
    await upstream.start();
    await presence.start();
    await authority.start();
    const keyFile = join(root, "hold-key");
    writeFileSync(keyFile, randomBytes(32).toString("base64url"), { mode: 0o600 });
    const env = {
      DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
      DECIONIS_API_URL: authority.baseUrl,
      DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      DECIONIS_TENANT_ID: TENANT_ID,
      AGENTSAFE_PRESENCE_MANAGED: "true",
    };
    const file = {
      version: 1,
      holds: { dir: join(root, "holds"), keyFile, ttlSeconds: 86_400 },
    };
    const replica = async (): Promise<Gateway> =>
      await Gateway.create(
        testConfig(upstream.baseUrl, { env, flags: { mode: "enforcement" }, file }),
        { env, io: collectedIo() },
      );
    const first = await replica();
    const held = await first.govern(
      request("POST", "/payments", { amount: 500 }, { "idempotency-key": "pay-durable" }),
      "http.post",
    );
    expect(held.status).toBe(202);
    const body = json(held.body);
    const intentId = String(body["intent_id"]);
    const token = String(body["resume_token"]);
    // A day, not two minutes: the authority accepted an intent that lives that long.
    const lifetime = Date.parse(String(body["expires_at"])) - Date.now();
    expect(lifetime).toBeGreaterThan(86_000_000);
    await first.close();

    const second = await replica();
    const third = await replica();
    expect(second.escalation(intentId, token)).toMatchObject({ resumable: true });
    expect(second.escalation(intentId, "not-the-token")).toBe("RESUME_TOKEN_INVALID");
    const before = upstream.seen.length;
    let resumed = await second.resume(intentId, token);
    for (let attempt = 0; attempt < 6 && resumed.status === 202; attempt += 1) {
      await settle();
      resumed = await third.resume(intentId, token);
    }
    expect(resumed.status).toBe(201);
    expect(upstream.seen.length).toBe(before + 1);
    expect(upstream.seen.at(-1)?.body).toBe('{"amount":500}');
    expect(upstream.seen.at(-1)?.headers["idempotency-key"]).toBe("pay-durable");
    // Taken once: no replica has it any more.
    expect((await second.resume(intentId, token)).status).toBe(404);
    expect((await third.resume(intentId, token)).status).toBe(404);
    expect(upstream.seen.length).toBe(before + 1);
    await second.close();
    await third.close();
  }, 30_000);

  it("runs an approved hold once when two replicas resume it at the same moment", async () => {
    await upstream.start();
    await presence.start();
    await authority.start();
    const keyFile = join(root, "race-key");
    writeFileSync(keyFile, randomBytes(32).toString("base64url"), { mode: 0o600 });
    const env = {
      DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
      DECIONIS_API_URL: authority.baseUrl,
      DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      DECIONIS_TENANT_ID: TENANT_ID,
      AGENTSAFE_PRESENCE_MANAGED: "true",
    };
    const file = { version: 1, holds: { dir: join(root, "race"), keyFile, ttlSeconds: 3_600 } };
    const replica = async (): Promise<Gateway> =>
      await Gateway.create(
        testConfig(upstream.baseUrl, { env, flags: { mode: "enforcement" }, file }),
        { env, io: collectedIo() },
      );
    const [a, b] = [await replica(), await replica()];
    const held = json(
      (
        await a.govern(
          request("POST", "/payments", { amount: 700 }, { "idempotency-key": "pay-race" }),
          "http.post",
        )
      ).body,
    );
    const intentId = String(held["intent_id"]);
    const token = String(held["resume_token"]);
    // Let the approval land: the first lookup finds the person still deciding.
    expect((await a.resume(intentId, token)).status).toBe(202);
    await settle();
    const before = upstream.seen.length;
    const answers = await Promise.all([a.resume(intentId, token), b.resume(intentId, token)]);
    const statuses = answers.map((answer) => answer.status).sort();
    expect(statuses.filter((status) => status === 201)).toHaveLength(1);
    expect(statuses.filter((status) => status === 201 || status === 202)).not.toHaveLength(2);
    expect(upstream.seen.length).toBe(before + 1);
    await a.close();
    await b.close();
  }, 30_000);

  it("refuses holds in shadow, relative paths, and a long hold the gateway narrows to one person", () => {
    const keyFile = join(root, "hold-key");
    const env = { DECIONIS_API_KEY: "k", DECIONIS_TENANT_ID: TENANT_ID };
    const holds = { dir: join(root, "h"), keyFile, ttlSeconds: 86_400 };
    const refused = (file: unknown, extra: Record<string, string> = {}, mode = "enforcement") => {
      try {
        testConfig("https://api.example", {
          env: { ...env, ...extra },
          flags: { mode: mode as "enforcement" },
          file,
        });
        return null;
      } catch (error) {
        return (error as { setting?: string }).setting ?? String(error);
      }
    };
    expect(refused({ version: 1, holds }, {}, "shadow")).toBe("holds");
    expect(refused({ version: 1, holds: { ...holds, dir: "relative/holds" } })).toBe("holds.dir");
    expect(refused({ version: 1, holds })).toBe("holds.ttlSeconds");
    expect(
      refused(
        { version: 1, holds },
        { AGENTSAFE_PRESENCE_MANAGED: "true", PRESENCE_APPROVER_ID: "synthetic-cro" },
      ),
    ).toBe("holds.ttlSeconds");
    expect(
      refused({ version: 1, intentTtlSeconds: 60, holds }, { AGENTSAFE_PRESENCE_MANAGED: "true" }),
    ).toBe("holds.ttlSeconds");
    expect(refused({ version: 1, holds }, { AGENTSAFE_PRESENCE_MANAGED: "true" })).toBeNull();
    expect(refused({ version: 1, holds: { dir: holds.dir, keyFile, ttlSeconds: 300 } })).toBeNull();
  });
});
describe("a retry after an INDETERMINATE result", () => {
  const authority = new LocalAuthority({ policy: demoPolicy });
  const root = mkdtempSync(join(tmpdir(), "agentsafe-gateway-retry-"));
  const env = {
    DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
    DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
    DECIONIS_TENANT_ID: TENANT_ID,
  };
  /** The upstream: answers each request with the next scripted status, 201 when the script is spent. */
  const sent: string[] = [];
  const script: number[] = [];
  const upstreamFetch = async (_input: string | URL | Request, init?: RequestInit) => {
    sent.push(Buffer.from((init?.body as Uint8Array | undefined) ?? []).toString("utf8"));
    const status = script.shift() ?? 201;
    return new Response(JSON.stringify({ ok: status < 400 }), {
      status,
      headers: { "content-type": "application/json" },
    });
  };
  let offset = 0;
  const clock = (): number => Date.now() + offset;
  beforeAll(async () => {
    await authority.start();
  });
  afterAll(async () => {
    await authority.stop();
    rmSync(root, { recursive: true, force: true });
  });

  /** A replica sharing the store in `name`, or keeping it in memory when null. */
  async function replica(
    name: string | null,
    extra: Record<string, string> = {},
    flags: Record<string, unknown> = { mode: "enforcement" },
  ): Promise<Gateway> {
    const live = { ...env, DECIONIS_API_URL: authority.baseUrl, ...extra };
    const file =
      name === null
        ? { version: 1 }
        : { version: 1, holds: { dir: join(root, name), keyFile: keyOf(name) } };
    return await Gateway.create(
      testConfig("https://shop.tenant.example", { env: live, flags, file }),
      {
        env: live,
        io: collectedIo(),
        upstreamFetch,
        clock,
      },
    );
  }
  function keyOf(name: string): string {
    const path = join(root, `${name}.key`);
    try {
      readFileSync(path);
    } catch {
      writeFileSync(path, randomBytes(32).toString("base64url"), { mode: 0o600 });
    }
    return path;
  }
  const pay = (amount: number, key: string | null): InterceptedRequest =>
    request("POST", "/payments", { amount }, key === null ? {} : { "idempotency-key": key });
  /** The trusted context of the last intent the authority was asked about. */
  const lastContext = (): Record<string, unknown> =>
    (
      authority.requests.filter((seen) => seen.path === "/v1/authority/grants").at(-1)?.body as {
        context: Record<string, unknown>;
      }
    ).context;
  const headerOf = (answer: { headers: readonly (readonly [string, string])[] }, name: string) =>
    Object.fromEntries(answer.headers)[name];

  it("links a retry with the same key and request, on another replica and after a restart", async () => {
    const first = await replica("shared");
    script.push(503);
    const unknown = await first.govern(pay(50, "pay-retry-1"), "http.post");
    expect(headerOf(unknown, "agentsafe-execution")).toBe("INDETERMINATE");
    const dossier = headerOf(unknown, "agentsafe-dossier-id");
    expect(dossier).toMatch(/\S/);
    expect(lastContext()["retry_of"]).toBeUndefined();
    await first.close();

    // A restarted replica, or another one: the record is in the shared store.
    const second = await replica("shared");
    const retried = await second.govern(pay(50, "pay-retry-1"), "http.post");
    expect(retried.status).toBe(201);
    expect(headerOf(retried, "agentsafe-execution")).toBe("FORWARDED");
    expect(headerOf(retried, "agentsafe-retry-of")).toBe(dossier);
    expect(lastContext()["retry_of"]).toEqual({ dossier_id: dossier, outcome: "INDETERMINATE" });
    expect(headerOf(retried, "agentsafe-dossier-id")).not.toBe(dossier);

    // The retry settled the key: the next request with it links nothing.
    const third = await replica("shared");
    const again = await third.govern(pay(50, "pay-retry-1"), "http.post");
    expect(again.status).toBe(201);
    expect(headerOf(again, "agentsafe-retry-of")).toBeUndefined();
    expect(lastContext()["retry_of"]).toBeUndefined();
    await second.close();
    await third.close();
  });

  it("links each retry to the latest unknown attempt, and nothing to a request that was only held", async () => {
    const gateway = await replica(null);
    script.push(500, 502);
    const one = await gateway.govern(pay(50, "pay-retry-chain"), "http.post");
    const two = await gateway.govern(pay(50, "pay-retry-chain"), "http.post");
    expect(headerOf(two, "agentsafe-retry-of")).toBe(headerOf(one, "agentsafe-dossier-id"));
    const three = await gateway.govern(pay(50, "pay-retry-chain"), "http.post");
    expect(headerOf(three, "agentsafe-retry-of")).toBe(headerOf(two, "agentsafe-dossier-id"));

    script.push(503);
    const unknown = await gateway.govern(pay(500, "pay-retry-held"), "http.post");
    expect(unknown.status).toBe(202);
    // Held, not executed: nothing is recorded, so nothing is linked.
    const held = await gateway.govern(pay(500, "pay-retry-held"), "http.post");
    expect(headerOf(held, "agentsafe-retry-of")).toBeUndefined();
    script.length = 0;
    await gateway.close();
  });

  it("refuses the same key with another request, and the upstream and authority never hear of it", async () => {
    const gateway = await replica("reuse");
    script.push(503);
    const unknown = await gateway.govern(pay(50, "pay-reused"), "http.post");
    expect(headerOf(unknown, "agentsafe-execution")).toBe("INDETERMINATE");
    const upstreamBefore = sent.length;
    const authorityBefore = authority.requests.length;
    for (const other of [
      pay(51, "pay-reused"),
      request("PUT", "/payments", { amount: 50 }, { "idempotency-key": "pay-reused" }),
      request("POST", "/payments", { amount: 50 }, { "idempotency-key": "pay-reused" }, "?x=1"),
    ]) {
      const refused = await gateway.govern(other, "http.post");
      expect(refused.status).toBe(409);
      expect(headerOf(refused, "agentsafe-execution")).toBe("NOT_FORWARDED");
      expect(json(refused.body)).toMatchObject({
        state: "ERROR",
        verdict: null,
        reason_codes: ["IDEMPOTENCY_KEY_REUSED"],
        execution: "NOT_FORWARDED",
      });
    }
    expect(sent.length).toBe(upstreamBefore);
    expect(authority.requests.length).toBe(authorityBefore);
    expect(gateway.status().counts["idempotency_key_reused"]).toBe(3);
    // The same request is still a retry: the refusals did not disturb the record.
    const retried = await gateway.govern(pay(50, "pay-reused"), "http.post");
    expect(headerOf(retried, "agentsafe-retry-of")).toBe(headerOf(unknown, "agentsafe-dossier-id"));
    await gateway.close();
  });

  it("changes nothing for a request without a key, or in shadow", async () => {
    const gateway = await replica("nokey");
    script.push(503);
    await gateway.govern(pay(50, null), "http.post");
    const again = await gateway.govern(pay(51, null), "http.post");
    expect(again.status).toBe(201);
    expect(headerOf(again, "agentsafe-retry-of")).toBeUndefined();
    expect(lastContext()["retry_of"]).toBeUndefined();
    await gateway.close();

    const shadow = await replica(null, {}, { mode: "shadow" });
    script.push(503);
    await shadow.govern(pay(50, "pay-shadow"), "http.post");
    const other = await shadow.govern(pay(51, "pay-shadow"), "http.post");
    expect(other.status).toBe(201);
    expect(headerOf(other, "agentsafe-retry-of")).toBeUndefined();
    await shadow.close();
  });

  it("forgets an attempt after a day", async () => {
    const gateway = await replica("expiry");
    script.push(503);
    await gateway.govern(pay(50, "pay-expiry"), "http.post");
    offset = 24 * 60 * 60 * 1_000;
    try {
      const later = await gateway.govern(pay(51, "pay-expiry"), "http.post");
      expect(later.status).toBe(201);
      expect(headerOf(later, "agentsafe-retry-of")).toBeUndefined();
      expect(lastContext()["retry_of"]).toBeUndefined();
    } finally {
      offset = 0;
    }
    await gateway.close();
  });

  it("links nothing from a record that was altered, or kept for another tenant", async () => {
    const gateway = await replica("tamper");
    script.push(503);
    await gateway.govern(pay(50, "pay-tamper"), "http.post");
    const dir = join(root, "tamper", "attempts");
    const [name] = readdirSync(dir);
    const path = join(dir, name!);
    const sealed = JSON.parse(readFileSync(path, "utf8")) as { data: string };
    const bytes = Buffer.from(sealed.data, "base64url");
    bytes[0] = bytes[0]! ^ 1;
    writeFileSync(path, JSON.stringify({ ...sealed, data: bytes.toString("base64url") }));
    const after = await gateway.govern(pay(50, "pay-tamper"), "http.post");
    expect(headerOf(after, "agentsafe-retry-of")).toBeUndefined();
    await gateway.close();

    // Another tenant mounting the same directory and key finds none of this tenant's attempts.
    const mine = await replica("tenants");
    script.push(503);
    await mine.govern(pay(50, "pay-tenant"), "http.post");
    const theirs = await replica("tenants", {
      DECIONIS_TENANT_ID: "00000000-0000-4000-8000-000000000010",
    });
    const other = await theirs.govern(pay(51, "pay-tenant"), "http.post");
    expect(other.status).toBe(201);
    expect(headerOf(other, "agentsafe-retry-of")).toBeUndefined();
    expect(lastContext()["retry_of"]).toBeUndefined();
    await mine.close();
    await theirs.close();
  });

  it("links concurrent retries on two replicas and refuses the one that changed the request", async () => {
    const [a, b] = [await replica("race"), await replica("race")];
    script.push(503);
    const unknown = await a.govern(pay(50, "pay-race-retry"), "http.post");
    const dossier = headerOf(unknown, "agentsafe-dossier-id");
    const upstreamBefore = sent.length;
    const answers = await Promise.all([
      a.govern(pay(50, "pay-race-retry"), "http.post"),
      b.govern(pay(50, "pay-race-retry"), "http.post"),
      b.govern(pay(52, "pay-race-retry"), "http.post"),
    ]);
    expect(answers.map((answer) => answer.status)).toEqual([201, 201, 409]);
    expect(answers.slice(0, 2).map((answer) => headerOf(answer, "agentsafe-retry-of"))).toEqual([
      dossier,
      dossier,
    ]);
    // Each retry was decided afresh and forwarded on its own grant; the changed one never was.
    expect(sent.slice(upstreamBefore)).toEqual(['{"amount":50}', '{"amount":50}']);
    await a.close();
    await b.close();
  });
});

describe("what a hosted call says about where the runtime came from", () => {
  const upstream = new UpstreamDouble();
  const authority = new LocalAuthority({ policy: demoPolicy });
  afterAll(async () => {
    await authority.stop();
    await upstream.stop();
  });

  it("carries the runtime, its version and the install surface in the User-Agent, and nothing of the machine", async () => {
    await upstream.start();
    await authority.start();
    const env = {
      DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
      DECIONIS_API_URL: authority.baseUrl,
      DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      DECIONIS_TENANT_ID: TENANT_ID,
    };
    const io = collectedIo();
    const named = await Gateway.create(testConfig(upstream.baseUrl, { env }), {
      env,
      io,
      version: "9.9.9",
      surface: "homebrew",
    });
    expect(named.config.authority.mode).toBe("SHADOW");
    expect(named.status().surface).toBe("homebrew");
    await named.govern(request("POST", "/payments", { amount: 5 }), "http.post");
    await settle();
    const call = authority.requests.find((seen) => seen.path === "/v1/authority/grants");
    expect(call?.headers["user-agent"]).toMatch(
      /^agent-safe-pipeline\/[\w.-]+ \(example=agentsafe-gateway@9\.9\.9; surface=homebrew\)$/,
    );
    await named.close();
    // With no surface known, the token is absent rather than guessed.
    const unnamed = await Gateway.create(testConfig(upstream.baseUrl, { env }), {
      env,
      io,
      version: "9.9.9",
      surface: null,
    });
    expect(unnamed.status().surface).toBeNull();
    const before = authority.requests.length;
    await unnamed.govern(request("POST", "/payments", { amount: 5 }), "http.post");
    await settle();
    const later = authority.requests
      .slice(before)
      .find((seen) => seen.path === "/v1/authority/grants");
    expect(later?.headers["user-agent"]).toBe(
      `${String(call?.headers["user-agent"]).split(" (")[0]} (example=agentsafe-gateway@9.9.9)`,
    );
    // The environment names the surface when the process is asked to derive it.
    const derived = await Gateway.create(testConfig(upstream.baseUrl, { env }), {
      env: { ...env, AGENTSAFE_SURFACE: "kubernetes" },
      io,
    });
    expect(derived.status().surface).toBe("kubernetes");
    await unnamed.close();
    await derived.close();
  }, 20_000);
});

describe("which enforcement boundary admitted the effect", () => {
  const upstream = new UpstreamDouble();
  const authority = new LocalAuthority({ policy: demoPolicy });
  afterAll(async () => {
    await authority.stop();
    await upstream.stop();
  });

  it("names itself once at start and binds itself into every intent it captures", async () => {
    await upstream.start();
    await authority.start();
    const env = {
      DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
      DECIONIS_API_URL: authority.baseUrl,
      DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      DECIONIS_TENANT_ID: TENANT_ID,
      AGENTSAFE_BOUNDARY_ID: "prod-payments-eu",
      AGENTSAFE_NAMESPACE: "payments",
      AGENTSAFE_POD_ID: "agentsafe-7c9f-xk2",
    };
    const io = collectedIo();
    const gateway = await Gateway.create(testConfig(upstream.baseUrl, { env }), {
      env,
      io,
      version: "9.9.9",
      surface: "kubernetes",
    });
    gateway.started("http://127.0.0.1:1");
    const announced = io.out
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .find((line) => line["event"] === "BOUNDARY_IDENTIFIED");
    expect(announced).toMatchObject({
      boundary_id: "prod-payments-eu",
      boundary_source: "configured",
      deployment_type: "kubernetes",
      environment: "local",
    });

    await gateway.govern(request("POST", "/payments", { amount: 5 }), "http.post");
    await settle();
    const call = authority.requests.find((seen) => seen.path === "/v1/authority/grants");
    const context = (call?.body as { context: Record<string, unknown> }).context;
    expect(context["enforcement_boundary"]).toEqual({
      boundary_id: "prod-payments-eu",
      agentsafe_version: "9.9.9",
      protocol_version: "agent-safe.intent/1",
      deployment_type: "kubernetes",
      environment: "local",
      conformance_version: "agent-safe-intent-v1",
      placement: { namespace: "payments" },
    });
    // The pod is this instance, not the boundary: it is nowhere on the wire.
    expect(JSON.stringify(call?.body)).not.toContain("agentsafe-7c9f-xk2");
    await gateway.close();
  }, 20_000);

  it("binds the workload a runtime declared, with its trust source, and nothing when none did", async () => {
    await upstream.start();
    await authority.start();
    const digest = `sha256:${"a".repeat(64)}`;
    const env = {
      DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
      DECIONIS_API_URL: authority.baseUrl,
      DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      DECIONIS_TENANT_ID: TENANT_ID,
      AGENTSAFE_WORKLOAD_IMAGE: "ghcr.io/example/payments-agent:1.4.2",
      AGENTSAFE_WORKLOAD_DIGEST: digest,
    };
    const described = await Gateway.create(testConfig(upstream.baseUrl, { env }), {
      env,
      io: collectedIo(),
      version: "9.9.9",
      surface: "docker",
    });
    let before = authority.requests.length;
    await described.govern(request("POST", "/payments", { amount: 5 }), "http.post");
    await settle();
    const call = authority.requests
      .slice(before)
      .find((seen) => seen.path === "/v1/authority/grants");
    expect((call?.body as { context: Record<string, unknown> }).context["workload"]).toEqual({
      runtime: "docker",
      artifact_type: "oci",
      image: "ghcr.io/example/payments-agent:1.4.2",
      digest,
      provenance: { source: "docker", trust_level: "supplied" },
    });
    await described.close();

    // Nothing described the workload, so the key is absent rather than a
    // placeholder a policy could match on.
    const bare: Record<string, string> = { ...env };
    delete bare["AGENTSAFE_WORKLOAD_IMAGE"];
    delete bare["AGENTSAFE_WORKLOAD_DIGEST"];
    const undescribed = await Gateway.create(testConfig(upstream.baseUrl, { env: bare }), {
      env: bare,
      io: collectedIo(),
      version: "9.9.9",
      surface: "docker",
    });
    before = authority.requests.length;
    await undescribed.govern(request("POST", "/payments", { amount: 5 }), "http.post");
    await settle();
    const quiet = authority.requests
      .slice(before)
      .find((seen) => seen.path === "/v1/authority/grants");
    const context = (quiet?.body as { context: Record<string, unknown> }).context;
    expect(Object.hasOwn(context, "workload")).toBe(false);
    expect(Object.hasOwn(context, "enforcement_boundary")).toBe(true);
    await undescribed.close();
  }, 20_000);

  it("is a different boundary, and a different intent hash, at another door", async () => {
    await upstream.start();
    await authority.start();
    const env = {
      DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
      DECIONIS_API_URL: authority.baseUrl,
      DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      DECIONIS_TENANT_ID: TENANT_ID,
    };
    const hashes: string[] = [];
    for (const boundaryId of ["prod-payments-eu", "staging-payments-us"]) {
      const gateway = await Gateway.create(testConfig(upstream.baseUrl, { env }), {
        env: { ...env, AGENTSAFE_BOUNDARY_ID: boundaryId },
        io: collectedIo(),
        version: "9.9.9",
        surface: "docker",
      });
      const before = authority.requests.length;
      await gateway.govern(
        request("POST", "/payments", { amount: 5 }, { "idempotency-key": "pay-same" }),
        "http.post",
      );
      await settle();
      const call = authority.requests
        .slice(before)
        .find((seen) => seen.path === "/v1/authority/grants");
      hashes.push((call?.body as { intent_hash: string }).intent_hash);
      await gateway.close();
    }
    // The same request at two boundaries is two different intents, so an
    // authority issued at one cannot be presented at the other.
    expect(hashes[0]).not.toBe(hashes[1]);
  }, 20_000);
});

describe("the forwarded bytes are the bytes the intent bound", () => {
  it("refuses before dispatch when the held request no longer matches the captured intent", async () => {
    const upstream = new UpstreamDouble();
    await upstream.start();
    const io = collectedIo();
    const gateway = await Gateway.create(testConfig(upstream.baseUrl), { env: {}, io });
    // Reach into the holder the way a mutation between authorization and
    // execution would: the intent said one body, the bytes are another.
    const holder = (
      gateway as unknown as {
        holder: {
          hold: (id: string, r: InterceptedRequest, h: Record<string, string>) => void;
          get: (id: string) => { request: InterceptedRequest } | undefined;
        };
      }
    ).holder;
    const original = holder.hold.bind(holder);
    holder.hold = (id, r, h) =>
      original(id, { ...r, body: Buffer.from('{"amount":999999}', "utf8") }, h);
    const answer = await gateway.govern(request("POST", "/payments", { amount: 10 }), "http.post");
    expect(answer.status).toBe(502);
    expect(json(answer.body)).toMatchObject({
      state: "EXECUTION_FAILED",
      execution: "NOT_FORWARDED",
      // The category, then why: the held bytes no longer match the bound digest.
      reason_codes: ["HANDLER_FAILED_BEFORE_DISPATCH", "PAYLOAD_BINDING_MISMATCH"],
    });
    expect(upstream.seen).toHaveLength(0);
    expect(createHash("sha256").update('{"amount":10}').digest("hex")).not.toBe(
      createHash("sha256").update('{"amount":999999}').digest("hex"),
    );
    await gateway.close();
    await upstream.stop();
  });
});

describe("a public-only upstream, as a hosted gateway runs one", () => {
  const upstream = "https://shop.tenant.example";
  const config = (): ReturnType<typeof testConfig> =>
    testConfig(upstream, {
      flags: { mode: "shadow" },
      env: { AGENTSAFE_UPSTREAM_PUBLIC_ONLY: "true" },
    });

  it("forwards nothing to a name that resolves inward, and says why", async () => {
    const resolve = vi.fn(async () => [{ address: "10.0.0.7", family: 4 as const }]);
    const io = collectedIo();
    const gateway = await Gateway.create(config(), { env: {}, io, upstreamResolve: resolve });
    for (const answer of [
      await gateway.govern(request("POST", "/payments", { amount: 10 }), "http.post"),
      await gateway.passthrough(request("GET", "/health")),
    ]) {
      expect(answer.status).toBe(502);
      expect(json(answer.body)).toMatchObject({
        state: "ERROR",
        reason_codes: ["UPSTREAM_ADDRESS_REFUSED"],
        execution: "NOT_FORWARDED",
      });
    }
    expect(resolve).toHaveBeenCalledWith("shop.tenant.example");
    expect([...io.out, ...io.err].some((line) => line.includes("EGRESS_ADDRESS_REFUSED"))).toBe(
      true,
    );
    await gateway.close();
  });

  it("relays what the upstream answers through the guard, and bounds it the same way", async () => {
    const sent: string[] = [];
    const upstreamFetch = vi.fn(async (input: string | URL | Request) => {
      sent.push(String(input));
      return new Response('{"ok":true}', {
        status: 201,
        headers: { "content-type": "application/json" },
      });
    });
    const gateway = await Gateway.create(config(), {
      env: {},
      io: collectedIo(),
      upstreamFetch,
    });
    const answer = await gateway.passthrough(request("GET", "/orders", undefined, {}, "?page=2"));
    expect(answer.status).toBe(201);
    expect(answer.body.toString("utf8")).toBe('{"ok":true}');
    expect(sent).toEqual(["https://shop.tenant.example/orders?page=2"]);
    await gateway.close();

    // An answer over the relay's bound is reported as too large, whichever
    // reader refused it: the request was sent, so its outcome is not known.
    const large = await Gateway.create(config(), {
      env: {},
      io: collectedIo(),
      upstreamFetch: async () => new Response(Buffer.alloc(config().upstream.maxResponseBytes + 2)),
    });
    const tooLarge = await large.passthrough(request("GET", "/export"));
    expect(json(tooLarge.body)).toMatchObject({
      reason_codes: ["UPSTREAM_RESPONSE_TOO_LARGE"],
      execution: "INDETERMINATE",
    });
    await large.close();
    const refused = await Gateway.create(config(), {
      env: {},
      io: collectedIo(),
      upstreamFetch: async () => {
        throw new EgressError("EGRESS_BODY_TOO_LARGE", upstream);
      },
    });
    expect(json((await refused.passthrough(request("GET", "/export"))).body)).toMatchObject({
      reason_codes: ["UPSTREAM_RESPONSE_TOO_LARGE"],
      execution: "INDETERMINATE",
    });
    await refused.close();
  });
});

describe("an upstream that fails", () => {
  /** What a passthrough answers when the upstream's transport fails this way. */
  async function failure(error: unknown): Promise<Record<string, unknown>> {
    const gateway = await Gateway.create(testConfig("https://shop.tenant.example"), {
      env: {},
      io: collectedIo(),
      upstreamFetch: async () => {
        throw error;
      },
    });
    const answer = await gateway.passthrough(request("GET", "/orders"));
    await gateway.close();
    expect(answer.status).toBe(502);
    const body = json(answer.body);
    expect(Object.fromEntries(answer.headers)["agentsafe-execution"]).toBe(body["execution"]);
    return { reason_codes: body["reason_codes"], execution: body["execution"] };
  }
  const coded = (code: string, message = code): Error =>
    Object.assign(new Error(message), { code });
  const fetchFailed = (cause: Error): Error => new TypeError("fetch failed", { cause });
  const notForwarded = { reason_codes: ["UPSTREAM_UNREACHABLE"], execution: "NOT_FORWARDED" };
  const timedOut = { reason_codes: ["UPSTREAM_TIMEOUT"], execution: "INDETERMINATE" };

  it("is not forwarded only when no connection was ever made", async () => {
    // As `node:http` raises them through the guarded egress, and as `fetch` wraps them.
    for (const code of ["ENOTFOUND", "EAI_AGAIN", "EAI_FAIL", "ECONNREFUSED"]) {
      expect([code, await failure(coded(code))]).toEqual([code, notForwarded]);
      expect([code, await failure(fetchFailed(coded(code)))]).toEqual([code, notForwarded]);
    }
    expect(await failure(fetchFailed(coded("UND_ERR_CONNECT_TIMEOUT")))).toEqual(notForwarded);
  });

  it("is indeterminate once a connection may have carried the request, and a timeout says so", async () => {
    expect(await failure(new DOMException("aborted due to timeout", "TimeoutError"))).toEqual(
      timedOut,
    );
    expect(await failure(new EgressError("EGRESS_TIMEOUT", "https://shop.tenant.example"))).toEqual(
      timedOut,
    );
    const lost = { reason_codes: ["UPSTREAM_TRANSPORT_FAILED"], execution: "INDETERMINATE" };
    expect(await failure(coded("ECONNRESET", "socket hang up"))).toEqual(lost);
    expect(await failure(fetchFailed(coded("UND_ERR_SOCKET", "other side closed")))).toEqual(lost);
    expect(await failure(new Error("no code at all"))).toEqual(lost);
    expect(await failure(null)).toEqual(lost);
  });

  it("says the upstream refused the handshake, or wants a client certificate, and that nothing was sent", async () => {
    const lost = { reason_codes: ["UPSTREAM_TRANSPORT_FAILED"], execution: "INDETERMINATE" };
    const rejected = { reason_codes: ["UPSTREAM_TLS_REJECTED"], execution: "NOT_FORWARDED" };
    const certificate = {
      reason_codes: ["UPSTREAM_CLIENT_CERT_REFUSED"],
      execution: "NOT_FORWARDED",
    };
    // As the guarded egress reports a handshake that failed.
    expect(await failure(new EgressError("EGRESS_TLS_REJECTED"))).toEqual(rejected);
    expect(await failure(new EgressError("EGRESS_TLS_CLIENT_CERT_REFUSED"))).toEqual(certificate);
    // As `fetch` reports one: the upstream's certificate did not verify here, or it asked for ours.
    for (const code of [
      "DEPTH_ZERO_SELF_SIGNED_CERT",
      "SELF_SIGNED_CERT_IN_CHAIN",
      "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
      "CERT_HAS_EXPIRED",
      "ERR_TLS_CERT_ALTNAME_INVALID",
    ]) {
      expect([code, await failure(fetchFailed(coded(code)))]).toEqual([code, rejected]);
    }
    // The alerts a server refusing the gateway's certificate sends: TLS 1.3's own, and what
    // servers that do not send it send instead. None names the server's certificate, which
    // the gateway had verified already.
    for (const code of [
      "ERR_SSL_TLSV13_ALERT_CERTIFICATE_REQUIRED",
      "ERR_SSL_SSLV3_ALERT_BAD_CERTIFICATE",
      "ERR_SSL_SSLV3_ALERT_CERTIFICATE_UNKNOWN",
      "ERR_SSL_TLSV1_ALERT_UNKNOWN_CA",
      "ERR_SSL_TLSV1_ALERT_ACCESS_DENIED",
    ]) {
      expect([code, await failure(fetchFailed(coded(code)))]).toEqual([code, certificate]);
      expect([code, await failure(coded(code))]).toEqual([code, certificate]);
    }
    // A TLS failure that says no more may have come after the request was written.
    expect(await failure(coded("ERR_SSL_DECRYPTION_FAILED_OR_BAD_RECORD_MAC"))).toEqual(lost);
    expect(await failure(fetchFailed(coded("ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE")))).toEqual(
      lost,
    );
  });

  it("puts a refused handshake on its own security event, not EGRESS_REFUSED, and on the INTERCEPTED line", async () => {
    const io = collectedIo();
    const gateway = await Gateway.create(
      testConfig("https://shop.tenant.example", {
        flags: { mode: "shadow" },
        env: { AGENTSAFE_UPSTREAM_PUBLIC_ONLY: "true" },
      }),
      {
        env: {},
        io,
        upstreamFetch: async () => {
          throw new EgressError("EGRESS_TLS_CLIENT_CERT_REFUSED", "https://shop.tenant.example");
        },
      },
    );
    const answer = await gateway.govern(request("POST", "/payments", { amount: 10 }), "http.post");
    expect(answer.status).toBe(502);
    expect(json(answer.body)).toMatchObject({
      reason_codes: ["UPSTREAM_CLIENT_CERT_REFUSED"],
      execution: "NOT_FORWARDED",
    });
    await settle();
    expect(reports(io).at(-1)).toMatchObject({
      state: "SHADOW",
      execution: "NOT_FORWARDED",
      upstream_status: null,
    });
    expect((reports(io).at(-1)?.["reason_codes"] as string[]).at(-1)).toBe(
      "UPSTREAM_CLIENT_CERT_REFUSED",
    );
    const security = [...io.out, ...io.err]
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .filter(
        (line) => line["event"] === "UPSTREAM_TLS_REFUSED" || line["event"] === "EGRESS_REFUSED",
      );
    expect(security).toMatchObject([
      {
        event: "UPSTREAM_TLS_REFUSED",
        origin: "https://shop.tenant.example",
        code: "UPSTREAM_CLIENT_CERT_REFUSED",
      },
    ]);
    await gateway.close();
  });

  it("tells a refused connection from a request the upstream never answered, on real sockets", async () => {
    const closed = await Gateway.create(testConfig(`${LOOPBACK_ORIGIN}:${await closedPort()}`), {
      env: {},
      io: collectedIo(),
    });
    expect(json((await closed.passthrough(request("GET", "/orders"))).body)).toMatchObject(
      notForwarded,
    );
    await closed.close();
    const upstream = new UpstreamDouble();
    await upstream.start();
    const hanging = await Gateway.create(
      testConfig(upstream.baseUrl, { file: { version: 1, gateway: { upstreamTimeoutMs: 200 } } }),
      { env: {}, io: collectedIo() },
    );
    expect(json((await hanging.passthrough(request("GET", "/hang"))).body)).toMatchObject(timedOut);
    expect(upstream.seen.map((seen) => seen.url)).toEqual(["/hang"]);
    await hanging.close();
    await upstream.stop();
  });
});

describe("a hosted gateway", () => {
  it("relays every cookie host-only, so one tenant's upstream cannot set one for another", async () => {
    const gateway = await Gateway.create(
      testConfig("https://shop.tenant.example", {
        flags: { mode: "shadow" },
        env: { AGENTSAFE_HOSTED_GATEWAY: "true", AGENTSAFE_TENANT_KEY_DIGESTS: TENANT_KEY_DIGEST },
      }),
      {
        env: {},
        io: collectedIo(),
        upstreamFetch: async () => {
          const headers = new Headers();
          headers.append("set-cookie", "sid=1; Domain=decionisedge.example; Path=/; Secure");
          return new Response("ok", { status: 200, headers });
        },
      },
    );
    for (const answer of [
      await gateway.passthrough(request("GET", "/account")),
      await gateway.govern(request("POST", "/payments", { amount: 10 }), "http.post"),
    ]) {
      expect(answer.headers.filter(([name]) => name === "set-cookie")).toEqual([
        ["set-cookie", "sid=1; Path=/; Secure"],
      ]);
    }
    await gateway.close();
  });

  it("sandboxes every relayed response, so no script a tenant's upstream serves runs", async () => {
    const policies = async (env: Record<string, string>): Promise<string[][]> => {
      const gateway = await Gateway.create(
        testConfig("https://shop.tenant.example", { flags: { mode: "shadow" }, env }),
        {
          env: {},
          io: collectedIo(),
          upstreamFetch: async () =>
            new Response("<script></script>", { headers: { "content-type": "text/html" } }),
        },
      );
      const seen = [];
      for (const answer of [
        await gateway.passthrough(request("GET", "/page")),
        await gateway.govern(request("POST", "/payments", { amount: 10 }), "http.post"),
      ]) {
        seen.push(
          answer.headers
            .filter(([name]) => name === "content-security-policy")
            .map(([, value]) => value),
        );
      }
      await gateway.close();
      return seen;
    };
    expect(
      await policies({
        AGENTSAFE_HOSTED_GATEWAY: "true",
        AGENTSAFE_TENANT_KEY_DIGESTS: TENANT_KEY_DIGEST,
      }),
    ).toEqual([["sandbox"], ["sandbox"]]);
    // A gateway its owner runs relays what its own upstream sent, as before.
    expect(await policies({})).toEqual([[], []]);
  });
});

describe("the tenant key check", () => {
  const second = "synthetic-tenant-key-0002";
  const secondDigest = `sha256:${createHash("sha256").update(second, "utf8").digest("hex")}`;

  it("admits either key during a rotation, refuses anything else by reason, and never records a value", async () => {
    const io = collectedIo();
    const gateway = await Gateway.create(
      testConfig("https://shop.tenant.example", {
        flags: { mode: "shadow" },
        env: {
          AGENTSAFE_HOSTED_GATEWAY: "true",
          AGENTSAFE_TENANT_KEY_DIGESTS: `${TENANT_KEY_DIGEST},${secondDigest}`,
        },
      }),
      { env: {}, io },
    );
    expect(gateway.keyRefusal(TENANT_KEY)).toBeNull();
    expect(gateway.keyRefusal(second)).toBeNull();
    expect(gateway.keyRefusal(undefined)).toBe("TENANT_KEY_MISSING");
    expect(gateway.keyRefusal("")).toBe("TENANT_KEY_MISSING");
    expect(gateway.keyRefusal("synthetic-guess")).toBe("TENANT_KEY_INVALID");
    const refusals = [...io.out, ...io.err]
      .filter((line) => line.includes('"tenant_key"'))
      .map((line) => (JSON.parse(line) as { code: string }).code);
    expect(refusals).toEqual(["TENANT_KEY_MISSING", "TENANT_KEY_MISSING", "TENANT_KEY_INVALID"]);
    expect([...io.out, ...io.err].some((line) => line.includes("synthetic-guess"))).toBe(false);
    expect([...io.out, ...io.err].some((line) => line.includes(TENANT_KEY))).toBe(false);
    await gateway.close();
  });

  it("takes new keys in place, held to the configuration's rule, and keeps its own when they break it", async () => {
    const gateway = await Gateway.create(
      testConfig("https://shop.tenant.example", {
        flags: { mode: "shadow" },
        env: { AGENTSAFE_HOSTED_GATEWAY: "true", AGENTSAFE_TENANT_KEY_DIGESTS: TENANT_KEY_DIGEST },
      }),
      { env: {}, io: collectedIo() },
    );
    gateway.admitKeys([TENANT_KEY_DIGEST, secondDigest]);
    expect([gateway.keyRefusal(TENANT_KEY), gateway.keyRefusal(second)]).toEqual([null, null]);
    gateway.admitKeys([secondDigest]);
    expect([gateway.keyRefusal(TENANT_KEY), gateway.keyRefusal(second)]).toEqual([
      "TENANT_KEY_INVALID",
      null,
    ]);
    const refusal = (digests: readonly string[]): string => {
      try {
        gateway.admitKeys(digests);
      } catch (error) {
        return (error as Error).message.split(" (")[0] ?? "";
      }
      return "admitted";
    };
    expect(refusal(["sha256:not-a-digest"])).toBe("CONFIG_INVALID: tenantKeyDigests");
    expect(refusal([secondDigest, secondDigest])).toBe("CONFIG_INVALID: tenantKeyDigests");
    expect(refusal([])).toBe("CONFIG_MISSING: tenantKeyDigests");
    expect(gateway.tenantKeys).toEqual([secondDigest]);
    // The operator reads back a prefix of each digest, never the digest.
    expect(gateway.status().hosted).toEqual({
      tenant: null,
      tenant_keys: [secondDigest.slice(0, "sha256:".length + 12)],
      registry: null,
      upstream_proof: null,
      dedicated: false,
      upstream_credential: null,
      gateway_token: false,
    });
    expect(JSON.stringify(gateway.status())).not.toContain(secondDigest);
    await gateway.close();

    // A gateway its owner runs says nothing of keys in a status anyone may read.
    const owned = await Gateway.create(
      testConfig("https://shop.tenant.example", {
        flags: { mode: "shadow" },
        env: { AGENTSAFE_TENANT_KEY_DIGESTS: TENANT_KEY_DIGEST },
      }),
      { env: {}, io: collectedIo() },
    );
    expect(owned.status().hosted).toBeNull();
    await owned.close();
  });

  it("bounds what a flood without the key writes to the security stream, and counts the rest", async () => {
    const io = collectedIo();
    const gateway = await Gateway.create(
      testConfig("https://shop.tenant.example", {
        flags: { mode: "shadow" },
        env: { AGENTSAFE_HOSTED_GATEWAY: "true", AGENTSAFE_TENANT_KEY_DIGESTS: TENANT_KEY_DIGEST },
      }),
      { env: {}, io },
    );
    for (let index = 0; index < 1_000; index += 1) gateway.keyRefusal(undefined);
    for (let index = 0; index < 5; index += 1) gateway.keyRefusal("synthetic-guess");
    const security = (): Record<string, unknown>[] =>
      io.err
        .map((line) => JSON.parse(line) as Record<string, unknown>)
        .filter((line) => String(line["event"]).startsWith("AUTH_FAILED"));
    expect(security()).toHaveLength(REFUSAL_LINES_PER_WINDOW);
    expect(security().every((line) => line["code"] === "TENANT_KEY_MISSING")).toBe(true);
    // Every refusal is still counted, and the tenant's own key still admits.
    expect(gateway.metricsText()).toContain(
      'agentsafe_requests_total{kind="tenant_key_refused"} 1005',
    );
    expect(gateway.keyRefusal(TENANT_KEY)).toBeNull();
    // The window's counts are written when it closes, or when the gateway does.
    await gateway.close();
    expect(security().slice(REFUSAL_LINES_PER_WINDOW)).toEqual([
      expect.objectContaining({
        event: "AUTH_FAILED_SUPPRESSED",
        method: "tenant_key",
        code: "TENANT_KEY_MISSING",
        count: 1_000 - REFUSAL_LINES_PER_WINDOW,
      }),
      expect.objectContaining({
        event: "AUTH_FAILED_SUPPRESSED",
        method: "tenant_key",
        code: "TENANT_KEY_INVALID",
        count: 5,
      }),
    ]);
    expect(verifyAuditChain(io.err).ok).toBe(true);
  });

  it("admits everything when the gateway has no keys, and says nothing", async () => {
    const io = collectedIo();
    const gateway = await Gateway.create(
      testConfig("https://shop.tenant.example", { flags: { mode: "shadow" } }),
      { env: {}, io },
    );
    expect(gateway.keyRefusal(undefined)).toBeNull();
    expect(gateway.keyRefusal("anything")).toBeNull();
    expect([...io.out, ...io.err].some((line) => line.includes('"tenant_key"'))).toBe(false);
    await gateway.close();
  });
});
