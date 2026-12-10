import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { KernelEdgeEngine, type KernelJwks } from "@decionis/agent-safe-pipeline";
import { PolicyKernelTesting, TESTING_WASM_PATH } from "@decionis/policy-kernel/testing";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PolicyKernelUnavailable } from "../../src/edge/PolicyKernelEngine.js";
import { Gateway } from "../../src/gateway/Gateway.js";
import type { InterceptedRequest } from "../../src/gateway/InterceptedRequest.js";
import { closedPort } from "../support/Environment.js";
import {
  collectedIo,
  LOOPBACK_ORIGIN,
  testConfig,
  UpstreamDouble,
  type CollectedIo,
} from "../support/GatewayHarness.js";

/**
 * The gateway on the `kernel` engine (`AGENTSAFE_EDGE_ENGINE=kernel`): the
 * real policy kernel, test build, deciding with the network to Decionis cut
 * and the gateway on failOpen. #470 holds on it: an ESCALATE is refused on
 * every route, a route that releases money fails closed, and only an outcome
 * with no verdict at all is left to the failure policy.
 *
 * The same rules run on the `agentsafe` engine, on the kernel package's test
 * build as its module file (the same core), and the two gateways' answers and
 * `EDGE_DECISION` lines are compared.
 */
const TENANT_ID = "00000000-0000-4000-8000-00000000000a";
const AMOUNT = "context.agent_safe.action.parameters.body.amount_minor";

/** Under 10,000 allow, under 100,000 escalate, otherwise block: the edge double's policy. */
const RULES = [
  {
    rule_id: "block-huge",
    name: "BLOCK-HUGE",
    decision_domain: "*",
    when: { field: AMOUNT, operator: "GTE", value: 100_000 },
    then: { action: "AUTO_REJECT" },
    enabled: true,
    priority: 300,
  },
  {
    rule_id: "escalate-large",
    name: "ESCALATE-LARGE",
    decision_domain: "*",
    when: { field: AMOUNT, operator: "GTE", value: 10_000 },
    then: { action: "ESCALATE", assignee_role: "CFO" },
    enabled: true,
    priority: 200,
  },
  {
    rule_id: "approve-small",
    name: "APPROVE-SMALL",
    decision_domain: "*",
    when: { field: AMOUNT, operator: "LT", value: 10_000 },
    then: { action: "AUTO_APPROVE" },
    enabled: true,
    priority: 100,
  },
];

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

function post(path: string, amountMinor: number): InterceptedRequest {
  return {
    method: "POST",
    path,
    search: "",
    headers: { host: "gateway.example", "content-type": "application/json" },
    body: Buffer.from(JSON.stringify({ amount_minor: amountMinor, currency: "USD" }), "utf8"),
    remoteAddress: "127.0.0.1",
    encrypted: false,
  };
}

function lines(io: CollectedIo, event: string): Record<string, unknown>[] {
  return io.out
    .filter((line) => line.includes(`"event":"${event}"`))
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

/** An operator's own bundle-signing key, trusted through `AGENTSAFE_EDGE_BUNDLE_JWKS_PATH`. */
const operator = PolicyKernelTesting.signer("operator-policy-bundle-1", "operator key 1");

function anchorFile(contents: unknown): string {
  const file = join(mkdtempSync(join(tmpdir(), "gateway-edge-anchors-")), "bundle-jwks.json");
  writeFileSync(file, JSON.stringify(contents));
  return file;
}

function bundleFile(orgId = TENANT_ID, signer?: typeof operator): string {
  const now = Math.floor(Date.now() / 1_000);
  const file = join(mkdtempSync(join(tmpdir(), "gateway-edge-kernel-")), "bundle.jws");
  writeFileSync(
    file,
    PolicyKernelTesting.signRulesBundle({
      orgId,
      rules: RULES,
      iat: now - 3_600,
      exp: now + 86_400,
      ...(signer === undefined ? {} : { signer }),
    }),
  );
  return file;
}

const testingKernel = (): KernelEdgeEngine =>
  new KernelEdgeEngine({
    create: () => PolicyKernelTesting.create(),
    jwks: PolicyKernelTesting.jwks(),
  });

describe("the gateway on the edge engines with the network to Decionis cut", () => {
  const upstream = new UpstreamDouble();
  const opened: Gateway[] = [];

  async function gateway(
    overrides: Record<string, string> = {},
    kernel: ((trustAnchors: KernelJwks | null) => KernelEdgeEngine) | null = testingKernel,
  ): Promise<{ gateway: Gateway; io: CollectedIo }> {
    const env: Record<string, string> = {
      DECIONIS_API_KEY: "synthetic-runtime-key",
      DECIONIS_API_URL: `${LOOPBACK_ORIGIN}:${await closedPort()}`,
      DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      DECIONIS_TENANT_ID: TENANT_ID,
      DECIONIS_TIMEOUT_MS: "500",
      AGENTSAFE_AUTHORITY: "edge",
      AGENTSAFE_EDGE_ENGINE: "kernel",
      AGENTSAFE_EDGE_BUNDLE_SOURCE: "file",
      AGENTSAFE_EDGE_BUNDLE_FILE: bundleFile(),
      AGENTSAFE_EDGE_SINGLE_REPLICA: "true",
      ...overrides,
    };
    // An empty value leaves the variable unset: the default engine.
    for (const [key, value] of Object.entries(env)) if (value === "") delete env[key];
    // The agentsafe engine hosts the kernel's test build: the same core, as a module file.
    if (
      env["AGENTSAFE_EDGE_ENGINE"] === "agentsafe" &&
      env["AGENTSAFE_EDGE_WASM_PATH"] === undefined
    ) {
      env["AGENTSAFE_EDGE_WASM_PATH"] = TESTING_WASM_PATH;
    }
    const io = collectedIo();
    const created = await Gateway.create(
      testConfig(upstream.baseUrl, {
        env,
        file: routes,
        flags: { mode: "enforcement", failurePolicy: "failOpen" },
      }),
      {
        env,
        io,
        version: "0.0.0-test",
        ...(kernel === null ? {} : { loadEdgeKernel: kernel }),
      },
    );
    opened.push(created);
    return { gateway: created, io };
  }

  async function send(target: Gateway, path: string, amountMinor: number, action: string) {
    const before = upstream.seen.length;
    const answer = await target.govern(post(path, amountMinor), action);
    const headers = Object.fromEntries(answer.headers);
    return {
      status: answer.status,
      decision: headers["agentsafe-decision"] ?? null,
      execution: headers["agentsafe-execution"] ?? null,
      body: JSON.parse(answer.body.toString("utf8")) as Record<string, unknown>,
      forwarded: upstream.seen.length - before,
    };
  }

  beforeAll(async () => {
    await upstream.start();
  });
  afterAll(async () => {
    for (const each of opened) await each.close();
    await upstream.stop();
  });

  describe.each(["kernel", "agentsafe"] as const)("on the %s engine", (engine) => {
    let edge: { gateway: Gateway; io: CollectedIo };

    beforeAll(async () => {
      edge = await gateway({ AGENTSAFE_EDGE_ENGINE: engine });
    });

    it("decides an ALLOW and forwards it once", async () => {
      const answer = await send(edge.gateway, "/orders", 500, "orders.create");
      expect(answer).toMatchObject({ decision: "ALLOW", execution: "FORWARDED", forwarded: 1 });
      expect(lines(edge.io, "EDGE_DECISION").at(-1)).toMatchObject({
        verdict: "ALLOW",
        delegated: false,
        kid: "decionis-policy-bundle-test-1",
        evaluation_digest: expect.stringMatching(/^sha256:[0-9a-f]{64}$/),
      });
    });

    it("decides a BLOCK and forwards nothing", async () => {
      const answer = await send(edge.gateway, "/orders", 500_000, "orders.create");
      expect(answer.forwarded).toBe(0);
      expect(answer.body).toMatchObject({ verdict: "BLOCK", execution: "NOT_FORWARDED" });
    });

    it("refuses an ESCALATE on a fail-closed route and on a route left on failOpen", async () => {
      const ungoverned = lines(edge.io, "EXECUTION_UNGOVERNED").length;
      for (const [path, action] of [
        ["/orders", "orders.create"],
        ["/notes", "notes.create"],
      ] as const) {
        const answer = await send(edge.gateway, path, 50_000, action);
        expect(lines(edge.io, "EDGE_DECISION").at(-1)).toMatchObject({
          verdict: "ESCALATE",
          delegated: true,
        });
        expect(answer).toMatchObject({ status: 503, execution: "NOT_FORWARDED", forwarded: 0 });
        expect(answer.body).toMatchObject({
          reason_codes: ["EDGE_ESCALATION_UNAVAILABLE", "AUTHORITY_UNAVAILABLE"],
        });
      }
      expect(lines(edge.io, "EXECUTION_UNGOVERNED")).toHaveLength(ungoverned);
    });

    it("fails a route that releases money closed after an edge ALLOW", async () => {
      const allowed = await send(edge.gateway, "/payments", 500, "payment.release");
      expect(allowed).toMatchObject({ status: 503, execution: "NOT_FORWARDED", forwarded: 0 });
      expect(allowed.body).toMatchObject({ state: "EXPOSURE_UNAVAILABLE", verdict: "ALLOW" });
    });

    it("leaves an outcome with no verdict to the failure policy", async () => {
      // A bundle issued to another organisation never loads: nothing is decided here.
      const blind = await gateway({
        AGENTSAFE_EDGE_ENGINE: engine,
        AGENTSAFE_EDGE_BUNDLE_FILE: bundleFile("another-organisation"),
      });
      const opened = await send(blind.gateway, "/notes", 50_000, "notes.create");
      expect(opened).toMatchObject({ execution: "FORWARDED_UNGOVERNED", forwarded: 1 });
      const closed = await send(blind.gateway, "/orders", 500, "orders.create");
      expect(closed).toMatchObject({ status: 503, execution: "NOT_FORWARDED", forwarded: 0 });
    });
  });

  it("decides on the kernel when nothing is named, and logs why the agentsafe engine is used", async () => {
    const deprecated = (io: CollectedIo) =>
      io.err
        .filter((line) => line.includes('"event":"EDGE_ENGINE_DEPRECATED"'))
        .map((line) => JSON.parse(line) as Record<string, unknown>);
    const unnamed = await gateway({ AGENTSAFE_EDGE_ENGINE: "" });
    expect(await send(unnamed.gateway, "/orders", 500, "orders.create")).toMatchObject({
      decision: "ALLOW",
      forwarded: 1,
    });
    expect(unnamed.io.err.some((line) => line.includes('"event":"EDGE_KERNEL_TRUST"'))).toBe(true);
    expect(deprecated(unnamed.io)).toEqual([]);
    const named = await gateway({ AGENTSAFE_EDGE_ENGINE: "agentsafe" });
    expect(deprecated(named.io)).toEqual([
      expect.objectContaining({
        engine: "agentsafe",
        setting: "AGENTSAFE_EDGE_ENGINE",
        inferred: false,
        replacement: "kernel",
      }),
    ]);
    // A module file with no engine named, set up for the old default: the
    // agentsafe engine, inferred from the file and logged as such.
    const inferred = await gateway({
      AGENTSAFE_EDGE_ENGINE: "",
      AGENTSAFE_EDGE_WASM_PATH: TESTING_WASM_PATH,
    });
    expect(await send(inferred.gateway, "/orders", 500, "orders.create")).toMatchObject({
      decision: "ALLOW",
      forwarded: 1,
    });
    expect(inferred.io.err.some((line) => line.includes('"event":"EDGE_KERNEL_TRUST"'))).toBe(
      false,
    );
    expect(deprecated(inferred.io)).toEqual([
      expect.objectContaining({
        engine: "agentsafe",
        setting: "AGENTSAFE_EDGE_WASM_PATH",
        inferred: true,
        replacement: "kernel",
      }),
    ]);
    // The kernel, named, beside a module file: contradictory, refused.
    await expect(
      gateway({ AGENTSAFE_EDGE_ENGINE: "kernel", AGENTSAFE_EDGE_WASM_PATH: TESTING_WASM_PATH }),
    ).rejects.toThrow(
      "CONFIG_INVALID: AGENTSAFE_EDGE_WASM_PATH (only with AGENTSAFE_EDGE_ENGINE=agentsafe)",
    );
    // The default engine with no kernel to load: refused, never the module host.
    await expect(
      gateway({ AGENTSAFE_EDGE_ENGINE: "" }, () => {
        throw new PolicyKernelUnavailable("EDGE_KERNEL_MISSING");
      }),
    ).rejects.toThrow("CONFIG_INVALID: AGENTSAFE_EDGE_ENGINE (EDGE_KERNEL_MISSING)");
  });

  it("decides alike on both engines: the same answers and the same EDGE_DECISION lines", async () => {
    const kernel = await gateway({ AGENTSAFE_EDGE_ENGINE: "kernel" });
    const agentsafe = await gateway({ AGENTSAFE_EDGE_ENGINE: "agentsafe" });
    const requests = [
      ["/orders", 500, "orders.create"],
      ["/orders", 500_000, "orders.create"],
      ["/orders", 50_000, "orders.create"],
      ["/notes", 50_000, "notes.create"],
      ["/payments", 500, "payment.release"],
    ] as const;
    // What a line says of the decision. Each gateway captured its own intent
    // (its own id and capture time), so the ids, the evaluation digest over
    // that binding, the line's time and its chain hash are its own: the pipeline's
    // EngineParity suite compares those on one shared intent.
    const decided = (line: Record<string, unknown>) => {
      expect(line["evaluation_digest"]).toMatch(/^sha256:[0-9a-f]{64}$/);
      const own = [
        "intent_id",
        "intent_hash",
        "decision_id",
        "evaluation_digest",
        "at",
        "hash",
        "prev_hash",
      ];
      return Object.fromEntries(Object.entries(line).filter(([key]) => !own.includes(key)));
    };
    for (const [path, amount, action] of requests) {
      const k = await send(kernel.gateway, path, amount, action);
      const a = await send(agentsafe.gateway, path, amount, action);
      expect(
        {
          ...a,
          body: {
            ...a.body,
            intent_hash: null,
            intent_id: null,
            decision_id: null,
            dossier_id: null,
          },
        },
        `${path} ${amount}`,
      ).toEqual({
        ...k,
        body: {
          ...k.body,
          intent_hash: null,
          intent_id: null,
          decision_id: null,
          dossier_id: null,
        },
      });
      expect(decided(lines(agentsafe.io, "EDGE_DECISION").at(-1) ?? {})).toEqual(
        decided(lines(kernel.io, "EDGE_DECISION").at(-1) ?? {}),
      );
    }
    expect(lines(agentsafe.io, "EDGE_DECISION")).toHaveLength(requests.length);
  });

  it("on the published kernel, trusts only its pinned production keys", async () => {
    // No test double: `@decionis/policy-kernel` itself, which refuses a test-key bundle.
    // Nothing is decided, so a fail-closed route refuses.
    const production = await gateway({ AGENTSAFE_EDGE_ON_UNAVAILABLE: "block" }, null);
    const answer = await send(production.gateway, "/orders", 500, "orders.create");
    expect(answer).toMatchObject({ status: 503, execution: "NOT_FORWARDED", forwarded: 0 });
    expect(answer.body).toMatchObject({ reason_codes: ["EDGE_BUNDLE_UNAVAILABLE"] });
  });

  it("on the published kernel, trusts an operator's JWKS in place of the pinned keys", async () => {
    const path = anchorFile({ keys: [operator.jwk] });
    const operated = await gateway(
      {
        AGENTSAFE_EDGE_ON_UNAVAILABLE: "block",
        AGENTSAFE_EDGE_BUNDLE_JWKS_PATH: path,
        AGENTSAFE_EDGE_BUNDLE_FILE: bundleFile(TENANT_ID, operator),
      },
      null,
    );
    // On the security stream, once, at start.
    const trust = operated.io.err
      .filter((line) => line.includes('"event":"EDGE_KERNEL_TRUST"'))
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    expect(trust).toEqual([
      expect.objectContaining({
        source: "trust_anchors",
        kernel_version: "0.3.1",
        path,
        kids: [operator.kid],
      }),
    ]);
    expect([...operated.io.out, ...operated.io.err].join("\n")).not.toContain(
      String(operator.jwk["x"]),
    );
    const answer = await send(operated.gateway, "/orders", 500, "orders.create");
    expect(answer).toMatchObject({ decision: "ALLOW", execution: "FORWARDED", forwarded: 1 });
    expect(lines(operated.io, "EDGE_DECISION").at(-1)).toMatchObject({
      verdict: "ALLOW",
      kid: operator.kid,
    });
  });

  it("refuses to start on an unusable JWKS file, or one given to the agentsafe engine", async () => {
    await expect(
      gateway({ AGENTSAFE_EDGE_BUNDLE_JWKS_PATH: anchorFile({ keys: [] }) }, null),
    ).rejects.toThrow("CONFIG_INVALID: AGENTSAFE_EDGE_BUNDLE_JWKS_PATH (no keys)");
    await expect(
      gateway(
        {
          AGENTSAFE_EDGE_BUNDLE_JWKS_PATH: anchorFile({ keys: [operator.jwk, operator.jwk] }),
        },
        null,
      ),
    ).rejects.toThrow(
      "CONFIG_INVALID: AGENTSAFE_EDGE_BUNDLE_JWKS_PATH (key 2 (operator-policy-bundle-1): duplicate kid)",
    );
    await expect(
      gateway(
        {
          AGENTSAFE_EDGE_ENGINE: "agentsafe",
          AGENTSAFE_EDGE_WASM_PATH: "/opt/edge/core.wasm",
          AGENTSAFE_EDGE_BUNDLE_JWKS_PATH: anchorFile({ keys: [operator.jwk] }),
        },
        null,
      ),
    ).rejects.toThrow(
      "CONFIG_INVALID: AGENTSAFE_EDGE_BUNDLE_JWKS_PATH (only with AGENTSAFE_EDGE_ENGINE=kernel)",
    );
  });
});
