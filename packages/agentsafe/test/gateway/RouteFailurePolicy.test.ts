import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Gateway } from "../../src/gateway/Gateway.js";
import {
  GatewayConfigError,
  GatewayConfigLoader,
  type GatewayConfigInput,
} from "../../src/gateway/GatewayConfig.js";
import type { InterceptedRequest } from "../../src/gateway/InterceptedRequest.js";
import { deploymentFingerprint } from "../../src/posture/DeploymentFingerprint.js";
import { closedPort } from "../support/Environment.js";
import {
  collectedIo,
  testConfig,
  UpstreamDouble,
  LOOPBACK_ORIGIN,
  TENANT_KEY_DIGEST,
} from "../support/GatewayHarness.js";

const TENANT_ID = "00000000-0000-4000-8000-000000000009";
const exposure = { amount: "/body/amount_minor", currency: "/body/currency" };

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
const routes = (...list: unknown[]) => ({ version: 1, interception: { routes: list } });

describe("a route's own failure policy", () => {
  const upstream = "https://api.example";

  it("is read per route, in any spelling the gateway's own setting takes, and is absent unless stated", () => {
    const config = load({
      flags: { upstream },
      file: routes(
        { path: "/open", action: "orders.open", failurePolicy: "failOpen" },
        { path: "/strict", action: "orders.strict", failurePolicy: "FAILCLOSED" },
        { path: "/plain", action: "orders.plain" },
      ),
    });
    expect(config.interception.routes.map((route) => route.failurePolicy)).toEqual([
      "FAIL_OPEN",
      "FAIL_CLOSED",
      undefined,
    ]);
    expect(config.authority.failurePolicy).toBe("FAIL_CLOSED");
  });

  it("refuses a value that is neither, naming the route", () => {
    const error = refusal({
      flags: { upstream },
      file: routes({ path: "/x", action: "orders.x", failurePolicy: "sometimes" }),
    });
    expect(error.message).toContain("interception.routes");
  });

  it("refuses failOpen on a route that releases money, whatever the gateway's default", () => {
    for (const gateway of [undefined, "failOpen", "failClosed"]) {
      const error = refusal({
        flags: { upstream, ...(gateway === undefined ? {} : { failurePolicy: gateway }) },
        file: routes(
          { path: "/orders", action: "orders.create" },
          { path: "/payments", action: "payment.release", exposure, failurePolicy: "failopen" },
        ),
      });
      expect(error.setting).toBe("interception.routes[1].failurePolicy");
      expect(error.message).toContain("releases money (exposure) always fails closed");
    }
    // Stated closed, it is accepted: it says what is enforced anyway.
    const closed = load({
      flags: { upstream },
      file: routes({
        path: "/payments",
        action: "payment.release",
        exposure,
        failurePolicy: "failClosed",
      }),
    });
    expect(closed.interception.routes[0]?.failurePolicy).toBe("FAIL_CLOSED");
  });

  it("cannot open a route on a hosted gateway that enforces", () => {
    const error = refusal({
      flags: { upstream, mode: "enforcement" },
      env: {
        DECIONIS_API_KEY: "synthetic",
        DECIONIS_TENANT_ID: TENANT_ID,
        AGENTSAFE_HOSTED_GATEWAY: "true",
        AGENTSAFE_HOSTED_TENANT: "tenant-1",
        AGENTSAFE_HOSTED_DEDICATED: "true",
        AGENTSAFE_TENANT_KEY_DIGESTS: TENANT_KEY_DIGEST,
        AGENTSAFE_UPSTREAM_PROOF_REQUIRED: "true",
        AGENTSAFE_UPSTREAM_CREDENTIAL_HEADER: "authorization",
        AGENTSAFE_UPSTREAM_CREDENTIAL_FILE: "/run/secrets/upstream",
      },
      file: routes({ path: "/orders", action: "orders.create", failurePolicy: "failOpen" }),
    });
    expect(error.setting).toBe("interception.routes[0].failurePolicy");
    expect(error.message).toContain("fail-closed, on every route");
  });

  it("is what the deployment fingerprint reports for each governed row", () => {
    const config = load({
      flags: { upstream, failurePolicy: "failOpen" },
      file: routes(
        { path: "/strict", action: "orders.strict", failurePolicy: "failClosed" },
        { path: "/payments", action: "payment.release", exposure },
        { path: "/plain", action: "orders.plain" },
      ),
    });
    const rows = deploymentFingerprint(config, { version: "1.2.3", imageDigest: null }).document
      .routes;
    expect(rows.slice(0, 3).map((row) => row.failure_policy)).toEqual([
      "FAIL_CLOSED",
      "FAIL_CLOSED",
      "FAIL_OPEN",
    ]);
  });
});

describe("a route's failure policy when the authority cannot be reached", () => {
  const upstream = new UpstreamDouble();
  beforeAll(() => upstream.start());
  afterAll(() => upstream.stop());

  async function unreachable(gatewayPolicy: string): Promise<Gateway> {
    const env = {
      DECIONIS_API_KEY: "synthetic-authority-key",
      DECIONIS_API_URL: `${LOOPBACK_ORIGIN}:${await closedPort()}`,
      DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      DECIONIS_TENANT_ID: TENANT_ID,
      DECIONIS_TIMEOUT_MS: "500",
    };
    const file = routes(
      { path: "/open", action: "orders.open", methods: ["POST"], failurePolicy: "failOpen" },
      { path: "/strict", action: "orders.strict", methods: ["POST"], failurePolicy: "failClosed" },
      { path: "/plain", action: "orders.plain", methods: ["POST"] },
      { path: "/payments", action: "payment.release", methods: ["POST"], exposure },
    );
    return await Gateway.create(
      testConfig(upstream.baseUrl, {
        env,
        file,
        flags: { mode: "enforcement", failurePolicy: gatewayPolicy },
      }),
      // The ledger is never reached: the authority is asked first, and cannot be.
      { env, io: collectedIo() },
    );
  }

  function post(path: string, action: string): [InterceptedRequest, string] {
    return [
      {
        method: "POST",
        path,
        search: "",
        headers: { host: "gateway.example", "content-type": "application/json" },
        body: Buffer.from(JSON.stringify({ amount_minor: 100, currency: "USD" }), "utf8"),
        remoteAddress: "127.0.0.1",
        encrypted: false,
      },
      action,
    ];
  }

  async function outcome(gateway: Gateway, path: string, action: string) {
    const before = upstream.seen.length;
    const answer = await gateway.govern(...post(path, action));
    return {
      status: answer.status,
      execution: Object.fromEntries(answer.headers)["agentsafe-execution"],
      forwarded: upstream.seen.length - before,
    };
  }

  it("under a fail-closed gateway, opens only the route that says so", async () => {
    const gateway = await unreachable("failClosed");
    expect(await outcome(gateway, "/open", "orders.open")).toEqual({
      status: 201,
      execution: "FORWARDED_UNGOVERNED",
      forwarded: 1,
    });
    for (const [path, action] of [
      ["/strict", "orders.strict"],
      ["/plain", "orders.plain"],
      ["/payments", "payment.release"],
    ] as const) {
      expect(await outcome(gateway, path, action), path).toEqual({
        status: 503,
        execution: "NOT_FORWARDED",
        forwarded: 0,
      });
    }
    await gateway.close();
  });

  it("under a fail-open gateway, keeps closed the route that says so, and every route that releases money", async () => {
    const gateway = await unreachable("failOpen");
    for (const [path, action] of [
      ["/open", "orders.open"],
      ["/plain", "orders.plain"],
    ] as const) {
      expect(await outcome(gateway, path, action), path).toMatchObject({
        execution: "FORWARDED_UNGOVERNED",
        forwarded: 1,
      });
    }
    // Money out is never forwarded ungoverned, even where the gateway says fail open.
    for (const [path, action] of [
      ["/strict", "orders.strict"],
      ["/payments", "payment.release"],
    ] as const) {
      expect(await outcome(gateway, path, action), path).toEqual({
        status: 503,
        execution: "NOT_FORWARDED",
        forwarded: 0,
      });
    }
    await gateway.close();
  });
});
