import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PolicyKernelTesting } from "@decionis/policy-kernel/testing";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  newPolicyKeyPem,
  policyJwks,
  policySigningKey,
  readPolicyFile,
  signPolicy,
  starterPolicy,
  type PolicySigningKey,
} from "../../src/edge/PolicyBundle.js";
import { PolicyKernelUnavailable } from "../../src/edge/PolicyKernelEngine.js";
import { Gateway, OWN_POLICY_HELD } from "../../src/gateway/Gateway.js";
import { LOCAL_TENANT_ID } from "../../src/gateway/GatewayConfig.js";
import type { InterceptedRequest } from "../../src/gateway/InterceptedRequest.js";
import {
  collectedIo,
  testConfig,
  UpstreamDouble,
  type CollectedIo,
} from "../support/GatewayHarness.js";

/**
 * The gateway on your own policy: the starter policy, signed with the
 * operator's key, decided by the published policy kernel trusting that key
 * only. No Decionis key is set and the process has no route to Decionis; the
 * gateway decides ALLOW and BLOCK here, holds an ESCALATE (nobody here can
 * resolve one, so nothing runs), counts and reports no usage, and refuses to
 * start on a bundle it cannot use.
 */
const routes = {
  version: 1,
  interception: {
    routes: [
      { path: "/orders", action: "orders.create", methods: ["POST", "DELETE"] },
      { path: "/notes", action: "notes.create", methods: ["POST"], failurePolicy: "failClosed" },
    ],
  },
};

function request(method: string, path: string, amountMinor: number): InterceptedRequest {
  return {
    method,
    path,
    search: "",
    headers: { host: "gateway.example", "content-type": "application/json" },
    body: Buffer.from(JSON.stringify({ amount_minor: amountMinor, currency: "USD" }), "utf8"),
    remoteAddress: "127.0.0.1",
    encrypted: false,
  };
}

function lines(io: CollectedIo, event: string): Record<string, unknown>[] {
  return [...io.out, ...io.err]
    .filter((line) => line.includes(`"event":"${event}"`))
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

function write(name: string, text: string): string {
  const file = join(mkdtempSync(join(tmpdir(), "own-policy-")), name);
  writeFileSync(file, text);
  return file;
}

function signedBundle(
  key: PolicySigningKey,
  options: { orgId?: string; issuedAt?: number; days?: number } = {},
): string {
  const signed = signPolicy({
    policy: readPolicyFile(starterPolicy()),
    key,
    orgId: options.orgId ?? LOCAL_TENANT_ID,
    issuedAt: options.issuedAt ?? Date.now() / 1_000 - 60,
    days: options.days ?? 1,
  });
  return write("policy.jws", `${signed.token}\n`);
}

describe("the gateway on your own signed policy", () => {
  const upstream = new UpstreamDouble();
  const opened: Gateway[] = [];
  const operator = policySigningKey(newPolicyKeyPem());
  const jwksFile = write("policy.jwks.json", JSON.stringify(policyJwks(operator)));

  async function gateway(
    bundleFile: string,
    options: { trustJwks?: string; mode?: string; env?: Record<string, string> } = {},
  ): Promise<{ gateway: Gateway; io: CollectedIo }> {
    const env = options.env ?? {};
    const io = collectedIo();
    const created = await Gateway.create(
      testConfig(upstream.baseUrl, {
        env,
        file: routes,
        flags: {
          mode: options.mode ?? "enforcement",
          policyBundle: bundleFile,
          trustJwks: options.trustJwks ?? jwksFile,
        },
      }),
      { env, io, version: "0.0.0-test" },
    );
    opened.push(created);
    return { gateway: created, io };
  }

  async function startRefusal(bundleFile: string, trustJwks?: string): Promise<string> {
    try {
      await gateway(bundleFile, trustJwks === undefined ? {} : { trustJwks });
    } catch (error) {
      return (error as Error).message;
    }
    return "STARTED";
  }

  async function send(
    target: Gateway,
    method: string,
    path: string,
    amountMinor: number,
    action: string,
  ) {
    const before = upstream.seen.length;
    const answer = await target.govern(request(method, path, amountMinor), action);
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

  describe("in enforcement", () => {
    let own: { gateway: Gateway; io: CollectedIo };

    beforeAll(async () => {
      own = await gateway(signedBundle(operator));
    });

    it("names itself as your own policy, trusting your key only, and connects to nothing", () => {
      expect(own.gateway.authorityLabel).toContain("local/policy");
      expect(own.gateway.authorityLabel).toContain("nothing sent to Decionis");
      expect(lines(own.io, "EDGE_KERNEL_TRUST").at(-1)).toMatchObject({
        source: "trust_anchors",
        kids: [operator.kid],
      });
      expect([...own.io.out, ...own.io.err].join("\n")).not.toContain("decionis connected");
    });

    it("decides an ALLOW and forwards it once", async () => {
      const answer = await send(own.gateway, "POST", "/orders", 5_000, "orders.create");
      expect(answer).toMatchObject({ decision: "ALLOW", execution: "FORWARDED", forwarded: 1 });
      expect(lines(own.io, "INTERCEPTED").at(-1)).toMatchObject({
        verdict: "ALLOW",
        authority: "local/policy",
      });
      expect(lines(own.io, "EDGE_DECISION").at(-1)).toMatchObject({
        verdict: "ALLOW",
        delegated: false,
        kid: operator.kid,
      });
    });

    it("decides a BLOCK and forwards nothing", async () => {
      const answer = await send(own.gateway, "POST", "/orders", 500_000, "orders.create");
      expect(answer).toMatchObject({ status: 403, forwarded: 0 });
      expect(answer.body).toMatchObject({
        verdict: "BLOCK",
        execution: "NOT_FORWARDED",
        reason_codes: expect.arrayContaining(["POLICY_ACTION_AUTO_REJECT"]),
      });
    });

    it("holds an ESCALATE: nothing runs, and nothing is asked of Decionis", async () => {
      for (const [method, amount] of [
        ["POST", 50_000],
        ["DELETE", 1],
      ] as const) {
        const answer = await send(own.gateway, method, "/orders", amount, "orders.create");
        expect(answer.forwarded).toBe(0);
        expect(answer.status).toBe(202);
        expect(answer.body).toMatchObject({
          verdict: "ESCALATE",
          execution: "HELD",
          escalation: null,
          resume: null,
          resume_token: null,
          detail: OWN_POLICY_HELD,
        });
        expect(JSON.stringify(answer.body)).not.toMatch(/Decionis|approv(al|er)|resum(e|able) /i);
        expect(lines(own.io, "EDGE_DECISION").at(-1)).toMatchObject({
          verdict: "ESCALATE",
          delegated: false,
        });
      }
    });

    it("counts no usage and reads no licence", () => {
      const text = [...own.io.out, ...own.io.err].join("\n");
      expect(text).not.toMatch(/EDGE_USAGE_|EDGE_LICEN[CS]E_|EDGE_ENTITLEMENT_/);
      expect(text).not.toContain("AUTHORITY_UNAVAILABLE");
    });
  });

  it("forwards every request in shadow, recording what the policy would decide", async () => {
    const shadow = await gateway(signedBundle(operator), { mode: "shadow" });
    const answer = await send(shadow.gateway, "POST", "/notes", 500_000, "notes.create");
    expect(answer.forwarded).toBe(1);
    expect(lines(shadow.io, "EDGE_DECISION").at(-1)).toMatchObject({
      verdict: "BLOCK",
      mode: "SHADOW",
    });
  });

  it("refuses to start on a bundle signed with another key", async () => {
    const other = policySigningKey(newPolicyKeyPem());
    expect(await startRefusal(signedBundle(other))).toContain("(BUNDLE_KEY_UNKNOWN)");
  });

  it("refuses to start on a bundle signed with the public test keys", async () => {
    const now = Math.floor(Date.now() / 1_000);
    const test = PolicyKernelTesting.signRulesBundle({
      orgId: LOCAL_TENANT_ID,
      rules: readPolicyFile(starterPolicy()).rules as unknown as Record<string, unknown>[],
      iat: now - 60,
      exp: now + 3_600,
    });
    expect(await startRefusal(write("policy.jws", test))).toBe(
      "CONFIG_INVALID: --policy-bundle (BUNDLE_KEY_UNKNOWN)",
    );
  });

  it("refuses to start on an unsigned bundle", async () => {
    const [header = "", claims = ""] = readFileSync(signedBundle(operator), "utf8")
      .trim()
      .split(".");
    expect(await startRefusal(write("policy.jws", `${header}.${claims}.`))).toBe(
      "CONFIG_INVALID: --policy-bundle (BUNDLE_RESPONSE_INVALID)",
    );
  });

  it("refuses to start on an expired bundle", async () => {
    const expired = signedBundle(operator, { issuedAt: Date.now() / 1_000 - 3 * 86_400 });
    expect(await startRefusal(expired)).toBe("CONFIG_INVALID: --policy-bundle (BUNDLE_EXPIRED)");
  });

  it("refuses to start on a bundle signed for another organisation", async () => {
    const foreign = signedBundle(operator, { orgId: "00000000-0000-4000-8000-00000000000f" });
    expect(await startRefusal(foreign)).toBe(
      "CONFIG_INVALID: --policy-bundle (BUNDLE_AUDIENCE_MISMATCH)",
    );
  });

  it("refuses to start with no JWKS, or one that holds no key", async () => {
    const bundle = signedBundle(operator);
    expect(await startRefusal(bundle, "/nonexistent/policy.jwks.json")).toBe(
      "CONFIG_INVALID: --trust-jwks (no such file)",
    );
    expect(await startRefusal(bundle, write("jwks.json", '{"keys":[]}'))).toBe(
      "CONFIG_INVALID: --trust-jwks (no keys)",
    );
  });

  it("names the setting the policy was given by: the file's key, or the variable", async () => {
    const start = async (file: unknown, env: Record<string, string>): Promise<string> => {
      try {
        const io = collectedIo();
        opened.push(
          await Gateway.create(testConfig(upstream.baseUrl, { env, file }), {
            env,
            io,
            version: "0.0.0-test",
          }),
        );
      } catch (error) {
        return (error as Error).message;
      }
      return "STARTED";
    };
    const bundle = signedBundle(operator);
    const absent = "/nonexistent/policy.jwks.json";
    expect(
      await start({ ...routes, authority: { policyBundle: bundle, trustJwks: absent } }, {}),
    ).toBe("CONFIG_INVALID: authority.trustJwks (no such file)");
    expect(
      await start(
        { ...routes, authority: { policyBundle: bundle, trustJwks: jwksFile } },
        { AGENTSAFE_EDGE_BUNDLE_JWKS_PATH: absent },
      ),
    ).toBe("CONFIG_INVALID: AGENTSAFE_EDGE_BUNDLE_JWKS_PATH (no such file)");
    const other = signedBundle(policySigningKey(newPolicyKeyPem()));
    expect(
      await start(routes, {
        AGENTSAFE_AUTHORITY: "edge",
        AGENTSAFE_EDGE_BUNDLE_SOURCE: "file",
        AGENTSAFE_EDGE_BUNDLE_FILE: other,
        AGENTSAFE_EDGE_BUNDLE_JWKS_PATH: jwksFile,
        AGENTSAFE_EDGE_SINGLE_REPLICA: "true",
      }),
    ).toBe("CONFIG_INVALID: AGENTSAFE_EDGE_BUNDLE_FILE (BUNDLE_KEY_UNKNOWN)");
  });

  it("names the npm package or the image when the kernel is not in the executable", async () => {
    const env = {};
    let refused = "STARTED";
    try {
      await Gateway.create(
        testConfig(upstream.baseUrl, {
          env,
          file: routes,
          flags: { policyBundle: signedBundle(operator), trustJwks: jwksFile },
        }),
        {
          env,
          io: collectedIo(),
          version: "0.0.0-test",
          loadEdgeKernel: () => {
            throw new PolicyKernelUnavailable("EDGE_KERNEL_NOT_IN_EXECUTABLE");
          },
        },
      );
    } catch (error) {
      refused = (error as Error).message;
    }
    expect(refused).toMatch(/^CONFIG_INVALID: --policy-bundle \(EDGE_KERNEL_NOT_IN_EXECUTABLE: /);
    expect(refused).toContain(
      "run the npm package (npx @decionis/agentsafe) or the container image",
    );
    expect(refused).not.toContain("ENGINE=agentsafe");
  });
});
