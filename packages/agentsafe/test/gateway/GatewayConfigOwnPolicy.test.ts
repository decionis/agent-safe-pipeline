import { describe, expect, it } from "vitest";
import {
  GatewayConfigError,
  GatewayConfigLoader,
  LOCAL_TENANT_ID,
  type GatewayConfigInput,
} from "../../src/gateway/GatewayConfig.js";

/**
 * Your own policy in the configuration: `--policy-bundle` and `--trust-jwks`
 * (or the file's `authority.policyBundle` and `authority.trustJwks`) make the
 * edge authority on the kernel, with a file bundle and the operator's JWKS as
 * its only trust anchors, and with no Decionis key nothing reaches Decionis.
 */
const TENANT_ID = "00000000-0000-4000-8000-00000000000e";
const BUNDLE = "/policies/policy.jws";
const JWKS = "/policies/policy.jwks.json";
const UPSTREAM = "http://localhost:3000";
const OWN = { upstream: UPSTREAM, policyBundle: BUNDLE, trustJwks: JWKS };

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

describe("your own policy in the gateway configuration", () => {
  it("is the edge authority on the kernel, in shadow, with no key and nothing sent to Decionis", () => {
    const config = load({ flags: OWN });
    expect(config.authority).toMatchObject({
      kind: "EDGE",
      mode: "SHADOW",
      endpoint: "local",
      tenantId: LOCAL_TENANT_ID,
      provisional: false,
      ownPolicy: true,
    });
    expect(config.authority.edge).toMatchObject({
      engine: "kernel",
      onUnavailable: "block",
      bundle: { source: "file", file: BUNDLE },
      bundleJwksPath: JWKS,
      usage: { signing: false, reportDir: null },
      entitlement: { file: null },
    });
    expect(config.secrets.required).not.toContain("DECIONIS_API_KEY");
  });

  it("enforces when asked, and names the organisation the bundle was signed for", () => {
    const config = load({
      flags: { ...OWN, mode: "enforcement" },
      env: { DECIONIS_TENANT_ID: TENANT_ID },
    });
    expect(config.authority).toMatchObject({
      mode: "ENFORCEMENT",
      tenantId: TENANT_ID,
      ownPolicy: true,
    });
  });

  it("reads the policy from the file, and the environment outranks the file", () => {
    const fromFile = load({
      flags: { upstream: UPSTREAM },
      file: { version: 1, authority: { policyBundle: BUNDLE, trustJwks: JWKS } },
    });
    expect(fromFile.authority).toMatchObject({ kind: "EDGE", ownPolicy: true });
    expect(fromFile.authority.edge).toMatchObject({
      bundle: { file: BUNDLE },
      bundleJwksPath: JWKS,
    });

    const environment = load({
      flags: { upstream: UPSTREAM },
      env: { AGENTSAFE_EDGE_BUNDLE_FILE: "/env/bundle.jws" },
      file: { version: 1, authority: { kind: "edge", policyBundle: BUNDLE, trustJwks: JWKS } },
    });
    expect(environment.authority.edge).toMatchObject({
      bundle: { file: "/env/bundle.jws" },
      bundleJwksPath: JWKS,
    });
  });

  it("lets a flag outrank the environment", () => {
    const config = load({
      flags: OWN,
      env: {
        AGENTSAFE_EDGE_BUNDLE_SOURCE: "decionis",
        AGENTSAFE_EDGE_BUNDLE_FILE: "/env/bundle.jws",
        AGENTSAFE_EDGE_BUNDLE_JWKS_PATH: "/env/jwks.json",
      },
    });
    expect(config.authority.edge).toMatchObject({
      bundle: { source: "file", file: BUNDLE },
      bundleJwksPath: JWKS,
    });
  });

  it("remembers which setting named each file, so a refusal names what was set", () => {
    expect(load({ flags: OWN }).authority.ownPolicySettings).toEqual({
      bundle: "--policy-bundle",
      jwks: "--trust-jwks",
    });
    const file = { version: 1, authority: { policyBundle: BUNDLE, trustJwks: JWKS } };
    expect(load({ flags: { upstream: UPSTREAM }, file }).authority.ownPolicySettings).toEqual({
      bundle: "authority.policyBundle",
      jwks: "authority.trustJwks",
    });
    expect(
      load({
        flags: { upstream: UPSTREAM },
        file,
        env: { AGENTSAFE_EDGE_BUNDLE_JWKS_PATH: "/env/jwks.json" },
      }).authority.ownPolicySettings,
    ).toEqual({ bundle: "authority.policyBundle", jwks: "AGENTSAFE_EDGE_BUNDLE_JWKS_PATH" });
    expect(
      load({
        flags: { upstream: UPSTREAM },
        env: {
          AGENTSAFE_AUTHORITY: "edge",
          AGENTSAFE_EDGE_BUNDLE_SOURCE: "file",
          AGENTSAFE_EDGE_BUNDLE_FILE: BUNDLE,
          AGENTSAFE_EDGE_BUNDLE_JWKS_PATH: JWKS,
          AGENTSAFE_EDGE_SINGLE_REPLICA: "true",
        },
      }).authority.ownPolicySettings,
    ).toEqual({ bundle: "AGENTSAFE_EDGE_BUNDLE_FILE", jwks: "AGENTSAFE_EDGE_BUNDLE_JWKS_PATH" });
    expect(
      load({
        flags: OWN,
        env: { DECIONIS_API_KEY: "synthetic-runtime-key", DECIONIS_TENANT_ID: TENANT_ID },
      }).authority.ownPolicySettings,
    ).toBeNull();
  });

  it("is the edge environment's own policy too, with no flag at all", () => {
    const config = load({
      flags: { upstream: UPSTREAM },
      env: {
        AGENTSAFE_AUTHORITY: "edge",
        AGENTSAFE_EDGE_BUNDLE_SOURCE: "file",
        AGENTSAFE_EDGE_BUNDLE_FILE: BUNDLE,
        AGENTSAFE_EDGE_BUNDLE_JWKS_PATH: JWKS,
        AGENTSAFE_EDGE_SINGLE_REPLICA: "true",
      },
    });
    expect(config.authority).toMatchObject({ kind: "EDGE", ownPolicy: true, endpoint: "local" });
  });

  it("ignores a stored login: its key, organisation and endpoint are not this deployment's", () => {
    const config = load({
      flags: OWN,
      credentials: {
        apiKey: "synthetic-stored-key",
        tenantId: TENANT_ID,
        endpoint: "https://decionis.example",
        provisional: true,
      },
    });
    expect(config.authority).toMatchObject({
      ownPolicy: true,
      endpoint: "local",
      tenantId: LOCAL_TENANT_ID,
      provisional: false,
    });
    expect(config.secrets.required).not.toContain("DECIONIS_API_KEY");
  });

  it("is a Decionis edge deployment, not your own policy, when the environment holds a key", () => {
    const config = load({
      flags: OWN,
      env: { DECIONIS_API_KEY: "synthetic-runtime-key", DECIONIS_TENANT_ID: TENANT_ID },
    });
    expect(config.authority).toMatchObject({ kind: "EDGE", ownPolicy: false });
    expect(config.secrets.required).toContain("DECIONIS_API_KEY");
  });

  it.each([
    [{ upstream: UPSTREAM, policyBundle: BUNDLE }, "--trust-jwks"],
    [{ upstream: UPSTREAM, trustJwks: JWKS }, "--policy-bundle"],
  ])("refuses half a pair of flags", (flags, setting) => {
    expect(refusal({ flags })).toMatchObject({ code: "CONFIG_MISSING", setting });
  });

  it.each([
    [{ policyBundle: BUNDLE }, "authority.trustJwks"],
    [{ trustJwks: JWKS }, "authority.policyBundle"],
  ])("refuses half a pair in the file", (authority, setting) => {
    expect(
      refusal({ flags: { upstream: UPSTREAM }, file: { version: 1, authority } }),
    ).toMatchObject({
      code: "CONFIG_MISSING",
      setting,
    });
  });

  it("refuses a relative path in the file", () => {
    expect(
      refusal({
        flags: { upstream: UPSTREAM },
        file: { version: 1, authority: { policyBundle: "policy.jws", trustJwks: JWKS } },
      }).code,
    ).toBe("CONFIG_INVALID");
  });

  it.each([
    [{ ...OWN, authority: "local" }, "--policy-bundle"],
    [{ ...OWN, authority: "decionis" }, "--policy-bundle"],
  ])("refuses your own policy under another authority", (flags, setting) => {
    expect(refusal({ flags })).toMatchObject({ code: "CONFIG_INVALID", setting });
  });

  it("refuses your own policy in the file under another authority", () => {
    expect(
      refusal({
        flags: { upstream: UPSTREAM },
        file: { version: 1, authority: { kind: "local", policyBundle: BUNDLE, trustJwks: JWKS } },
      }),
    ).toMatchObject({ code: "CONFIG_INVALID", setting: "authority.policyBundle" });
  });

  it.each([
    [{ AGENTSAFE_EDGE_ON_UNAVAILABLE: "hosted" }, "AGENTSAFE_EDGE_ON_UNAVAILABLE"],
    [{ AGENTSAFE_EDGE_USAGE_REPORT_DIR: "/reports" }, "AGENTSAFE_EDGE_USAGE_REPORT_DIR"],
    [
      {
        AGENTSAFE_EDGE_USAGE_SIGNING_KEY: "synthetic-signing-key",
        AGENTSAFE_EDGE_USAGE_REPORT_DIR: "/reports",
      },
      "AGENTSAFE_EDGE_USAGE_SIGNING_KEY",
    ],
    [
      {
        AGENTSAFE_EDGE_ENTITLEMENT_FILE: "/licence.jws",
        AGENTSAFE_EDGE_JWKS_FILE: "/licence.jwks",
      },
      "AGENTSAFE_EDGE_ENTITLEMENT_FILE",
    ],
  ])("refuses an edge setting that reaches for Decionis: %j", (env, setting) => {
    const refused = refusal({ flags: OWN, env });
    expect(refused).toMatchObject({ code: "CONFIG_INVALID", setting });
  });

  it("refuses an engine other than the kernel: only the kernel takes trust anchors", () => {
    const refused = refusal({
      flags: OWN,
      env: { AGENTSAFE_EDGE_ENGINE: "agentsafe", AGENTSAFE_EDGE_WASM_PATH: "/module.wasm" },
    });
    expect(refused).toMatchObject({
      code: "CONFIG_INVALID",
      setting: "AGENTSAFE_EDGE_BUNDLE_JWKS_PATH",
    });
  });

  it("turns a bundle that cannot be used into a refusal, not a hand-off", () => {
    const config = load({ flags: OWN, env: { AGENTSAFE_EDGE_ON_UNAVAILABLE: "block" } });
    expect(config.authority.edge?.onUnavailable).toBe("block");
  });

  it("refuses a route that releases money", () => {
    const refused = refusal({
      flags: OWN,
      file: {
        version: 1,
        interception: {
          routes: [
            { path: "/notes", action: "notes.create" },
            {
              path: "/payments",
              action: "payment.release",
              exposure: { amount: "/body/amount_minor", currency: "/body/currency" },
            },
          ],
        },
      },
    });
    expect(refused).toMatchObject({
      code: "CONFIG_INVALID",
      setting: "interception.routes[1].exposure",
    });
  });

  it("refuses Presence escalation", () => {
    const refused = refusal({
      flags: { ...OWN, mode: "enforcement" },
      file: { version: 1, presence: { managed: true, approverId: "synthetic-cro" } },
    });
    expect(refused).toMatchObject({ code: "CONFIG_INVALID", setting: "presence" });
  });

  it("refuses an acceptance run", () => {
    const refused = refusal({
      flags: OWN,
      file: {
        version: 1,
        acceptance: { key: { file: "/keys/acceptance" }, operatorToken: { file: "/keys/token" } },
      },
    });
    expect(refused).toMatchObject({ code: "CONFIG_INVALID", setting: "acceptance" });
  });
});
