import { describe, expect, it } from "vitest";
import {
  parseTenantRegistry,
  registryRevision,
  tenantFingerprint,
  tenantEnforces,
  tenantHostname,
  TenantRegistryError,
} from "../../src/hosted/TenantRegistry.js";
import { TENANT_KEY_DIGEST } from "../support/GatewayHarness.js";

const WORKSPACE = "00000000-0000-4000-8000-000000000009";
/** Each tenant's upstream, written whole: the fixture check reads URLs as they are written. */
const UPSTREAMS: Readonly<Record<string, string>> = {
  acme: "https://acme.shop.example",
  globex: "https://globex.shop.example",
  initech: "https://initech.shop.example",
};
const upstreamOf = (id: string): string => UPSTREAMS[id] ?? "https://tenant.shop.example";
/** A workspace id that is not a UUID at all, which the registry refuses. */
const NOT_A_UUID = ["not", "a", "uuid"].join("-");

const tenant = (id: string, overrides: Record<string, unknown> = {}): Record<string, unknown> => ({
  id,
  upstream: upstreamOf(id),
  tenantKeyDigests: [TENANT_KEY_DIGEST],
  workspace: { tenantId: WORKSPACE, apiKeyFile: `/run/secrets/tenants/${id}/decionis-api-key` },
  ...overrides,
});

const registry = (tenants: unknown[], overrides: Record<string, unknown> = {}): string =>
  JSON.stringify({ version: 1, domain: "decionisedge.example", tenants, ...overrides });

function refusal(text: string): TenantRegistryError {
  try {
    parseTenantRegistry(text);
  } catch (error) {
    if (error instanceof TenantRegistryError) return error;
    throw error;
  }
  throw new Error("expected a refusal");
}

describe("the tenant registry", () => {
  it("reads YAML or JSON, and names each tenant's host under the domain", () => {
    const yaml = [
      "version: 1",
      "domain: decionisedge.example",
      "evidenceDir: /var/lib/agentsafe/tenants",
      "tenants:",
      "  - id: acme",
      "    upstream: https://api.acme.example",
      `    tenantKeyDigests: ["${TENANT_KEY_DIGEST}"]`,
      "    workspace:",
      `      tenantId: ${WORKSPACE}`,
      "      apiKeyFile: /run/secrets/tenants/acme/decionis-api-key",
      "    interception:",
      "      routes:",
      "        - { path: /payments/**, action: payment.create, methods: [POST] }",
    ].join("\n");
    const fromYaml = parseTenantRegistry(yaml);
    expect(fromYaml.tenants).toHaveLength(1);
    expect(tenantHostname(fromYaml, fromYaml.tenants[0]!)).toBe("acme.decionisedge.example");
    expect(fromYaml.tenants[0]?.interception).toEqual({
      routes: [{ path: "/payments/**", action: "payment.create", methods: ["POST"] }],
    });
    const fromJson = parseTenantRegistry(registry([tenant("acme"), tenant("globex")]));
    expect(fromJson.tenants.map((entry) => entry.id)).toEqual(["acme", "globex"]);
    expect(parseTenantRegistry(registry([])).tenants).toEqual([]);
  });

  it("refuses a registry it cannot serve whole, naming where and never a value", () => {
    const cases: [string, string, string][] = [
      ["{ not yaml: [", "REGISTRY_UNREADABLE", "REGISTRY_UNREADABLE"],
      ["just a string", "REGISTRY_INVALID", "REGISTRY_INVALID: (root)"],
      [registry([], { version: 2 }), "REGISTRY_INVALID", "REGISTRY_INVALID: version"],
      [
        registry([], { domain: "Decionisedge.example" }),
        "REGISTRY_INVALID",
        "REGISTRY_INVALID: domain",
      ],
      [registry([], { domain: "localhost" }), "REGISTRY_INVALID", "REGISTRY_INVALID: domain"],
      [
        registry([], { evidenceDir: "tenants" }),
        "REGISTRY_INVALID",
        "REGISTRY_INVALID: evidenceDir",
      ],
      [registry([], { extra: true }), "REGISTRY_INVALID", "REGISTRY_INVALID: (root)"],
      [
        registry([], { rateLimit: { requestsPerSecond: 0, burst: 1 } }),
        "REGISTRY_INVALID",
        "REGISTRY_INVALID: rateLimit.requestsPerSecond",
      ],
      [
        registry([tenant("acme", { rateLimit: { requestsPerSecond: 1, burst: 0.5 } })]),
        "REGISTRY_INVALID",
        "REGISTRY_INVALID: tenants.0.rateLimit.burst",
      ],
      [
        registry([tenant("acme", { upstreamTimeoutMs: 0 })]),
        "REGISTRY_INVALID",
        "REGISTRY_INVALID: tenants.0.upstreamTimeoutMs",
      ],
      [
        registry([tenant("acme", { upstreamTimeoutMs: 1_500.5 })]),
        "REGISTRY_INVALID",
        "REGISTRY_INVALID: tenants.0.upstreamTimeoutMs",
      ],
      [
        registry([tenant("acme", { upstreamTimeoutMs: 120_001 })]),
        "REGISTRY_INVALID",
        "REGISTRY_INVALID: tenants.0.upstreamTimeoutMs",
      ],
      [registry([tenant("Acme")]), "REGISTRY_INVALID", "REGISTRY_INVALID: tenants.0.id"],
      [registry([tenant("-acme")]), "REGISTRY_INVALID", "REGISTRY_INVALID: tenants.0.id"],
      [registry([tenant("a".repeat(64))]), "REGISTRY_INVALID", "REGISTRY_INVALID: tenants.0.id"],
      [registry([tenant("www")]), "REGISTRY_INVALID", "REGISTRY_INVALID: tenants.0.id"],
      [registry([tenant("console")]), "REGISTRY_INVALID", "REGISTRY_INVALID: tenants.0.id"],
      [
        registry([tenant("acme", { tenantKeyDigests: [] })]),
        "REGISTRY_INVALID",
        "REGISTRY_INVALID: tenants.0.tenantKeyDigests",
      ],
      [
        registry([tenant("acme", { tenantKeyDigests: ["a", "b", "c"] })]),
        "REGISTRY_INVALID",
        "REGISTRY_INVALID: tenants.0.tenantKeyDigests",
      ],
      [
        registry([
          tenant("acme", { workspace: { tenantId: WORKSPACE, apiKeyFile: "relative/key" } }),
        ]),
        "REGISTRY_INVALID",
        "REGISTRY_INVALID: tenants.0.workspace.apiKeyFile",
      ],
      [
        registry([tenant("acme", { workspace: { tenantId: NOT_A_UUID, apiKeyFile: "/k" } })]),
        "REGISTRY_INVALID",
        "REGISTRY_INVALID: tenants.0.workspace.tenantId",
      ],
      [
        registry([tenant("acme", { upstream: "nowhere" })]),
        "REGISTRY_INVALID",
        "REGISTRY_INVALID: tenants.0.upstream",
      ],
      [
        registry([tenant("acme"), tenant("globex"), tenant("acme")]),
        "REGISTRY_DUPLICATE_TENANT",
        "REGISTRY_DUPLICATE_TENANT: acme",
      ],
    ];
    for (const [text, code, message] of cases) {
      const error = refusal(text);
      expect([text, error.code, error.message]).toEqual([text, code, message]);
    }
    expect(
      refusal(registry(Array.from({ length: 1_001 }, (_, i) => tenant(`t${i}`)))).message,
    ).toBe("REGISTRY_INVALID: tenants");
  });

  it("fingerprints what shapes a tenant's gateway, and nothing about the others", () => {
    const base = parseTenantRegistry(registry([tenant("acme"), tenant("globex")]));
    const acme = base.tenants[0]!;
    const same = parseTenantRegistry(
      registry([tenant("acme"), tenant("globex", { upstream: "https://other.example" })]),
    );
    expect(tenantFingerprint(same, same.tenants[0]!)).toBe(tenantFingerprint(base, acme));
    expect(tenantFingerprint(same, same.tenants[1]!)).not.toBe(
      tenantFingerprint(base, base.tenants[1]!),
    );
    // The keys are not part of it: a gateway takes new ones in place, without a rebuild.
    const rotated = parseTenantRegistry(
      registry([
        tenant("acme", { tenantKeyDigests: [TENANT_KEY_DIGEST, `sha256:${"b".repeat(64)}`] }),
      ]),
    );
    expect(tenantFingerprint(rotated, rotated.tenants[0]!)).toBe(tenantFingerprint(base, acme));
    const slower = parseTenantRegistry(registry([tenant("acme", { upstreamTimeoutMs: 30_000 })]));
    expect(slower.tenants[0]?.upstreamTimeoutMs).toBe(30_000);
    expect(tenantFingerprint(slower, slower.tenants[0]!)).not.toBe(tenantFingerprint(base, acme));
    const moved = parseTenantRegistry(registry([tenant("acme")], { domain: "edge.example" }));
    expect(tenantFingerprint(moved, moved.tenants[0]!)).not.toBe(tenantFingerprint(base, acme));
    const limited = parseTenantRegistry(
      registry([tenant("acme")], { rateLimit: { requestsPerSecond: 5, burst: 10 } }),
    );
    expect(tenantFingerprint(limited, limited.tenants[0]!)).not.toBe(tenantFingerprint(base, acme));
    const own = parseTenantRegistry(
      registry([tenant("acme", { rateLimit: { requestsPerSecond: 5, burst: 10 } })]),
    );
    expect(tenantFingerprint(own, own.tenants[0]!)).not.toBe(tenantFingerprint(base, acme));
    const kept = parseTenantRegistry(registry([tenant("acme")], { evidenceDir: "/var/lib/t" }));
    expect(tenantFingerprint(kept, kept.tenants[0]!)).not.toBe(tenantFingerprint(base, acme));
    expect(tenantFingerprint(base, acme)).toMatch(/^[0-9a-f]{64}$/);
  });

  it("names a registry's revision by the digest of its text as read", () => {
    const text = registry([tenant("acme")]);
    expect(registryRevision(text)).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(registryRevision(text)).toBe(registryRevision(registry([tenant("acme")])));
    expect(registryRevision(`${text}\n`)).not.toBe(registryRevision(text));
  });

  it("lets a tenant opt in to enforcement only with the upstream credential its gateway holds", () => {
    const credential = {
      header: "authorization",
      file: "/var/run/agent-safe/custody/upstream-credential",
    };
    const enforcing = parseTenantRegistry(
      registry([
        tenant("acme", {
          mode: "enforcement",
          upstreamCredential: credential,
          presence: { managed: true, approverId: "synthetic-approver" },
        }),
        tenant("globex"),
        tenant("initech", { mode: "shadow" }),
      ]),
    );
    expect(enforcing.tenants.map(tenantEnforces)).toEqual([true, false, false]);
    expect(enforcing.tenants[0]?.upstreamCredential).toEqual(credential);
    // Opting in changes what the tenant's gateway is built from.
    const before = parseTenantRegistry(registry([tenant("acme")]));
    expect(tenantFingerprint(enforcing, enforcing.tenants[0] as never)).not.toBe(
      tenantFingerprint(before, before.tenants[0] as never),
    );

    for (const [entry, where] of [
      [tenant("acme", { mode: "enforcement" }), "tenants.0.upstreamCredential"],
      [tenant("acme", { upstreamCredential: credential }), "tenants.0.upstreamCredential"],
      [tenant("acme", { mode: "shadow", presence: { managed: true } }), "tenants.0.presence"],
      [
        tenant("acme", { holds: { dir: "/var/lib/agent-safe/holds", keyFile: "/k" } }),
        "tenants.0.holds",
      ],
      [tenant("acme", { guardrail: { provider: "aws-bedrock" } }), "tenants.0.guardrail"],
      [tenant("acme", { mode: "enforce" }), "tenants.0.mode"],
      [
        tenant("acme", {
          mode: "enforcement",
          upstreamCredential: { header: "authorization", file: "relative/credential" },
        }),
        "tenants.0.upstreamCredential.file",
      ],
      [
        tenant("acme", {
          mode: "enforcement",
          upstreamCredential: { ...credential, value: "inline secret" },
        }),
        "tenants.0.upstreamCredential",
      ],
    ] as const) {
      const error = refusal(registry([entry]));
      expect(error.code).toBe("REGISTRY_INVALID");
      expect(error.where).toBe(where);
      expect(error.message).not.toContain("inline secret");
    }
  });

  it("lets a tenant name its MCP server as a path on its upstream's origin, with its profile pinned", () => {
    const mcp = {
      path: "/agents/mcp",
      profile: "/var/run/agent-safe/tenants/acme.mcp-profile",
      profileSha256: "a".repeat(64),
      read: ["list_orders"],
      forwardHeader: "x-shop-credential",
      allowedOrigins: ["https://agent.example"],
    };
    const parsed = parseTenantRegistry(registry([tenant("acme", { mcp })]));
    expect(parsed.tenants[0]?.mcp).toEqual(mcp);
    // A profile edit is a change to the entry, so the tenant's gateway is rebuilt with it.
    const edited = parseTenantRegistry(
      registry([tenant("acme", { mcp: { ...mcp, profileSha256: "b".repeat(64) } })]),
    );
    expect(tenantFingerprint(parsed, parsed.tenants[0] as never)).not.toBe(
      tenantFingerprint(edited, edited.tenants[0] as never),
    );
    const enforcing = {
      mode: "enforcement",
      upstreamCredential: {
        header: "authorization",
        file: "/var/run/agent-safe/custody/upstream-credential",
      },
    };
    const held = {
      header: "x-shop-credential",
      file: "/var/run/agent-safe/custody/mcp-credential",
    };
    const { forwardHeader: _forward, ...unforwarded } = mcp;
    void _forward;
    expect(
      parseTenantRegistry(
        registry([
          tenant("acme", { ...enforcing, mcp: { ...unforwarded, upstreamCredential: held } }),
        ]),
      ).tenants[0]?.mcp?.upstreamCredential,
    ).toEqual(held);
    for (const [entry, where] of [
      [
        tenant("acme", { mcp: { ...mcp, path: "https://other.example/mcp" } }),
        "tenants.0.mcp.path",
      ],
      [tenant("acme", { mcp: { ...mcp, path: "/mcp?tenant=other" } }), "tenants.0.mcp.path"],
      [tenant("acme", { mcp: { ...mcp, path: "/mcp#x" } }), "tenants.0.mcp.path"],
      [tenant("acme", { mcp: { ...mcp, profile: "acme.mcp-profile" } }), "tenants.0.mcp.profile"],
      [
        tenant("acme", { mcp: { ...mcp, profileSha256: "A".repeat(64) } }),
        "tenants.0.mcp.profileSha256",
      ],
      [tenant("acme", { mcp: { ...mcp, upstream: "https://other.example/mcp" } }), "tenants.0.mcp"],
      [tenant("acme", { ...enforcing, mcp }), "tenants.0.mcp.forwardHeader"],
      [
        tenant("acme", { mcp: { ...mcp, upstreamCredential: held } }),
        "tenants.0.mcp.upstreamCredential",
      ],
    ] as const) {
      const error = refusal(registry([entry]));
      expect(error.code).toBe("REGISTRY_INVALID");
      expect(error.where).toBe(where);
    }
  });

  it("lets any tenant name the file its gateway token is mounted at, and nothing else of it", () => {
    const token = { file: "/var/run/agent-safe/tenants/acme/gateway-token" };
    const parsed = parseTenantRegistry(
      registry([
        tenant("acme", { gatewayToken: token }),
        tenant("globex", {
          mode: "enforcement",
          upstreamCredential: { header: "authorization", file: "/var/run/agent-safe/u" },
          gatewayToken: { file: "/var/run/agent-safe/tenants/globex/gateway-token" },
        }),
        tenant("initech"),
      ]),
    );
    expect(parsed.tenants.map((entry) => entry.gatewayToken)).toEqual([
      token,
      { file: "/var/run/agent-safe/tenants/globex/gateway-token" },
      undefined,
    ]);
    // Adding the token rebuilds the tenant's gateway; rotating the file rebuilds nothing.
    const before = parseTenantRegistry(registry([tenant("acme")]));
    expect(tenantFingerprint(parsed, parsed.tenants[0] as never)).not.toBe(
      tenantFingerprint(before, before.tenants[0] as never),
    );
    for (const [entry, where] of [
      [tenant("acme", { gatewayToken: { file: "relative/token" } }), "tenants.0.gatewayToken.file"],
      [
        tenant("acme", { gatewayToken: { ...token, value: "inline secret" } }),
        "tenants.0.gatewayToken",
      ],
      [
        tenant("acme", { gatewayToken: { ...token, header: "authorization" } }),
        "tenants.0.gatewayToken",
      ],
    ] as const) {
      const error = refusal(registry([entry]));
      expect(error.code).toBe("REGISTRY_INVALID");
      expect(error.where).toBe(where);
      expect(error.message).not.toContain("inline secret");
    }
  });
});
