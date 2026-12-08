import { createHash, createPrivateKey, sign, type KeyObject } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import type { BundleRead, EdgeBundleSource } from "../../src/decision/edge/EdgeBundleSource.js";

/**
 * What the real-module suites share: the public test keys, bundles signed the
 * way Decionis issues them, and the Core conformance corpus
 * (`conformance/policy-core`) when `AGENTSAFE_EDGE_CONFORMANCE` names it.
 * Nothing here is a production key.
 */
export const CORPUS = process.env["AGENTSAFE_EDGE_CONFORMANCE"] ?? "";
export const corpusAvailable = CORPUS !== "" && existsSync(CORPUS);

/** The public test keys' seeds, as the module's test key set documents them. */
export function testKey(seedText = "decionis-policy-bundle-test-key/1"): KeyObject {
  const seed = createHash("sha256").update(seedText, "utf8").digest();
  return createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]),
    format: "der",
    type: "pkcs8",
  });
}

/** `stableJsonStringify`: keys sorted recursively, as the bundle digest is computed. */
function stable(value: unknown): string {
  const canonical = (item: unknown): unknown => {
    if (Array.isArray(item)) return item.map(canonical);
    if (item === null || typeof item !== "object") return item;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(item).sort()) {
      sorted[key] = canonical((item as Record<string, unknown>)[key]);
    }
    return sorted;
  };
  return JSON.stringify(canonical(value));
}

export interface PolicyBundle {
  readonly bundle_id: string;
  readonly version: string;
}

/** A format-3 bundle's organisation claims: the organisation's pack and the most it may enforce. */
export interface OrganisationClaims {
  readonly vertical_pack: string | null;
  readonly max_mode: string;
  readonly max_mode_reason: string | null;
}

/** Format 2 without organisation claims; format 3 with them after `core_abi`, as issuance signs. */
export function signBundle(
  bundle: PolicyBundle,
  claims: {
    orgId: string;
    jti: string;
    nbf: number;
    exp: number;
    organisation?: OrganisationClaims | undefined;
  },
  kid = "decionis-policy-bundle-test-1",
  key = testKey(),
): string {
  const b64 = (text: string): string => Buffer.from(text, "utf8").toString("base64url");
  const header = b64(JSON.stringify({ alg: "EdDSA", typ: "decionis-policy-bundle+jwt", kid }));
  const organisation = claims.organisation;
  const payload = b64(
    JSON.stringify({
      iss: "decionis",
      aud: claims.orgId,
      iat: claims.nbf,
      nbf: claims.nbf,
      exp: claims.exp,
      jti: claims.jti,
      bundle_id: bundle.bundle_id,
      policy_version: bundle.version,
      bundle_digest: `sha256:${createHash("sha256").update(stable(bundle), "utf8").digest("hex")}`,
      ...(organisation === undefined
        ? { core_abi: 2 }
        : {
            core_abi: 3,
            vertical_pack: organisation.vertical_pack,
            max_mode: organisation.max_mode,
            max_mode_reason: organisation.max_mode_reason,
          }),
      bundle,
    }),
  );
  const input = `${header}.${payload}`;
  return `${input}.${sign(null, Buffer.from(input, "ascii"), key).toString("base64url")}`;
}

const DecideBundleSchema = z.object({
  bundle: z.object({ bundle_id: z.string(), version: z.string() }).passthrough(),
  org_id: z.string(),
  jti: z.string(),
  nbf: z.number(),
  exp: z.number(),
});

export const DecideCorpusSchema = z.object({
  bundles: z.array(
    z.union([
      // Format 3: an organisation's bundle, signed with the claims hosted derived for it.
      DecideBundleSchema.extend({
        core_abi: z.literal(3),
        vertical_pack: z.string().nullable(),
        max_mode: z.string(),
        max_mode_reason: z.string().nullable(),
      }),
      DecideBundleSchema.extend({ core_abi: z.undefined().optional() }),
    ]),
  ),
  vectors: z.array(
    z.object({
      id: z.string(),
      bundle: z.number().int(),
      input: z.record(z.string(), z.unknown()).optional(),
      input_json: z.string().optional(),
      expected: z.union([
        z.object({ ok: z.literal(true), result: z.unknown() }),
        z.object({ ok: z.literal(false), code: z.string() }),
      ]),
    }),
  ),
});

export const SignedBundlesSchema = z.object({
  meta: z.object({ org_id: z.string() }).passthrough(),
  bundles: z.array(
    z
      .object({
        signed_bundle: z.string(),
        kid: z.string(),
        jti: z.string(),
        corpus: z.string(),
        vector_ids: z.array(z.string()),
        // A bundle issued to one of the decide corpus's organisations names that audience.
        org_id: z.string().optional(),
      })
      .passthrough(),
  ),
});

export function corpus<T>(name: string, schema: z.ZodType<T>): T {
  return schema.parse(JSON.parse(readFileSync(join(CORPUS, name), "utf8")));
}

/** A corpus `decide` result with its bundle reference under another signing key's kid. */
export function withKid(result: unknown, kid: string): unknown {
  const answer = result as { readonly bundle: Record<string, unknown> };
  return { ...answer, bundle: { ...answer.bundle, kid } };
}

/**
 * The decide corpus's payments bundle (`decide.json`, bundle 0): high risk
 * blocks, a currency outside USD and EUR is reviewed, 10,000 and over
 * escalates to the CFO, under 10,000 approves. Kept here so the host suites
 * run on the real kernel without the corpus; the corpus suite checks it is
 * still the corpus's own.
 */
export const PAYMENTS = {
  org_id: "6f1c2a52-6a3e-4c1b-9a35-2f8e1f4b7d10",
  bundle: {
    bundle_id: "2f1bb77e-3dda-4a86-87c3-52081f7c3e1c",
    version: "payments-2026.10",
    rules: [
      {
        rule_id: "reject-high-risk",
        name: "REJECT-HIGH-RISK",
        decision_domain: "*",
        when: { field: "context.risk_band", operator: "EQ", value: "high" },
        then: { action: "AUTO_REJECT" },
        enabled: true,
        priority: 300,
      },
      {
        rule_id: "review-currency",
        name: "REVIEW-CURRENCY",
        decision_domain: "*",
        when: {
          all: [
            { field: "context.agent_safe.action.parameters.currency", operator: "EXISTS" },
            {
              field: "context.agent_safe.action.parameters.currency",
              operator: "NOT_IN",
              values: ["USD", "EUR", "usd"],
            },
          ],
        },
        then: { action: "REQUIRE_REVIEW" },
        enabled: true,
        priority: 250,
      },
      {
        rule_id: "escalate-large",
        name: "ESCALATE-LARGE",
        decision_domain: "*",
        when: { field: "amount", operator: "GTE", value: 10000 },
        then: {
          action: "ESCALATE",
          severity: "urgent",
          assignee_role: "CFO",
          sla_minutes: 15,
          authority: {
            reason_codes: ["CFO_APPROVAL_REQUIRED"],
            selector: { kind: "ROLE", role_id: "CFO" },
            verification_requirements: {
              level: "HIGH_CONFIDENCE",
              methods: ["WEBAUTHN", "MOBILE_DEVICE"],
              hardware_pki_required: true,
              disallow_virtual_cameras: true,
            },
            resolution: { quorum: 1, delegation: "DISALLOWED", fallback_role_ids: ["TREASURER"] },
            expires_in_seconds: 600,
          },
        },
        enabled: true,
        priority: 200,
      },
      {
        rule_id: "approve-small",
        name: "APPROVE-SMALL",
        decision_domain: "*",
        when: { field: "amount", operator: "LT", value: 10000 },
        then: { action: "AUTO_APPROVE" },
        enabled: true,
        priority: 100,
      },
    ],
    payload: {},
  },
} as const;

/** The payments bundle, signed with test key 1, valid around `nowMs`. */
export function paymentsRead(nowMs: number, jti = "edge-host-1", exp = nowMs / 1_000 + 86_400) {
  return {
    ok: true,
    signedBundle: signBundle(PAYMENTS.bundle, {
      orgId: PAYMENTS.org_id,
      jti,
      nbf: nowMs / 1_000 - 3_600,
      exp,
    }),
  } as BundleRead;
}

export class FixedSource implements EdgeBundleSource {
  public readonly kind = "url";
  public constructor(public answer: BundleRead) {}
  public async read(): Promise<BundleRead> {
    return this.answer;
  }
}
