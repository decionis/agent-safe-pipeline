import { createHash, createPrivateKey, sign, type KeyObject } from "node:crypto";

/**
 * Bundles signed the way Decionis issues them, with the public test key a
 * `test-keys` build of the edge module trusts (`crates/policy-core`). For the
 * real-module suites only: nothing here is a production key.
 */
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

/** A format-2 bundle (`core_abi: 2`) for `orgId`, valid from `nbf` to `exp` (seconds). */
export function signTestBundle(
  bundle: { readonly bundle_id: string; readonly version: string },
  claims: {
    readonly orgId: string;
    readonly jti: string;
    readonly nbf: number;
    readonly exp: number;
  },
  kid = "decionis-policy-bundle-test-1",
): string {
  const b64 = (text: string): string => Buffer.from(text, "utf8").toString("base64url");
  const header = b64(JSON.stringify({ alg: "EdDSA", typ: "decionis-policy-bundle+jwt", kid }));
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
      core_abi: 2,
      bundle,
    }),
  );
  const input = `${header}.${payload}`;
  return `${input}.${sign(null, Buffer.from(input, "ascii"), testKey()).toString("base64url")}`;
}
