import { readFileSync } from "node:fs";
import type { KernelJwks } from "@decionis/agent-safe-pipeline";

/** Why an operator's trust-anchor file was refused: a reason naming a key by position or kid, never key material. */
export class BundleTrustAnchorsInvalid extends Error {
  public constructor(public readonly reason: string) {
    super(reason);
    this.name = "BundleTrustAnchorsInvalid";
  }
}

/** The most keys a set may hold; each kid is named in the startup line. */
const MAX_KEYS = 100;

/** A kid as the startup line logs it: no space, no control character, no quote. */
const KID = /^[\w.:-]{1,200}$/;

/**
 * An operator's policy-bundle JWKS for the `kernel` engine
 * (`*_EDGE_BUNDLE_JWKS_PATH`): the keys that REPLACE the keys the kernel
 * pins. Never merged with them, so a key the operator no longer trusts cannot
 * come back through the pinned set; an operator who wants both lists both.
 *
 * The file is checked here under the kernel's own rules for a trust anchor
 * (`KeySet::from_jwks` plus "not empty"), so a refusal names the precise
 * reason, and the kernel checks the set again when it is made. A file that
 * cannot be used is a refusal to start: never the pinned keys instead.
 */
export class BundleTrustAnchors {
  private constructor(
    public readonly path: string,
    public readonly jwks: KernelJwks,
    /** The kids, in file order, for the startup log line. */
    public readonly kids: readonly string[],
  ) {}

  /** Reads and checks the file at `path`; throws {@link BundleTrustAnchorsInvalid}. */
  public static read(path: string): BundleTrustAnchors {
    let text: string;
    try {
      text = readFileSync(path, "utf8");
    } catch (error) {
      const code = (error as { readonly code?: unknown } | null)?.code;
      throw new BundleTrustAnchorsInvalid(
        code === "ENOENT"
          ? "no such file"
          : `unreadable${typeof code === "string" && /^E[A-Z]+$/.test(code) ? `: ${code}` : ""}`,
      );
    }
    return BundleTrustAnchors.parse(path, text);
  }

  /** Checks a JWKS document's text; `path` is only what it is logged under. */
  public static parse(path: string, text: string): BundleTrustAnchors {
    let value: unknown;
    try {
      value = JSON.parse(text);
    } catch {
      throw new BundleTrustAnchorsInvalid("not JSON");
    }
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
      throw new BundleTrustAnchorsInvalid("not a JWKS object");
    }
    const keys = (value as { readonly keys?: unknown }).keys;
    if (!Array.isArray(keys)) throw new BundleTrustAnchorsInvalid("not a JWKS: no keys array");
    if (keys.length === 0) throw new BundleTrustAnchorsInvalid("no keys");
    if (keys.length > MAX_KEYS) {
      throw new BundleTrustAnchorsInvalid(`more than ${MAX_KEYS} keys`);
    }
    const kids: string[] = [];
    const copies: Readonly<Record<string, unknown>>[] = [];
    keys.forEach((entry: unknown, index) => {
      const label = `key ${index + 1}`;
      if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
        throw new BundleTrustAnchorsInvalid(`${label}: not an object`);
      }
      const key = entry as Readonly<Record<string, unknown>>;
      if (typeof key["kid"] !== "string" || key["kid"] === "") {
        throw new BundleTrustAnchorsInvalid(`${label}: kid must be a non-empty string`);
      }
      const kid = key["kid"];
      if (!KID.test(kid)) {
        throw new BundleTrustAnchorsInvalid(
          `${label}: kid must be at most 200 letters, digits, '.', ':', '_' and '-'`,
        );
      }
      const named = `${label} (${kid})`;
      if (kids.includes(kid)) throw new BundleTrustAnchorsInvalid(`${named}: duplicate kid`);
      if (key["kty"] !== "OKP" || key["crv"] !== "Ed25519") {
        throw new BundleTrustAnchorsInvalid(`${named}: only OKP/Ed25519 keys are accepted`);
      }
      if (Object.hasOwn(key, "d")) {
        throw new BundleTrustAnchorsInvalid(`${named}: a private key; give the public key only`);
      }
      if (Object.hasOwn(key, "use") && key["use"] !== "sig") {
        throw new BundleTrustAnchorsInvalid(`${named}: use must be sig`);
      }
      if (Object.hasOwn(key, "alg") && key["alg"] !== "EdDSA") {
        throw new BundleTrustAnchorsInvalid(`${named}: alg must be EdDSA`);
      }
      const x = key["x"];
      if (
        typeof x !== "string" ||
        !/^[\w-]+$/.test(x) ||
        Buffer.from(x, "base64url").length !== 32
      ) {
        throw new BundleTrustAnchorsInvalid(`${named}: x must be a 32-byte base64url public key`);
      }
      kids.push(kid);
      copies.push(Object.freeze({ ...key }));
    });
    return new BundleTrustAnchors(
      path,
      Object.freeze({ keys: Object.freeze(copies) }),
      Object.freeze(kids),
    );
  }
}
