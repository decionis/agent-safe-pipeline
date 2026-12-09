import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PolicyKernelTesting } from "@decionis/policy-kernel/testing";
import { describe, expect, it } from "vitest";
import {
  BundleTrustAnchors,
  BundleTrustAnchorsInvalid,
} from "../../src/edge/BundleTrustAnchors.js";

const operator = PolicyKernelTesting.signer("operator-policy-bundle-1", "operator key 1");
const second = PolicyKernelTesting.signer("operator-policy-bundle-2", "operator key 2");

function file(contents: string): string {
  const path = join(mkdtempSync(join(tmpdir(), "trust-anchors-")), "bundle-jwks.json");
  writeFileSync(path, contents);
  return path;
}

function refusal(contents: unknown): string {
  const text = typeof contents === "string" ? contents : JSON.stringify(contents);
  try {
    BundleTrustAnchors.read(file(text));
  } catch (error) {
    expect(error).toBeInstanceOf(BundleTrustAnchorsInvalid);
    return (error as BundleTrustAnchorsInvalid).reason;
  }
  throw new Error("the set was accepted");
}

describe("BundleTrustAnchors", () => {
  it("reads an operator's Ed25519 public keys, with their kids in file order", () => {
    const path = file(JSON.stringify({ keys: [operator.jwk, second.jwk] }));
    const anchors = BundleTrustAnchors.read(path);
    expect(anchors.path).toBe(path);
    expect(anchors.kids).toEqual(["operator-policy-bundle-1", "operator-policy-bundle-2"]);
    expect(anchors.jwks).toEqual({ keys: [operator.jwk, second.jwk] });
    expect(Object.isFrozen(anchors.jwks.keys[0])).toBe(true);
    // `use` and `alg` are optional.
    const bare = Object.fromEntries(
      Object.entries(operator.jwk).filter(([name]) => name !== "use" && name !== "alg"),
    );
    expect(
      BundleTrustAnchors.parse("/etc/jwks.json", JSON.stringify({ keys: [bare] })).kids,
    ).toEqual(["operator-policy-bundle-1"]);
  });

  it("refuses a file it cannot read or parse", () => {
    expect(() => BundleTrustAnchors.read("/nonexistent/bundle-jwks.json")).toThrow(
      new BundleTrustAnchorsInvalid("no such file"),
    );
    const directory = mkdtempSync(join(tmpdir(), "trust-anchors-"));
    expect(() => BundleTrustAnchors.read(directory)).toThrow(
      new BundleTrustAnchorsInvalid("unreadable: EISDIR"),
    );
    expect(refusal("{ not json")).toBe("not JSON");
    expect(refusal("")).toBe("not JSON");
    expect(refusal([operator.jwk])).toBe("not a JWKS object");
    expect(refusal(null)).toBe("not a JWKS object");
    expect(refusal({ keys: operator.jwk })).toBe("not a JWKS: no keys array");
  });

  it("refuses an empty set: the anchors replace the pinned keys, so none would verify nothing", () => {
    expect(refusal({ keys: [] })).toBe("no keys");
  });

  it("refuses a duplicate kid, even for the same key", () => {
    expect(refusal({ keys: [operator.jwk, operator.jwk] })).toBe(
      "key 2 (operator-policy-bundle-1): duplicate kid",
    );
    expect(refusal({ keys: [operator.jwk, { ...second.jwk, kid: operator.kid }] })).toBe(
      "key 2 (operator-policy-bundle-1): duplicate kid",
    );
  });

  it("refuses any key that is not an Ed25519 public key", () => {
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({
      format: "jwk",
    });
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({
      format: "jwk",
    });
    const x25519 = generateKeyPairSync("x25519").publicKey.export({ format: "jwk" });
    for (const [key, reason] of [
      [{ ...rsa, kid: "rsa-1" }, "key 1 (rsa-1): only OKP/Ed25519 keys are accepted"],
      [{ ...ec, kid: "ec-1" }, "key 1 (ec-1): only OKP/Ed25519 keys are accepted"],
      [{ ...x25519, kid: "x-1" }, "key 1 (x-1): only OKP/Ed25519 keys are accepted"],
      [{ ...operator.jwk, alg: "ES256" }, "key 1 (operator-policy-bundle-1): alg must be EdDSA"],
      [{ ...operator.jwk, use: "enc" }, "key 1 (operator-policy-bundle-1): use must be sig"],
      [
        { ...operator.jwk, x: "not-a-key" },
        "key 1 (operator-policy-bundle-1): x must be a 32-byte base64url public key",
      ],
      [
        { ...operator.jwk, x: undefined },
        "key 1 (operator-policy-bundle-1): x must be a 32-byte base64url public key",
      ],
      ["not a key", "key 1: not an object"],
      [{ ...operator.jwk, kid: "" }, "key 1: kid must be a non-empty string"],
      [
        { ...operator.jwk, kid: "two words" },
        "key 1: kid must be at most 200 letters, digits, '.', ':', '_' and '-'",
      ],
    ] as const) {
      expect(refusal({ keys: [key] })).toBe(reason);
    }
  });

  it("refuses a private key, and never repeats key material in the reason", () => {
    const privateJwk = operator.privateKey.export({ format: "jwk" });
    const reason = refusal({ keys: [{ ...privateJwk, kid: operator.kid }] });
    expect(reason).toBe(
      "key 1 (operator-policy-bundle-1): a private key; give the public key only",
    );
    expect(reason).not.toContain(String(privateJwk.d));
    expect(reason).not.toContain(String(privateJwk.x));
  });

  it("refuses more keys than the startup line names", () => {
    const keys = Array.from(
      { length: 101 },
      (_, index) => PolicyKernelTesting.signer(`operator-${index}`, `seed ${index}`).jwk,
    );
    expect(refusal({ keys })).toBe("more than 100 keys");
    expect(
      BundleTrustAnchors.parse("/etc/jwks.json", JSON.stringify({ keys: keys.slice(0, 100) })).kids,
    ).toHaveLength(100);
  });
});
