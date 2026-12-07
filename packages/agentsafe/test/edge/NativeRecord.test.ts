import { createHash, createPublicKey, generateKeyPairSync, verify } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  buildNativeRecord,
  EDGE_KERNEL_DECISION,
  nativeRecordCanonical,
  nativeRecordDigest,
  nativeRecordKey,
  NATIVE_KID_PATTERN,
  NativeRecordError,
  type EdgeDecision,
} from "../../src/edge/NativeRecord.js";
import { edgeDecision, RECORD_KEY_PEM } from "../support/EdgeRecords.js";

const SECRET_AMOUNT = "125000";

const sha256 = (text: string): string =>
  `sha256:${createHash("sha256").update(text, "utf8").digest("hex")}`;

function build(decision = edgeDecision(), prev: string | null = null) {
  return buildNativeRecord({
    decision,
    decidedAt: "2026-12-06T10:00:00.000Z",
    tenant: "tenant-synthetic",
    company: "company-synthetic",
    prev,
    key: nativeRecordKey(RECORD_KEY_PEM),
    recordId: "6f1d1c3e-5b4a-4c1e-9a7b-2f3d4e5f6a7b",
  });
}

describe("the edge verdict in the kernel's words", () => {
  it("is the one projection Decionis checks a record against, and cannot be changed", () => {
    // Decionis refuses a record whose kernel decision is not kernelDecide(verdict).
    expect(EDGE_KERNEL_DECISION).toEqual({
      ALLOW: "PROCEED",
      ESCALATE: "ESCALATE",
      BLOCK: "BLOCK",
    });
    expect(Object.isFrozen(EDGE_KERNEL_DECISION)).toBe(true);
    expect(() => {
      (EDGE_KERNEL_DECISION as Record<string, string>)["ALLOW"] = "HOLD";
    }).toThrow();
  });
});

describe("buildNativeRecord", () => {
  it("makes a decionis.native-record/1 edge record with exactly the fields Decionis seals", () => {
    const { record } = build();
    expect(Object.keys(record).sort()).toEqual(
      [
        "action_type",
        "bundle",
        "company",
        "decided_at",
        "facts_digest",
        "kernel_output",
        "mode",
        "platform",
        "prev_record_digest",
        "record_id",
        "schema",
        "signature",
        "subject_digest",
        "tenant",
      ].sort(),
    );
    expect(record).toMatchObject({
      schema: "decionis.native-record/1",
      platform: "edge",
      tenant: "tenant-synthetic",
      company: "company-synthetic",
      action_type: "payment.create",
      kernel_output: {
        decision: "PROCEED",
        checks: [],
        profile: "decide",
        verdict: "ALLOW",
        reason_codes: ["POLICY_ALLOW"],
        evaluation_digest: `sha256:${"e".repeat(64)}`,
      },
      bundle: { id: "bundle-1", version: "policy-2026.12", digest: `sha256:${"b".repeat(64)}` },
      decided_at: "2026-12-06T10:00:00.000Z",
      mode: "enforce",
      prev_record_digest: null,
    });
    expect(record.kernel_output).not.toHaveProperty("decision_domain");
  });

  it("states each verdict with its kernel decision, and a shadow decision as shadow", () => {
    for (const verdict of ["ALLOW", "ESCALATE", "BLOCK"] as const) {
      const { record } = build(edgeDecision({ verdict, mode: "SHADOW" }));
      expect(record.kernel_output.decision).toBe(EDGE_KERNEL_DECISION[verdict]);
      expect(record.mode).toBe("shadow");
    }
  });

  it("digests identifiers only: the subject is the intent, the facts its hash and the evaluation", () => {
    const decision = edgeDecision();
    const { record } = build(decision);
    expect(record.subject_digest).toBe(
      sha256(`{"intent_hash":"${decision.intent_hash}","intent_id":"${decision.intent_id}"}`),
    );
    expect(record.facts_digest).toBe(
      sha256(
        `{"evaluation_digest":"${decision.evaluation_digest}","intent_hash":"${decision.intent_hash}"}`,
      ),
    );
    const text = JSON.stringify(record);
    expect(text).not.toContain(decision.intent_id);
    expect(text).not.toContain(SECRET_AMOUNT);
  });

  it("signs JCS of the record without its signature, with the installation's Ed25519 key", () => {
    const { record, digest } = build();
    const key = nativeRecordKey(RECORD_KEY_PEM);
    const canonical = nativeRecordCanonical(record as unknown as Record<string, unknown>);
    expect(canonical).not.toContain('"signature"');
    expect(canonical.startsWith('{"action_type":')).toBe(true);
    expect(digest).toBe(sha256(canonical));
    expect(nativeRecordDigest(record as unknown as Record<string, unknown>)).toBe(digest);
    expect(record.signature).toMatchObject({ alg: "EdDSA", kid: key.kid });
    expect(record.signature.value).toMatch(/^[\w-]{86}$/);
    const publicKey = createPublicKey({ key: key.publicJwk, format: "jwk" });
    expect(
      verify(
        null,
        Buffer.from(canonical, "utf8"),
        publicKey,
        Buffer.from(record.signature.value, "base64url"),
      ),
    ).toBe(true);
    const tampered = { ...record, tenant: "tenant-other" };
    expect(
      verify(
        null,
        Buffer.from(nativeRecordCanonical(tampered), "utf8"),
        publicKey,
        Buffer.from(record.signature.value, "base64url"),
      ),
    ).toBe(false);
  });

  it("chains on the previous record's digest, which the signature covers", () => {
    const first = build();
    const second = build(edgeDecision({ decision_id: "edge:synthetic-2" }), first.digest);
    expect(second.record.prev_record_digest).toBe(first.digest);
    expect(second.digest).not.toBe(build(edgeDecision({ decision_id: "edge:synthetic-2" })).digest);
  });

  it("refuses a decision on a bundle without its digest claim, or with an action Decionis cannot record", () => {
    const code = (decision: EdgeDecision): string => {
      try {
        build(decision);
        return "";
      } catch (error) {
        return error instanceof NativeRecordError ? error.code : "other";
      }
    };
    expect(code(edgeDecision({ bundle_digest: null }))).toBe("EDGE_RECORD_BUNDLE_DIGEST_MISSING");
    expect(code(edgeDecision({ action_type: "x".repeat(101) }))).toBe(
      "EDGE_RECORD_ACTION_TYPE_INVALID",
    );
    expect(code(edgeDecision({ action_type: " payment.create" }))).toBe(
      "EDGE_RECORD_ACTION_TYPE_INVALID",
    );
    expect(code(edgeDecision({ reason_codes: Array(60).fill("R".repeat(300)) }))).toBe(
      "EDGE_RECORD_TOO_LARGE",
    );
  });
});

describe("nativeRecordKey", () => {
  it("derives a kid Decionis accepts from the key, the same each time, and keeps a configured one", () => {
    const derived = nativeRecordKey(RECORD_KEY_PEM);
    expect(derived.kid).toMatch(/^edge-[0-9a-f]{32}$/);
    expect(derived.kid).toMatch(NATIVE_KID_PATTERN);
    expect(nativeRecordKey(RECORD_KEY_PEM).kid).toBe(derived.kid);
    expect(derived.publicJwk).toEqual({
      kty: "OKP",
      crv: "Ed25519",
      x: expect.stringMatching(/^[\w-]{43}$/),
      kid: derived.kid,
      use: "sig",
      alg: "EdDSA",
    });
    expect(derived.publicJwk).not.toHaveProperty("d");
    expect(nativeRecordKey(RECORD_KEY_PEM, "records-key-1").kid).toBe("records-key-1");
  });

  it("refuses a key that is not Ed25519, and a kid Decionis would refuse", () => {
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 })
      .privateKey.export({ format: "pem", type: "pkcs8" })
      .toString();
    expect(() => nativeRecordKey(rsa)).toThrow("RECORD_KEY_NOT_ED25519");
    expect(() => nativeRecordKey(RECORD_KEY_PEM, "_leading-underscore")).toThrow(
      "RECORD_KEY_ID_INVALID",
    );
  });
});
