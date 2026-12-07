import { generateKeyPairSync } from "node:crypto";
import type { EdgeDecision } from "../../src/edge/NativeRecord.js";

/** A synthetic installation record key, PKCS#8 PEM, made once per test run. */
export const RECORD_KEY_PEM = generateKeyPairSync("ed25519")
  .privateKey.export({ format: "pem", type: "pkcs8" })
  .toString();

/** One `EDGE_DECISION` line's fields, on a bundle that carries its digest claim. */
export function edgeDecision(overrides: Partial<EdgeDecision> = {}): EdgeDecision {
  return {
    event: "EDGE_DECISION",
    mode: "ENFORCEMENT",
    intent_id: "intent-synthetic-1",
    intent_hash: `sha256:${"a".repeat(64)}`,
    action_type: "payment.create",
    decision_id: "edge:synthetic-1",
    verdict: "ALLOW",
    reason_codes: ["POLICY_ALLOW"],
    policy_version: "policy-2026.12",
    bundle_id: "bundle-1",
    bundle_digest: `sha256:${"b".repeat(64)}`,
    kid: "decionis-policy-bundle-test-v1",
    jti: "jti-1",
    evaluation_digest: `sha256:${"e".repeat(64)}`,
    delegated: false,
    ...overrides,
  };
}
