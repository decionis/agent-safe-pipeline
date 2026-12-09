import { spawnSync } from "node:child_process";
import { readFile, readdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import type { IssuerAssessment, VerifyResult } from "@decionis/verify";
import { describe, expect, it } from "vitest";

/**
 * Runs every vector of the Decision Dossier v1 specification
 * (spec/dossier/v1, conformance/dossier) through the published verifier,
 * `@decionis/verify`, and holds its result to the one the vector states, so
 * the specification and the verifier cannot drift apart unnoticed. A vector
 * that records a `reference_divergence` is a known disagreement: the verifier
 * must still do what the vector says it was observed to do, and must still
 * disagree with the specification, so a fix on either side fails here until
 * the vector is updated.
 */

interface VerifyModule {
  readonly assessDossierIssuer: (
    dossierPayload: Record<string, unknown>,
    verifiedArtifactPaths?: ReadonlySet<string>,
  ) => IssuerAssessment;
  readonly jcsCanonicalize: (value: unknown) => string;
  readonly stableJsonStringify: (value: unknown) => string;
  readonly verifyDossierProofBundle: (input: {
    dossier_payload: Record<string, unknown>;
    public_jwks?: unknown;
  }) => VerifyResult;
}

// Load the package's shipped module, as the corpus test does.
const { assessDossierIssuer, jcsCanonicalize, stableJsonStringify, verifyDossierProofBundle } =
  (await import(
    new URL("../../../../node_modules/@decionis/verify/dist/index.js", import.meta.url).href
  )) as VerifyModule;

const REPOSITORY_ROOT = new URL("../../../../", import.meta.url);
const CONFORMANCE = new URL("conformance/dossier/", REPOSITORY_ROOT);
const VECTORS = new URL("vectors/", CONFORMANCE);
const LEGACY = "DECIONIS_SORTED_JSON_V1";
const JCS = "RFC8785/JCS";
const PATHS: Record<string, string> = {
  portable_artifact: "/portable_artifact",
  inputs_snapshot: "/inputs_snapshot",
  json_ld: "/linked_data/document",
  execution_binding: "/execution_binding",
};

interface Failure {
  readonly at: string;
  readonly reason: string;
}

interface Outcome {
  readonly signatures_valid: boolean;
  readonly execution_coverage: boolean;
  readonly verified_artifact_paths: readonly string[];
}

interface Expectation extends Outcome {
  readonly result: "VERIFIED" | "NOT_VERIFIED";
  readonly reason: string | null;
  readonly failures: readonly Failure[];
  readonly proof_bundle_available: boolean;
  readonly execution_eligible: boolean;
  readonly signed_verdict: string | null;
  readonly issuer?: { readonly signed_tier: string | null; readonly signature_covered: boolean };
}

interface ArtifactFact {
  readonly document_path: string;
  readonly canonicalization_profile: string;
  readonly canonical_json?: string;
  readonly refused?: string;
}

interface DossierVector {
  readonly profile: string;
  readonly vector: string;
  readonly group: string;
  readonly jwks: unknown;
  readonly expect: Expectation;
  readonly artifacts?: readonly ArtifactFact[];
  readonly reference_divergence?: {
    readonly implementation: string;
    readonly finding: string;
    readonly observed: Outcome;
  };
  readonly dossier_payload: Record<string, unknown>;
}

interface CanonicalizationCase {
  readonly name: string;
  readonly input: string;
  readonly expect: Record<string, { canonical_json?: string; sha256?: string; refused?: string }>;
  readonly reference_divergence?: {
    readonly observed: Record<string, { canonical_json: string }>;
  };
}

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

/** The verifier reports an absent and an ambiguous key alike. */
function keyReason(reason: string): string {
  return reason === "KEY_NOT_FOUND" || reason === "KEY_AMBIGUOUS" ? "KEY_NOT_SELECTED" : reason;
}

/** The verifier's failed checks, in the specification's failure codes. */
function failuresOf(result: VerifyResult): Failure[] {
  const failures: Failure[] = [];
  const refused = new Set<string>();
  for (const check of result.checks) {
    if (check.verified || check.key === "proof_bundle:required_artifacts") continue;
    if (check.key === "proof_bundle") {
      failures.push({
        at: "proof_bundle",
        reason: result.available ? "PROOF_BUNDLE_MALFORMED" : "PROOF_BUNDLE_ABSENT",
      });
    } else if (check.key === "public_jwks") {
      failures.push({ at: "jwks", reason: "JWKS_MALFORMED" });
    } else if (check.key === "public_key") {
      failures.push({
        at: "key",
        reason: check.detail.startsWith("No Ed25519 public key matched")
          ? "KEY_NOT_SELECTED"
          : "KEY_UNUSABLE",
      });
    } else {
      const [kind = "", aspect] = check.key.split(":");
      const at = PATHS[kind] ?? kind;
      if (aspect === "document") failures.push({ at, reason: "DOCUMENT_ABSENT" });
      else if (aspect === "sha256" && check.detail.includes("is not valid for")) {
        refused.add(at);
        failures.push({ at, reason: "CANONICALIZATION_REFUSED" });
      } else if (aspect === "sha256") failures.push({ at, reason: "DIGEST_MISMATCH" });
      else if (aspect === "signature" && !refused.has(at)) {
        failures.push({ at, reason: "SIGNATURE_INVALID" });
      }
    }
  }
  return failures;
}

type Schema = Record<string, unknown> | boolean;

/**
 * The JSON Schema 2020-12 keywords spec/dossier/v1/schema.json uses, and no
 * others: enough to hold the schema to the vectors without a dependency.
 */
function conforms(root: Record<string, unknown>, schema: Schema, value: unknown): boolean {
  if (typeof schema === "boolean") return schema;
  const s = schema;
  const ref = s["$ref"] as string | undefined;
  if (ref) {
    const name = ref.replace("#/$defs/", "");
    if (!conforms(root, record(root["$defs"])[name] as Schema, value)) return false;
  }
  const typeOf = (item: unknown): string =>
    item === null
      ? "null"
      : Array.isArray(item)
        ? "array"
        : Number.isInteger(item)
          ? "integer"
          : typeof item;
  if (s["type"] !== undefined) {
    const types = ([] as unknown[]).concat(s["type"]);
    const actual = typeOf(value);
    if (!types.includes(actual) && !(actual === "integer" && types.includes("number"))) {
      return false;
    }
  }
  if ("const" in s && JSON.stringify(s["const"]) !== JSON.stringify(value)) return false;
  if (s["enum"] && !(s["enum"] as unknown[]).some((item) => item === value)) return false;
  if (typeof value === "string") {
    if (typeof s["minLength"] === "number" && value.length < s["minLength"]) return false;
    if (typeof s["maxLength"] === "number" && value.length > s["maxLength"]) return false;
    if (typeof s["pattern"] === "string" && !new RegExp(s["pattern"], "u").test(value)) {
      return false;
    }
  }
  if (typeof value === "number") {
    if (typeof s["minimum"] === "number" && value < s["minimum"]) return false;
    if (typeof s["maximum"] === "number" && value > s["maximum"]) return false;
  }
  if (Array.isArray(value)) {
    if (typeof s["minItems"] === "number" && value.length < s["minItems"]) return false;
    if (typeof s["maxItems"] === "number" && value.length > s["maxItems"]) return false;
    if (s["uniqueItems"] === true) {
      if (new Set(value.map((item) => JSON.stringify(item))).size !== value.length) return false;
    }
    if (
      s["items"] !== undefined &&
      !value.every((item) => conforms(root, s["items"] as Schema, item))
    ) {
      return false;
    }
  }
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const object = value as Record<string, unknown>;
    const properties = record(s["properties"]);
    for (const key of (s["required"] as string[] | undefined) ?? []) {
      if (!Object.prototype.hasOwnProperty.call(object, key)) return false;
    }
    for (const [key, item] of Object.entries(object)) {
      if (key in properties) {
        if (!conforms(root, properties[key] as Schema, item)) return false;
      } else if (s["additionalProperties"] !== undefined) {
        if (!conforms(root, s["additionalProperties"] as Schema, item)) return false;
      }
    }
  }
  const all = (s["allOf"] as Schema[] | undefined) ?? [];
  if (!all.every((item) => conforms(root, item, value))) return false;
  if (s["anyOf"] && !(s["anyOf"] as Schema[]).some((item) => conforms(root, item, value))) {
    return false;
  }
  if (
    s["oneOf"] &&
    (s["oneOf"] as Schema[]).filter((item) => conforms(root, item, value)).length !== 1
  ) {
    return false;
  }
  if (s["not"] !== undefined && conforms(root, s["not"] as Schema, value)) return false;
  if (s["if"] !== undefined) {
    const branch = conforms(root, s["if"] as Schema, value) ? s["then"] : s["else"];
    if (branch !== undefined && !conforms(root, branch as Schema, value)) return false;
  }
  return true;
}

async function readJson<T>(url: URL): Promise<T> {
  return JSON.parse(await readFile(url, "utf8")) as T;
}

const files = (await readdir(VECTORS)).filter((name) => name.endsWith(".json")).sort();
const vectors = await Promise.all(
  files.map(async (name) => await readJson<DossierVector>(new URL(name, VECTORS))),
);

describe("Decision Dossier v1 specification vectors", () => {
  it("covers the accepted and refused cases the specification names", () => {
    const names = new Set(vectors.map(({ vector }) => vector));
    for (const name of [
      "allow",
      "block",
      "escalate",
      "execution-bound-owned-issuer",
      "profile-legacy-declared",
      "profile-jcs-every-artifact",
      "artifact-mutated",
      "digest-mismatch",
      "signature-unrelated-key",
      "key-id-absent",
      "jwks-duplicate-kid",
      "jwk-wrong-kty",
      "jwk-wrong-crv",
      "jwk-private-member",
      "execution-binding-missing",
      "execution-binding-unsigned",
      "projection-authority-evidence-contradicts",
      "profile-mismatch-jcs-bytes-declared-legacy",
      "legacy-number-serialization",
    ]) {
      expect(names.has(name), name).toBe(true);
    }
    expect(vectors.filter(({ group }) => group === "accept").length).toBeGreaterThanOrEqual(10);
    expect(vectors.filter(({ group }) => group !== "accept").length).toBeGreaterThanOrEqual(30);
  });

  it.each(vectors.map((vector) => [vector.vector, vector] as const))(
    "%s: @decionis/verify reaches the stated result",
    (_name, vector) => {
      expect(vector.profile).toBe("decionis.decision-dossier/1");
      const result = verifyDossierProofBundle({
        dossier_payload: vector.dossier_payload,
        public_jwks: vector.jwks,
      });
      const paths = result.verified_artifact_paths ?? [];
      const observed: Outcome = {
        signatures_valid: result.verified,
        execution_coverage: result.required_artifact_coverage_verified === true,
        verified_artifact_paths: paths,
      };

      if (vector.reference_divergence) {
        // A recorded finding: the verifier does what was observed, and that is
        // still not what the specification requires.
        expect(vector.reference_divergence.implementation).toBe("@decionis/verify@0.7.0");
        expect(observed).toEqual(vector.reference_divergence.observed);
        expect(observed.signatures_valid).not.toBe(vector.expect.signatures_valid);
        return;
      }

      const expected = vector.expect;
      expect(observed).toEqual({
        signatures_valid: expected.signatures_valid,
        execution_coverage: expected.execution_coverage,
        verified_artifact_paths: expected.verified_artifact_paths,
      });
      expect(expected.result).toBe(expected.signatures_valid ? "VERIFIED" : "NOT_VERIFIED");
      expect(result.available).toBe(expected.proof_bundle_available);

      const failures = failuresOf(result);
      expect(failures).toEqual(
        expected.failures.map(({ at, reason }) => ({ at, reason: keyReason(reason) })),
      );
      expect(
        failures[0]?.reason ??
          (observed.execution_coverage ? null : "EXECUTION_COVERAGE_INCOMPLETE"),
      ).toBe(expected.reason === null ? null : keyReason(expected.reason));

      const verified = new Set(paths);
      expect(
        result.verified &&
          result.required_artifact_coverage_verified === true &&
          verified.has("/execution_binding"),
      ).toBe(expected.execution_eligible);
      const claims = record(
        record(vector.dossier_payload["portable_artifact"])["machine_readable"],
      );
      const signedVerdict =
        verified.has("/portable_artifact") && claims["protocol_version"] === "1.1"
          ? ((claims["verdict"] as string | undefined) ?? null)
          : null;
      expect(signedVerdict).toBe(expected.signed_verdict);

      if (expected.issuer) {
        const issuer = assessDossierIssuer(vector.dossier_payload, verified);
        expect({
          signed_tier: issuer.signature_covered ? issuer.tier : null,
          signature_covered: issuer.signature_covered,
        }).toEqual(expected.issuer);
      }

      // The canonical bytes the vector pins are the verifier's, artifact by artifact.
      for (const artifact of vector.artifacts ?? []) {
        if (artifact.canonical_json === undefined) continue;
        const document = artifact.document_path
          .split("/")
          .slice(1)
          .reduce<unknown>((current, segment) => record(current)[segment], vector.dossier_payload);
        const canonical =
          artifact.canonicalization_profile === JCS
            ? jcsCanonicalize(document)
            : stableJsonStringify(document);
        expect(canonical, `${vector.vector} ${artifact.document_path}`).toBe(
          artifact.canonical_json,
        );
      }
    },
  );

  it("holds schema.json to the vectors", async () => {
    const schema = await readJson<Record<string, unknown>>(
      new URL("spec/dossier/v1/schema.json", REPOSITORY_ROOT),
    );
    const at = (name: string): Schema => ({ $ref: `#/$defs/${name}` });
    // Refusals the schema cannot state; the README does (§5).
    const beyondTheSchema = new Set(["rotation-active-key-mismatch", "artifact-kind-duplicated"]);
    for (const vector of vectors) {
      const payload = vector.dossier_payload;
      const bundle = record(payload["integrity"])["proof_bundle"];
      const stop = vector.expect.failures[0];
      if (bundle !== undefined) {
        const refused =
          stop?.reason === "PROOF_BUNDLE_MALFORMED" && !beyondTheSchema.has(vector.vector);
        expect(conforms(schema, at("proof_bundle"), bundle), vector.vector).toBe(!refused);
      }
      const jwksRefused = stop?.at === "jwks";
      expect(conforms(schema, at("jwks"), vector.jwks), vector.vector).toBe(!jwksRefused);
      if (vector.group === "accept") {
        expect(conforms(schema, schema, payload), vector.vector).toBe(true);
        const keyId = record(bundle)["key_id"];
        const candidates = (record(vector.jwks)["keys"] as unknown[]).filter(
          (key) => record(key)["kid"] === keyId && conforms(schema, at("dossier_jwk"), key),
        );
        expect(candidates, vector.vector).toHaveLength(1);
      }
    }
    const byName = new Map(vectors.map((vector) => [vector.vector, vector]));
    const binding = (name: string) => byName.get(name)?.dossier_payload["execution_binding"];
    expect(conforms(schema, at("execution_binding"), binding("allow"))).toBe(true);
    expect(
      conforms(schema, at("execution_binding"), binding("execution-binding-unknown-member")),
    ).toBe(false);
    const evidence = (name: string) => byName.get(name)?.dossier_payload["authority_evidence"];
    expect(conforms(schema, at("authority_evidence"), evidence("allow"))).toBe(true);
    expect(conforms(schema, at("authority_evidence"), evidence("block"))).toBe(true);
  });

  it("canonicalizes every canonicalization case as the vectors pin it", async () => {
    const file = await readJson<{ cases: CanonicalizationCase[] }>(
      new URL("canonicalization.json", CONFORMANCE),
    );
    expect(file.cases.length).toBeGreaterThanOrEqual(7);
    for (const testCase of file.cases) {
      const value: unknown = JSON.parse(testCase.input);
      for (const [profile, canonicalizer] of [
        [LEGACY, stableJsonStringify],
        [JCS, jcsCanonicalize],
      ] as const) {
        const expected = testCase.expect[profile];
        const divergent = testCase.reference_divergence?.observed[profile];
        if (divergent) {
          expect(canonicalizer(value), `${testCase.name} ${profile}`).toBe(
            divergent.canonical_json,
          );
          expect(expected?.refused, `${testCase.name} ${profile}`).toBeTypeOf("string");
        } else if (expected?.refused) {
          expect(() => canonicalizer(value), `${testCase.name} ${profile}`).toThrow();
        } else {
          expect(canonicalizer(value), `${testCase.name} ${profile}`).toBe(
            expected?.canonical_json,
          );
        }
      }
    }
  });

  it("regenerates byte-identical vectors from the published corpus key", () => {
    const result = spawnSync(process.execPath, ["scripts/GenerateDossierVectors.mjs", "--check"], {
      cwd: fileURLToPath(REPOSITORY_ROOT),
      encoding: "utf8",
    });
    expect(result.stderr).toBe("");
    expect(result.status).toBe(0);
    expect(result.stdout).toContain(`Verified ${files.length} reproducible dossier specification`);
  });
});
