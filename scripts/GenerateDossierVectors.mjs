/**
 * Generates the Decision Dossier v1 specification vectors in
 * conformance/dossier/: one self-contained JSON file per verification case
 * under vectors/, and the canonicalization cases in canonicalization.json.
 *
 * Every case starts from a dossier of the synthetic corpus in dossiers/vectors/
 * and changes one thing. Signatures are made with the deliberately published
 * synthetic corpus key (dossiers/synthetic-corpus-private.jwk.json), or, where
 * a case needs a second key, with one derived from a published seed string, so
 * anyone can regenerate every byte. Nothing here is, or was derived from, a
 * production or sandbox dossier.
 *
 * The expected results are computed by this script's own reading of
 * spec/dossier/v1/README.md (canonicalization, key selection, per-artifact
 * checks), or stated per case where the step is a refusal of the whole bundle
 * or key set, or the execution-coverage result. Nothing is computed by
 * `@decionis/verify`: the repository test runs every vector through it and
 * compares. Where the two disagree on purpose, the case records the finding
 * and what `@decionis/verify` was observed to do (`reference_divergence`).
 *
 *   node scripts/GenerateDossierVectors.mjs [--check]
 */
import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import { format, resolveConfig } from "prettier";

const ROOT = new URL("../", import.meta.url);
const CORPUS = new URL("dossiers/", ROOT);
const OUT = new URL("conformance/dossier/", ROOT);
const VECTORS = new URL("vectors/", OUT);
const CANONICALIZATION_FILE = new URL("canonicalization.json", OUT);

const PROFILE = "decionis.decision-dossier/1";
const LEGACY = "DECIONIS_SORTED_JSON_V1";
const JCS = "RFC8785/JCS";
const KEY_ID = "agent-safe-synthetic-dossier-corpus-v1";
const PREVIOUS_KEY_ID = "agent-safe-synthetic-dossier-corpus-v0";
const OTHER_KEY_ID = "agent-safe-synthetic-dossier-unrelated-v1";
/** The second key is derived from this published string, so it is no secret. */
const SECOND_KEY_SEED = "agent-safe-synthetic-dossier-second-key-v1";
const REFERENCE = "@decionis/verify@0.7.0";

// ---------------------------------------------------------------------------
// JSON text with number literals kept exactly as written.

/** A number literal written into the vector text verbatim, e.g. `1.0` or `1e400`. */
class Raw {
  constructor(text) {
    this.text = text;
  }
}

/** Serializes a tree to JSON text in member insertion order, keeping Raw literals. */
function write(value) {
  if (value instanceof Raw) return value.text;
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(write).join(",")}]`;
  return `{${Object.keys(value)
    .map((key) => `${JSON.stringify(key)}:${write(value[key])}`)
    .join(",")}}`;
}

/** The value a checker sees: the tree's JSON text, parsed. */
const parsed = (tree) => JSON.parse(write(tree));

/** A deep copy that keeps Raw literals and own `__proto__` members. */
function clone(value) {
  if (value instanceof Raw) return new Raw(value.text);
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map(clone);
  const copy = {};
  for (const key of Object.keys(value)) {
    Object.defineProperty(copy, key, {
      value: clone(value[key]),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return copy;
}

// ---------------------------------------------------------------------------
// The two canonicalization profiles, as spec/dossier/v1/README.md §4 states
// them. A refusal throws a Refusal carrying the spec's code.

class Refusal extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

const ARRAY_INDEX = /^(?:0|[1-9]\d*)$/;
const isArrayIndex = (key) => ARRAY_INDEX.test(key) && Number(key) <= 4_294_967_294;
/** UTF-16 code unit order, which is what `Array.prototype.sort` compares. */
const byCodeUnit = (left, right) => (left < right ? -1 : left > right ? 1 : 0);

function legacyKeyOrder(keys) {
  const indices = keys.filter(isArrayIndex).sort((left, right) => Number(left) - Number(right));
  const others = keys.filter((key) => !isArrayIndex(key)).sort(byCodeUnit);
  return [...indices, ...others];
}

function number(value) {
  if (!Number.isFinite(value)) throw new Refusal("NON_FINITE_NUMBER");
  // ECMAScript Number::toString, which is also RFC 8785 §3.2.2.3.
  return JSON.stringify(value);
}

function hasLoneSurrogate(text) {
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = text.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/** Decionis sorted JSON v1, as a conforming checker computes it. */
function legacy(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") return number(value);
  if (Array.isArray(value)) return `[${value.map(legacy).join(",")}]`;
  const keys = Object.keys(value);
  if (keys.includes("__proto__")) throw new Refusal("PROTO_MEMBER");
  return `{${legacyKeyOrder(keys)
    .map((key) => `${JSON.stringify(key)}:${legacy(value[key])}`)
    .join(",")}}`;
}

/**
 * Decionis sorted JSON v1 as the Decionis issuer and `@decionis/verify` 0.7.0
 * compute it: a member named `__proto__` is dropped and a non-finite number is
 * written `null`. Used only to sign the cases that pin that divergence.
 */
function legacyAsIssued(value) {
  if (typeof value === "number" && !Number.isFinite(value)) return "null";
  if (value === null || typeof value !== "object") return legacy(value);
  if (Array.isArray(value)) return `[${value.map(legacyAsIssued).join(",")}]`;
  const keys = Object.keys(value).filter((key) => key !== "__proto__");
  return `{${legacyKeyOrder(keys)
    .map((key) => `${JSON.stringify(key)}:${legacyAsIssued(value[key])}`)
    .join(",")}}`;
}

/** RFC 8785 JSON Canonicalization Scheme. */
function jcs(value) {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "string") {
    if (hasLoneSurrogate(value)) throw new Refusal("LONE_SURROGATE");
    return JSON.stringify(value);
  }
  if (typeof value === "number") return number(value);
  if (Array.isArray(value)) return `[${value.map(jcs).join(",")}]`;
  return `{${Object.keys(value)
    .sort(byCodeUnit)
    .map((key) => {
      if (hasLoneSurrogate(key)) throw new Refusal("LONE_SURROGATE");
      return `${JSON.stringify(key)}:${jcs(value[key])}`;
    })
    .join(",")}}`;
}

const canonicalize = (profile, value) => (profile === JCS ? jcs(value) : legacy(value));
const issuedBytes = (profile, value) => (profile === JCS ? jcs(value) : legacyAsIssued(value));
const sha256 = (text) => createHash("sha256").update(text, "utf8").digest("hex");

// ---------------------------------------------------------------------------
// Keys.

const corpusPrivateJwk = JSON.parse(
  await readFile(new URL("synthetic-corpus-private.jwk.json", CORPUS), "utf8"),
);
const corpusKey = createPrivateKey({ key: corpusPrivateJwk, format: "jwk" });
const corpusPublic = JSON.parse(await readFile(new URL("corpus-jwks.json", CORPUS), "utf8"))
  .keys[0];

// PKCS #8 wrapping of a raw Ed25519 seed (RFC 8410).
const secondKey = createPrivateKey({
  key: Buffer.concat([
    Buffer.from("302e020100300506032b657004220420", "hex"),
    createHash("sha256").update(SECOND_KEY_SEED, "utf8").digest(),
  ]),
  format: "der",
  type: "pkcs8",
});
const secondX = createPublicKey(secondKey).export({ format: "jwk" }).x;
const okp = (kid, x) => ({ kty: "OKP", crv: "Ed25519", x, alg: "EdDSA", use: "sig", kid });
const corpusJwk = okp(KEY_ID, corpusPublic.x);
const corpusJwks = { keys: [corpusJwk] };

const signWith = (key, bytes) => sign(null, Buffer.from(bytes, "utf8"), key).toString("base64url");

// ---------------------------------------------------------------------------
// Base dossiers from the synthetic corpus.

async function corpusPayload(name) {
  const vector = JSON.parse(await readFile(new URL(`vectors/${name}.json`, CORPUS), "utf8"));
  return vector.dossier_payload;
}
const BASE = {
  allow: await corpusPayload("allow"),
  block: await corpusPayload("block"),
  escalate: await corpusPayload("escalate"),
  owned: await corpusPayload("owned-execution-bound"),
};
const base = (name) => clone(BASE[name]);
const bundleOf = (tree) => tree.integrity.proof_bundle;
const artifactAt = (tree, path) => bundleOf(tree).artifacts.find((a) => a.document_path === path);
const removeArtifact = (tree, path) => {
  const bundle = bundleOf(tree);
  bundle.artifacts = bundle.artifacts.filter((artifact) => artifact.document_path !== path);
};

function resolvePointer(root, pointer) {
  let current = root;
  for (const raw of pointer.split("/").slice(1)) {
    const segment = raw.replaceAll("~1", "/").replaceAll("~0", "~");
    if (current === null || typeof current !== "object" || Array.isArray(current)) return undefined;
    if (!Object.prototype.hasOwnProperty.call(current, segment)) return undefined;
    current = current[segment];
  }
  return current;
}

/**
 * Re-signs the named artifacts (all, by default) over the bytes the issuer
 * produces under each artifact's declared profile. `bytes` overrides the bytes
 * signed for a path, for the cases that sign the wrong ones on purpose.
 */
function reseal(tree, { paths, key = corpusKey, bytes = {} } = {}) {
  const value = parsed(tree);
  for (const artifact of bundleOf(tree).artifacts) {
    if (paths && !paths.includes(artifact.document_path)) continue;
    const document = resolvePointer(value, artifact.document_path);
    const profile = artifact.canonicalization_profile ?? LEGACY;
    const signed = bytes[artifact.document_path]?.(document) ?? issuedBytes(profile, document);
    artifact.canonical_document_sha256 = sha256(signed);
    artifact.signature = signWith(key, signed);
  }
  return tree;
}

/** Puts an extra member into the JSON-LD document, the artifact nothing else commits to. */
function withLinkedDataMember(tree, name, member, profile) {
  tree.linked_data.document[name] = member;
  const artifact = artifactAt(tree, "/linked_data/document");
  if (profile) artifact.canonicalization_profile = profile;
  return tree;
}

// Members whose canonical form differs between the profiles, or from a naive one.
const KEY_ORDER_MEMBER =
  '{"b":1,"a":2,"10":3,"9":4,"01":5,"-1":6,"4294967294":7,"4294967295":8," ":9,"A":10,"\\ufffd":11,"\\ud83d\\ude00":12}';
const NUMBER_LITERALS = [
  "1.0",
  "-0",
  "1e21",
  "0.0000001",
  "100e-2",
  "12345678901234567890",
  "9007199254740993",
  "5e-324",
  "1.7976931348623157e308",
  "0.000001",
  "123456789012345680000",
];
const keyOrderMember = () => JSON.parse(KEY_ORDER_MEMBER);
const numberMember = () => NUMBER_LITERALS.map((text) => new Raw(text));

// ---------------------------------------------------------------------------
// The cases. `stop` is a refusal of the whole bundle or key set, which the
// specification decides before any artifact is read; `coverage` is the
// execution-coverage result of §7. Everything else is computed.

const PROTOCOL_11_FIELDS = [
  "protocol_version",
  "verdict",
  "authority_classification",
  "execution_eligible",
  "policy_reference",
  "evaluation_semantics",
  "input_snapshot_digest",
  "execution_binding_digest",
];

const CASES = [
  // ---- accepted
  {
    vector: "allow",
    group: "accept",
    description:
      "The corpus ALLOW: Protocol 1.1, proof bundle 2.1, four artifacts, the execution binding under RFC 8785. Signatures valid, coverage complete, execution-eligible.",
    build: () => base("allow"),
    coverage: true,
  },
  {
    vector: "block",
    group: "accept",
    description:
      "The corpus BLOCK: Protocol 1.1, proof bundle 2.0, three artifacts under the legacy profile, no execution binding. Coverage is complete; it is not execution-eligible.",
    build: () => base("block"),
    coverage: true,
  },
  {
    vector: "escalate",
    group: "accept",
    description: "The corpus ESCALATE: as block, with the ESCALATE verdict.",
    build: () => base("escalate"),
    coverage: true,
  },
  {
    vector: "execution-bound-owned-issuer",
    group: "accept",
    description:
      "An execution-bound ALLOW whose signed portable artifact states issuer tier `owned`. The tier is signature-covered and is still a claim under a key the caller selected.",
    build: () => base("owned"),
    coverage: true,
    issuer: { signed_tier: "owned", signature_covered: true },
  },
  {
    vector: "profile-legacy-declared",
    group: "accept",
    description:
      "The ALLOW with `DECIONIS_SORTED_JSON_V1` declared on the three legacy artifacts. Declaring the profile and omitting it select the same bytes; the signatures are unchanged.",
    build: () => {
      const tree = base("allow");
      for (const path of ["/portable_artifact", "/inputs_snapshot", "/linked_data/document"]) {
        artifactAt(tree, path).canonicalization_profile = LEGACY;
      }
      return reseal(tree);
    },
    coverage: true,
  },
  {
    vector: "profile-jcs-every-artifact",
    group: "accept",
    description:
      "The ALLOW with every artifact declared and signed under RFC 8785. The profile is chosen per artifact, never per dossier.",
    build: () => {
      const tree = base("allow");
      for (const artifact of bundleOf(tree).artifacts) artifact.canonicalization_profile = JCS;
      return reseal(tree);
    },
    coverage: true,
  },
  {
    vector: "legacy-key-order",
    group: "accept",
    description:
      "A BLOCK whose JSON-LD document carries keys that are array indices. The legacy profile writes the indices first in numeric order (`9` before `10`), then every other key by UTF-16 code unit (U+D83D before U+FFFD).",
    build: () =>
      reseal(withLinkedDataMember(base("block"), "x_conformance_keys", keyOrderMember()), {
        paths: ["/linked_data/document"],
      }),
    coverage: true,
  },
  {
    vector: "jcs-key-order",
    group: "accept",
    description:
      "The same member under RFC 8785, which sorts every key by UTF-16 code unit, so `10` comes before `9`.",
    build: () =>
      reseal(withLinkedDataMember(base("block"), "x_conformance_keys", keyOrderMember(), JCS), {
        paths: ["/linked_data/document"],
      }),
    coverage: true,
  },
  {
    vector: "legacy-number-serialization",
    group: "accept",
    description:
      "Number literals whose canonical form is not their text: a checker parses each as an IEEE 754 binary64 value and writes it as ECMAScript Number::toString does (`1.0` as `1`, `-0` as `0`, `1e21` as `1e+21`, `12345678901234567890` as `12345678901234567000`).",
    build: () =>
      reseal(withLinkedDataMember(base("block"), "x_conformance_numbers", numberMember()), {
        paths: ["/linked_data/document"],
      }),
    coverage: true,
  },
  {
    vector: "jcs-number-serialization",
    group: "accept",
    description: "The same numbers under RFC 8785, which writes them identically.",
    build: () =>
      reseal(withLinkedDataMember(base("block"), "x_conformance_numbers", numberMember(), JCS), {
        paths: ["/linked_data/document"],
      }),
    coverage: true,
  },
  {
    vector: "legacy-lone-surrogate-escaped",
    group: "accept",
    description:
      "A string with a lone surrogate under the legacy profile, which writes it as the escape `\\ud800` (lower-case hex) rather than refusing it.",
    build: () =>
      reseal(withLinkedDataMember(base("block"), "x_conformance_text", "\ud800 lone"), {
        paths: ["/linked_data/document"],
      }),
    coverage: true,
  },
  {
    vector: "rotation-overlap",
    group: "accept",
    description:
      "A bundle that lists a previous key, verified against a key set that holds both. The bundle's key_id selects the key; the previous key is present and unused.",
    build: () => {
      const tree = base("block");
      bundleOf(tree).rotation_policy.previous_key_ids = [PREVIOUS_KEY_ID];
      return tree;
    },
    jwks: { keys: [corpusJwk, okp(PREVIOUS_KEY_ID, secondX)] },
    coverage: true,
  },
  {
    vector: "jwks-candidates-filtered",
    group: "accept",
    description:
      "A key set holding the right key beside keys with the same kid that are not candidates (kty EC, crv X25519, alg ES256, use enc) and an unrelated Ed25519 key. Exactly one candidate remains.",
    build: () => base("block"),
    jwks: {
      keys: [
        { ...corpusJwk, kty: "EC" },
        { ...corpusJwk, crv: "X25519" },
        { ...corpusJwk, alg: "ES256" },
        { ...corpusJwk, use: "enc" },
        okp(OTHER_KEY_ID, secondX),
        corpusJwk,
      ],
    },
    coverage: true,
  },
  {
    vector: "protocol-1.0-historical",
    group: "accept",
    description:
      "A historical dossier: its signed claims carry no protocol version and none of the Protocol 1.1 fields. It verifies under its original rules, and coverage is complete because nothing is required of it.",
    build: () => {
      const tree = base("block");
      const claims = tree.portable_artifact.machine_readable;
      for (const field of PROTOCOL_11_FIELDS) delete claims[field];
      delete tree.authority_evidence;
      return reseal(tree, { paths: ["/portable_artifact"] });
    },
    coverage: true,
  },

  // ---- key selection
  {
    vector: "key-id-absent",
    group: "key",
    description: "The key set holds the right key under another kid. No candidate matches.",
    build: () => base("block"),
    jwks: { keys: [okp(OTHER_KEY_ID, corpusPublic.x)] },
    stop: { at: "key", reason: "KEY_NOT_FOUND" },
    coverage: false,
  },
  {
    vector: "jwks-duplicate-kid",
    group: "key",
    description:
      "Two Ed25519 keys under the bundle's kid, one of them the right one. More than one candidate is ambiguous and refused, whichever would verify.",
    build: () => base("block"),
    jwks: { keys: [corpusJwk, okp(KEY_ID, secondX)] },
    stop: { at: "key", reason: "KEY_AMBIGUOUS" },
    coverage: false,
  },
  {
    vector: "jwk-wrong-kty",
    group: "key",
    description: "The only key under the kid has kty EC.",
    build: () => base("block"),
    jwks: { keys: [{ ...corpusJwk, kty: "EC" }] },
    stop: { at: "key", reason: "KEY_NOT_FOUND" },
    coverage: false,
  },
  {
    vector: "jwk-wrong-crv",
    group: "key",
    description: "The only key under the kid has crv X25519.",
    build: () => base("block"),
    jwks: { keys: [{ ...corpusJwk, crv: "X25519" }] },
    stop: { at: "key", reason: "KEY_NOT_FOUND" },
    coverage: false,
  },
  {
    vector: "jwk-wrong-alg",
    group: "key",
    description: "The only key under the kid names alg ES256.",
    build: () => base("block"),
    jwks: { keys: [{ ...corpusJwk, alg: "ES256" }] },
    stop: { at: "key", reason: "KEY_NOT_FOUND" },
    coverage: false,
  },
  {
    vector: "jwk-wrong-use",
    group: "key",
    description: "The only key under the kid names use enc.",
    build: () => base("block"),
    jwks: { keys: [{ ...corpusJwk, use: "enc" }] },
    stop: { at: "key", reason: "KEY_NOT_FOUND" },
    coverage: false,
  },
  {
    vector: "jwk-x-malformed",
    group: "key",
    description:
      "The only key under the kid writes x with base64 padding, 44 characters. x must be 43 base64url characters decoding to 32 bytes.",
    build: () => base("block"),
    jwks: { keys: [{ ...corpusJwk, x: `${corpusPublic.x}=` }] },
    stop: { at: "key", reason: "KEY_NOT_FOUND" },
    coverage: false,
  },
  {
    vector: "jwks-malformed",
    group: "key",
    description: "A key set whose second entry is not a JSON object. The whole set is refused.",
    build: () => base("block"),
    jwks: { keys: [corpusJwk, "synthetic-not-a-key"] },
    stop: { at: "jwks", reason: "JWKS_MALFORMED" },
    coverage: false,
  },
  {
    vector: "jwk-private-member",
    group: "key",
    description:
      "The right key, published with its private scalar `d`. A key set that carries private key material is refused whole.",
    build: () => base("block"),
    jwks: { keys: [{ ...corpusJwk, d: corpusPrivateJwk.d }] },
    stop: { at: "jwks", reason: "JWKS_PRIVATE_KEY_MATERIAL" },
    coverage: false,
    divergence: {
      finding:
        "@decionis/verify 0.7.0 does not refuse a JWK that carries `d`: it filters candidates on kty, crv, kid, alg, use and x only, and imports the key from x. The signatures verify and the dossier reports CRYPTOGRAPHICALLY VERIFIED.",
      observed: {
        signatures_valid: true,
        execution_coverage: true,
        verified_artifact_paths: [
          "/portable_artifact",
          "/inputs_snapshot",
          "/linked_data/document",
        ],
      },
    },
  },

  // ---- artifacts
  {
    vector: "artifact-mutated",
    group: "artifact",
    description:
      "One reason code inside the signed portable artifact of the ALLOW is changed after signing. Its digest and its signature both fail, and the Protocol 1.1 claims are no longer covered.",
    build: () => {
      const tree = base("allow");
      tree.portable_artifact.routing_decision.reason_codes = ["SYNTHETIC_POLICY_ALLOW_CHANGED"];
      return tree;
    },
    coverage: false,
  },
  {
    vector: "digest-mismatch",
    group: "artifact",
    description:
      "The recorded digest of the portable artifact is replaced; the document and its signature are untouched. The signature verifies and the artifact still fails, because both checks must pass.",
    build: () => {
      const tree = base("block");
      artifactAt(tree, "/portable_artifact").canonical_document_sha256 =
        sha256("synthetic-other-bytes");
      return tree;
    },
    coverage: false,
  },
  {
    vector: "signature-unrelated-key",
    group: "artifact",
    description:
      "Every artifact signed by an unrelated key under the corpus key_id. Every digest matches and every signature fails.",
    build: () => reseal(base("block"), { key: secondKey }),
    coverage: false,
  },
  {
    vector: "signature-noncanonical-s",
    group: "artifact",
    description:
      "The portable artifact's signature with S replaced by S + L, the same value modulo the group order but not the canonical encoding. RFC 8032 §5.1.7 refuses it.",
    build: () => {
      const tree = base("block");
      const artifact = artifactAt(tree, "/portable_artifact");
      const signature = Buffer.from(artifact.signature, "base64url");
      const order = (1n << 252n) + 27742317777372353535851937790883648493n;
      const s = BigInt(`0x${Buffer.from(signature.subarray(32)).reverse().toString("hex")}`);
      const encoded = Buffer.from((s + order).toString(16).padStart(64, "0"), "hex").reverse();
      artifact.signature = Buffer.concat([signature.subarray(0, 32), encoded]).toString(
        "base64url",
      );
      return tree;
    },
    coverage: false,
  },
  {
    vector: "document-absent",
    group: "artifact",
    description:
      "The bundle lists the JSON-LD document, which the dossier no longer carries. The signatures do not all verify; coverage, which does not require JSON-LD, is complete.",
    build: () => {
      const tree = base("block");
      delete tree.linked_data;
      return tree;
    },
    coverage: true,
  },
  {
    vector: "rotation-previous-key-not-selected",
    group: "artifact",
    description:
      "Every artifact signed by the previous key the bundle lists, with key_id naming the current one, against a key set holding both. Rotation metadata never selects a key, so every signature fails.",
    build: () => {
      const tree = base("block");
      bundleOf(tree).rotation_policy.previous_key_ids = [PREVIOUS_KEY_ID];
      return reseal(tree, { key: secondKey });
    },
    jwks: { keys: [corpusJwk, okp(PREVIOUS_KEY_ID, secondX)] },
    coverage: false,
  },

  // ---- canonicalization
  {
    vector: "profile-mismatch-jcs-bytes-declared-legacy",
    group: "canonicalization",
    description:
      "The JSON-LD document signed over its RFC 8785 bytes while the bundle declares no profile, which selects the legacy one. The key-order member makes the two differ, so the digest and the signature fail.",
    build: () =>
      reseal(withLinkedDataMember(base("block"), "x_conformance_keys", keyOrderMember()), {
        paths: ["/linked_data/document"],
        bytes: { "/linked_data/document": (document) => jcs(document) },
      }),
    coverage: true,
  },
  {
    vector: "profile-mismatch-legacy-bytes-declared-jcs",
    group: "canonicalization",
    description: "The reverse: legacy bytes signed, RFC 8785 declared.",
    build: () =>
      reseal(withLinkedDataMember(base("block"), "x_conformance_keys", keyOrderMember(), JCS), {
        paths: ["/linked_data/document"],
        bytes: { "/linked_data/document": (document) => legacy(document) },
      }),
    coverage: true,
  },
  {
    vector: "legacy-number-raw-text-signed",
    group: "canonicalization",
    description:
      "The number member signed over its literal text (`1.0`, `1e21`, ...) instead of the canonical number form. A checker that copies number text instead of reserializing the value would accept this and reject legacy-number-serialization.",
    build: () =>
      reseal(withLinkedDataMember(base("block"), "x_conformance_numbers", numberMember()), {
        paths: ["/linked_data/document"],
        bytes: {
          "/linked_data/document": (document) =>
            legacy(document).replace(
              /"x_conformance_numbers":\[[^\]]*\]/,
              `"x_conformance_numbers":[${NUMBER_LITERALS.join(",")}]`,
            ),
        },
      }),
    coverage: true,
  },
  {
    vector: "legacy-non-finite-number",
    group: "canonicalization",
    description:
      "A number literal (`1e400`) outside the binary64 range under the legacy profile, signed as the issuer writes it (`null`). A conforming checker refuses to canonicalize it: any other out-of-range literal would produce the same bytes.",
    build: () =>
      reseal(withLinkedDataMember(base("block"), "x_conformance_numbers", [new Raw("1e400"), 1]), {
        paths: ["/linked_data/document"],
      }),
    coverage: true,
    divergence: {
      finding:
        "@decionis/verify 0.7.0 (and the Decionis issuer) canonicalize a non-finite number under the legacy profile as `null`, as ECMAScript JSON.stringify does, so `1e400` and `-1e400` are signed alike and the artifact verifies.",
      observed: {
        signatures_valid: true,
        execution_coverage: true,
        verified_artifact_paths: [
          "/portable_artifact",
          "/inputs_snapshot",
          "/linked_data/document",
        ],
      },
    },
  },
  {
    vector: "legacy-proto-member",
    group: "canonicalization",
    description:
      "A member named `__proto__` inside a legacy-profile document, signed as the issuer writes it (without the member). A conforming checker refuses to canonicalize it: the member's value is not covered by the signature.",
    build: () =>
      reseal(
        withLinkedDataMember(
          base("block"),
          "x_conformance_proto",
          JSON.parse('{"__proto__":{"synthetic":"unsigned"},"synthetic":"signed"}'),
        ),
        { paths: ["/linked_data/document"] },
      ),
    coverage: true,
    divergence: {
      finding:
        "@decionis/verify 0.7.0 (and the Decionis issuer) build the legacy form by assigning sorted keys to a fresh object, which turns a `__proto__` member into a prototype and drops it from the bytes. The member can be changed without invalidating the signature, and the artifact verifies.",
      observed: {
        signatures_valid: true,
        execution_coverage: true,
        verified_artifact_paths: [
          "/portable_artifact",
          "/inputs_snapshot",
          "/linked_data/document",
        ],
      },
    },
  },
  {
    vector: "jcs-lone-surrogate",
    group: "canonicalization",
    description:
      "A lone surrogate inside an RFC 8785 document. RFC 8785 refuses it, so the artifact cannot be canonicalized, whatever was signed.",
    build: () =>
      reseal(withLinkedDataMember(base("block"), "x_conformance_text", "\ud800 lone", JCS), {
        paths: ["/linked_data/document"],
        bytes: { "/linked_data/document": (document) => legacy(document) },
      }),
    coverage: true,
  },
  {
    vector: "profile-unknown",
    group: "canonicalization",
    description: "An artifact declares canonicalization_profile `RFC8785`, which is not a profile.",
    build: () => {
      const tree = base("block");
      artifactAt(tree, "/linked_data/document").canonicalization_profile = "RFC8785";
      return tree;
    },
    stop: { at: "proof_bundle", reason: "PROOF_BUNDLE_MALFORMED" },
    coverage: false,
  },

  // ---- execution coverage
  {
    vector: "execution-binding-missing",
    group: "coverage",
    description:
      "The ALLOW with its execution binding and the binding's artifact removed. Every remaining signature verifies; the signed claims say execution_eligible, so coverage fails.",
    build: () => {
      const tree = base("allow");
      delete tree.execution_binding;
      removeArtifact(tree, "/execution_binding");
      return tree;
    },
    coverage: false,
  },
  {
    vector: "execution-binding-unsigned",
    group: "coverage",
    description:
      "The ALLOW still carries its execution binding, but the bundle no longer lists it. A valid signature over the other artifacts does not cover the binding.",
    build: () => {
      const tree = base("allow");
      removeArtifact(tree, "/execution_binding");
      return tree;
    },
    coverage: false,
  },
  {
    vector: "execution-binding-bundle-2.0",
    group: "coverage",
    description:
      "As execution-binding-unsigned, with the bundle relabelled 2.0. A presented binding requires a 2.1 bundle that signs it.",
    build: () => {
      const tree = base("allow");
      removeArtifact(tree, "/execution_binding");
      bundleOf(tree).version = "2.0";
      return tree;
    },
    coverage: false,
  },
  {
    vector: "execution-binding-legacy-profile",
    group: "coverage",
    description:
      "The binding's artifact declares no canonicalization profile. An execution_binding artifact must be RFC 8785, so the bundle is malformed.",
    build: () => {
      const tree = base("allow");
      delete artifactAt(tree, "/execution_binding").canonicalization_profile;
      return tree;
    },
    stop: { at: "proof_bundle", reason: "PROOF_BUNDLE_MALFORMED" },
    coverage: false,
  },
  {
    vector: "execution-binding-in-bundle-2.0",
    group: "coverage",
    description: "A 2.0 bundle that lists an execution_binding artifact is malformed.",
    build: () => {
      const tree = base("allow");
      bundleOf(tree).version = "2.0";
      return tree;
    },
    stop: { at: "proof_bundle", reason: "PROOF_BUNDLE_MALFORMED" },
    coverage: false,
  },
  {
    vector: "execution-binding-commitment-mismatch",
    group: "coverage",
    description:
      "The binding's target resource substituted and the binding validly re-signed. Every signature verifies, but the signed claims commit to the original binding's digest.",
    build: () => {
      const tree = base("allow");
      tree.execution_binding.execution_target.resource = "synthetic-merchant-order-substituted";
      return reseal(tree, { paths: ["/execution_binding"] });
    },
    coverage: false,
  },
  {
    vector: "execution-binding-unknown-member",
    group: "coverage",
    description:
      "The binding carries a member the binding schema does not define, and every commitment to it is updated and re-signed. Signatures valid; the binding schema is closed, so coverage fails.",
    build: () => {
      const tree = base("allow");
      tree.execution_binding.synthetic_extension = true;
      const digest = `sha256:${sha256(jcs(parsed(tree).execution_binding))}`;
      tree.portable_artifact.machine_readable.execution_binding_digest = digest;
      tree.authority_evidence.execution_binding_digest = digest;
      return reseal(tree, { paths: ["/portable_artifact", "/execution_binding"] });
    },
    coverage: false,
  },
  {
    vector: "inputs-snapshot-unsigned",
    group: "coverage",
    description:
      "A Protocol 1.1 BLOCK whose bundle no longer lists the inputs snapshot. Protocol 1.1 claims require the snapshot they commit to be signed.",
    build: () => {
      const tree = base("block");
      removeArtifact(tree, "/inputs_snapshot");
      return tree;
    },
    coverage: false,
  },
  {
    vector: "protocol-partial-envelope",
    group: "coverage",
    description:
      "The signed claims carry the Protocol 1.1 fields without the 1.1 version marker. That is neither Protocol 1.1 nor a historical dossier, and is refused rather than read as 1.0.",
    build: () => {
      const tree = base("block");
      delete tree.portable_artifact.machine_readable.protocol_version;
      return reseal(tree, { paths: ["/portable_artifact"] });
    },
    coverage: false,
  },

  // ---- unsigned projections
  {
    vector: "projection-authority-evidence-contradicts",
    group: "projection",
    description:
      "The BLOCK's unsigned top-level authority_evidence says ALLOW. The signed verdict is BLOCK; a projection that disagrees with the signed claims fails coverage.",
    build: () => {
      const tree = base("block");
      tree.authority_evidence.verdict = "ALLOW";
      return tree;
    },
    coverage: false,
  },
  {
    vector: "projection-dossier-id-contradicts",
    group: "projection",
    description: "The unsigned top-level dossier_id names another dossier than the signed claims.",
    build: () => {
      const tree = base("block");
      tree.dossier_id = "synthetic-dossier-other-001";
      return tree;
    },
    coverage: false,
  },
  {
    vector: "projection-routing-outcome-ignored",
    group: "projection",
    description:
      "The BLOCK's unsigned top-level routing_decision.outcome says APPROVE. Coverage does not read it and passes; the verdict a checker reports is the signed BLOCK.",
    build: () => {
      const tree = base("block");
      tree.routing_decision.outcome = "APPROVE";
      return tree;
    },
    coverage: true,
  },
  {
    vector: "projection-issuer-tier-unsigned",
    group: "projection",
    description:
      "A dossier whose signed claims state no issuer, with an unsigned top-level issuer_context claiming `owned`. No signed tier is established.",
    build: () => {
      const tree = base("block");
      tree.issuer_context = { tier: "owned" };
      return tree;
    },
    coverage: true,
    issuer: { signed_tier: null, signature_covered: false },
  },

  // ---- the bundle
  {
    vector: "proof-bundle-absent",
    group: "bundle",
    description: "A dossier with no proof bundle. Nothing is available to verify.",
    build: () => {
      const tree = base("block");
      delete tree.integrity.proof_bundle;
      return tree;
    },
    stop: { at: "proof_bundle", reason: "PROOF_BUNDLE_ABSENT" },
    coverage: false,
  },
  {
    vector: "bundle-version-unknown",
    group: "bundle",
    description: "A proof bundle version 3.0. A checker refuses a version it does not implement.",
    build: () => {
      const tree = base("block");
      bundleOf(tree).version = "3.0";
      return tree;
    },
    stop: { at: "proof_bundle", reason: "PROOF_BUNDLE_MALFORMED" },
    coverage: false,
  },
  {
    vector: "rotation-active-key-mismatch",
    group: "bundle",
    description: "rotation_policy.active_key_id differs from key_id.",
    build: () => {
      const tree = base("block");
      bundleOf(tree).rotation_policy.active_key_id = PREVIOUS_KEY_ID;
      return tree;
    },
    stop: { at: "proof_bundle", reason: "PROOF_BUNDLE_MALFORMED" },
    coverage: false,
  },
  {
    vector: "jwks-path-other",
    group: "bundle",
    description:
      "rotation_policy.public_jwks_path names another path than /.well-known/decision-dossier-jwks.json.",
    build: () => {
      const tree = base("block");
      bundleOf(tree).rotation_policy.public_jwks_path = "/jwks.json";
      return tree;
    },
    stop: { at: "proof_bundle", reason: "PROOF_BUNDLE_MALFORMED" },
    coverage: false,
  },
  {
    vector: "artifact-kind-duplicated",
    group: "bundle",
    description: "The bundle lists the JSON-LD artifact twice.",
    build: () => {
      const tree = base("block");
      bundleOf(tree).artifacts.push(clone(artifactAt(tree, "/linked_data/document")));
      return tree;
    },
    stop: { at: "proof_bundle", reason: "PROOF_BUNDLE_MALFORMED" },
    coverage: false,
  },
  {
    vector: "artifact-path-other",
    group: "bundle",
    description:
      "The portable artifact's document_path is /portable. Each kind has exactly one path.",
    build: () => {
      const tree = base("block");
      artifactAt(tree, "/portable_artifact").document_path = "/portable";
      return tree;
    },
    stop: { at: "proof_bundle", reason: "PROOF_BUNDLE_MALFORMED" },
    coverage: false,
  },
  {
    vector: "signature-padded",
    group: "bundle",
    description:
      "The portable artifact's signature written with base64 padding, 88 characters. A signature is exactly 86 unpadded base64url characters.",
    build: () => {
      const tree = base("block");
      const artifact = artifactAt(tree, "/portable_artifact");
      artifact.signature = `${Buffer.from(artifact.signature, "base64url").toString("base64")}`;
      return tree;
    },
    stop: { at: "proof_bundle", reason: "PROOF_BUNDLE_MALFORMED" },
    coverage: false,
  },
];

// ---------------------------------------------------------------------------
// Expected results, from the specification's steps 4 to 9.

function candidates(jwks, keyId) {
  return jwks.keys.filter(
    (key) =>
      key.kty === "OKP" &&
      key.crv === "Ed25519" &&
      key.kid === keyId &&
      (key.alg === undefined || key.alg === "EdDSA") &&
      (key.use === undefined || key.use === "sig") &&
      typeof key.x === "string" &&
      /^[\w-]{43}$/.test(key.x),
  );
}

function evaluate(testCase, dossier, jwks) {
  const bundle = dossier.integrity?.proof_bundle;
  const failures = [];
  const artifacts = [];
  const verifiedPaths = [];
  let available = bundle !== undefined && bundle !== null;

  if (testCase.stop) {
    failures.push(testCase.stop);
    if (testCase.stop.reason === "PROOF_BUNDLE_ABSENT") available = false;
  } else {
    const selected = candidates(jwks, bundle.key_id);
    if (selected.length !== 1) throw new Error(`${testCase.vector}: no single key and no stop`);
    const publicKey = createPublicKey({ key: selected[0], format: "jwk" });
    for (const artifact of bundle.artifacts) {
      const path = artifact.document_path;
      const profile = artifact.canonicalization_profile ?? LEGACY;
      const document = resolvePointer(dossier, path);
      const fact = {
        artifact_kind: artifact.artifact_kind,
        document_path: path,
        canonicalization_profile: profile,
      };
      if (document === undefined) {
        failures.push({ at: path, reason: "DOCUMENT_ABSENT" });
        artifacts.push({ ...fact, document_present: false });
        continue;
      }
      let bytes;
      try {
        bytes = canonicalize(profile, document);
      } catch (error) {
        if (!(error instanceof Refusal)) throw error;
        failures.push({ at: path, reason: "CANONICALIZATION_REFUSED" });
        artifacts.push({ ...fact, document_present: true, refused: error.code });
        continue;
      }
      const digest = sha256(bytes);
      const digestMatches = digest === artifact.canonical_document_sha256;
      const signatureValid = verify(
        null,
        Buffer.from(bytes, "utf8"),
        publicKey,
        Buffer.from(artifact.signature, "base64url"),
      );
      if (!digestMatches) failures.push({ at: path, reason: "DIGEST_MISMATCH" });
      if (!signatureValid) failures.push({ at: path, reason: "SIGNATURE_INVALID" });
      if (digestMatches && signatureValid) verifiedPaths.push(path);
      artifacts.push({
        ...fact,
        document_present: true,
        canonical_json: bytes,
        canonical_sha256: digest,
        recorded_sha256: artifact.canonical_document_sha256,
        digest_matches: digestMatches,
        signature_valid: signatureValid,
      });
    }
  }

  const signaturesValid = failures.length === 0;
  const claims = dossier.portable_artifact?.machine_readable ?? {};
  const portableVerified = verifiedPaths.includes("/portable_artifact");
  const expect = {
    result: signaturesValid ? "VERIFIED" : "NOT_VERIFIED",
    reason: failures[0]?.reason ?? (testCase.coverage ? null : "EXECUTION_COVERAGE_INCOMPLETE"),
    failures,
    proof_bundle_available: available,
    signatures_valid: signaturesValid,
    verified_artifact_paths: verifiedPaths,
    execution_coverage: testCase.coverage,
    execution_eligible:
      signaturesValid && testCase.coverage && verifiedPaths.includes("/execution_binding"),
    signed_verdict:
      portableVerified && claims.protocol_version === "1.1" ? (claims.verdict ?? null) : null,
    ...(testCase.issuer ? { issuer: testCase.issuer } : {}),
  };
  return { expect, artifacts };
}

// ---------------------------------------------------------------------------
// Canonicalization cases: JSON text in, both profiles' bytes out.

const CANONICALIZATION_CASES = [
  {
    name: "key-order",
    description:
      "Keys that are array indices, keys at the edge of that rule, and keys whose UTF-16 order differs from their code point order.",
    input: KEY_ORDER_MEMBER,
  },
  {
    name: "numbers",
    description: "Number literals whose canonical form is not their text.",
    input: `[${NUMBER_LITERALS.join(",")}]`,
  },
  {
    name: "number-non-finite",
    description: "A literal outside the binary64 range, which parses to infinity.",
    input: "[1e400,-1e400]",
    reference: {
      [LEGACY]: { canonical_json: "[null,null]" },
    },
  },
  {
    name: "string-escapes",
    description:
      "Control characters, quotation mark, reverse solidus, solidus, DEL, U+2028, a non-ASCII and an astral character.",
    input: '{"s":"\\u0000\\b\\t\\n\\u000b\\f\\r\\u001f\\"\\\\\\/\\u007f\\u2028é😀"}',
  },
  {
    name: "lone-surrogate",
    description: "A lone high surrogate in a value and a lone low surrogate in a key.",
    input: '{"s":"\\ud800x","\\udc00":1}',
  },
  {
    name: "proto-member",
    description: "A member named __proto__.",
    input: '{"__proto__":{"x":1},"a":1}',
    reference: {
      [LEGACY]: { canonical_json: '{"a":1}' },
    },
  },
  {
    name: "nesting",
    description: "Nested arrays and objects, empty ones included; array order is kept.",
    input: '{"b":[{"d":1,"c":[]},{},[3,1,2]],"a":{},"c":[]}',
  },
];

function canonicalizationVector() {
  const cases = CANONICALIZATION_CASES.map((testCase) => {
    const value = JSON.parse(testCase.input);
    const profiles = {};
    for (const profile of [LEGACY, JCS]) {
      try {
        const bytes = canonicalize(profile, value);
        profiles[profile] = { canonical_json: bytes, sha256: sha256(bytes) };
      } catch (error) {
        if (!(error instanceof Refusal)) throw error;
        profiles[profile] = { refused: error.code };
      }
    }
    return {
      name: testCase.name,
      description: testCase.description,
      input: testCase.input,
      expect: profiles,
      ...(testCase.reference
        ? {
            reference_divergence: {
              implementation: REFERENCE,
              observed: Object.fromEntries(
                Object.entries(testCase.reference).map(([profile, observed]) => [
                  profile,
                  { ...observed, sha256: sha256(observed.canonical_json) },
                ]),
              ),
            },
          }
        : {}),
    };
  });
  return {
    profile: PROFILE,
    description:
      "Canonicalization cases for spec/dossier/v1 §4. `input` is JSON text; a checker parses it and canonicalizes the value under each profile, producing `canonical_json` (whose UTF-8 SHA-256 is `sha256`) or refusing with the code named.",
    cases,
  };
}

// ---------------------------------------------------------------------------

async function render(text) {
  const options = await resolveConfig(new URL("vectors/x.json", OUT).pathname);
  return await format(text, { ...options, parser: "json", endOfLine: "lf" });
}

async function expectedFiles() {
  const files = new Map();
  const names = new Set();
  for (const testCase of CASES) {
    if (names.has(testCase.vector)) throw new Error(`duplicate vector ${testCase.vector}`);
    names.add(testCase.vector);
    const tree = testCase.build();
    const jwks = testCase.jwks ?? corpusJwks;
    const { expect, artifacts } = evaluate(testCase, parsed(tree), jwks);
    const vector = {
      profile: PROFILE,
      vector: testCase.vector,
      group: testCase.group,
      description: testCase.description,
      jwks,
      expect,
      ...(testCase.stop ? {} : { artifacts }),
      ...(testCase.divergence
        ? {
            reference_divergence: {
              implementation: REFERENCE,
              finding: testCase.divergence.finding,
              observed: testCase.divergence.observed,
            },
          }
        : {}),
      dossier_payload: tree,
    };
    files.set(new URL(`${testCase.vector}.json`, VECTORS), await render(write(vector)));
  }
  files.set(CANONICALIZATION_FILE, await render(write(canonicalizationVector())));
  return files;
}

const files = await expectedFiles();
if (process.argv.includes("--check")) {
  const failures = [];
  for (const [path, expected] of files) {
    let actual = null;
    try {
      actual = await readFile(path, "utf8");
    } catch {
      failures.push(`${path.pathname}: missing`);
      continue;
    }
    if (actual !== expected) failures.push(`${path.pathname}: differs from the regenerated vector`);
  }
  const expectedNames = new Set(CASES.map(({ vector }) => `${vector}.json`));
  for (const name of await readdir(VECTORS)) {
    if (name.endsWith(".json") && !expectedNames.has(name)) {
      failures.push(`${name}: unexpected dossier specification vector`);
    }
  }
  if (failures.length > 0) {
    process.stderr.write(`${failures.join("\n")}\n`);
    process.exit(1);
  }
  process.stdout.write(`Verified ${CASES.length} reproducible dossier specification vectors.\n`);
} else {
  await mkdir(VECTORS, { recursive: true });
  for (const [path, contents] of files) await writeFile(path, contents);
  process.stdout.write(`Wrote ${CASES.length} dossier specification vectors.\n`);
}
