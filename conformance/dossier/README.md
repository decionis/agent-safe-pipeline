# decionis.decision-dossier/1: conformance vectors

Vectors for [Decision Dossier v1](../../spec/dossier/v1/README.md): one JSON file per
verification case under [`vectors/`](./vectors/), and the canonicalization cases in
[`canonicalization.json`](./canonicalization.json). Each file is self-contained, so a checker in
any language runs it with nothing else: no network, no account, no Decionis code.

## A verification vector

```json
{
  "profile": "decionis.decision-dossier/1",
  "vector": "digest-mismatch",
  "group": "artifact",
  "description": "…",
  "jwks": { "keys": [{ "kty": "OKP", "crv": "Ed25519", "x": "…", "kid": "…" }] },
  "expect": {
    "result": "NOT_VERIFIED",
    "reason": "DIGEST_MISMATCH",
    "failures": [{ "at": "/portable_artifact", "reason": "DIGEST_MISMATCH" }],
    "proof_bundle_available": true,
    "signatures_valid": false,
    "verified_artifact_paths": ["/inputs_snapshot", "/linked_data/document"],
    "execution_coverage": false,
    "execution_eligible": false,
    "signed_verdict": null
  },
  "artifacts": [
    {
      "artifact_kind": "portable_artifact",
      "document_path": "/portable_artifact",
      "canonicalization_profile": "DECIONIS_SORTED_JSON_V1",
      "document_present": true,
      "canonical_json": "{…}",
      "canonical_sha256": "…",
      "recorded_sha256": "…",
      "digest_matches": false,
      "signature_valid": true
    }
  ],
  "dossier_payload": { "…": "…" }
}
```

- `dossier_payload` is the dossier and `jwks` the key set to verify it against. Run §7 of the
  specification on the two.
- `expect` is what a conforming checker reaches. `failures` lists every failure of §7 in the
  order the steps and the artifacts produce them; `at` is a `document_path`, or `proof_bundle`,
  `jwks` or `key` for steps 1 to 5. `reason` is the first failure, or
  `EXECUTION_COVERAGE_INCOMPLETE` when there is none and coverage does not hold.
  `signed_verdict` is the verdict read from the verified signed claims. `issuer`, where present,
  is the signed issuer tier (`signed_tier`, `null` when none is signed) and whether it is
  signature-covered.
- `artifacts`, present whenever the bundle and key are usable, is the step-by-step record of step
  6 for each listed artifact: the profile it was canonicalized under, its canonical bytes as a
  JSON string (or `refused` and the §4 code), their SHA-256, the digest the bundle records, and
  whether the signature verifies over those bytes. A checker that disagrees with `expect` diffs
  against these first.
- `reference_divergence`, present on three vectors, is where the specification requires more
  than `@decionis/verify` 0.7.0 does: `finding` says what, and `observed` is the verifier's
  result. A conforming checker follows `expect`.

Where a vector puts an unusual member into a document, it puts it into the JSON-LD document,
because nothing else in a dossier commits to that artifact: the case changes one artifact and the
rest of the dossier verifies as before. Number literals such as `1.0`, `-0` and `1e400` are kept
in the files exactly as written, since the canonical form starts from the parsed value; a checker
MUST parse the file with an I-JSON parser and not normalize it first.

## A canonicalization case

```json
{
  "name": "lone-surrogate",
  "input": "{\"s\":\"\\ud800x\",\"\\udc00\":1}",
  "expect": {
    "DECIONIS_SORTED_JSON_V1": {
      "canonical_json": "{\"s\":\"\\ud800x\",\"\\udc00\":1}",
      "sha256": "…"
    },
    "RFC8785/JCS": { "refused": "LONE_SURROGATE" }
  }
}
```

`input` is JSON text. Parse it, canonicalize the value under each profile, and produce
`canonical_json` (whose UTF-8 SHA-256 is `sha256`) or refuse with the code named. Two cases carry
a `reference_divergence` with the legacy bytes `@decionis/verify` 0.7.0 produces instead of
refusing.

## Running them

The repository test [`DossierSpecConformance.test.ts`](../../packages/pipeline/test/dossier/DossierSpecConformance.test.ts)
runs every vector and case through `@decionis/verify`, maps its checks onto the failure codes of
§7, holds [`schema.json`](../../spec/dossier/v1/schema.json) to the vectors, and fails if the
verifier stops doing what a divergence records. It runs with `pnpm test`.

`@decionis/verify` reports `KEY_NOT_FOUND` and `KEY_AMBIGUOUS` alike, so the test compares them
as one; a checker that tells them apart, as the specification asks, does better than the
reference there.

## Regenerating them

```bash
node scripts/GenerateDossierVectors.mjs           # write
node scripts/GenerateDossierVectors.mjs --check   # compare byte for byte; `pnpm dossiers:check` runs it
```

Every case starts from a dossier of the synthetic corpus in [`dossiers/vectors/`](../../dossiers/vectors)
and changes one thing. Signatures are made with the corpus key, published on purpose in
[`dossiers/synthetic-corpus-private.jwk.json`](../../dossiers/synthetic-corpus-private.jwk.json),
or with a second Ed25519 key whose 32-byte seed is the SHA-256 of the ASCII string
`agent-safe-synthetic-dossier-second-key-v1`, so it is no secret either. Signing is
deterministic, so the files regenerate byte for byte. The expected results come from the
generator's own reading of the specification, not from `@decionis/verify`. Nothing here is, or
was derived from, a production or sandbox dossier, and none may be added.

## The cases

| Vector                                       | Group            | Result       | Reason                                   | Coverage | Eligible |
| -------------------------------------------- | ---------------- | ------------ | ---------------------------------------- | -------- | -------- |
| `allow`                                      | accept           | VERIFIED     | —                                        | yes      | yes      |
| `block`                                      | accept           | VERIFIED     | —                                        | yes      | no       |
| `escalate`                                   | accept           | VERIFIED     | —                                        | yes      | no       |
| `execution-bound-owned-issuer`               | accept           | VERIFIED     | —                                        | yes      | yes      |
| `profile-legacy-declared`                    | accept           | VERIFIED     | —                                        | yes      | yes      |
| `profile-jcs-every-artifact`                 | accept           | VERIFIED     | —                                        | yes      | yes      |
| `legacy-key-order`                           | accept           | VERIFIED     | —                                        | yes      | no       |
| `jcs-key-order`                              | accept           | VERIFIED     | —                                        | yes      | no       |
| `legacy-number-serialization`                | accept           | VERIFIED     | —                                        | yes      | no       |
| `jcs-number-serialization`                   | accept           | VERIFIED     | —                                        | yes      | no       |
| `legacy-lone-surrogate-escaped`              | accept           | VERIFIED     | —                                        | yes      | no       |
| `rotation-overlap`                           | accept           | VERIFIED     | —                                        | yes      | no       |
| `jwks-candidates-filtered`                   | accept           | VERIFIED     | —                                        | yes      | no       |
| `protocol-1.0-historical`                    | accept           | VERIFIED     | —                                        | yes      | no       |
| `key-id-absent`                              | key              | NOT_VERIFIED | `KEY_NOT_FOUND`                          | no       | no       |
| `jwks-duplicate-kid`                         | key              | NOT_VERIFIED | `KEY_AMBIGUOUS`                          | no       | no       |
| `jwk-wrong-kty`                              | key              | NOT_VERIFIED | `KEY_NOT_FOUND`                          | no       | no       |
| `jwk-wrong-crv`                              | key              | NOT_VERIFIED | `KEY_NOT_FOUND`                          | no       | no       |
| `jwk-wrong-alg`                              | key              | NOT_VERIFIED | `KEY_NOT_FOUND`                          | no       | no       |
| `jwk-wrong-use`                              | key              | NOT_VERIFIED | `KEY_NOT_FOUND`                          | no       | no       |
| `jwk-x-malformed`                            | key              | NOT_VERIFIED | `KEY_NOT_FOUND`                          | no       | no       |
| `jwks-malformed`                             | key              | NOT_VERIFIED | `JWKS_MALFORMED`                         | no       | no       |
| `jwk-private-member`                         | key              | NOT_VERIFIED | `JWKS_PRIVATE_KEY_MATERIAL` (divergence) | no       | no       |
| `artifact-mutated`                           | artifact         | NOT_VERIFIED | `DIGEST_MISMATCH`                        | no       | no       |
| `digest-mismatch`                            | artifact         | NOT_VERIFIED | `DIGEST_MISMATCH`                        | no       | no       |
| `signature-unrelated-key`                    | artifact         | NOT_VERIFIED | `SIGNATURE_INVALID`                      | no       | no       |
| `signature-noncanonical-s`                   | artifact         | NOT_VERIFIED | `SIGNATURE_INVALID`                      | no       | no       |
| `document-absent`                            | artifact         | NOT_VERIFIED | `DOCUMENT_ABSENT`                        | yes      | no       |
| `rotation-previous-key-not-selected`         | artifact         | NOT_VERIFIED | `SIGNATURE_INVALID`                      | no       | no       |
| `profile-mismatch-jcs-bytes-declared-legacy` | canonicalization | NOT_VERIFIED | `DIGEST_MISMATCH`                        | yes      | no       |
| `profile-mismatch-legacy-bytes-declared-jcs` | canonicalization | NOT_VERIFIED | `DIGEST_MISMATCH`                        | yes      | no       |
| `legacy-number-raw-text-signed`              | canonicalization | NOT_VERIFIED | `DIGEST_MISMATCH`                        | yes      | no       |
| `legacy-non-finite-number`                   | canonicalization | NOT_VERIFIED | `CANONICALIZATION_REFUSED` (divergence)  | yes      | no       |
| `legacy-proto-member`                        | canonicalization | NOT_VERIFIED | `CANONICALIZATION_REFUSED` (divergence)  | yes      | no       |
| `jcs-lone-surrogate`                         | canonicalization | NOT_VERIFIED | `CANONICALIZATION_REFUSED`               | yes      | no       |
| `profile-unknown`                            | canonicalization | NOT_VERIFIED | `PROOF_BUNDLE_MALFORMED`                 | no       | no       |
| `execution-binding-missing`                  | coverage         | VERIFIED     | `EXECUTION_COVERAGE_INCOMPLETE`          | no       | no       |
| `execution-binding-unsigned`                 | coverage         | VERIFIED     | `EXECUTION_COVERAGE_INCOMPLETE`          | no       | no       |
| `execution-binding-bundle-2.0`               | coverage         | VERIFIED     | `EXECUTION_COVERAGE_INCOMPLETE`          | no       | no       |
| `execution-binding-legacy-profile`           | coverage         | NOT_VERIFIED | `PROOF_BUNDLE_MALFORMED`                 | no       | no       |
| `execution-binding-in-bundle-2.0`            | coverage         | NOT_VERIFIED | `PROOF_BUNDLE_MALFORMED`                 | no       | no       |
| `execution-binding-commitment-mismatch`      | coverage         | VERIFIED     | `EXECUTION_COVERAGE_INCOMPLETE`          | no       | no       |
| `execution-binding-unknown-member`           | coverage         | VERIFIED     | `EXECUTION_COVERAGE_INCOMPLETE`          | no       | no       |
| `inputs-snapshot-unsigned`                   | coverage         | VERIFIED     | `EXECUTION_COVERAGE_INCOMPLETE`          | no       | no       |
| `protocol-partial-envelope`                  | coverage         | VERIFIED     | `EXECUTION_COVERAGE_INCOMPLETE`          | no       | no       |
| `projection-authority-evidence-contradicts`  | projection       | VERIFIED     | `EXECUTION_COVERAGE_INCOMPLETE`          | no       | no       |
| `projection-dossier-id-contradicts`          | projection       | VERIFIED     | `EXECUTION_COVERAGE_INCOMPLETE`          | no       | no       |
| `projection-routing-outcome-ignored`         | projection       | VERIFIED     | —, and the signed verdict is `BLOCK`     | yes      | no       |
| `projection-issuer-tier-unsigned`            | projection       | VERIFIED     | —, and no signed tier                    | yes      | no       |
| `proof-bundle-absent`                        | bundle           | NOT_VERIFIED | `PROOF_BUNDLE_ABSENT`                    | no       | no       |
| `bundle-version-unknown`                     | bundle           | NOT_VERIFIED | `PROOF_BUNDLE_MALFORMED`                 | no       | no       |
| `rotation-active-key-mismatch`               | bundle           | NOT_VERIFIED | `PROOF_BUNDLE_MALFORMED`                 | no       | no       |
| `jwks-path-other`                            | bundle           | NOT_VERIFIED | `PROOF_BUNDLE_MALFORMED`                 | no       | no       |
| `artifact-kind-duplicated`                   | bundle           | NOT_VERIFIED | `PROOF_BUNDLE_MALFORMED`                 | no       | no       |
| `artifact-path-other`                        | bundle           | NOT_VERIFIED | `PROOF_BUNDLE_MALFORMED`                 | no       | no       |
| `signature-padded`                           | bundle           | NOT_VERIFIED | `PROOF_BUNDLE_MALFORMED`                 | no       | no       |

The coverage vectors that reach `VERIFIED` are the ones the format exists for: every signature
verifies, and a checker that stopped there would treat the dossier as an authorization it is not.
`execution-binding-unsigned` is the plainest: the binding is there, intact, and nothing signs it.
