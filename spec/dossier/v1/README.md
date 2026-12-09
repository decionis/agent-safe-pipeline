# Decision Dossier v1

**Identifier:** `decionis.decision-dossier/1` · **Status:** draft, describing the format Decionis
issues · **Publisher:** Decionis · **One implementation:** [`@decionis/verify`](https://www.npmjs.com/package/@decionis/verify)
0.7.0 (Apache-2.0) · **Schema:** [`schema.json`](./schema.json) · **Vectors:**
[`conformance/dossier/`](../../../conformance/dossier) · **Changes:** [`CHANGELOG.md`](./CHANGELOG.md)

A Decision Dossier is the signed record Decionis issues when it decides over an action: the
verdict, the policy it was decided under, the inputs it was decided on and, for an action it
allows, the exact execution it authorizes. Each part that carries authority is signed on its own
with Ed25519, over canonical bytes, and listed in a proof bundle inside the dossier. This document
states that format so that someone holding only this text, the vectors and a key set can write a
checker in any language that reaches the same result as `@decionis/verify` on every vector. It is
published by Decionis and describes what Decionis issues; it is not a standard approved by any
standards body, and nothing here claims otherwise. Adoption, not this document, earns the word.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as in RFC 2119 and
RFC 8174.

## 1. Scope

This document defines, for proof bundles `2.0` and `2.1`:

1. **The structure verification reads**: the members of a dossier, the proof bundle and the
   artifacts it lists (§3, §5).
2. **Two canonicalization profiles**: how a signed document becomes bytes (§4).
3. **Key discovery and selection**: where the key set comes from and which key verifies (§6).
4. **The verification algorithm**: its steps, its results and the reason for each failure (§7).
5. **Execution coverage**: when the signed artifacts are enough to treat a dossier as an
   authorization to execute (§8).

It does not define how Decionis decides, the policy language, the replay of a decision from its
retained inputs, the dossier content digest (`integrity.payload_sha256`), the external timestamp
anchor, or the other formats `@decionis/verify` also checks (outcome statements, close-period and
audit exports, sealed native records, Agent Action Capsules). The execution intent an execution
binding commits to is [Agent-Safe Intent v1](../../intent/v1/README.md).

### 1.1 What a valid dossier does not establish

A checker that reaches `VERIFIED` has established that each listed artifact is, byte for byte,
what the holder of the selected private key signed. It has not established, and MUST NOT report
that it has established:

- **That Decionis issued it.** The signature proves integrity under the key the checker selected.
  The dossier names where its key set is served, and a dossier made by anyone can name any
  location. Issuer authenticity needs a key set the checker obtained from a source it trusts on
  its own account (§6.1).
- **Who stood behind it.** Decionis mints workspaces without signup. A dossier from an anonymous
  workspace is as validly signed as one from an owned account. The signed claims may state the
  issuer tier (`provisional_anonymous` or `owned`); that is a claim the issuer signed, and under a
  key the caller selected it is only a claim (§9).
- **When it was decided.** No time in a dossier is attested by anything but the issuer.
- **That the inputs were true, or the policy right.** The inputs are what the caller submitted;
  the policy is the revision the dossier commits to.
- **Downstream consequences.** An authorization governs one operation's direct effect.
- **Alternative-route closure.** Nothing in a dossier shows that another credential, API,
  console or delegated workflow could not cause the same effect.
- **Executor host integrity.** Nothing in a dossier attests to the host that executed.
- **That the action happened, or happened once.** A dossier is minted at the decision. An
  execution binding states single-use terms (a nonce, an idempotency key, a window); that it was
  claimed exactly once is the authority's claim record, which a dossier does not carry.

## 2. Terms

- **Dossier**: a JSON object (§3). **Checker**: an implementation of §7. **Issuer**: whoever
  signed the dossier's artifacts.
- **Artifact**: one JSON value inside the dossier, at a fixed JSON Pointer, that is signed on its
  own. The four kinds are the **portable artifact**, the **inputs snapshot**, the **JSON-LD
  document** and the **execution binding** (§3.1).
- **Signed claims**: the object at `/portable_artifact/machine_readable`, inside the portable
  artifact. Authority is read from them and from nothing else.
- **Projection**: a top-level copy or summary of something the signed claims state, kept for
  convenience. A projection is not signed.
- **Proof bundle**: the object at `/integrity/proof_bundle` that lists the artifacts with their
  profiles, digests and signatures (§5).
- **Profile**: one of the two canonicalization profiles of §4.
- **Key set**: a JWK Set (RFC 7517 §5) of Ed25519 public keys (RFC 8037). **key_id**: the
  bundle's name for the one key that verifies every artifact in it.
- **Issuer tier**: what the signed claims state about the workspace that issued the dossier.
- **Vector**: a file under [`conformance/dossier/`](../../../conformance/dossier) that pins a case
  and the result a checker MUST reach.

## 3. Structure

A dossier is one JSON object. A checker parses it as I-JSON (RFC 7493): strings as sequences of
UTF-16 code units (an escaped lone surrogate is kept as one), numbers as IEEE 754 binary64 values
rounded to nearest, and every other value as JSON defines it. A member name that occurs twice in
one object is implementation-defined: `@decionis/verify` keeps the last occurrence, a checker MAY
refuse the dossier instead, and no vector contains one.

Verification reads these members and no others:

| Member                                                             | Role                                           | Signed                    |
| ------------------------------------------------------------------ | ---------------------------------------------- | ------------------------- |
| `/integrity/proof_bundle`                                          | the proof bundle (§5)                          | no; it routes to what is  |
| `/portable_artifact`                                               | the portable artifact; holds the signed claims | yes, as an artifact       |
| `/inputs_snapshot`                                                 | the evaluator's canonical input                | yes, as an artifact       |
| `/linked_data/document`                                            | a JSON-LD rendering of the decision            | yes, as an artifact       |
| `/execution_binding`                                               | the exact execution an `ALLOW` authorizes      | yes, as an artifact       |
| `/authority_evidence`                                              | projection of the authority statement (§8.2)   | no; compared, never read  |
| `/dossier_id`, `/evaluation_id`, `/routing_decision/evaluation_id` | projections of identifiers                     | no; compared, never read  |
| `/issuer_context`                                                  | projection of the issuer tier                  | no; never establishes one |

A dossier as Decionis issues it carries more: `schema_version`, `generated_at`, a top-level
`routing_decision`, `governance` and `inputs_snapshot`, among others. Where the portable artifact
holds a copy of one of them, only the copy inside the artifact is signed. A checker MUST NOT read
a verdict, an outcome, a policy or an issuer from a member outside a verified artifact.

### 3.1 Artifact kinds

| `artifact_kind`     | `document_path`         | `media_type`          | Profile                        |
| ------------------- | ----------------------- | --------------------- | ------------------------------ |
| `portable_artifact` | `/portable_artifact`    | `application/json`    | either; Decionis issues legacy |
| `inputs_snapshot`   | `/inputs_snapshot`      | `application/json`    | either; Decionis issues legacy |
| `json_ld`           | `/linked_data/document` | `application/ld+json` | either; Decionis issues legacy |
| `execution_binding` | `/execution_binding`    | `application/json`    | `RFC8785/JCS` only             |

The kind fixes the path and the media type. Nothing else in a bundle may route a signature to a
document.

### 3.2 Dossier kinds

| Kind                  | Signed claims                                     | Bundle | Artifacts coverage requires                                 |
| --------------------- | ------------------------------------------------- | ------ | ----------------------------------------------------------- |
| Historical            | no `protocol_version`, or `1.0`, and no 1.1 field | `2.0`  | none, unless it presents an execution binding               |
| Protocol 1.1 decision | `protocol_version` `1.1`, not execution-eligible  | either | portable artifact, inputs snapshot                          |
| Execution-bound (1.1) | `protocol_version` `1.1`, `execution_eligible`    | `2.1`  | portable artifact, inputs snapshot, execution binding (JCS) |

Any dossier that presents an `execution_binding` member needs bundle `2.1` and a verified
execution-binding artifact, whatever its claims say (§8.4). The JSON-LD document is never
required. Only an authoritative Protocol 1.1 `ALLOW` can be execution-eligible (§8.2), so a
`BLOCK` or `ESCALATE` that presents a binding never has its coverage hold.

## 4. Canonicalization

### 4.1 Selecting the profile

Each artifact names its profile in `canonicalization_profile`:

- absent: `DECIONIS_SORTED_JSON_V1`, the legacy profile;
- `"DECIONIS_SORTED_JSON_V1"`: the legacy profile, the same bytes as absent;
- `"RFC8785/JCS"`: RFC 8785.

Any other value, `null` included, makes the bundle malformed (§5). An `execution_binding`
artifact MUST declare `RFC8785/JCS`. The profile is chosen per artifact, never per dossier: a
`2.1` bundle as Decionis issues it has three legacy artifacts and one RFC 8785 artifact.

Decionis signed dossiers under the legacy profile before it adopted RFC 8785, and still signs the
portable artifact, the inputs snapshot and the JSON-LD document under it; those signatures must
keep verifying. The profile is defined by what ECMAScript produces, which §4.4 states in full. An issuer SHOULD use `RFC8785/JCS` for any artifact it adds, and a new format SHOULD NOT
use the legacy profile at all.

### 4.2 What both profiles share

Canonicalization maps a JSON value to a string of Unicode code points with no insignificant
whitespace; the bytes are its UTF-8 encoding. Arrays keep their order. Literals are `null`,
`true`, `false`.

**Numbers.** A number is written as ECMAScript's Number::toString writes the binary64 value, which
is exactly RFC 8785 §3.2.2.3: the shortest decimal that round-trips, with no exponent for
magnitudes from 10⁻⁶ up to but not including 10²¹, otherwise `e+` or `e-` and the exponent;
`-0` as `0`. So `1.0` is `1`, `100e-2` is `1`, `1e21` is `1e+21`, `0.0000001` is `1e-7`, and
`12345678901234567890` is `12345678901234567000`. A checker in a language whose formatting
differs MUST produce these bytes anyway; an RFC 8785 number serializer does, and the vectors pin
them. A number that does not parse to a finite value (`1e400`) is refused with
`NON_FINITE_NUMBER`.

Because canonicalization starts from the parsed value, two number texts that parse to the same
binary64 value produce the same bytes, and the signature covers the value, not the text. A
consumer that reads a signed number with more precision than binary64 reads something the
signature does not cover.

**Strings**, and member names, are written as ECMAScript `JSON.stringify` writes them, which for
well-formed strings is exactly RFC 8785 §3.2.2.2: a quotation mark, `"`, then each code point,
then `"`. U+0022 is written `\"` and U+005C `\\`; U+0008, U+0009, U+000A, U+000C and U+000D are
written `\b`, `\t`, `\n`, `\f` and `\r`; every other code point from U+0000 to U+001F is written
`\u00` and two lower-case hexadecimal digits. Every other code point is written as itself,
including `/`, U+007F, U+2028, U+2029 and astral characters (as their UTF-8, never as escaped
surrogate pairs). No Unicode normalization is applied.

### 4.3 `RFC8785/JCS`

RFC 8785, with nothing added: object members sorted by their names' UTF-16 code units, compared
as unsigned integers, ascending. A string or member name that contains a lone surrogate is
refused with `LONE_SURROGATE`, and a non-finite number with `NON_FINITE_NUMBER`. A member named
`__proto__` is an ordinary member.

### 4.4 `DECIONIS_SORTED_JSON_V1` (legacy)

The issuer computes this profile in ECMAScript as: recursively, give every object a fresh object
with the same members inserted in `Array.prototype.sort` order of their names, then apply
`JSON.stringify` to the result. ECMAScript's own-property order then decides the bytes, so:

1. **Member order.** A member whose name is an array index comes first: the decimal form of an
   integer from 0 to 4294967294, with no sign, no leading zero and no fraction (`"0"`, `"9"`,
   `"10"`, but not `"01"`, `"-1"`, `"1.5"` or `"4294967295"`). Array indices sort by numeric
   value, so `"9"` precedes `"10"`. Every other member follows, sorted by UTF-16 code unit as in
   §4.3, so a name starting with U+1F600 (code units U+D83D U+DE00) precedes one starting with
   U+FFFD. This is the order Agent-Safe Intent v1 §4 states, for the same reason, and it is where
   this profile differs from RFC 8785.
2. **Lone surrogates** are written as `\u` and four lower-case hexadecimal digits (`\ud800`),
   not refused. This is the second difference from RFC 8785.
3. **Numbers and other strings** as §4.2.
4. **A member named `__proto__`** at any depth: a checker MUST refuse the document with
   `PROTO_MEMBER`.
5. **A non-finite number**: a checker MUST refuse the document with `NON_FINITE_NUMBER`.

Rules 4 and 5 are where this document requires more than the issuer and `@decionis/verify` 0.7.0
do. Built as described above, ECMAScript turns a `__proto__` member into the new object's
prototype, which `JSON.stringify` does not write, and writes a non-finite number as `null`. Both
leave part of the document outside the signature: the member's value, and which out-of-range
number was written. No dossier Decionis issues contains either, so refusing them rejects nothing
genuine; the vectors `legacy-proto-member` and `legacy-non-finite-number` record the divergence
(§11).

An implementer outside ECMAScript reproduces this profile by implementing rule 1 for member
order, an RFC 8785 serializer for numbers and strings, and the lone-surrogate escape of rule 2.
The canonicalization vectors (`conformance/dossier/canonicalization.json`) pin each rule on its
own.

## 5. The proof bundle

The proof bundle is the object at `/integrity/proof_bundle`. A checker MUST refuse it as
`PROOF_BUNDLE_MALFORMED` unless every rule below holds. Members not named here are ignored.

| Member            | Rule                                                                                                                                                                                           |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `bundle_type`     | `"decionis.decision_dossier.proof_bundle"`                                                                                                                                                     |
| `version`         | `"2.0"` or `"2.1"`; a checker MUST refuse any other                                                                                                                                            |
| `issued_at`       | `YYYY-MM-DDTHH:MM:SS`, optional `.` and 1 to 9 digits, then `Z` or `±HH:MM`, naming an instant (§11)                                                                                           |
| `algorithm`       | `"Ed25519"`                                                                                                                                                                                    |
| `key_id`          | a **key identifier**: a string of 1 to 128 UTF-16 code units, no code unit U+0000 to U+001F or U+007F, and no leading or trailing white space as ECMAScript `String.prototype.trim` removes it |
| `rotation_policy` | an object, below                                                                                                                                                                               |
| `artifacts`       | an array of 1 to 4 artifact entries, below                                                                                                                                                     |

`rotation_policy`:

| Member                           | Rule                                                                                                   |
| -------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `strategy`                       | `"JWKS_OVERLAP"`                                                                                       |
| `active_key_id`                  | a key identifier equal to `key_id`                                                                     |
| `previous_key_ids`               | an array of at most 32 distinct key identifiers, none equal to `key_id`                                |
| `verification_grace_period_days` | an integer from 1 to 3650                                                                              |
| `rotated_at`                     | `null`, or a date-time as `issued_at`                                                                  |
| `public_jwks_path`               | `"/.well-known/decision-dossier-jwks.json"`                                                            |
| `public_jwks_url`                | optional; a string of at most 2048 characters that is an absolute `https` URL with no user information |

Each entry of `artifacts` is an object:

| Member                      | Rule                                                                                            |
| --------------------------- | ----------------------------------------------------------------------------------------------- |
| `artifact_kind`             | one of the four kinds of §3.1                                                                   |
| `document_path`             | exactly the kind's path                                                                         |
| `media_type`                | exactly the kind's media type                                                                   |
| `canonicalization_profile`  | absent, `"DECIONIS_SORTED_JSON_V1"` or `"RFC8785/JCS"`; `"RFC8785/JCS"` for `execution_binding` |
| `canonical_document_sha256` | 64 lower-case hexadecimal characters                                                            |
| `signature`                 | 86 characters of the base64url alphabet without padding (RFC 4648 §5), decoding to 64 bytes     |

And across entries: no two share a kind or a path, and an `execution_binding` entry appears only
in a `2.1` bundle. The order of entries is the order of §7 step 6. An entry of a kind not in
§3.1 makes the bundle malformed, so adding a kind is not an additive change (§12).

## 6. Keys

### 6.1 Where the key set comes from

Decionis serves its dossier key set at
`https://api.decionis.com/v1/.well-known/decision-dossier-jwks.json` (the same set is served
without `/v1`). A bundle names that path in `rotation_policy.public_jwks_path`, and a dossier
served by the Decionis API also names the absolute URL in `rotation_policy.public_jwks_url`.

Neither is a trust anchor. A checker that verifies against a key set the dossier pointed it to
has established integrity under a key the dossier chose. To establish that Decionis issued a
dossier, a checker MUST verify against a key set it fetched itself from the URL above, over HTTPS
with the server certificate validated, or against a copy of that set it already trusts, and MUST
report the trust anchor apart from the result of §7. `@decionis/verify` reports
`DECIONIS_OFFICIAL` only for those two paths on `api.decionis.com` and `UNESTABLISHED` for any
other source, a local file included, and loads a set named by a dossier on disk only when it is
the official one.

### 6.2 What makes a key set usable

The key set is a JSON object whose `keys` member is an array of at most 128 JSON objects. In each
key, `kid`, when present, is a key identifier (§5), and `kty`, `crv`, `alg`, `use` and `x`, when
present, are strings of 1 to 512 UTF-16 code units with no control character and no leading or
trailing white space. A checker MUST refuse a set that breaks any of these rules, about any key,
as `JWKS_MALFORMED`.

A checker MUST refuse a set in which any key has a member `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`
or `k` as `JWKS_PRIVATE_KEY_MATERIAL`. A set that publishes private key material is not a
verification key set, whoever's key it is. `@decionis/verify` 0.7.0 does not make this check
(§11, vector `jwk-private-member`).

A checker given no key set has an empty one.

### 6.3 Selecting the key

A key is a **candidate** for a bundle when all of these hold: `kty` is `"OKP"`; `crv` is
`"Ed25519"`; `kid` is exactly `key_id`, compared code unit for code unit; `alg` is absent or
`"EdDSA"`; `use` is absent or `"sig"`; and `x` is 43 characters of the base64url alphabet without
padding, decoding to 32 bytes. Exactly one candidate MUST exist. None is `KEY_NOT_FOUND`; more
than one is `KEY_AMBIGUOUS`, even when one of them would verify, because the bundle no longer
names a key. A key with the same `kid` that is not a candidate (another `kty`, say) is not
ambiguity; it is ignored.

The rotation metadata never selects a key. `active_key_id`, `previous_key_ids`,
`verification_grace_period_days` and `rotated_at` describe the issuer's rotation; a checker MUST
verify every artifact in a bundle under the one key `key_id` selects, and MUST NOT try another.

The candidate's `x` is the 32-byte public key `A` of RFC 8032 §5.1.5. A checker that cannot use it
as an Ed25519 public key refuses with `KEY_UNUSABLE`. Whether a value of `x` that does not decode
to a point on the curve is refused here or fails at step 6.4 is implementation-defined; the
result is `NOT_VERIFIED` either way, and `@decionis/verify` fails it at step 6.4.

### 6.4 Rotation and overlap

`JWKS_OVERLAP` means the key set holds the current key beside retired ones, so that a dossier
signed under a retired key keeps verifying after the issuer moves to a new one: the production
set has held more than one key at a time. `previous_key_ids` names keys the issuer signed with
before, and `verification_grace_period_days` is the overlap the issuer states. This version does
not define when the issuer adds or retires a key, and a checker MUST NOT refuse a dossier because
a stated period has passed: whether its key is in the set decides. A checker that keeps a copy of
the set refreshes it to verify dossiers signed after its copy was made.

## 7. The verification algorithm

Input: a dossier and a key set (or none). Output: the result `VERIFIED` or `NOT_VERIFIED`, the
reason (the first failure, or `null`), the list of failures, the verified paths, and the derived
results of step 9. A checker MUST perform these steps in this order and report the failures they
name.

1. **Locate the bundle.** If `/integrity/proof_bundle` is absent or `null`, fail with
   `PROOF_BUNDLE_ABSENT`, and report that no bundle was available.
2. **Parse the bundle** under §5. Fail with `PROOF_BUNDLE_MALFORMED` if any rule does not hold.
3. **Check the key set** under §6.2: `JWKS_MALFORMED`, then `JWKS_PRIVATE_KEY_MATERIAL`.
4. **Select the key** under §6.3: `KEY_NOT_FOUND` or `KEY_AMBIGUOUS`.
5. **Import the key** under §6.3: `KEY_UNUSABLE`.

   A failure at steps 1 to 5 ends verification: the result is `NOT_VERIFIED`, no artifact is
   checked, no path is verified, and execution coverage is not established.

6. **Check each artifact**, in the order the bundle lists them. A failure here does not stop the
   next artifact from being checked.
   1. **Resolve** `document_path` in the dossier as an RFC 6901 JSON Pointer, stepping only
      through objects. If a member on the way is missing, or a step lands on anything but an
      object, fail this artifact with `DOCUMENT_ABSENT`. A member whose value is `null` is
      present, and its document is `null`.
   2. **Canonicalize** the document under the artifact's profile (§4). If the profile refuses,
      fail this artifact with `CANONICALIZATION_REFUSED`; the refusal code of §4 is detail.
   3. **Digest.** Compute the SHA-256 of the canonical bytes as 64 lower-case hexadecimal
      characters. If it differs from `canonical_document_sha256`, record `DIGEST_MISMATCH`.
   4. **Verify the signature.** Decode `signature` from base64url to 64 bytes and verify it with
      Ed25519 (RFC 8032 §5.1.7) under the selected key over exactly the canonical bytes, with no
      prefix and no context. A signature whose S is not less than the group order L MUST be
      refused. If it does not verify, record `SIGNATURE_INVALID`.

      Steps 6.3 and 6.4 are both performed and both recorded, so a changed artifact reports
      both.

   5. The artifact is **verified** when 6.3 and 6.4 both pass. Its `document_path` is then a
      **verified path**.
7. **Decide the result.** It is `VERIFIED` when every listed artifact is verified, and
   `NOT_VERIFIED` otherwise. This is the result about signatures, and nothing more.
8. **Execution coverage**, under §8, from the dossier, the bundle and the verified paths. It is
   computed whatever step 7 decided: a dossier whose JSON-LD document fails can still have its
   authority covered, and one whose signatures all verify can fail coverage.
9. **Derive**:
   - **execution-eligible**: the result is `VERIFIED`, coverage holds, and `/execution_binding`
     is a verified path;
   - **signed verdict**: the signed claims' `verdict` when `/portable_artifact` is a verified path
     and the claims' `protocol_version` is `"1.1"`, and none otherwise;
   - **signed issuer tier**: §9.

The **reason** is the first failure, in the order of steps 1 to 6 and of the artifacts; when
there is none and coverage does not hold, it is `EXECUTION_COVERAGE_INCOMPLETE`; otherwise it is
`null`.

| Reason                          | Step | `@decionis/verify` 0.7.0 reports it as                                                         |
| ------------------------------- | ---- | ---------------------------------------------------------------------------------------------- |
| `PROOF_BUNDLE_ABSENT`           | 1    | check `proof_bundle` failed, `available: false`                                                |
| `PROOF_BUNDLE_MALFORMED`        | 2    | check `proof_bundle` failed, `available: true`                                                 |
| `JWKS_MALFORMED`                | 3    | check `public_jwks` failed                                                                     |
| `JWKS_PRIVATE_KEY_MATERIAL`     | 3    | not reported (§11)                                                                             |
| `KEY_NOT_FOUND`                 | 4    | check `public_key` failed, "No Ed25519 public key matched proof bundle key …"                  |
| `KEY_AMBIGUOUS`                 | 4    | the same check and message; the two are not told apart                                         |
| `KEY_UNUSABLE`                  | 5    | check `public_key` failed with the import error                                                |
| `DOCUMENT_ABSENT`               | 6.1  | check `<kind>:document` failed                                                                 |
| `CANONICALIZATION_REFUSED`      | 6.2  | checks `<kind>:sha256` ("… is not valid for … canonicalization") and `<kind>:signature` failed |
| `DIGEST_MISMATCH`               | 6.3  | check `<kind>:sha256` failed                                                                   |
| `SIGNATURE_INVALID`             | 6.4  | check `<kind>:signature` failed                                                                |
| `EXECUTION_COVERAGE_INCOMPLETE` | 8    | `verified: true`, `required_artifact_coverage_verified: false`                                 |

`@decionis/verify` reports step 7 as `verified` and the CLI's `CRYPTOGRAPHICALLY VERIFIED`, step
8 as `required_artifact_coverage_verified`, and the verified paths as `verified_artifact_paths`.
Its CLI exits `0` on `VERIFIED` whatever coverage says. A caller that would treat a dossier as an
authorization to execute MUST require execution-eligible, not only `VERIFIED`.

## 8. Execution coverage

Signatures say the listed artifacts are intact. They do not say the right artifacts were listed:
the bundle is unsigned, so a bundle that omits the execution binding, or a dossier whose unsigned
members disagree with its signed ones, can have every signature valid. Coverage is the check that
the documents authority depends on were signed, and agree.

### 8.1 Inputs

- `M`: the value at `/portable_artifact/machine_readable` when it is an object, otherwise an
  empty object. Coverage reads `M` from the dossier whether or not the portable artifact
  verified, and relies on the verified paths for what is signed.
- **Covered(kind, path)**: the bundle lists an entry of that kind at that path, and the path is a
  verified path.
- **portable covered**: Covered(`portable_artifact`, `/portable_artifact`).
- **inputs covered**: the dossier has an own member `inputs_snapshot` and
  Covered(`inputs_snapshot`, `/inputs_snapshot`).
- **binding presented**: the dossier has an own member `execution_binding`, whatever its value.
- **binding covered**: binding presented and Covered(`execution_binding`, `/execution_binding`).
- **Trim**, of a string: remove leading and trailing white space as ECMAScript
  `String.prototype.trim` does. A **present string** is a string that is not empty once trimmed.

### 8.2 The protocol of the signed claims

`M` is **Protocol 1.1** when `M.protocol_version` is the string `"1.1"`. It is **historical**
when `M.protocol_version` is absent, `"1.0"` or `"1.0.0"` and `M` has none of the own members
`verdict`, `authority_classification`, `execution_eligible`, `policy_reference`,
`evaluation_semantics`, `input_snapshot_digest` and `execution_binding_digest`. Anything else is
**refused**: a partial or unknown envelope is never read as historical, because that would be a
downgrade.

The **authority check** then gives valid or invalid, with the failure in parentheses for
diagnosis (the vectors do not pin it, and `@decionis/verify` does not report it):

- **Not Protocol 1.1.** Invalid (`OBSERVATIONAL_DOSSIER_NOT_EXECUTABLE`) when portable covered and
  either `M` has an own `mode` that is not `"ENFORCEMENT"` or an own `authority_classification`
  that is not `"AUTHORITATIVE"`. Otherwise invalid (`UNSUPPORTED_PROTOCOL_VERSION`) when refused,
  and valid when historical.
- **Protocol 1.1.** In order:
  1. Invalid (`SIGNED_ARTIFACT_COVERAGE_INCOMPLETE`) unless portable covered and inputs covered.
  2. If binding presented: invalid (`EXECUTION_BINDING_MISMATCH`) unless binding covered and the
     binding conforms to `#/$defs/execution_binding` of [`schema.json`](./schema.json) with each
     identifier trimmed (§8.3). Call the trimmed binding `B`.
  3. The **evaluation id** is `M.evaluation_id` trimmed when it is a present string, else
     `B.evaluation_id`. Invalid (`EVALUATION_ID_UNBOUND`) when there is none, or when
     `M.evaluation_id` is a present string, `B` exists and they differ.
  4. Build the **authority statement** from `M`: `evaluation_id` from step 3, `evaluation_mode`
     from `M.mode`, and `protocol_version`, `dossier_id`, `authority_classification`, `verdict`,
     `execution_eligible`, `policy_reference`, `evaluation_semantics`, `input_snapshot_digest` and
     `execution_binding_digest` from the members of `M` of the same name, absent where `M` has
     none. Invalid (`AUTHORITY_SCHEMA_INVALID`) unless it conforms to
     `#/$defs/authority_evidence`, identifiers trimmed: in particular `ENFORCEMENT` is
     `AUTHORITATIVE` and every other mode `OBSERVATIONAL`; an eligible statement is an
     authoritative `ALLOW` with a binding digest; a statement that is not eligible has a `null`
     binding digest. Call it `A`.
  5. Invalid (`INPUT_SNAPSHOT_DIGEST_MISMATCH`) unless `sha256:` and the SHA-256, in lower-case
     hexadecimal, of the RFC 8785 form of the dossier's `inputs_snapshot` equals
     `A.input_snapshot_digest`. (The snapshot is signed under its own profile; this commitment is
     always RFC 8785.)
  6. Invalid (`AUTHORITY_PROJECTION_MISMATCH`) when the dossier's top-level `dossier_id`,
     top-level `evaluation_id` or `routing_decision.evaluation_id` is a present string that,
     trimmed, differs from `A`'s (one that is not a present string is not compared), or when
     the dossier has a top-level `authority_evidence` member that does not conform to
     `#/$defs/authority_evidence` or whose RFC 8785 form, identifiers trimmed, differs from
     `A`'s.
  7. If `B` exists: invalid (`EXECUTION_BINDING_MISMATCH`) unless `A.execution_binding_digest`
     is `sha256:` and the lower-case hexadecimal SHA-256 of the RFC 8785 form of `B`, and `A`'s
     `dossier_id` and `evaluation_id` equal `B`'s, and `A.policy_reference.revision_id`,
     `.version` and `.digest` equal `B.policy.identifier`, `.version` and `.digest`. If no `B`:
     invalid (`EXECUTION_BINDING_MISMATCH`) when `A.execution_binding_digest` is not `null` or
     `A.execution_eligible` is `true`.
  8. Otherwise valid.

### 8.3 The execution binding

The binding is binding schema `1.0`, stated in full as `#/$defs/execution_binding` of
[`schema.json`](./schema.json), and closed at every level: a member the schema does not define
makes the binding fail it. Two rules the schema cannot state:

- **Identifiers are trimmed.** A checker trims every value the schema calls an identifier before
  it checks the length bounds and before it digests the binding in §8.2 step 7. An issuer MUST
  write them trimmed, so that the binding's signed bytes and the bytes its digest is taken over
  are the same.
- **Time order.** With times compared at millisecond precision: `not_before`, when not `null`,
  is not before `issued_at`; `expires_at` is after `not_before`, or after `issued_at` when
  `not_before` is `null`.

The schema is closed so that nothing executable rides outside the signature's meaning. The cost
is that a checker older than a binding member the issuer adds reports such a binding as not
covered, although every signature verifies (§12).

### 8.4 Coverage

With `p11` for Protocol 1.1 and `required` for "`p11` and (`M.execution_eligible` is `true` or
`M.execution_binding_digest` is a string)", coverage holds when all three of these do:

1. if `p11` or binding presented, then portable covered;
2. if binding presented or `required`, then binding presented, the bundle version is `"2.1"`,
   portable covered and binding covered;
3. the authority check of §8.2 is valid.

## 9. The issuer tier and unsigned projections

The signed issuer tier is `M.issuer_context.tier`, read only when `M.issuer_context` is a
non-empty object and `/portable_artifact` is a verified path. A checker MUST report any other
tier, in particular one read from the top-level `issuer_context` projection, as not signed. A
tier other than `provisional_anonymous` and `owned` is reported as unrecognised, never mapped to
either. A signed tier under a key the caller selected is a signed claim; only under the trust
anchor of §6.1 is it the issuer's statement about itself.

A checker MUST read the verdict, the outcome, the policy and eligibility from the signed claims
and the signed binding only. A top-level projection is compared where §8.2 says and otherwise
ignored: a `routing_decision.outcome` of `APPROVE` beside a signed `BLOCK` changes no result of
§7 or §8, and the verdict is `BLOCK` (vector `projection-routing-outcome-ignored`).
`@decionis/verify` also reports a reproducibility posture, which such a disagreement lowers; that
posture is informative and outside this document.

## 10. Security considerations

- **Signatures carry no domain separation.** An artifact's signature is over its canonical bytes
  alone. The issuer signs other evidence with the same key under a prefix (for example
  `decionis.close_period_export/1` and a newline); a canonical artifact begins with `{`, `[`,
  `"`, a digit, `-`, `t`, `f` or `n`, never with such a prefix, so the two cannot be confused.
- **The bundle is unsigned.** Every rule of §5 and §8 that ties an entry to a path, a profile or
  a version exists because an attacker can rewrite the bundle freely; only the artifacts are
  signed. That is why a path is fixed by its kind, why an unknown profile is refused rather than
  defaulted, and why coverage is a separate check.
- **Ed25519 edge cases.** This document requires RFC 8032 verification and the refusal of a
  non-canonical S. Implementations differ on further edge cases (small-order points, non-canonical
  point encodings, cofactored verification); a dossier from an honest issuer exercises none of
  them, no vector does, and a checker's behaviour on them is implementation-defined.

## 11. Implementation-defined behaviour and known divergences

Implementation-defined, with no vector:

- a duplicate member name in one object (§3);
- base64url text whose final character carries non-zero unused bits, in `signature` or `x`: the
  same bytes decode either way, `@decionis/verify` accepts it, and a checker MAY refuse it;
- whether an `x` that is not a curve point fails at step 5 or step 6.4 (§6.3);
- a bundle date-time that matches the pattern of §5 but names no real instant, such as
  `2026-02-30T00:00:00Z`: `@decionis/verify` accepts what ECMAScript `Date.parse` accepts,
  which includes that one and `T24:00:00`, and a checker MAY refuse it;
- the Ed25519 edge cases of §10.

Where this document requires more than `@decionis/verify` 0.7.0 does, the vector records what the
specification requires in `expect` and what the verifier was observed to do in
`reference_divergence`. A conforming checker follows `expect`:

| Vector                     | This document                                     | `@decionis/verify` 0.7.0      |
| -------------------------- | ------------------------------------------------- | ----------------------------- |
| `jwk-private-member`       | refuses the key set (`JWKS_PRIVATE_KEY_MATERIAL`) | verifies with the key's `x`   |
| `legacy-proto-member`      | refuses the artifact (`CANONICALIZATION_REFUSED`) | drops the member and verifies |
| `legacy-non-finite-number` | refuses the artifact (`CANONICALIZATION_REFUSED`) | writes `null` and verifies    |

The repository test fails if the verifier stops behaving as recorded, so a fix to either side
updates the vector in the same change.

## 12. Versioning

`decionis.decision-dossier/1` covers proof bundles `2.0` and `2.1`, the two profiles of §4,
binding schema `1.0`, and historical and Protocol 1.1 signed claims. A checker MUST refuse a bundle
version, profile or artifact kind it does not implement rather than interpret it.

Within `/1`, a change MAY add an optional member to the execution binding or to the signed
claims, absent by default, so that every existing artifact's bytes and every existing vector are
unchanged. Because the binding schema is closed (§8.3), such a member makes checkers that predate
it report coverage incomplete for bindings that carry it; such a change MUST therefore be
published here, in `schema.json`, with a vector that carries the member and a changelog entry,
before the issuer emits it. (`@decionis/verify` 0.4.0 shows the cost of the opposite order: it
reported four binding members added after it as not covered until 0.5.0.)

A new artifact kind, a new profile, a change to either profile's bytes, a change to the meaning of
a member, or a new bundle version is `decionis.decision-dossier/2`, published beside `/1`, which
stays in force as long as dossiers under it are accepted.

## 13. Conformance

A checker **conforms to Decision Dossier v1** when, for every vector in
[`conformance/dossier/vectors/`](../../../conformance/dossier/vectors), given the vector's
`dossier_payload` and `jwks`, it reaches the vector's `expect`: the result, the reason, the
failures in order, whether a bundle was available, the verified paths, coverage, eligibility, the
signed verdict, and the signed issuer tier where the vector states one; and when, for every case
in [`conformance/dossier/canonicalization.json`](../../../conformance/dossier/canonicalization.json),
it produces each profile's `canonical_json` and `sha256` from the case's `input`, or refuses where
the case says. The vector format and the list of cases are in the
[vectors README](../../../conformance/dossier/README.md). Each vector also pins, artifact by
artifact, the canonical bytes, their digest and whether the signature verifies, so a checker that
disagrees can find the first step where it does.

`@decionis/verify` is one implementation of this document, not its definition, and runs every
vector in the repository test `DossierSpecConformance.test.ts`. It also runs one dossier at a
time:

```bash
pnpm exec decionis-verify --file dossiers/vectors/allow.json --jwks dossiers/corpus-jwks.json
```

A conformance claim MUST name the version of the vectors it was made against: the release tag or
commit of this repository. It says nothing about the decisions a dossier records, which are
policy, or about Decionis issuer authenticity, which is §6.1.

Every vector is synthetic: signed with the deliberately published corpus key of
[`dossiers/`](../../../dossiers/README.md), or with a second key derived from a published seed
string, and regenerated byte for byte by `node scripts/GenerateDossierVectors.mjs --check`. None
is, or was derived from, a production or sandbox dossier. To check a production dossier, obtain
it through an authorized route and verify it against the key set of §6.1; never commit it.

## 14. Changes to this document

Changes are proposed and decided in the open, in this repository:

1. Open an issue labelled `spec` stating the change, the reason, and whether it is additive (§12).
2. Open a pull request against `spec/dossier/v1/` that changes this text, the schema and the
   vectors together, with a changelog entry dated and signed off. A change with no vector is not
   a change to the format.
3. The pull request stays open for comment for at least fourteen days from the day it is
   announced on the issue; a security correction MAY be merged sooner and is marked as such in
   the changelog.
4. Decionis maintainers decide, and record a rejected proposal and its reason in the changelog
   as they record an accepted one.

A mistake in this document, a vector that cannot be reproduced, or a disagreement between this
document and `@decionis/verify` is reported the same way, or, where it touches security, through
the [security policy](https://github.com/decionis/agent-safe-pipeline/security/policy).

## 15. References

- RFC 2119 and RFC 8174 (requirement words); RFC 3339 (date-time); RFC 4648 §5 (base64url);
  RFC 6901 (JSON Pointer); RFC 7493 (I-JSON); RFC 7517 (JWK, JWK Set); RFC 8032 (Ed25519);
  RFC 8037 (OKP keys in JOSE); RFC 8785 (JSON Canonicalization Scheme).
- ECMA-262, Number::toString and `JSON.stringify` (the legacy profile, §4.4).
- [`@decionis/verify`](https://www.npmjs.com/package/@decionis/verify): its npm package ships the
  original TypeScript in its source maps.
- [Agent-Safe Intent v1](../../intent/v1/README.md): the execution intent a binding's payload
  digest commits to.
- The synthetic corpus and its published key: [`dossiers/`](../../../dossiers/README.md).
