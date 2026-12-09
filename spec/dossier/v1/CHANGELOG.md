# Decision Dossier v1: changes

Every entry names the change that made it and the vector that pins it. No entry here has changed
the bytes of any artifact Decionis has issued: this document describes a format already in
production (see §12 of the [specification](./README.md)).

## Reference verifier 0.8.0

`@decionis/verify` 0.8.0 enforces the refusals covered by `jwk-private-member`,
`legacy-proto-member` and `legacy-non-finite-number`. The conformance suite now checks
those vectors and both legacy canonicalization refusals against their specified results.

## 2026-12-09: the first draft

- The format is written down: the structure verification reads, the two canonicalization
  profiles, key discovery and selection, the verification algorithm with a reason for every
  failure, execution coverage, what a valid dossier does not establish, versioning and the change
  process ([README.md](./README.md)), and [`schema.json`](./schema.json), JSON Schema 2020-12 of
  the proof bundle, the key set, the signed claims and the execution binding. The binding schema
  had until now been published only compiled inside `@decionis/verify`.
- `conformance/dossier/vectors/`: 56 vectors, 14 accepted and 42 refused or limited, each a
  synthetic dossier with its key set, the result a checker must reach, and the canonical bytes,
  digest and signature result of every artifact. `conformance/dossier/canonicalization.json`:
  seven canonicalization cases under both profiles. All are generated from the published
  synthetic corpus key by `scripts/GenerateDossierVectors.mjs`, and the repository test
  `DossierSpecConformance.test.ts` runs every one through `@decionis/verify`, whose pin moves from
  0.4.0 to 0.7.0.
- Three places where this document requires more than `@decionis/verify` 0.7.0 does, each pinned
  by a vector that records the verifier's observed behaviour: a key set carrying private key
  material is refused (`jwk-private-member`); under the legacy profile, a member named
  `__proto__` (`legacy-proto-member`) and a number outside the binary64 range
  (`legacy-non-finite-number`) are refused rather than dropped or written `null`. No dossier
  Decionis issues contains any of them.
