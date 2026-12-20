# XML projection v1: changes

## 2026-12-20: explicit malformed-input vectors

- Two refusal vectors cover a raw `<` in an attribute value and a comment left unterminated at the
  end of the body. Both are refused as `XML_MALFORMED`. 59 conformance vectors in
  `conformance/xml/v1/projection.json`.

## 2026-12-19: first publication

- The projection of an XML request body into the JSON value policy reads: the reading subset and
  its refusal codes, keys under the operator's namespace names, values, and what a boundary
  states. 57 conformance vectors in `conformance/xml/v1/projection.json`.
