# XML projection v1: changes

## 2026-12-20: a SOAP 1.2 envelope

- `conformance/xml/v1/projection.json`: `soap12-envelope` sends a SOAP 1.2 envelope
  (`http://www.w3.org/2003/05/soap-envelope`) as `application/soap+xml`, with the body element in
  the operator's namespace. It projects like `soap-named-namespaces`, the SOAP 1.1 case. No
  contract changes; the file now holds 60 vectors, and 57 is the count at first publication.

## 2026-12-20: explicit malformed-input vectors

- Two refusal vectors cover a raw `<` in an attribute value and a comment left unterminated at the
  end of the body. Both are refused as `XML_MALFORMED`. 59 conformance vectors in
  `conformance/xml/v1/projection.json`.

## 2026-12-19: first publication

- The projection of an XML request body into the JSON value policy reads: the reading subset and
  its refusal codes, keys under the operator's namespace names, values, and what a boundary
  states. 57 conformance vectors in `conformance/xml/v1/projection.json`.
