# XML bodies

A route that says `xml:` shows policy the fields of an XML request, such as a SOAP call, an ERP
or maintenance system's XML API, or a B2B document, as it shows them for JSON. The service behind
the gateway does not change. The gateway still forwards the exact bytes it held, once, under
the grant.

```yaml
interception:
  routes:
    - path: /erp/v1/work-orders/allocate
      action: parts.allocate
      methods: [POST]
      xml:
        namespaces:
          soap: http://schemas.xmlsoap.org/soap/envelope/
          mro: urn:example:mro
```

This SOAP request:

```xml
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body>
    <m:Allocate xmlns:m="urn:example:mro">
      <m:part>TRB-9042</m:part>
      <m:qty unit="ea">4</m:qty>
    </m:Allocate>
  </s:Body>
</s:Envelope>
```

reaches policy as:

```json
{
  "soap:Envelope": {
    "soap:Body": {
      "mro:Allocate": {
        "mro:part": "TRB-9042",
        "mro:qty": { "@unit": "ea", "#text": "4" }
      }
    }
  }
}
```

with `body_format: "xml"` beside the body's digest in the intent's context.

## How the projection works

The projection is [`agent-safe.xml-projection/1`](../../spec/xml/v1/README.md); in short:

- **Keys use your prefixes, never the sender's.** The route's `namespaces` maps a prefix you choose
  to a namespace URI. The request above could write `soapenv:` or a default namespace instead of
  `s:`, and policy would read the same keys. An element in a namespace the route does not name
  makes the body unreadable rather than being dropped, so nothing reaches the service that
  policy did not see. A document with no namespaces needs `xml: {}` and no names.
- **Shape.** A plain element is its text. An element with attributes or children is an object:
  attributes as `@name`, children by name, a repeated child as an array in document order, and
  text beside attributes as `#text`.
- **Text is text.** `<qty>4</qty>` is `"4"`. The Decionis policy engine compares numeric text as a
  number, so a rule `qty >= 4` works; a policy you write yourself must parse it.
- **What is refused.** Document type declarations, so no external or recursive entities ever
  expand; entities other than the five XML predefines; processing instructions; mixed text and
  elements; anything nested more than 32 deep or larger than 10,000 elements; and charsets
  other than UTF-8, US-ASCII and ISO-8859-1.

The forwarded request is always the bytes the gateway held. The projection is what policy read,
and the grant binds the bytes it was read from.

## Reference

| Setting                                | Meaning                                                                                                         |
| -------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `interception.routes[].xml`            | The route reads XML bodies. Absent, an XML body is bound by digest only, as any non-JSON body is.               |
| `interception.routes[].xml.namespaces` | Prefix to namespace URI. A prefix has no colon and is not `xml` or `xmlns`; each URI is named once; at most 32. |
| `interception.maxEmbeddedBodyBytes`    | A body over this size is not projected, as a JSON body over it is not embedded.                                 |

The media types read are `application/xml`, `text/xml` and any `+xml` type, such as
`application/soap+xml`. A JSON body on an XML route is read as JSON, exactly as on any route.

What the intent's context gains on an XML route:

| Field          | When                                                                                       |
| -------------- | ------------------------------------------------------------------------------------------ |
| `body_format`  | `"xml"`: the body policy sees is the projection.                                           |
| `body_refusal` | The body could not be projected, and why; `body_embedded` is `false` and no body is shown. |

The loader refuses `xml` on a route that declares `exposure`: amounts that count against limits
are read from JSON bodies only.

## Troubleshooting

**Every request on the route escalates or is refused as unreadable.** Look for `body_refusal` in
the context (in the dossier, or with `--verbose`):

| `body_refusal`               | What to do                                                                                                                             |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `XML_NAMESPACE_UNNAMED`      | The request uses a namespace the route does not name. Add it under `namespaces`; read the URI from the request's `xmlns` attributes.   |
| `XML_DOCTYPE_REFUSED`        | The client sends a `<!DOCTYPE`. Legitimate business requests do not need one; it is how XML entity attacks begin. Refuse it in policy. |
| `XML_ENTITY_REFUSED`         | An entity other than `&lt; &gt; &amp; &apos; &quot;`, or a bare `&`. Fix the client to escape `&`.                                     |
| `XML_CHARSET_CONFLICT`       | The `Content-Type` charset and the `<?xml encoding=` disagree. The upstream could read either, so neither is trusted. Make them agree. |
| `XML_CHARSET_UNSUPPORTED`    | A charset other than UTF-8, US-ASCII or ISO-8859-1, or UTF-16. Open an issue naming the charset.                                       |
| `XML_MIXED_CONTENT`          | Text and child elements in one element, as in prose markup. Not a shape a business request uses.                                       |
| `XML_MALFORMED` and the rest | The body is not well-formed XML. The upstream would most likely reject it too.                                                         |

**The body is not embedded and there is no `body_refusal`.** Either the route has no `xml:`, the
`Content-Type` is not an XML type, or the body is larger than `interception.maxEmbeddedBodyBytes`.

**Policy sees the field but the rule does not fire.** Values are text. Compare as a number only in
an engine that parses numeric text, and remember a repeated element is an array.
