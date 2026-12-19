# XML projection v1 (`agent-safe.xml-projection/1`)

Status: published with the AgentSafe runtime that first reads XML bodies. Changes are listed in
[CHANGELOG.md](./CHANGELOG.md). The conformance vectors are
[`conformance/xml/v1/projection.json`](../../../conformance/xml/v1/projection.json).

The key words MUST, MUST NOT and MAY are to be read as in RFC 2119.

## 1. Purpose

A boundary that governs an HTTP request shows policy the request's body, so policy can decide on
the fields the request changes. JSON bodies are shown as they are. Many systems that predate
JSON, such as SOAP services, ERP and maintenance systems, and B2B gateways, take XML. This
document defines how an XML body becomes the JSON value policy reads, so that two
implementations given the same bytes show policy the same value, or refuse with the same code.

The projection is for _reading_. The request that is forwarded is still the original bytes, bound
by digest; the projection never replaces them.

## 2. Inputs

1. The body bytes.
2. The request's `Content-Type`, which MUST be an XML media type: `application/xml`, `text/xml`,
   or a type with the `+xml` suffix, such as `application/soap+xml`.
3. The _namespace names_: a map, set by the operator for the route, from a prefix to a namespace
   URI. A prefix MUST be an XML NCName other than `xml` and `xmlns`; no URI may be named twice,
   and the XML and XMLNS namespace URIs MUST NOT be named.

## 3. Reading

An implementation MUST refuse, with the code shown, anything outside this subset of XML 1.0 with
Namespaces:

| Refused                                                                                                     | Code                                 |
| ----------------------------------------------------------------------------------------------------------- | ------------------------------------ |
| A charset other than UTF-8, US-ASCII or ISO-8859-1; a UTF-16 byte-order mark                                | `XML_CHARSET_UNSUPPORTED`            |
| A `charset` parameter and an XML declaration `encoding` that differ; a UTF-8 BOM with another charset named | `XML_CHARSET_CONFLICT`               |
| Bytes invalid in the charset                                                                                | `XML_ENCODING_INVALID`               |
| A character outside XML 1.0's `Char` production, literal or by reference                                    | `XML_CHARACTER_INVALID`              |
| A document type declaration, anywhere                                                                       | `XML_DOCTYPE_REFUSED`                |
| An entity reference other than `lt`, `gt`, `amp`, `apos`, `quot`, and any `&` that does not start one       | `XML_ENTITY_REFUSED`                 |
| A processing instruction (the XML declaration at the first byte is not one)                                 | `XML_PROCESSING_INSTRUCTION_REFUSED` |
| Nesting deeper than 32 elements                                                                             | `XML_DEPTH_EXCEEDED`                 |
| More than 10,000 elements, more than 64 attributes on one element, or a name longer than 256 characters     | `XML_SIZE_EXCEEDED`                  |
| Two attributes with the same qualified name, or the same namespace and local name                           | `XML_ATTRIBUTE_DUPLICATE`            |
| A prefix with no declaration in scope                                                                       | `XML_PREFIX_UNDECLARED`              |
| A namespace declaration XML Namespaces forbids                                                              | `XML_NAMESPACE_DECLARATION_INVALID`  |
| Anything else that is not a well-formed document                                                            | `XML_MALFORMED`                      |

The charset is the one the `Content-Type` names, else the one the declaration names, else UTF-8.
Before anything else is read, line ends are normalized (`CR LF` and lone `CR` become `LF`), as an
XML processor does. Attribute values are normalized as XML 1.0 §3.3.3 requires for CDATA
attributes: a literal tab or line feed becomes a space, and a character reference is kept as the
character it names. An XML declaration, if present, MUST be at the first byte (after a UTF-8 BOM),
MUST name version `1.0`, and MAY name `encoding` and `standalone`, in that order.

## 4. Projecting

The result is a JSON object with one member: the root element's key, whose value is the root
element's value.

**Keys.** An element's or attribute's key is:

- its local name, when it has no namespace;
- `xml:` and its local name, for the XML namespace;
- the operator's prefix for its namespace, `:`, and its local name, when the namespace names map
  that namespace to a prefix.

An element or attribute in any other namespace MUST be refused with `XML_NAMESPACE_UNNAMED`. The
prefixes the sender wrote never appear in the projection. An unprefixed attribute has no
namespace, whatever the default namespace is. Namespace declarations are not projected.

**Values.** An element's value is:

- its text, when it has neither attributes nor child elements;
- otherwise an object with a member `@` + key for each attribute, whose value is the attribute's
  value; a member for each distinct child key, whose value is the child's value, or an array of
  the values in document order when the key occurs more than once; and, when it has attributes
  but no child elements and its text is not empty, a member `#text` whose value is its text.

An element's text is every text and CDATA segment directly inside it, concatenated. Comments are
ignored. An element that has child elements and text that is not entirely XML whitespace MUST be
refused with `XML_MIXED_CONTENT`; whitespace beside child elements is dropped. Text is never
trimmed, and never typed: `<qty>4</qty>` projects as the string `"4"`.

An element whose key is `__proto__`, `constructor` or `prototype` MUST be refused with
`XML_NAME_FORBIDDEN`.

## 5. What a boundary states

A boundary that embeds a projection MUST say so beside the body's digest, so a reader of the
intent knows the body it sees is a projection, and SHOULD state the refusal code when a route
that reads XML could not project a body. AgentSafe states `body_format: "xml"` and
`body_refusal: <code>` in the intent's context.

## 6. Security considerations

The refusals in §3 remove what makes XML hostile input: external entities (file and network
reads), recursive entity expansion, and parser-specific processing instructions. A document the
reader accepts can still differ from what an upstream parser reads if that parser is not
namespace-aware, or reads a charset differently from the one the request states; §3 refuses the
charset disagreements it can see. The namespace rule in §4 stops a sender renaming what policy
reads by choosing other prefixes, and stops an element in another namespace from being dropped
silently while the upstream reads it.

Policy that compares a projected value with a number must parse the text; the Decionis policy
engine compares numeric text as a number.
