import type { JsonObject, JsonValue } from "@decionis/agent-safe-pipeline";
import {
  XML_NAMESPACE,
  XMLNS_NAMESPACE,
  XmlRefusal,
  decodeXml,
  isNcName,
  isXmlBlank,
  readXml,
  type XmlElement,
  type XmlName,
  type XmlRefusalCode,
} from "./XmlReader.js";

/**
 * `agent-safe.xml-projection/1`: an XML body as the JSON value policy reads
 * (spec/xml/v1). The projection is a pure function of the bytes,
 * the request's content type and the namespaces the operator's route names.
 *
 * - The document becomes `{ "<root key>": <value of root> }`.
 * - An element with neither attributes nor child elements is its text.
 * - Any other element is an object: each attribute as `@<key>`, each child
 *   element under its key, a key that repeats as an array in document order,
 *   and, when there are attributes but no child elements, the text as `#text`
 *   if it is not empty.
 * - A key is the local name for no namespace, `xml:<local>` for the XML
 *   namespace, and `<prefix>:<local>` where the operator's route names that
 *   namespace with that prefix. The sender's prefixes never reach policy, so
 *   a sender cannot rename what policy reads.
 * - Text is text: XML has no numbers, and the projection does not guess.
 */
export const XML_PROJECTION_CONTRACT = "agent-safe.xml-projection/1";

export type XmlProjectionRefusalCode =
  XmlRefusalCode | "XML_NAMESPACE_UNNAMED" | "XML_MIXED_CONTENT" | "XML_NAME_FORBIDDEN";

export type XmlProjection =
  | { readonly ok: true; readonly body: JsonObject }
  | { readonly ok: false; readonly code: XmlProjectionRefusalCode };

/** Whether a media type is XML: `application/xml`, `text/xml` or a `+xml` suffix such as SOAP 1.2's. */
export function isXmlContentType(contentType: string): boolean {
  const [type, subtype] = contentType.split(";")[0]!.trim().toLowerCase().split("/");
  return (
    (type === "application" || type === "text") &&
    (subtype === "xml" || subtype?.endsWith("+xml") === true)
  );
}

/** Keys that would reach an object's prototype rather than name a field. */
const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(["__proto__", "constructor", "prototype"]);

class ProjectionRefusal extends Error {
  public constructor(public readonly code: XmlProjectionRefusalCode) {
    super(code);
  }
}

/**
 * Why a route's namespace names cannot be used, or null when they can: each
 * prefix a namespace name with no colon, never `xml` or `xmlns`; each URI
 * named once and never one of XML's own two.
 */
export function namespaceNamesProblem(names: Readonly<Record<string, string>>): string | null {
  const seen = new Set<string>();
  for (const [prefix, uri] of Object.entries(names)) {
    if (!isNcName(prefix) || prefix === "xml" || prefix === "xmlns") {
      return `"${prefix}" is not a prefix a route can name`;
    }
    if (uri === XML_NAMESPACE || uri === XMLNS_NAMESPACE) {
      return `"${prefix}" names a namespace XML reserves`;
    }
    if (seen.has(uri)) return `two prefixes name the same namespace`;
    seen.add(uri);
  }
  return null;
}

function keyOf(name: XmlName, prefixes: ReadonlyMap<string, string>): string {
  if (name.uri === null) return name.local;
  if (name.uri === XML_NAMESPACE) return `xml:${name.local}`;
  const prefix = prefixes.get(name.uri);
  if (prefix === undefined) throw new ProjectionRefusal("XML_NAMESPACE_UNNAMED");
  return `${prefix}:${name.local}`;
}

function valueOf(element: XmlElement, prefixes: ReadonlyMap<string, string>): JsonValue {
  if (element.children.length === 0 && element.attributes.length === 0) return element.text;
  if (element.children.length > 0 && !isXmlBlank(element.text)) {
    throw new ProjectionRefusal("XML_MIXED_CONTENT");
  }
  const value: JsonObject = {};
  for (const attribute of element.attributes) {
    value[`@${keyOf(attribute, prefixes)}`] = attribute.value;
  }
  if (element.children.length === 0) {
    if (element.text !== "") value["#text"] = element.text;
    return value;
  }
  const grouped = new Map<string, JsonValue[]>();
  for (const child of element.children) {
    const key = keyOf(child, prefixes);
    if (FORBIDDEN_KEYS.has(key)) throw new ProjectionRefusal("XML_NAME_FORBIDDEN");
    const values = grouped.get(key);
    const projected = valueOf(child, prefixes);
    if (values === undefined) grouped.set(key, [projected]);
    else values.push(projected);
  }
  for (const [key, values] of grouped) value[key] = values.length === 1 ? values[0]! : values;
  return value;
}

/**
 * Projects an XML body for policy, or names why it cannot. `namespaces` maps
 * the operator's prefixes to namespace URIs, as the route declares them.
 */
export function projectXml(
  bytes: Uint8Array,
  contentType: string | null,
  namespaces: Readonly<Record<string, string>>,
): XmlProjection {
  const prefixes = new Map(Object.entries(namespaces).map(([prefix, uri]) => [uri, prefix]));
  try {
    const root = readXml(decodeXml(bytes, contentType));
    const key = keyOf(root, prefixes);
    if (FORBIDDEN_KEYS.has(key)) throw new ProjectionRefusal("XML_NAME_FORBIDDEN");
    return { ok: true, body: { [key]: valueOf(root, prefixes) } };
  } catch (error) {
    if (error instanceof XmlRefusal || error instanceof ProjectionRefusal) {
      return { ok: false, code: error.code };
    }
    throw error;
  }
}
