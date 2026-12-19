/**
 * A reader for the part of XML a legacy business request uses: elements,
 * attributes, text, CDATA, comments, namespaces, the five predefined entities
 * and character references. Everything XML can do beyond that, and the reason
 * hostile XML is dangerous, is refused before it is interpreted: a document
 * type declaration (and with it every external and recursive entity), any
 * other entity reference, and processing instructions. What is refused is
 * named by a stable code; nothing here ever echoes the bytes it read.
 *
 * The reader is linear in the input: one pass, no backtracking, and the
 * bounds below cap depth, elements and attributes whatever the body size.
 */

export const XML_NAMESPACE = "http://www.w3.org/XML/1998/namespace";
export const XMLNS_NAMESPACE = "http://www.w3.org/2000/xmlns/";

/** The deepest element nesting read; a business request is far shallower. */
export const MAX_XML_DEPTH = 32;
/** The most elements one body may hold. */
export const MAX_XML_ELEMENTS = 10_000;
/** The most attributes, namespace declarations included, on one element. */
export const MAX_XML_ATTRIBUTES = 64;
/** The longest element or attribute name, in characters. */
export const MAX_XML_NAME = 256;
/** The longest reference body read before `;`: `#x010FFFF`, a legal reference with one leading zero. */
const MAX_REFERENCE = 9;

export type XmlRefusalCode =
  | "XML_CHARSET_UNSUPPORTED"
  | "XML_CHARSET_CONFLICT"
  | "XML_ENCODING_INVALID"
  | "XML_CHARACTER_INVALID"
  | "XML_DOCTYPE_REFUSED"
  | "XML_ENTITY_REFUSED"
  | "XML_PROCESSING_INSTRUCTION_REFUSED"
  | "XML_MALFORMED"
  | "XML_DEPTH_EXCEEDED"
  | "XML_SIZE_EXCEEDED"
  | "XML_ATTRIBUTE_DUPLICATE"
  | "XML_PREFIX_UNDECLARED"
  | "XML_NAMESPACE_DECLARATION_INVALID"
  | "XML_NAMESPACE_UNNAMED"
  | "XML_MIXED_CONTENT"
  | "XML_NAME_FORBIDDEN";

export class XmlRefusal extends Error {
  public override readonly name = "XmlRefusal";

  public constructor(public readonly code: XmlRefusalCode) {
    super(code);
  }
}

/** A name with its namespace resolved: `uri` is null for no namespace. */
export interface XmlName {
  readonly uri: string | null;
  readonly local: string;
}

export interface XmlAttribute extends XmlName {
  readonly value: string;
}

export interface XmlElement extends XmlName {
  readonly attributes: readonly XmlAttribute[];
  readonly children: readonly XmlElement[];
  /** Every text and CDATA segment directly inside the element, joined. */
  readonly text: string;
}

interface MutableElement extends XmlName {
  readonly attributes: XmlAttribute[];
  readonly children: MutableElement[];
  text: string;
}

/** Prefix to namespace URI; the empty prefix is the default namespace, `""` for none. */
type Scope = ReadonlyMap<string, string>;

interface Frame {
  readonly element: MutableElement;
  readonly qname: string;
  readonly scope: Scope;
}

type Charset = "utf-8" | "us-ascii" | "iso-8859-1";

type Ranges = readonly (readonly [number, number])[];

function inRanges(code: number, ranges: Ranges): boolean {
  return ranges.some(([low, high]) => code >= low && code <= high);
}

/** XML 1.0 `Char`: the characters a document may contain, by code point. */
export function isXmlChar(code: number): boolean {
  return inRanges(code, [
    [0x9, 0xa],
    [0xd, 0xd],
    [0x20, 0xd7ff],
    [0xe000, 0xfffd],
    [0x10000, 0x10ffff],
  ]);
}

/** XML 1.0 `NameStartChar`. */
export function isNameStart(code: number): boolean {
  return inRanges(code, [
    [0x3a, 0x3a],
    [0x41, 0x5a],
    [0x5f, 0x5f],
    [0x61, 0x7a],
    [0xc0, 0xd6],
    [0xd8, 0xf6],
    [0xf8, 0x2ff],
    [0x370, 0x37d],
    [0x37f, 0x1fff],
    [0x200c, 0x200d],
    [0x2070, 0x218f],
    [0x2c00, 0x2fef],
    [0x3001, 0xd7ff],
    [0xf900, 0xfdcf],
    [0xfdf0, 0xfffd],
    [0x10000, 0xeffff],
  ]);
}

/** XML 1.0 `NameChar`. */
export function isNameChar(code: number): boolean {
  return (
    isNameStart(code) ||
    inRanges(code, [
      [0x2d, 0x2e],
      [0x30, 0x39],
      [0xb7, 0xb7],
      [0x300, 0x36f],
      [0x203f, 0x2040],
    ])
  );
}

export function isXmlWhitespace(char: string): boolean {
  return char === " " || char === "\t" || char === "\n" || char === "\r";
}

/** Whether every character is XML whitespace; true for the empty string. */
export function isXmlBlank(text: string): boolean {
  return [...text].every(isXmlWhitespace);
}

/** A name with no colon, as a namespace prefix or a local name must be. */
export function isNcName(name: string): boolean {
  const codes = [...name].map((char) => char.codePointAt(0)!);
  return (
    codes.length <= MAX_XML_NAME &&
    isNameStart(codes[0] ?? 0) &&
    codes.every((code) => code !== 0x3a && isNameChar(code))
  );
}

/** The charset a `Content-Type` header names, lower case, or null. */
export function contentTypeCharset(contentType: string | null): string | null {
  if (contentType === null) return null;
  for (const part of contentType.split(";").slice(1)) {
    const parameter = part.trim();
    if (parameter.slice(0, 8).toLowerCase() !== "charset=") continue;
    const value = parameter.slice(8).trim();
    const quoted = value.length > 1 && value.startsWith('"') && value.endsWith('"');
    return (quoted ? value.slice(1, -1) : value).toLowerCase();
  }
  return null;
}

function charsetOf(name: string): Charset {
  switch (name.toLowerCase()) {
    case "utf-8":
    case "utf8":
      return "utf-8";
    case "us-ascii":
    case "ascii":
      return "us-ascii";
    case "iso-8859-1":
    case "iso_8859-1":
    case "latin1":
      return "iso-8859-1";
    default:
      throw new XmlRefusal("XML_CHARSET_UNSUPPORTED");
  }
}

function isDeclarationStart(text: string): boolean {
  return /^<\?xml[\t\n\r ?]/.test(text);
}

/**
 * The pseudo-attributes of an XML declaration (what follows `<?xml`, up to
 * `?>`): `version`, then optionally `encoding` and `standalone`, in that
 * order, as XML 1.0 requires; version 1.0 only.
 */
function readPseudoAttributes(text: string): Map<string, string> {
  const pair = /[\t\n\r ]+([a-z]+)[\t\n\r ]*=[\t\n\r ]*(?:"([^"]*)"|'([^']*)')/y;
  const order = ["version", "encoding", "standalone"];
  const found = new Map<string, string>();
  let next = 0;
  while (!isXmlBlank(text.slice(pair.lastIndex))) {
    const match = pair.exec(text);
    if (match === null) throw new XmlRefusal("XML_MALFORMED");
    const position = order.indexOf(match[1]!, next);
    if (position === -1) throw new XmlRefusal("XML_MALFORMED");
    next = position + 1;
    found.set(match[1]!, match[2] ?? match[3]!);
  }
  if (found.get("version") !== "1.0") throw new XmlRefusal("XML_MALFORMED");
  return found;
}

/**
 * The `encoding` the XML declaration names, read from its ASCII bytes, or
 * null. The whole declaration is read, however long, so no encoding it names
 * goes unchecked. An unclosed declaration is refused here or by the reader.
 */
function declaredEncoding(bytes: Uint8Array): string | null {
  const text = Buffer.from(bytes).toString("latin1");
  if (!isDeclarationStart(text)) return null;
  return readPseudoAttributes(text.slice(5, text.indexOf("?>"))).get("encoding") ?? null;
}

/** The BOM, if any, is already gone: a second one is content, and refused as such. */
function decodeUtf8(body: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body);
  } catch {
    throw new XmlRefusal("XML_ENCODING_INVALID");
  }
}

/**
 * Decodes the body under the one charset both the header and the
 * declaration agree on. When they disagree the upstream may read the bytes
 * either way, so neither is trusted. UTF-16 is not read.
 */
export function decodeXml(bytes: Uint8Array, contentType: string | null): string {
  if ((bytes[0] === 0xfe && bytes[1] === 0xff) || (bytes[0] === 0xff && bytes[1] === 0xfe)) {
    throw new XmlRefusal("XML_CHARSET_UNSUPPORTED");
  }
  const bom = bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf;
  const body = bom ? bytes.subarray(3) : bytes;
  const header = contentTypeCharset(contentType);
  const declared = declaredEncoding(body);
  const fromHeader = header === null ? null : charsetOf(header);
  const fromDeclaration = declared === null ? null : charsetOf(declared);
  if (fromHeader !== null && fromDeclaration !== null && fromHeader !== fromDeclaration) {
    throw new XmlRefusal("XML_CHARSET_CONFLICT");
  }
  const charset = fromHeader ?? fromDeclaration ?? "utf-8";
  if (bom && charset !== "utf-8") throw new XmlRefusal("XML_CHARSET_CONFLICT");
  switch (charset) {
    case "utf-8":
      return decodeUtf8(body);
    case "us-ascii":
      if (body.some((byte) => byte > 0x7f)) throw new XmlRefusal("XML_ENCODING_INVALID");
      return Buffer.from(body).toString("latin1");
    case "iso-8859-1":
      return Buffer.from(body).toString("latin1");
  }
}

class Reader {
  private index = 0;
  private elements = 0;

  public constructor(private readonly text: string) {}

  public document(): XmlElement {
    const text = this.text;
    if (isDeclarationStart(text)) {
      // Unclosed, `end` is -1 and the cursor lands on the declaration's `?`, which no root starts with.
      const end = text.indexOf("?>");
      readPseudoAttributes(text.slice(5, end));
      this.index = end + 2;
    }
    this.misc();
    if (this.peek() !== "<") throw new XmlRefusal("XML_MALFORMED");
    const root = this.element();
    this.misc();
    if (this.index !== text.length) throw new XmlRefusal("XML_MALFORMED");
    return root;
  }

  private peek(): string {
    return this.text.charAt(this.index);
  }

  private startsWith(token: string): boolean {
    return this.text.startsWith(token, this.index);
  }

  /** Skips XML whitespace; true when there was any. `charAt` past the end is "", never whitespace. */
  private skipWhitespace(): boolean {
    const start = this.index;
    while (isXmlWhitespace(this.peek())) this.index += 1;
    return this.index > start;
  }

  /** Whitespace and comments around the root; what XML calls Misc. */
  private misc(): void {
    for (;;) {
      this.skipWhitespace();
      if (this.startsWith("<!--")) this.comment();
      else if (this.startsWith("<!")) this.refuseMarkupDeclaration();
      else if (this.startsWith("<?")) this.refuseProcessingInstruction();
      else return;
    }
  }

  private refuseMarkupDeclaration(): never {
    throw new XmlRefusal(this.startsWith("<!DOCTYPE") ? "XML_DOCTYPE_REFUSED" : "XML_MALFORMED");
  }

  /** A declaration anywhere but the first byte is malformed; any other instruction is refused. */
  private refuseProcessingInstruction(): never {
    throw new XmlRefusal(
      isDeclarationStart(this.text.slice(this.index))
        ? "XML_MALFORMED"
        : "XML_PROCESSING_INSTRUCTION_REFUSED",
    );
  }

  private comment(): void {
    const start = this.index + 4;
    const end = this.text.indexOf("-->", start);
    if (end === -1) throw new XmlRefusal("XML_MALFORMED");
    const body = this.text.slice(start, end);
    if (body.includes("--") || body.endsWith("-")) throw new XmlRefusal("XML_MALFORMED");
    this.index = end + 3;
  }

  /** A qualified name: a name, with at most one colon, neither first nor last, before a name start. */
  private name(): string {
    const start = this.index;
    let code = this.text.codePointAt(this.index) ?? 0;
    if (!isNameStart(code)) throw new XmlRefusal("XML_MALFORMED");
    let length = 0;
    while (isNameChar(code)) {
      length += 1;
      if (length > MAX_XML_NAME) throw new XmlRefusal("XML_SIZE_EXCEEDED");
      this.index += String.fromCodePoint(code).length;
      code = this.text.codePointAt(this.index) ?? 0;
    }
    const name = this.text.slice(start, this.index);
    const parts = name.split(":");
    if (parts.length > 2 || parts.some((part) => part === "")) {
      throw new XmlRefusal("XML_MALFORMED");
    }
    if (parts.length === 2 && !isNcName(parts[1]!)) throw new XmlRefusal("XML_MALFORMED");
    return name;
  }

  /** `&...;` at the cursor, decoded: a predefined entity or a character reference, nothing else. */
  private reference(): string {
    const end = this.text.indexOf(";", this.index + 1);
    const body = this.text.slice(this.index + 1, end);
    const numeric = body.startsWith("#");
    if (end === -1 || body.length > MAX_REFERENCE) {
      throw new XmlRefusal(numeric ? "XML_MALFORMED" : "XML_ENTITY_REFUSED");
    }
    this.index = end + 1;
    if (numeric) {
      const hex = body.startsWith("#x");
      const digits = body.slice(hex ? 2 : 1);
      if (!(hex ? /^[\da-f]+$/i : /^\d+$/).test(digits)) throw new XmlRefusal("XML_MALFORMED");
      const code = Number.parseInt(digits, hex ? 16 : 10);
      if (!isXmlChar(code)) throw new XmlRefusal("XML_CHARACTER_INVALID");
      return String.fromCodePoint(code);
    }
    switch (body) {
      case "lt":
        return "<";
      case "gt":
        return ">";
      case "amp":
        return "&";
      case "apos":
        return "'";
      case "quot":
        return '"';
      default:
        throw new XmlRefusal("XML_ENTITY_REFUSED");
    }
  }

  /**
   * A quoted attribute value, normalized as XML 1.0 requires: a literal tab
   * or line feed becomes a space, a character reference stays as written, so
   * the value policy sees is the value a conforming upstream parser reads.
   */
  private attributeValue(): string {
    const quote = this.peek();
    if (quote !== '"' && quote !== "'") throw new XmlRefusal("XML_MALFORMED");
    this.index += 1;
    let value = "";
    for (;;) {
      const char = this.peek();
      if (char === quote) break;
      if (char === "<" || char === "") throw new XmlRefusal("XML_MALFORMED");
      if (char === "&") {
        value += this.reference();
      } else {
        value += char === "\t" || char === "\n" ? " " : char;
        this.index += 1;
      }
    }
    this.index += 1;
    return value;
  }

  /** A start tag at the cursor: its name, raw attributes, and whether it closes itself. */
  private startTag(): {
    readonly qname: string;
    readonly attributes: ReadonlyArray<readonly [string, string]>;
    readonly empty: boolean;
  } {
    this.index += 1;
    const qname = this.name();
    const attributes: Array<readonly [string, string]> = [];
    const seen = new Set<string>();
    for (;;) {
      const gap = this.skipWhitespace();
      if (this.startsWith("/>")) {
        this.index += 2;
        return { qname, attributes, empty: true };
      }
      if (this.peek() === ">") {
        this.index += 1;
        return { qname, attributes, empty: false };
      }
      if (!gap) throw new XmlRefusal("XML_MALFORMED");
      const name = this.name();
      this.skipWhitespace();
      if (this.peek() !== "=") throw new XmlRefusal("XML_MALFORMED");
      this.index += 1;
      this.skipWhitespace();
      const value = this.attributeValue();
      // Namespace declarations are not resolved names, so their duplicates are caught here.
      if (seen.has(name)) throw new XmlRefusal("XML_ATTRIBUTE_DUPLICATE");
      seen.add(name);
      attributes.push([name, value]);
      if (attributes.length > MAX_XML_ATTRIBUTES) throw new XmlRefusal("XML_SIZE_EXCEEDED");
    }
  }

  private open(stack: Frame[], scope: Scope): MutableElement {
    const tag = this.startTag();
    const resolved = resolveTag(tag.qname, tag.attributes, scope);
    this.elements += 1;
    if (this.elements > MAX_XML_ELEMENTS) throw new XmlRefusal("XML_SIZE_EXCEEDED");
    if (stack.length === MAX_XML_DEPTH) throw new XmlRefusal("XML_DEPTH_EXCEEDED");
    const element: MutableElement = {
      uri: resolved.name.uri,
      local: resolved.name.local,
      attributes: resolved.attributes,
      children: [],
      text: "",
    };
    stack.at(-1)?.element.children.push(element);
    if (!tag.empty) stack.push({ element, qname: tag.qname, scope: resolved.scope });
    return element;
  }

  /** The element at the cursor and everything inside it, read without recursion. */
  private element(): XmlElement {
    const stack: Frame[] = [];
    const root = this.open(stack, new Map([["xml", XML_NAMESPACE]]));
    const text = this.text;
    const chunk = /[^<&]+/y;
    while (stack.length > 0) {
      const frame = stack.at(-1)!;
      if (this.index === text.length) throw new XmlRefusal("XML_MALFORMED");
      const char = this.peek();
      if (char === "&") {
        frame.element.text += this.reference();
      } else if (char !== "<") {
        chunk.lastIndex = this.index;
        const segment = chunk.exec(text)![0];
        if (segment.includes("]]>")) throw new XmlRefusal("XML_MALFORMED");
        frame.element.text += segment;
        this.index = chunk.lastIndex;
      } else if (this.startsWith("<!--")) {
        this.comment();
      } else if (this.startsWith("<![CDATA[")) {
        const start = this.index + 9;
        const end = text.indexOf("]]>", start);
        if (end === -1) throw new XmlRefusal("XML_MALFORMED");
        frame.element.text += text.slice(start, end);
        this.index = end + 3;
      } else if (this.startsWith("<!")) {
        this.refuseMarkupDeclaration();
      } else if (this.startsWith("<?")) {
        this.refuseProcessingInstruction();
      } else if (this.startsWith("</")) {
        this.index += 2;
        const qname = this.name();
        this.skipWhitespace();
        if (this.peek() !== ">" || qname !== frame.qname) throw new XmlRefusal("XML_MALFORMED");
        this.index += 1;
        stack.pop();
      } else {
        this.open(stack, frame.scope);
      }
    }
    return root;
  }
}

/** Applies an element's namespace declarations, then resolves its name and its attributes' names. */
function resolveTag(
  qname: string,
  raw: ReadonlyArray<readonly [string, string]>,
  parent: Scope,
): { readonly name: XmlName; readonly attributes: XmlAttribute[]; readonly scope: Scope } {
  const scope = new Map(parent);
  for (const [name, value] of raw) {
    if (name === "xmlns") {
      if (value === XML_NAMESPACE || value === XMLNS_NAMESPACE) {
        throw new XmlRefusal("XML_NAMESPACE_DECLARATION_INVALID");
      }
      scope.set("", value);
    } else if (name.startsWith("xmlns:")) {
      const prefix = name.slice(6);
      const reserved = prefix === "xml" ? value !== XML_NAMESPACE : value === XML_NAMESPACE;
      if (value === "" || prefix === "xmlns" || value === XMLNS_NAMESPACE || reserved) {
        throw new XmlRefusal("XML_NAMESPACE_DECLARATION_INVALID");
      }
      scope.set(prefix, value);
    }
  }
  const attributes: XmlAttribute[] = [];
  const expanded = new Set<string>();
  for (const [name, value] of raw) {
    if (name === "xmlns" || name.startsWith("xmlns:")) continue;
    const resolved = resolveName(name, scope, false);
    const key = JSON.stringify([resolved.uri, resolved.local]);
    if (expanded.has(key)) throw new XmlRefusal("XML_ATTRIBUTE_DUPLICATE");
    expanded.add(key);
    attributes.push({ ...resolved, value });
  }
  return { name: resolveName(qname, scope, true), attributes, scope };
}

/** An element's unprefixed name takes the default namespace; an attribute's takes none. */
function resolveName(qname: string, scope: Scope, element: boolean): XmlName {
  const [prefix, local] = qname.split(":");
  if (local === undefined) {
    return { uri: element ? scope.get("") || null : null, local: qname };
  }
  if (prefix === "xmlns") throw new XmlRefusal("XML_NAMESPACE_DECLARATION_INVALID");
  const uri = scope.get(prefix!);
  if (uri === undefined) throw new XmlRefusal("XML_PREFIX_UNDECLARED");
  return { uri, local };
}

/**
 * Reads a decoded XML document into its root element, or throws an
 * `XmlRefusal`. Line ends are normalized first, as an XML processor does,
 * and every character is checked against XML 1.0's character range; a lone
 * surrogate is outside it.
 */
export function readXml(decoded: string): XmlElement {
  const text = decoded.replace(/\r\n?/g, "\n");
  for (const char of text) {
    if (!isXmlChar(char.codePointAt(0)!)) throw new XmlRefusal("XML_CHARACTER_INVALID");
  }
  return new Reader(text).document();
}
