import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  XML_PROJECTION_CONTRACT,
  isXmlContentType,
  namespaceNamesProblem,
  projectXml,
} from "../../src/xml/XmlProjection.js";
import {
  MAX_XML_ATTRIBUTES,
  MAX_XML_DEPTH,
  MAX_XML_ELEMENTS,
  MAX_XML_NAME,
  XML_NAMESPACE,
  XMLNS_NAMESPACE,
  XmlRefusal,
  contentTypeCharset,
  isNameChar,
  isNameStart,
  isNcName,
  isXmlBlank,
  isXmlChar,
  readXml,
} from "../../src/xml/XmlReader.js";
import { repositoryPath } from "../support/RepositoryRoot.js";

interface Vector {
  readonly id: string;
  readonly content_type: string;
  readonly namespaces: Record<string, string>;
  readonly xml?: string;
  readonly base64?: string;
  readonly body?: unknown;
  readonly refusal?: string;
}

const vectors = JSON.parse(
  readFileSync(repositoryPath("conformance", "xml", "v1", "projection.json"), "utf8"),
) as { contract: string; cases: Vector[] };

const bytesOf = (vector: Vector): Buffer =>
  vector.base64 === undefined
    ? Buffer.from(vector.xml ?? "", "utf8")
    : Buffer.from(vector.base64, "base64");

const project = (xml: string, namespaces: Record<string, string> = {}, type = "application/xml") =>
  projectXml(Buffer.from(xml, "utf8"), type, namespaces);

describe("the XML projection conformance vectors", () => {
  it("name the contract this module implements", () => {
    expect(vectors.contract).toBe(XML_PROJECTION_CONTRACT);
    expect(new Set(vectors.cases.map((vector) => vector.id)).size).toBe(vectors.cases.length);
  });

  for (const vector of vectors.cases) {
    it(vector.id, () => {
      const result = projectXml(bytesOf(vector), vector.content_type, vector.namespaces);
      if (vector.refusal === undefined) {
        expect(result).toEqual({ ok: true, body: vector.body });
      } else {
        expect(result).toEqual({ ok: false, code: vector.refusal });
      }
    });
  }
});

describe("the XML reader's bounds", () => {
  it("reads exactly the deepest nesting it allows", () => {
    const deep = `${"<a>".repeat(MAX_XML_DEPTH)}x${"</a>".repeat(MAX_XML_DEPTH)}`;
    expect(project(deep).ok).toBe(true);
    // A self-closing element counts as a level too.
    const empty = `${"<a>".repeat(MAX_XML_DEPTH)}<b/>${"</a>".repeat(MAX_XML_DEPTH)}`;
    expect(project(empty)).toEqual({ ok: false, code: "XML_DEPTH_EXCEEDED" });
  });

  it("counts elements across the whole document", () => {
    const at = `<r>${"<a/>".repeat(MAX_XML_ELEMENTS - 1)}</r>`;
    expect(project(at).ok).toBe(true);
    const over = `<r>${"<a/>".repeat(MAX_XML_ELEMENTS)}</r>`;
    expect(project(over)).toEqual({ ok: false, code: "XML_SIZE_EXCEEDED" });
  });

  it("bounds attributes per element and the length of a name", () => {
    const attributes = (count: number) =>
      `<a ${Array.from({ length: count }, (_, index) => `v${index}="1"`).join(" ")}/>`;
    expect(project(attributes(MAX_XML_ATTRIBUTES)).ok).toBe(true);
    expect(project(attributes(MAX_XML_ATTRIBUTES + 1))).toEqual({
      ok: false,
      code: "XML_SIZE_EXCEEDED",
    });
    expect(project(`<${"n".repeat(MAX_XML_NAME)}/>`).ok).toBe(true);
    expect(project(`<${"n".repeat(MAX_XML_NAME + 1)}/>`)).toEqual({
      ok: false,
      code: "XML_SIZE_EXCEEDED",
    });
  });

  it("refuses a reference too long to be legal before reading what it names", () => {
    expect(project("<a>&#x10FFFF;</a>")).toEqual({ ok: true, body: { a: "\u{10FFFF}" } });
    expect(project("<a>&#x0010FFFF;</a>")).toEqual({ ok: false, code: "XML_MALFORMED" });
    expect(project("<a>&verylongname;</a>")).toEqual({ ok: false, code: "XML_ENTITY_REFUSED" });
    expect(project("<a>&#xZZ;</a>")).toEqual({ ok: false, code: "XML_MALFORMED" });
    expect(project("<a>&#12a;</a>")).toEqual({ ok: false, code: "XML_MALFORMED" });
    expect(project("<a>&#xD800;</a>")).toEqual({ ok: false, code: "XML_CHARACTER_INVALID" });
  });

  it("reads astral characters in names and text, and refuses lone surrogates", () => {
    expect(project("<a\u{10000}>\u{1F600}</a\u{10000}>")).toEqual({
      ok: true,
      body: { "a\u{10000}": "\u{1F600}" },
    });
    // Bytes cannot carry a lone surrogate: UTF-8 refuses its encoding.
    expect(
      projectXml(
        Buffer.from([0x3c, 0x61, 0x3e, 0xed, 0xa0, 0x80, 0x3c, 0x2f, 0x61, 0x3e]),
        null,
        {},
      ),
    ).toEqual({ ok: false, code: "XML_ENCODING_INVALID" });
    expect(() => readXml("<a>\uD800</a>")).toThrow("XML_CHARACTER_INVALID");
    expect(() => readXml("<a>\uDC00</a>")).toThrow("XML_CHARACTER_INVALID");
    expect(project("<a>\uFFFE</a>")).toEqual({ ok: false, code: "XML_CHARACTER_INVALID" });
  });
});

describe("the XML reader's grammar", () => {
  const refusal = (code: string) => ({ ok: false, code });

  it("reads the declaration's pseudo-attributes in XML's order only", () => {
    expect(project('<?xml version="1.0"?><a/>').ok).toBe(true);
    expect(project("<?xml version='1.0' encoding='utf-8' standalone='yes'?><a/>").ok).toBe(true);
    expect(project('<?xml version = "1.0" ?><a/>').ok).toBe(true);
    expect(project('<?xml\tversion="1.0"\n?><a/>').ok).toBe(true);
    expect(project('<?xml  version="1.0"  encoding="utf-8"?><a/>').ok).toBe(true);
    // Only the first bytes can declare: `<?xml` anywhere else is text or a refusal.
    expect(project("<a><![CDATA[<?xml version]]></a>")).toEqual({
      ok: true,
      body: { a: "<?xml version" },
    });
    for (const declaration of [
      '<?xml encoding="utf-8" version="1.0"?>',
      '<?xml version="1.0" standalone="yes" encoding="utf-8"?>',
      '<?xml version="1.0" version="1.0"?>',
      '<?xml version="1.0"encoding="utf-8"?>',
      '<?xml version="1.0" other="x"?>',
      '<?xml version="1.0" encoding?>',
      "<?xml version=1.0?>",
      '<?xml version="1.0?>',
      '<?xml version="1.1"?>',
      "<?xml?>",
      '<?xml version="1.0"',
      '<?xml version="1.0" encoding="shift_jis"',
    ]) {
      expect(project(`${declaration}<a/>`), declaration).toEqual(refusal("XML_MALFORMED"));
    }
  });

  it("refuses a malformed start or end tag", () => {
    for (const xml of [
      "<a",
      "<a b>",
      '<a b="1"c="2"/>',
      '<a b"1"/>',
      '<a b""x"/>',
      "<a b=1/>",
      "<a b=xx/>",
      '<a b="1/>',
      '<a b="<"/>',
      "< a/>",
      "<1a/>",
      "<:a/>",
      "<a:/>",
      "<a:b:c/>",
      "<a:1/>",
      "<a></a",
      "<a></ a>",
      "<a></b>",
      "<a><b></a></b>",
      "<r><a></a/></r>",
      "</a>",
      "<a>x]]>y</a>",
      "<a><![CDATA[x</a>",
      "<a><!-- x</a>",
      "<a><!ELEMENT x></a>",
      "<!-- x --><!ELEMENT a><a/>",
      "<a><!-- x ---></a>",
      "<a><!-- x -- y --></a>",
      "x<a/>",
      "xa/>",
      "<a/>x",
      "<a/><b/>",
      '<a><?xml version="1.0"?></a>',
      '<a/><?xml version="1.0"?>',
      '<?xml version="1.0" ',
      '<a b="1',
      "<a b='1",
      "<a>&#65",
      "<a>&#65;",
      "",
      "   ",
    ]) {
      expect(project(xml), xml).toEqual(refusal("XML_MALFORMED"));
    }
  });

  it("refuses a document type, a processing instruction and an entity by name", () => {
    expect(project("<!DOCTYPE a><a/>")).toEqual(refusal("XML_DOCTYPE_REFUSED"));
    expect(project("<a><!DOCTYPE x></a>")).toEqual(refusal("XML_DOCTYPE_REFUSED"));
    expect(project("<?pi x?><a/>")).toEqual(refusal("XML_PROCESSING_INSTRUCTION_REFUSED"));
    expect(project("<a><?pi x?></a>")).toEqual(refusal("XML_PROCESSING_INSTRUCTION_REFUSED"));
    expect(project("<a/><?xml-stylesheet x?>")).toEqual(
      refusal("XML_PROCESSING_INSTRUCTION_REFUSED"),
    );
    expect(project("<a>&foo;</a>")).toEqual(refusal("XML_ENTITY_REFUSED"));
    expect(project("<a>&foo</a>")).toEqual(refusal("XML_ENTITY_REFUSED"));
    expect(project('<a v="&foo;"/>')).toEqual(refusal("XML_ENTITY_REFUSED"));
  });

  it("refuses a duplicate attribute, by its written name or its resolved one", () => {
    expect(project("<a b='1' b='2'/>")).toEqual(refusal("XML_ATTRIBUTE_DUPLICATE"));
    expect(project('<a xmlns:p="urn:x" xmlns:p="urn:y"/>')).toEqual(
      refusal("XML_ATTRIBUTE_DUPLICATE"),
    );
    expect(project('<a xmlns="urn:x" xmlns="urn:y"/>')).toEqual(refusal("XML_ATTRIBUTE_DUPLICATE"));
    expect(project('<a xmlns:p="urn:x" xmlns:q="urn:x" p:v="1" q:v="2"/>')).toEqual(
      refusal("XML_ATTRIBUTE_DUPLICATE"),
    );
    // An unprefixed attribute is in no namespace, whatever the default.
    expect(project('<a xmlns="urn:x" xmlns:p="urn:x" v="1" p:v="2"/>', { m: "urn:x" })).toEqual({
      ok: true,
      body: { "m:a": { "@v": "1", "@m:v": "2" } },
    });
  });

  it("reads character references in decimal and hexadecimal, and nothing in between", () => {
    expect(project("<a>&#65;&#x42;&#X43;</a>")).toEqual(refusal("XML_MALFORMED"));
    expect(project("<a>&#65;&#x42;&#x0043;&#x010FFFF;</a>")).toEqual({
      ok: true,
      body: { a: "ABC\u{10FFFF}" },
    });
    for (const reference of ["&#;", "&#x;", "&#xZ1;", "&#x41Z;", "&#Z65;", "&#65Z;", "&#-65;"]) {
      expect(project(`<a>${reference}</a>`), reference).toEqual(refusal("XML_MALFORMED"));
    }
    expect(project("<a>&#0;</a>")).toEqual(refusal("XML_CHARACTER_INVALID"));
    expect(project("<a>&#x110000;</a>")).toEqual(refusal("XML_CHARACTER_INVALID"));
    expect(project("<a>&lt</a>")).toEqual(refusal("XML_ENTITY_REFUSED"));
    expect(project("<a>&lt;&gt;&amp;&apos;&quot;</a>")).toEqual({ ok: true, body: { a: `<>&'"` } });
  });

  it("accepts the whitespace and comments XML allows around the root and inside tags", () => {
    expect(project("\n<!-- a -->\n<a\n  v = '1'\n></a >\n<!-- b -->\n")).toEqual({
      ok: true,
      body: { a: { "@v": "1" } },
    });
    expect(project("<a>x&amp;y<!--c-->z</a>")).toEqual({ ok: true, body: { a: "x&yz" } });
    expect(project("<a>></a>")).toEqual({ ok: true, body: { a: ">" } });
    expect(project("<a>---></a>")).toEqual({ ok: true, body: { a: "--->" } });
    expect(project('<a v="&lt;&#x41;"/>')).toEqual({ ok: true, body: { a: { "@v": "<A" } } });
    expect(project("<a.b-c_d\u00B7>1</a.b-c_d\u00B7>")).toEqual({
      ok: true,
      body: { "a.b-c_d\u00B7": "1" },
    });
  });

  it("normalizes attribute values as an XML parser does, and reads CDATA verbatim", () => {
    expect(project('<a v="x\ty\nz&#9;&#10;" w=\'"\'/>')).toEqual({
      ok: true,
      body: { a: { "@v": "x y z\t\n", "@w": '"' } },
    });
    expect(project("<a v='\"&apos;'/>")).toEqual({ ok: true, body: { a: { "@v": `"'` } } });
    expect(project('<a v="]]>"><![CDATA[y]]></a>')).toEqual({
      ok: true,
      body: { a: { "@v": "]]>", "#text": "y" } },
    });
    expect(project("<a><![CDATA[<b>&amp;</b>]]></a>")).toEqual({
      ok: true,
      body: { a: "<b>&amp;</b>" },
    });
    expect(project("<a>x\r\ny\rz</a>")).toEqual({ ok: true, body: { a: "x\ny\nz" } });
  });

  it("keeps whitespace-only text beside children out of the projection, and text beside an attribute in it", () => {
    expect(project("<a> <![CDATA[ ]]> <b/> </a>")).toEqual({ ok: true, body: { a: { b: "" } } });
    expect(project('<a v="1"> </a>')).toEqual({
      ok: true,
      body: { a: { "@v": "1", "#text": " " } },
    });
    expect(project("<a>x<![CDATA[y]]><b/></a>")).toEqual({
      ok: false,
      code: "XML_MIXED_CONTENT",
    });
  });

  it("refuses the names that would reach an object's prototype, and only bare ones", () => {
    for (const name of ["__proto__", "constructor", "prototype"]) {
      expect(project(`<r><${name}/></r>`)).toEqual({ ok: false, code: "XML_NAME_FORBIDDEN" });
      expect(project(`<${name}/>`)).toEqual({ ok: false, code: "XML_NAME_FORBIDDEN" });
    }
    expect(
      project('<r xmlns:p="urn:synthetic:mro"><p:constructor/></r>', { m: "urn:synthetic:mro" }),
    ).toEqual({ ok: true, body: { r: { "m:constructor": "" } } });
    expect(project('<r constructor="1"/>')).toEqual({
      ok: true,
      body: { r: { "@constructor": "1" } },
    });
  });

  it("resolves the xml prefix without a declaration, and refuses misuse of XML's own two", () => {
    expect(project(`<a xmlns:xml="${XML_NAMESPACE}" xml:space="preserve"/>`)).toEqual({
      ok: true,
      body: { a: { "@xml:space": "preserve" } },
    });
    for (const xml of [
      `<a xmlns:xml="urn:synthetic:other"/>`,
      `<a xmlns:p="${XML_NAMESPACE}"/>`,
      `<a xmlns="${XML_NAMESPACE}"/>`,
      `<a xmlns="${XMLNS_NAMESPACE}"/>`,
      `<a xmlns:xmlns="urn:synthetic:other"/>`,
      `<xmlns:a/>`,
      `<a xmlns:p="urn:synthetic:a"><p:b xmlns:p=""/></a>`,
    ]) {
      expect(project(xml), xml).toEqual({
        ok: false,
        code: expect.stringMatching(/^XML_(NAMESPACE_DECLARATION_INVALID|MALFORMED)$/),
      });
    }
  });

  it("scopes a declaration to its element and what it contains", () => {
    const xml =
      '<r><p:a xmlns:p="urn:synthetic:mro"><p:b/></p:a><c xmlns="urn:synthetic:mro"/></r>';
    expect(project(xml, { m: "urn:synthetic:mro" })).toEqual({
      ok: true,
      body: { r: { "m:a": { "m:b": "" }, "m:c": "" } },
    });
    expect(project('<r><p:a xmlns:p="urn:synthetic:mro"/><p:b/></r>')).toEqual({
      ok: false,
      code: "XML_PREFIX_UNDECLARED",
    });
  });
});

describe("the charset a body is read in", () => {
  it("reads the charset a Content-Type header names", () => {
    expect(contentTypeCharset(null)).toBeNull();
    expect(contentTypeCharset("text/xml")).toBeNull();
    expect(contentTypeCharset("text/xml; Charset=UTF-8")).toBe("utf-8");
    expect(contentTypeCharset('text/xml; action="x"; charset="ISO-8859-1"')).toBe("iso-8859-1");
    expect(contentTypeCharset("charset=utf-8")).toBeNull();
  });

  it("reads a quoted charset only when both quotes are there", () => {
    expect(contentTypeCharset('text/xml; charset="utf-8"')).toBe("utf-8");
    expect(contentTypeCharset('text/xml; charset=""')).toBe("");
    expect(contentTypeCharset('text/xml; charset="')).toBe('"');
    expect(contentTypeCharset('text/xml; charset="utf-8')).toBe('"utf-8');
    expect(contentTypeCharset('text/xml; charset=utf-8"')).toBe('utf-8"');
    expect(contentTypeCharset("text/xml; charset= utf-8 ")).toBe("utf-8");
    expect(contentTypeCharset("text/xml;charset=utf-8;charset=latin1")).toBe("utf-8");
    expect(contentTypeCharset("text/xml; xcharset=latin1")).toBeNull();
    expect(projectXml(Buffer.from("<a/>"), 'text/xml; charset="utf-8', {})).toEqual({
      ok: false,
      code: "XML_CHARSET_UNSUPPORTED",
    });
  });

  it("takes any spelling of the three charsets it reads, from either place", () => {
    const latin = Buffer.from("<a>\u00e9</a>", "latin1");
    for (const name of ["iso-8859-1", "ISO_8859-1", "latin1"]) {
      expect(projectXml(latin, `text/xml; charset=${name}`, {})).toEqual({
        ok: true,
        body: { a: "\u00e9" },
      });
    }
    for (const name of ["utf8", "UTF-8", "ascii", "US-ASCII"]) {
      expect(project(`<?xml version="1.0" encoding="${name}"?><a>x</a>`).ok, name).toBe(true);
    }
    expect(projectXml(Buffer.from("<a>x</a>"), "text/xml; charset=ascii", {}).ok).toBe(true);
  });

  it("refuses a byte-order mark that contradicts the charset named", () => {
    const bom = Buffer.from([0xef, 0xbb, 0xbf, ...Buffer.from("<a/>")]);
    expect(projectXml(bom, "text/xml; charset=iso-8859-1", {})).toEqual({
      ok: false,
      code: "XML_CHARSET_CONFLICT",
    });
    expect(projectXml(Buffer.from([0xfe, 0xff, 0, 0x3c]), "text/xml", {})).toEqual({
      ok: false,
      code: "XML_CHARSET_UNSUPPORTED",
    });
  });

  it("reads a UTF-8 byte-order mark once, and refuses UTF-16 whatever the header says", () => {
    const body = Buffer.from("<a>x</a>");
    const bom = [0xef, 0xbb, 0xbf];
    expect(projectXml(Buffer.from([...bom, ...body]), "text/xml", {})).toEqual({
      ok: true,
      body: { a: "x" },
    });
    expect(projectXml(Buffer.from([...bom, ...body]), "text/xml; charset=utf-8", {}).ok).toBe(true);
    expect(projectXml(Buffer.from([...bom, ...bom, ...body]), "text/xml", {})).toEqual({
      ok: false,
      code: "XML_MALFORMED",
    });
    for (const mark of [
      [0xfe, 0xff],
      [0xff, 0xfe],
    ]) {
      expect(projectXml(Buffer.from([...mark, ...body]), "text/xml; charset=latin1", {})).toEqual({
        ok: false,
        code: "XML_CHARSET_UNSUPPORTED",
      });
    }
    // Part of a mark is a byte like any other, and refused as content.
    for (const bytes of [
      [0xfe, 0x3c],
      [0xff, 0x3c],
      [0x78, 0xff],
      [0x78, 0xfe],
      [0xef, 0xbb, 0x3c],
      [0xef, 0x3c],
      [0x78, 0xbb, 0xbf],
      [0xef, 0x78, 0xbf],
      [0x78, 0x78, 0xbf],
    ]) {
      expect(projectXml(Buffer.from([...bytes, ...body]), "text/xml; charset=latin1", {})).toEqual({
        ok: false,
        code: "XML_MALFORMED",
      });
    }
    expect(projectXml(Buffer.from([...bom, ...body]), "text/xml; charset=us-ascii", {})).toEqual({
      ok: false,
      code: "XML_CHARSET_CONFLICT",
    });
  });

  it("reads US-ASCII up to 0x7F, refuses a byte above it, and refuses invalid UTF-8", () => {
    expect(projectXml(Buffer.from("<a>\u007f</a>"), "text/xml; charset=us-ascii", {})).toEqual({
      ok: true,
      body: { a: "\u007f" },
    });
    expect(
      projectXml(
        Buffer.from([0x3c, 0x61, 0x3e, 0x80, 0x3c, 0x2f, 0x61, 0x3e]),
        "text/xml; charset=us-ascii",
        {},
      ),
    ).toEqual({ ok: false, code: "XML_ENCODING_INVALID" });
    expect(
      projectXml(Buffer.from([0x3c, 0x61, 0x3e, 0xc3, 0x3c, 0x2f, 0x61, 0x3e]), "text/xml", {}),
    ).toEqual({ ok: false, code: "XML_ENCODING_INVALID" });
  });

  it("reads the encoding a declaration names however far into the body it sits", () => {
    const padded = (encoding: string) =>
      `<?xml version="1.0"${" ".repeat(300)}encoding="${encoding}"?><a/>`;
    expect(project(padded("utf-8"), {}, "text/xml; charset=utf-8").ok).toBe(true);
    expect(project(padded("latin1"), {}, "text/xml; charset=utf-8")).toEqual({
      ok: false,
      code: "XML_CHARSET_CONFLICT",
    });
  });

  it("refuses a charset it does not read, and a header and declaration that disagree", () => {
    expect(projectXml(Buffer.from("<a/>"), "text/xml; charset=utf-16", {})).toEqual({
      ok: false,
      code: "XML_CHARSET_UNSUPPORTED",
    });
    expect(project('<?xml version="1.0" encoding="shift_jis"?><a/>')).toEqual({
      ok: false,
      code: "XML_CHARSET_UNSUPPORTED",
    });
    expect(
      project('<?xml version="1.0" encoding="utf-8"?><a/>', {}, "text/xml; charset=latin1"),
    ).toEqual({ ok: false, code: "XML_CHARSET_CONFLICT" });
    const latin = Buffer.from('<?xml version="1.0" encoding="latin1"?><a>\u00e9</a>', "latin1");
    expect(projectXml(latin, "text/xml", {})).toEqual({ ok: true, body: { a: "\u00e9" } });
  });

  it("agrees when the header and the declaration name the same charset in different spellings", () => {
    expect(
      project('<?xml version="1.0" encoding="UTF8"?><a/>', {}, "text/xml; charset=utf-8"),
    ).toEqual({ ok: true, body: { a: "" } });
  });
});

describe("the media types a route reads as XML", () => {
  it("matches XML and its suffixes, and nothing else", () => {
    for (const type of [
      "application/xml",
      "text/xml",
      "application/soap+xml; charset=utf-8",
      "APPLICATION/XML",
      "application/vnd.example.order+xml",
      "text/xml ; charset=utf-8",
      "text/xml;charset=utf-8",
    ]) {
      expect(isXmlContentType(type), type).toBe(true);
    }
    for (const type of [
      "application/json",
      "text/plain",
      "application/xml-dtd",
      "application/xmlx",
      "image/xml",
      "xtext/xml",
      "application",
      "xml",
      "text/html",
      "",
    ]) {
      expect(isXmlContentType(type), type).toBe(false);
    }
  });
});

describe("a route's namespace names", () => {
  it("accepts prefixes and URIs that name each namespace once", () => {
    expect(namespaceNamesProblem({})).toBeNull();
    expect(namespaceNamesProblem({ soap: "urn:synthetic:a", mro: "urn:synthetic:b" })).toBeNull();
  });

  it("refuses a prefix XML reserves or cannot spell, and XML's own namespaces", () => {
    expect(namespaceNamesProblem({ xml: "urn:synthetic:a" })).toContain('"xml"');
    expect(namespaceNamesProblem({ xmlns: "urn:synthetic:a" })).toContain('"xmlns"');
    expect(namespaceNamesProblem({ "a:b": "urn:synthetic:a" })).toContain("not a prefix");
    expect(namespaceNamesProblem({ "1a": "urn:synthetic:a" })).toContain("not a prefix");
    expect(namespaceNamesProblem({ p: XML_NAMESPACE })).toContain("reserves");
    expect(namespaceNamesProblem({ p: XMLNS_NAMESPACE })).toContain("reserves");
    expect(namespaceNamesProblem({ a: "urn:synthetic:a", b: "urn:synthetic:a" })).toContain(
      "same namespace",
    );
  });

  it("checks names the way XML does", () => {
    expect(isNcName("soap")).toBe(true);
    expect(isNcName("a1")).toBe(true);
    expect(isNcName("_a.b-c")).toBe(true);
    expect(isNcName("\u{10000}\u{10000}")).toBe(true);
    expect(isNcName("a".repeat(MAX_XML_NAME))).toBe(true);
    expect(isNcName("\u0300")).toBe(false);
    expect(isNcName("\u{10000}".repeat(MAX_XML_NAME))).toBe(true);
    expect(isNcName("1a")).toBe(false);
    expect(isNcName("-a")).toBe(false);
    expect(isNcName("a:b")).toBe(false);
    expect(isNcName("a b")).toBe(false);
    expect(isNcName("")).toBe(false);
    expect(isNcName("a".repeat(MAX_XML_NAME + 1))).toBe(false);
    expect(isXmlBlank(" \t\n\r")).toBe(true);
    expect(isXmlBlank("\u00a0")).toBe(false);
  });
});

describe("what the reader hands the projection", () => {
  it("states names, attributes, children and text with namespaces resolved", () => {
    const root = readXml('<a xmlns:p="urn:synthetic:p" p:v="1" w="2"><p:b>x</p:b>y</a>');
    expect(root).toEqual({
      uri: null,
      local: "a",
      attributes: [
        { uri: "urn:synthetic:p", local: "v", value: "1" },
        { uri: null, local: "w", value: "2" },
      ],
      children: [{ uri: "urn:synthetic:p", local: "b", attributes: [], children: [], text: "x" }],
      text: "y",
    });
  });
});

describe("XML's character classes", () => {
  const edges = (
    test: (code: number) => boolean,
    ranges: ReadonlyArray<readonly [number, number]>,
  ) => {
    for (const [low, high] of ranges) {
      expect(test(low), low.toString(16)).toBe(true);
      expect(test(high), high.toString(16)).toBe(true);
      expect(test(low - 1), (low - 1).toString(16)).toBe(false);
      expect(test(high + 1), (high + 1).toString(16)).toBe(false);
    }
  };

  it("matches XML 1.0's Char at every edge", () => {
    edges(isXmlChar, [
      [0x9, 0xa],
      [0xd, 0xd],
      [0x20, 0xd7ff],
      [0xe000, 0xfffd],
      [0x10000, 0x10ffff],
    ]);
  });

  it("matches XML 1.0's NameStartChar at every edge", () => {
    edges(isNameStart, [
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
  });

  it("matches XML 1.0's NameChar at every edge", () => {
    // Combining marks are name characters inside the NameStartChar ranges either side.
    expect(isNameStart(0x300)).toBe(false);
    expect(isNameChar(0x300)).toBe(true);
    expect(isNameChar(0x36f)).toBe(true);
    edges(isNameChar, [
      [0x2d, 0x2e],
      [0x30, 0x3a],
      [0x41, 0x5a],
      [0x5f, 0x5f],
      [0x61, 0x7a],
      [0xb7, 0xb7],
      [0xc0, 0xd6],
      [0xd8, 0xf6],
      [0xf8, 0x37d],
      [0x37f, 0x1fff],
      [0x200c, 0x200d],
      [0x203f, 0x2040],
      [0x2070, 0x218f],
      [0x2c00, 0x2fef],
      [0x3001, 0xd7ff],
      [0xf900, 0xfdcf],
      [0xfdf0, 0xfffd],
      [0x10000, 0xeffff],
    ]);
  });
});

describe("how the projection fails", () => {
  it("names a refusal by its code", () => {
    const refusal = new XmlRefusal("XML_MALFORMED");
    expect(refusal.name).toBe("XmlRefusal");
    expect(refusal.message).toBe("XML_MALFORMED");
    expect(refusal).toBeInstanceOf(Error);
  });

  it("lets an error that is not a refusal through", () => {
    expect(() => projectXml(null as unknown as Uint8Array, "text/xml", {})).toThrow(TypeError);
  });
});
