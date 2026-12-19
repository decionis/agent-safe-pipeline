import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { IntentCapture } from "@decionis/agent-safe-pipeline";
import {
  bodyDigest,
  normalizeRequest,
  requestDigest,
  type InterceptedRequest,
} from "../../src/gateway/InterceptedRequest.js";

const options = { maxEmbeddedBodyBytes: 64, principalHeader: null };

function request(overrides: Partial<InterceptedRequest> = {}): InterceptedRequest {
  return {
    method: "post",
    path: "/payments",
    search: "",
    headers: { "content-type": "application/json" },
    body: Buffer.from('{"amount": 5, "to": "acct-1"}', "utf8"),
    remoteAddress: null,
    encrypted: false,
    ...overrides,
  };
}

describe("request normalization", () => {
  it("embeds a small JSON body so policy sees the fields, and binds the raw bytes by digest either way", () => {
    const normalized = normalizeRequest(request(), "payment.create", options);
    expect(normalized.proposal).toEqual({
      action: "payment.create",
      target: "POST /payments",
      parameters: {
        method: "POST",
        path: "/payments",
        query: {},
        body: { amount: 5, to: "acct-1" },
      },
    });
    expect(normalized.context).toEqual({
      request_sha256: requestDigest(request()),
      body_sha256: `sha256:${createHash("sha256").update('{"amount": 5, "to": "acct-1"}').digest("hex")}`,
      body_bytes: 29,
      content_type: "application/json",
      body_embedded: true,
    });
    expect(normalized.idempotencyKey).toBeNull();
    expect(normalized.correlationId).toBeNull();
    expect(normalized.principal).toBeNull();
    expect(bodyDigest(Buffer.alloc(0))).toBe(
      `sha256:${createHash("sha256").update("").digest("hex")}`,
    );
  });

  it("keeps a body it cannot embed out of the parameters: too large, not JSON, or unreadable", () => {
    const large = normalizeRequest(
      request({ body: Buffer.from(JSON.stringify({ note: "x".repeat(100) })) }),
      "a",
      options,
    );
    expect(large.proposal.parameters["body"]).toBeUndefined();
    expect(large.context["body_embedded"]).toBe(false);
    const form = normalizeRequest(
      request({
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: Buffer.from("amount=5"),
      }),
      "a",
      options,
    );
    expect(form.proposal.parameters["body"]).toBeUndefined();
    expect(form.context["content_type"]).toBe("application/x-www-form-urlencoded");
    const broken = normalizeRequest(request({ body: Buffer.from("{oops") }), "a", options);
    expect(broken.context).toMatchObject({ body_embedded: false, body_bytes: 5 });
    const empty = normalizeRequest(request({ body: Buffer.alloc(0), headers: {} }), "a", options);
    expect(empty.context).toMatchObject({
      body_embedded: false,
      body_bytes: 0,
      content_type: null,
    });
    const vendor = normalizeRequest(
      request({ headers: { "content-type": "application/vnd.api+json; charset=utf-8" } }),
      "a",
      options,
    );
    expect(vendor.context["body_embedded"]).toBe(true);
  });

  it("binds the operator's policy choice to the intent while preserving the held HTTP request", () => {
    const input = request();
    const capture = new IntentCapture({
      createId: () => "00000000-0000-4000-8000-000000000001",
      clock: () => new Date("2026-10-01T12:00:00.000Z"),
    });
    const trusted = {
      tenantId: "00000000-0000-4000-8000-000000000009",
      actor: { id: "synthetic-gateway", type: "GATEWAY" },
      downstreamTarget: { system: "synthetic-payments", operation: "payment.create" },
      idempotencyKey: "synthetic-payment-1",
    };
    const selectors = [
      {},
      { policyId: "00000000-0000-4000-8000-000000000010" },
      { policyId: "00000000-0000-4000-8000-000000000011" },
      { policyVersion: "payments-v1" },
      { policyVersion: "payments-v2" },
      { policyId: "00000000-0000-4000-8000-000000000010", policyVersion: "payments-v1" },
    ];
    const hashes = selectors.map((selector) => {
      const normalized = normalizeRequest(input, "payment.create", { ...options, ...selector });
      expect(normalized.context["request_sha256"]).toBe(requestDigest(input));
      expect(normalized.proposal.parameters["body"]).toEqual({ amount: 5, to: "acct-1" });
      return capture.capture(normalized.proposal, { ...trusted, context: normalized.context })
        .intentHash;
    });
    // All other captured fields are fixed: each difference is the policy choice alone.
    expect(new Set(hashes).size).toBe(selectors.length);
    expect(input.body.toString("utf8")).toBe('{"amount": 5, "to": "acct-1"}');
  });

  it("embeds no body at all under a limit of zero, and still binds every byte by digest", () => {
    const body = '{"amount": 5, "to": "acct-1"}';
    const normalized = normalizeRequest(request(), "payment.create", {
      ...options,
      maxEmbeddedBodyBytes: 0,
    });
    expect(normalized.proposal.parameters).toEqual({
      method: "POST",
      path: "/payments",
      query: {},
    });
    expect(normalized.context).toEqual({
      request_sha256: requestDigest(request()),
      body_sha256: `sha256:${createHash("sha256").update(body).digest("hex")}`,
      body_bytes: 29,
      content_type: "application/json",
      body_embedded: false,
    });
  });

  it("carries the query as sorted keys, with a list where a key repeats", () => {
    const normalized = normalizeRequest(request({ search: "?z=1&a=2&a=3&empty=" }), "a", options);
    expect(normalized.proposal.parameters["query"]).toEqual({ a: ["2", "3"], empty: "", z: "1" });
  });

  it.each(["__proto__", "%5f%5fproto%5f%5f", "constructor", "prototype"])(
    "refuses the forbidden query name %s before it can disappear from the intent",
    (name) => {
      expect(() => normalizeRequest(request({ search: `?${name}=hidden` }), "a", options)).toThrow(
        "QUERY_PARAMETER_INVALID",
      );
    },
  );

  it("binds raw query spelling and header values without depending on header insertion order", () => {
    const original = request({
      search: "?a=1&b=2",
      headers: { "content-type": "application/json", authorization: "synthetic-credential" },
    });
    const normalized = normalizeRequest(original, "a", options);
    expect(JSON.stringify(normalized)).not.toContain("synthetic-credential");
    expect(requestDigest(original)).toBe(
      requestDigest({
        ...original,
        headers: { authorization: "synthetic-credential", "content-type": "application/json" },
      }),
    );
    expect(requestDigest(original)).not.toBe(requestDigest({ ...original, search: "?b=2&a=1" }));
    expect(requestDigest(original)).not.toBe(
      requestDigest({
        ...original,
        headers: { ...original.headers, authorization: "different-credential" },
      }),
    );
  });

  it("takes the client's idempotency key, correlation id and claimed principal from bounded headers", () => {
    const normalized = normalizeRequest(
      request({
        headers: {
          "content-type": "application/json",
          "idempotency-key": " pay-7 ",
          "x-request-id": "req-1",
          "x-agent-id": "synthetic-agent",
        },
      }),
      "a",
      { ...options, principalHeader: "x-agent-id" },
    );
    expect(normalized.idempotencyKey).toBe("pay-7");
    expect(normalized.correlationId).toBe("req-1");
    expect(normalized.principal).toBe("synthetic-agent");
    const preferred = normalizeRequest(
      request({ headers: { "x-correlation-id": "corr", "x-request-id": "req" } }),
      "a",
      options,
    );
    expect(preferred.correlationId).toBe("corr");
    const over = normalizeRequest(
      request({ headers: { "idempotency-key": "k".repeat(181), "x-request-id": "" } }),
      "a",
      options,
    );
    expect(over.idempotencyKey).toBeNull();
    expect(over.correlationId).toBeNull();
  });

  it("refuses a target the intent contract cannot carry", () => {
    expect(() => normalizeRequest(request({ path: `/${"p".repeat(500)}` }), "a", options)).toThrow(
      "TARGET_TOO_LONG",
    );
  });
});

describe("an XML body on a route that reads XML", () => {
  const soap =
    '<s:Envelope xmlns:s="urn:synthetic:soap"><s:Body><m:Allocate xmlns:m="urn:synthetic:mro">' +
    "<m:part>TRB-9042</m:part><m:qty>4</m:qty></m:Allocate></s:Body></s:Envelope>";
  const xmlRequest = (body: string, type = "text/xml; charset=utf-8") =>
    request({ headers: { "content-type": type }, body: Buffer.from(body, "utf8") });
  const plain = { maxEmbeddedBodyBytes: 4096, principalHeader: null };
  const xmlOptions = {
    ...plain,
    xmlNamespaces: { soap: "urn:synthetic:soap", mro: "urn:synthetic:mro" },
  };

  it("embeds the projection and says the body was XML, binding the raw bytes as always", () => {
    const held = xmlRequest(soap);
    const normalized = normalizeRequest(held, "parts.allocate", xmlOptions);
    expect(normalized.proposal.parameters).toEqual({
      method: "POST",
      path: "/payments",
      query: {},
      body: {
        "soap:Envelope": {
          "soap:Body": { "mro:Allocate": { "mro:part": "TRB-9042", "mro:qty": "4" } },
        },
      },
    });
    expect(normalized.context).toEqual({
      request_sha256: requestDigest(held),
      body_sha256: bodyDigest(held.body),
      body_bytes: held.body.length,
      content_type: "text/xml; charset=utf-8",
      body_embedded: true,
      body_format: "xml",
    });
  });

  it("names why a body could not be read, and embeds nothing", () => {
    const held = xmlRequest('<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>');
    const normalized = normalizeRequest(held, "parts.allocate", xmlOptions);
    expect(normalized.proposal.parameters).not.toHaveProperty("body");
    expect(normalized.context).toMatchObject({
      body_embedded: false,
      body_refusal: "XML_DOCTYPE_REFUSED",
    });
    expect(normalized.context).not.toHaveProperty("body_format");
  });

  it("leaves XML bound by digest only on a route that does not read it, or past the embedding limit", () => {
    for (const normalized of [
      normalizeRequest(xmlRequest(soap), "parts.allocate", plain),
      normalizeRequest(xmlRequest(soap), "parts.allocate", {
        ...xmlOptions,
        maxEmbeddedBodyBytes: 16,
      }),
      normalizeRequest(xmlRequest(soap, "text/plain"), "parts.allocate", xmlOptions),
      normalizeRequest(xmlRequest(""), "parts.allocate", xmlOptions),
    ]) {
      expect(normalized.proposal.parameters).not.toHaveProperty("body");
      expect(normalized.context).not.toHaveProperty("body_format");
      expect(normalized.context).not.toHaveProperty("body_refusal");
      expect(normalized.context.body_embedded).toBe(false);
    }
  });

  it("reads a JSON body on an XML route exactly as before, with nothing about XML added", () => {
    const json = normalizeRequest(request(), "payment.create", { ...xmlOptions });
    expect(json.proposal.parameters).toMatchObject({ body: { amount: 5, to: "acct-1" } });
    expect(Object.keys(json.context).sort()).toEqual([
      "body_bytes",
      "body_embedded",
      "body_sha256",
      "content_type",
      "request_sha256",
    ]);
  });

  it("hashes into the canonical intent like any JSON body", () => {
    const normalized = normalizeRequest(xmlRequest(soap), "parts.allocate", xmlOptions);
    const capture = new IntentCapture();
    expect(() =>
      capture.capture(normalized.proposal, {
        tenantId: "00000000-0000-4000-8000-000000000001",
        actor: { id: "synthetic-gateway", type: "GATEWAY" },
        downstreamTarget: { system: "synthetic-mro", operation: "parts.allocate" },
        idempotencyKey: "synthetic-allocation-1",
        context: normalized.context,
      }),
    ).not.toThrow();
  });
});
