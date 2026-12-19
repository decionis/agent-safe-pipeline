import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { JsonObject, JsonValue } from "@decionis/agent-safe-pipeline";
import {
  LOCAL_AUTHORITY_API_KEY,
  LocalAuthority,
  type LocalAuthorityPolicyInput,
} from "@decionis/agent-safe-pipeline/testing";
import { Gateway } from "../../src/gateway/Gateway.js";
import {
  GatewayConfigError,
  GatewayConfigLoader,
  type GatewayConfigInput,
} from "../../src/gateway/GatewayConfig.js";
import type { InterceptedRequest } from "../../src/gateway/InterceptedRequest.js";
import { collectedIo, testConfig, UpstreamDouble } from "../support/GatewayHarness.js";

const TENANT_ID = "00000000-0000-4000-8000-000000000009";
const SOAP = "urn:synthetic:soap";
const MRO = "urn:synthetic:mro";
const namespaces = { soap: SOAP, mro: MRO };

const load = (input: Partial<GatewayConfigInput>) =>
  GatewayConfigLoader.load({ env: {}, version: "1.2.3", ...input });
const refusal = (input: Partial<GatewayConfigInput>): GatewayConfigError => {
  try {
    load(input);
  } catch (error) {
    if (error instanceof GatewayConfigError) return error;
    throw error;
  }
  throw new Error("expected a refusal");
};
const routes = (...list: unknown[]) => ({ version: 1, interception: { routes: list } });

describe("a route that reads XML", () => {
  const upstream = "https://mro.example";

  it("is read with the operator's namespace names, and is absent unless stated", () => {
    const config = load({
      flags: { upstream },
      file: routes(
        { path: "/allocate", action: "parts.allocate", xml: { namespaces } },
        { path: "/plain-xml", action: "parts.read", xml: {} },
        { path: "/json", action: "orders.create" },
      ),
    });
    expect(config.interception.routes.map((route) => route.xml)).toEqual([
      { namespaces },
      { namespaces: {} },
      undefined,
    ]);
  });

  it("refuses namespace names XML would not accept, naming the setting", () => {
    for (const names of [
      { xml: MRO },
      { "a:b": MRO },
      { a: MRO, b: MRO },
      { p: "http://www.w3.org/XML/1998/namespace" },
    ]) {
      const error = refusal({
        flags: { upstream },
        file: routes({ path: "/a", action: "parts.allocate", xml: { namespaces: names } }),
      });
      expect(error.setting).toBe("interception.routes[0].xml.namespaces");
    }
    expect(
      refusal({
        flags: { upstream },
        file: routes({ path: "/a", action: "parts.allocate", xml: { other: true } }),
      }).message,
    ).toContain("interception.routes");
  });

  it("refuses XML on a route that releases money, whose amounts are read from JSON", () => {
    const error = refusal({
      flags: { upstream },
      file: routes({
        path: "/payments",
        action: "payment.release",
        exposure: { amount: "/body/amount_minor", currency: "/body/currency" },
        xml: { namespaces },
      }),
    });
    expect(error.setting).toBe("interception.routes[0].xml");
    expect(error.message).toContain("reads JSON bodies only");
  });
});

/** The demo legacy policy: four or more of a part is too many for an agent alone. */
function allocationPolicy(request: LocalAuthorityPolicyInput): "ALLOW" | "ESCALATE" | "BLOCK" {
  if (request.context["body_refusal"] !== undefined) return "BLOCK";
  const body = request.action.parameters["body"] as JsonObject | undefined;
  const envelope = body?.["soap:Envelope"] as JsonObject | undefined;
  const allocate = (envelope?.["soap:Body"] as JsonObject | undefined)?.["mro:Allocate"] as
    JsonObject | undefined;
  const quantity = Number(allocate?.["mro:qty"] as JsonValue);
  if (!Number.isFinite(quantity)) return "ESCALATE";
  return quantity >= 4 ? "BLOCK" : "ALLOW";
}

describe("a SOAP request through the gateway under enforcement", () => {
  const upstream = new UpstreamDouble();
  const authority = new LocalAuthority({ policy: allocationPolicy });
  const env = {
    DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
    DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
    DECIONIS_TENANT_ID: TENANT_ID,
  };
  let gateway: Gateway;

  beforeAll(async () => {
    await upstream.start();
    await authority.start();
    const withAuthority = { ...env, DECIONIS_API_URL: authority.baseUrl };
    gateway = await Gateway.create(
      testConfig(upstream.baseUrl, {
        env: withAuthority,
        flags: { mode: "enforcement" },
        file: routes({
          path: "/erp/allocate",
          action: "parts.allocate",
          methods: ["POST"],
          xml: { namespaces },
        }),
      }),
      { env: withAuthority, io: collectedIo(), version: "9.9.9" },
    );
  });

  afterAll(async () => {
    await gateway.close();
    await authority.stop();
    await upstream.stop();
  });

  const envelope = (quantity: string, prefix = "s") =>
    `<?xml version="1.0" encoding="UTF-8"?><${prefix}:Envelope xmlns:${prefix}="${SOAP}">` +
    `<${prefix}:Body><m:Allocate xmlns:m="${MRO}"><m:part>TRB-9042</m:part>` +
    `<m:qty>${quantity}</m:qty></m:Allocate></${prefix}:Body></${prefix}:Envelope>`;

  const call = (body: string): InterceptedRequest => ({
    method: "POST",
    path: "/erp/allocate",
    search: "",
    headers: { host: "gateway.example", "content-type": "text/xml; charset=utf-8" },
    body: Buffer.from(body, "utf8"),
    remoteAddress: "127.0.0.1",
    encrypted: false,
  });

  const sentContext = (before: number): JsonObject => {
    const sent = authority.requests
      .slice(before)
      .find((seen) => seen.path === "/v1/authority/grants");
    return (sent?.body as { context: JsonObject }).context;
  };

  it("forwards an allowed allocation once, byte for byte, with policy having read its fields", async () => {
    const before = authority.requests.length;
    const seen = upstream.seen.length;
    const body = envelope("2");
    const response = await gateway.govern(call(body), "parts.allocate");
    expect(response.status).toBe(201);
    expect(upstream.seen.slice(seen).map((request) => request.body)).toEqual([body]);
    expect(sentContext(before)).toMatchObject({ body_embedded: true, body_format: "xml" });
  });

  it("refuses an allocation policy blocks, under any prefix the sender chooses, and forwards nothing", async () => {
    for (const prefix of ["s", "soapenv", "x"]) {
      const seen = upstream.seen.length;
      const response = await gateway.govern(call(envelope("4", prefix)), "parts.allocate");
      expect(response.status, prefix).toBe(403);
      expect(upstream.seen.length).toBe(seen);
    }
  });

  it("states why a body it cannot read was not embedded, so policy can refuse it", async () => {
    const before = authority.requests.length;
    const seen = upstream.seen.length;
    const response = await gateway.govern(
      call('<!DOCTYPE l [<!ENTITY a "aaaa">]><l>&a;</l>'),
      "parts.allocate",
    );
    expect(response.status).toBe(403);
    expect(upstream.seen.length).toBe(seen);
    expect(sentContext(before)).toMatchObject({
      body_embedded: false,
      body_refusal: "XML_DOCTYPE_REFUSED",
    });
  });
});
