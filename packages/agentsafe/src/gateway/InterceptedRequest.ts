import { createHash, createHmac } from "node:crypto";
import type { AgentProposal, JsonObject, JsonValue } from "@decionis/agent-safe-pipeline";
import { isXmlContentType, projectXml } from "../xml/XmlProjection.js";
import type { ConsequentialMethod } from "./GatewayConfig.js";

/** One request as the listener hands it over: read in full, bounded, and not yet interpreted. */
export interface InterceptedRequest {
  readonly method: string;
  /** The path alone; the query is carried separately. */
  readonly path: string;
  readonly search: string;
  /** Header names in lower case, values joined the way Node joins them. */
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
  readonly remoteAddress: string | null;
  readonly encrypted: boolean;
}

/** The held HTTP request and operator policy selectors, bound together for the authority. */
export interface HttpActionParameters extends JsonObject {
  method: ConsequentialMethod;
  path: string;
  query: { [key: string]: string | string[] };
  body?: JsonValue;
  policy_id?: string;
  policy_version?: string;
}

/**
 * A facts-only HTTP action's parameters: the profile operation and its path
 * template, never the path, query or body the request carried. The handler
 * forwards the held request, bound by the keyed digest in the context.
 */
export interface HttpFactsParameters extends JsonObject {
  method: ConsequentialMethod;
  operation: string;
  path_template: string;
}

/** What the intent's context carries about the body: its digest, size and kind, never its bytes. */
export interface HttpActionContext extends JsonObject {
  readonly request_sha256: string;
  readonly body_sha256: string;
  readonly body_bytes: number;
  readonly content_type: string | null;
  readonly body_embedded: boolean;
  /** `xml` when the embedded body is an XML body's projection (`agent-safe.xml-projection/1`). */
  readonly body_format?: "xml";
  /** Why a route that reads XML could not project this body; the body is then not embedded. */
  readonly body_refusal?: string;
}

export interface NormalizedAction {
  readonly proposal: AgentProposal;
  readonly context: HttpActionContext & JsonObject;
  readonly idempotencyKey: string | null;
  readonly correlationId: string | null;
  readonly principal: string | null;
}

const MAX_TARGET_LENGTH = 500;
const MAX_IDEMPOTENCY_KEY_LENGTH = 180;
const MAX_CORRELATION_LENGTH = 200;
/** A header the client may use to name itself; bounded like an identifier. */
const MAX_PRINCIPAL_LENGTH = 200;
const JSON_TYPES = /^application\/(?:[\w.+-]+\+)?json(?:\s*;.*)?$/i;
const FORBIDDEN_QUERY_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

/** SHA-256 over the bytes, in the contract's `sha256:` form. */
export function bodyDigest(body: Uint8Array): `sha256:${string}` {
  return `sha256:${createHash("sha256").update(body).digest("hex")}`;
}

/**
 * Binds the complete held request, including raw query spelling and header
 * values, without disclosing those headers to the authority. Framed metadata
 * precedes the bytes; sorting header names makes object insertion order immaterial.
 */
export function requestDigest(request: InterceptedRequest): `sha256:${string}` {
  const metadata = JSON.stringify([
    request.method.toUpperCase(),
    request.path,
    request.search,
    Object.keys(request.headers)
      .sort()
      .map((name) => [name, request.headers[name]]),
    request.remoteAddress,
    request.encrypted,
  ]);
  return `sha256:${createHash("sha256").update(metadata, "utf8").update(request.body).digest("hex")}`;
}

/**
 * The same binding as `requestDigest`, keyed: an HMAC-SHA-256 under a key
 * that never leaves the gateway process. Facts-only privacy sends this in
 * place of the plain digests, which a reader holding a guess of a small body
 * or a path could confirm; the keyed one confirms nothing to anyone without
 * the key, and still binds the held request to the grant byte for byte.
 */
export function keyedRequestDigest(
  request: InterceptedRequest,
  key: Uint8Array,
): `hmac-sha256:${string}` {
  return `hmac-sha256:${createHmac("sha256", key).update(requestDigest(request), "utf8").digest("hex")}`;
}

/**
 * What a client's idempotency key promises: one operation, named by its
 * method, path, query, content type and body bytes. Unlike `requestDigest`
 * it leaves out the other headers and the caller's address, which a retry
 * from another egress, or with a new trace id, changes without changing
 * the operation. Kept only by the gateway, never sent to the authority.
 */
export function retryDigest(request: InterceptedRequest): `sha256:${string}` {
  const metadata = JSON.stringify([
    request.method.toUpperCase(),
    request.path,
    request.search,
    request.headers["content-type"] ?? null,
  ]);
  return `sha256:${createHash("sha256").update(metadata, "utf8").update(request.body).digest("hex")}`;
}

/** The client's `Idempotency-Key` as the intent would state it, or null when absent, empty or over the bound. */
export function idempotencyKeyOf(request: InterceptedRequest): string | null {
  return header(request.headers, "idempotency-key", MAX_IDEMPOTENCY_KEY_LENGTH);
}

/** Query pairs as an object: one value, or a list where a key repeats; keys sorted for stable hashing. */
function queryObject(search: string): { [key: string]: string | string[] } {
  const grouped = new Map<string, string[]>();
  for (const [key, value] of new URLSearchParams(search)) {
    // Assignment to __proto__ would silently hide an input from policy.
    // Keep the same forbidden names as the canonical intent contract.
    if (FORBIDDEN_QUERY_KEYS.has(key)) throw new Error("QUERY_PARAMETER_INVALID");
    const values = grouped.get(key);
    if (values === undefined) grouped.set(key, [value]);
    else values.push(value);
  }
  return Object.fromEntries(
    [...grouped.keys()].sort().map((key) => {
      const values = grouped.get(key)!;
      return [key, values.length === 1 ? values[0]! : values];
    }),
  );
}

/** A bounded header value, or null when absent, empty or over the bound. */
function header(
  headers: Readonly<Record<string, string>>,
  name: string,
  maxLength: number,
): string | null {
  const value = headers[name]?.trim();
  if (value === undefined || value === "" || value.length > maxLength) return null;
  return value;
}

/**
 * Turns an intercepted request into the agent's part of an intent. The
 * proposal is method, path, query and, when the body is JSON within the
 * embedding limit, the body itself, so policy can see the fields it decides
 * on. On a route that reads XML, an XML body within the limit is embedded as
 * its projection, or the context names why it could not be. The context binds the raw bytes by digest whether or not they were
 * embedded, which is what the forwarding handler checks before dispatch.
 * Raw request headers never reach the authority. Their digest binds their
 * meaning along with the exact query and bytes for the final dispatch check.
 * Policy selectors come only from the matched operator route, never from
 * the caller's body, query or headers. They are bound before intent hashing
 * and do not change the request forwarded to the upstream.
 */
export function normalizeRequest(
  request: InterceptedRequest,
  action: string,
  options: {
    readonly maxEmbeddedBodyBytes: number;
    readonly principalHeader: string | null;
    readonly policyId?: string;
    readonly policyVersion?: string;
    /**
     * Set when the matched route reads XML bodies: the operator's prefixes
     * for the namespaces it names. Absent, an XML body is bound by digest
     * only, as every non-JSON body is.
     */
    readonly xmlNamespaces?: Readonly<Record<string, string>>;
  },
): NormalizedAction {
  const method = request.method.toUpperCase() as ConsequentialMethod;
  const target = `${method} ${request.path}`;
  if (target.length > MAX_TARGET_LENGTH) throw new Error("TARGET_TOO_LONG");
  const contentType = header(request.headers, "content-type", 200);
  const embeddable =
    request.body.length > 0 &&
    request.body.length <= options.maxEmbeddedBodyBytes &&
    contentType !== null;
  let body: JsonValue | undefined;
  let xml: { readonly body_format: "xml" } | { readonly body_refusal: string } | null = null;
  if (embeddable && JSON_TYPES.test(contentType)) {
    try {
      body = JSON.parse(request.body.toString("utf8")) as JsonValue;
    } catch {
      body = undefined;
    }
  } else if (embeddable && options.xmlNamespaces !== undefined && isXmlContentType(contentType)) {
    const projection = projectXml(request.body, contentType, options.xmlNamespaces);
    if (projection.ok) {
      body = projection.body;
      xml = { body_format: "xml" };
    } else {
      xml = { body_refusal: projection.code };
    }
  }
  const parameters: HttpActionParameters = {
    method,
    path: request.path,
    query: queryObject(request.search),
    ...(body === undefined ? {} : { body }),
    ...(options.policyId === undefined ? {} : { policy_id: options.policyId }),
    ...(options.policyVersion === undefined ? {} : { policy_version: options.policyVersion }),
  };
  return {
    proposal: { action, target, parameters },
    context: {
      request_sha256: requestDigest(request),
      body_sha256: bodyDigest(request.body),
      body_bytes: request.body.length,
      content_type: contentType,
      body_embedded: body !== undefined,
      ...xml,
    },
    idempotencyKey: header(request.headers, "idempotency-key", MAX_IDEMPOTENCY_KEY_LENGTH),
    correlationId:
      header(request.headers, "x-correlation-id", MAX_CORRELATION_LENGTH) ??
      header(request.headers, "x-request-id", MAX_CORRELATION_LENGTH),
    principal:
      options.principalHeader === null
        ? null
        : header(request.headers, options.principalHeader, MAX_PRINCIPAL_LENGTH),
  };
}

/**
 * The agent's part of an intent in facts-only privacy: the profile operation
 * that names the call, its path template, and nothing the request carried.
 * The context binds the held request by its keyed digest. The client's
 * idempotency key is a header value, so it is keyed too: a retry through the
 * same gateway process states the same key, and the value never leaves. A
 * correlation id and a principal header are not carried at all.
 */
export function normalizeFacts(
  request: InterceptedRequest,
  action: string,
  operation: { readonly id: string; readonly path: string },
  key: Uint8Array,
): NormalizedFacts {
  const method = request.method.toUpperCase() as ConsequentialMethod;
  const target = `${method} ${operation.path}`;
  if (target.length > MAX_TARGET_LENGTH) throw new Error("TARGET_TOO_LONG");
  const parameters: HttpFactsParameters = {
    method,
    operation: operation.id,
    path_template: operation.path,
  };
  const idempotency = header(request.headers, "idempotency-key", MAX_IDEMPOTENCY_KEY_LENGTH);
  return {
    proposal: { action, target, parameters },
    context: { request_hmac_sha256: keyedRequestDigest(request, key) },
    idempotencyKey:
      idempotency === null
        ? null
        : `hmac-sha256:${createHmac("sha256", key).update(idempotency, "utf8").digest("hex")}`,
  };
}

export interface NormalizedFacts {
  readonly proposal: AgentProposal;
  readonly context: { readonly request_hmac_sha256: string };
  readonly idempotencyKey: string | null;
}
