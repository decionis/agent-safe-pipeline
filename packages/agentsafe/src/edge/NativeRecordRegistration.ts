import type { FetchLike } from "../handlers/HandlerRegistration.js";
import { withoutTrailingSlash } from "./Entitlement.js";
import { EDGE_PLATFORM, type NativeRecordKey } from "./NativeRecord.js";

/** What registering an installation and its native-record key came to. */
export type NativeRecordRegistration =
  /** `installation_created`: false when Decionis already held the same installation. */
  | { readonly result: "REGISTERED"; readonly installation_created: boolean }
  | { readonly result: "FAILED"; readonly step: "INSTALLATION" | "KEY"; readonly code: string };

/**
 * Registers the installation (`PUT /v1/native/installations/{id}`, platform
 * `edge`) and then its record key (`POST .../keys`), both idempotent: the
 * same installation and the same key answer as they did the first time. A
 * new key rotates the previous one out after Decionis's default retirement.
 *
 * The API key is an operator's, holding `native:register` for this
 * installation, used for these two calls only. The executor's runtime key
 * needs `native:records` for it, and never registration.
 */
export async function registerNativeRecordKey(options: {
  readonly baseUrl: string;
  readonly apiKey: string;
  readonly fetch: FetchLike;
  readonly key: NativeRecordKey;
  readonly installationId: string;
  readonly tenant: string;
  readonly company: string;
}): Promise<NativeRecordRegistration> {
  const base = `${withoutTrailingSlash(options.baseUrl)}/v1/native/installations/${encodeURIComponent(options.installationId)}`;
  const headers = {
    authorization: `Bearer ${options.apiKey}`,
    accept: "application/json",
    "content-type": "application/json",
  };
  const claim = { platform: EDGE_PLATFORM, tenant: options.tenant, company: options.company };
  const installation = await call(options.fetch, base, {
    method: "PUT",
    headers,
    body: JSON.stringify(claim),
  });
  if (!installation.ok) return { result: "FAILED", step: "INSTALLATION", code: installation.code };
  const key = await call(options.fetch, `${base}/keys`, {
    method: "POST",
    headers,
    body: JSON.stringify({ ...claim, public_jwk: options.key.publicJwk }),
  });
  if (!key.ok) return { result: "FAILED", step: "KEY", code: key.code };
  return { result: "REGISTERED", installation_created: installation.status === 201 };
}

async function call(
  fetch: FetchLike,
  url: string,
  init: RequestInit,
): Promise<{ ok: true; status: number } | { ok: false; code: string }> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10_000);
  try {
    const response = await fetch(url, { ...init, signal: controller.signal });
    let body: unknown = null;
    try {
      body = await response.json();
    } catch {
      // A body that is not JSON carries no code.
    }
    if (response.ok) return { ok: true, status: response.status };
    const error = (body as { error?: unknown } | null)?.error;
    return {
      ok: false,
      code:
        typeof error === "string" && /^[A-Z_]{1,60}$/.test(error)
          ? error
          : `NATIVE_HTTP_${response.status}`,
    };
  } catch {
    return { ok: false, code: "NATIVE_SEND_FAILED" };
  } finally {
    clearTimeout(timeout);
  }
}
