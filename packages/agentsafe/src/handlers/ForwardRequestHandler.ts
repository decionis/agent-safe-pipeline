import {
  JsonObjectSchema,
  type ActionRegistry,
  type JsonObject,
} from "@decionis/agent-safe-pipeline";
import { dispatchActionHandler } from "../adapters/DispatchActionHandler.js";
import { HttpForwardExecutor } from "../adapters/http/HttpForwardExecutor.js";
import type { DownstreamConfig } from "../config/ExecutorConfig.js";
import type {
  DownstreamCredential,
  DownstreamRequest,
} from "../credential/DownstreamCredential.js";
import { grantOf } from "../credential/GrantOf.js";
import { EFFECT_RECEIPT_HEADER } from "../verify/EffectReceipt.js";
import { SignedRequestCredential } from "../credential/SignedRequestCredential.js";
import type { FetchLike, HandlerRegistration } from "./HandlerRegistration.js";

/**
 * The reference handler. Everything registered here runs only behind a
 * claimed single-use grant, with the parameters the authority evaluated and
 * nothing the agent could add afterwards. It forwards the verified parameters
 * to a configured downstream endpoint, carrying the headers the credential
 * resolves at dispatch and the intent-bound idempotency key; an adopter
 * replaces it with the handlers for their own provider, keeping the shape: a
 * strict parameter schema, the side effect inside `dispatch.run`, and a
 * read-only `reconcile`.
 */
export const FORWARD_REQUEST_ACTION = "forward_request";

/** Every action the reference registration registers, in the order `/ready` reports them. */
export const REGISTERED_ACTIONS: readonly string[] = [FORWARD_REQUEST_ACTION];

/** The platform `forward_request`'s executor names: a configured downstream, reached over HTTP. */
export const FORWARD_REQUEST_PLATFORM = "http-forward";

/**
 * What the executor reports about a completed downstream attempt: a status,
 * never a body. Only a 2xx completes, so `accepted` is always true here; a
 * refusal and an unknown outcome are reported as attempt outcomes instead.
 */
export interface DownstreamResult {
  readonly status: number;
  readonly accepted: boolean;
}

/** What `forward_request` stages: the request, with the headers its credential resolved. */
interface StagedForward {
  readonly body: string;
  readonly headers: Record<string, string>;
}

/** What the downstream answered with: only its status; the body is never read. */
interface ForwardAnswer {
  readonly status: number;
}

/**
 * `forward_request` as the HTTP family of `agent-safe.executors.native/1`:
 * the verified parameters posted to the configured downstream endpoint,
 * staged after the claim and sent once inside the dispatch.
 */
export function forwardRequestExecutor(
  downstream: DownstreamConfig,
  credential: DownstreamCredential,
  fetchImpl: FetchLike = fetch,
): HttpForwardExecutor<JsonObject, StagedForward, ForwardAnswer, DownstreamResult> {
  const lookupUrl = downstream.lookupUrl;
  return new HttpForwardExecutor({
    platform: FORWARD_REQUEST_PLATFORM,
    actionTypes: REGISTERED_ACTIONS,
    timeoutMs: downstream.timeoutMs,
    // A caller of forward_request expects a final answer: a redirect it was
    // not given is an outcome nobody knows.
    redirectsCommit: false,
    stage: async ({ action, authorization, dispatch }) => {
      const body = JSON.stringify(action.parameters);
      // The credential is resolved before the point of no return, so a token
      // that cannot be obtained or a key that cannot sign is a failure before
      // dispatch, never an unknown outcome; it exists only here, on the
      // trusted side of the boundary, and only for this request.
      const request: DownstreamRequest = {
        method: "POST",
        url: downstream.url,
        body,
        idempotencyKey: dispatch.idempotencyKey,
        intentHash: action.captured.intentHash,
        grant: grantOf(authorization),
      };
      const credentialHeaders = await credential.headersFor(request);
      return {
        request: {
          body,
          headers: {
            ...credentialHeaders,
            "content-type": "application/json",
            // Every header a signing credential covers, with the value it
            // signed: the key and intent hash, the grant and decision this
            // dispatch executes under, and the authority's attestation of the
            // claim when it gave one. The dossier id rides beside them.
            ...SignedRequestCredential.coveredHeaders(request),
            "x-agent-safe-dossier-id": authorization.dossierId,
          },
        },
      };
    },
    send: async ({ request }, deadline) => {
      const response = await fetchImpl(downstream.url, {
        method: "POST",
        headers: request.headers,
        body: request.body,
        signal: deadline.signal(),
      });
      await response.body?.cancel();
      // A verifying provider answers with its signed receipt of the effect,
      // whatever the status: a refusal it signed is evidence too.
      return {
        status: response.status,
        receipt: response.headers.get(EFFECT_RECEIPT_HEADER),
        response: { status: response.status },
      };
    },
    resultOf: (answer) => ({ status: answer.status, accepted: true }),
    // Read-only: asks the downstream what it did with this idempotency key.
    // It never sends the request again.
    ...(lookupUrl === null
      ? {}
      : {
          lookup: async ({ intent, idempotencyKey }) => {
            const url = lookupUrl.replace("{idempotency_key}", encodeURIComponent(idempotencyKey));
            const response = await fetchImpl(url, {
              method: "GET",
              headers: await credential.headersFor({
                method: "GET",
                url,
                body: null,
                idempotencyKey,
                intentHash: intent.intentHash,
              }),
              signal: AbortSignal.timeout(downstream.timeoutMs),
            });
            await response.body?.cancel();
            if (response.status === 404) return { status: "NOT_EXECUTED" };
            if (response.ok) {
              return { status: "COMPLETED", result: { status: response.status, accepted: true } };
            }
            return { status: "UNKNOWN" };
          },
        }),
  });
}

/**
 * Registers `forward_request`: the HTTP family's executor, bridged into the
 * registry, so it runs behind a claimed single-use grant through the one
 * runner, and its outcome is read through the one table every effect path
 * shares (docs/execution-outcomes.md).
 */
export function registerHandlers(
  registry: ActionRegistry,
  downstream: DownstreamConfig,
  credential: DownstreamCredential,
  fetchImpl: FetchLike = fetch,
): ActionRegistry {
  const executor = forwardRequestExecutor(downstream, credential, fetchImpl);
  registry.register(
    FORWARD_REQUEST_ACTION,
    dispatchActionHandler(executor, {
      schema: JsonObjectSchema,
      reconciles: executor.reconciles,
    }),
  );
  return registry;
}

/** The reference registration: the one forwarding handler, as a seam the executor accepts. */
export function forwardRequestHandlers(): HandlerRegistration {
  return ({ registry, downstream, credential, fetch: fetchImpl }) => {
    registerHandlers(registry, downstream, credential, fetchImpl);
    return REGISTERED_ACTIONS;
  };
}
