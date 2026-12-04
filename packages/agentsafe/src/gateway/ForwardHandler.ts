import { z } from "zod";
import {
  JsonValueSchema,
  preconditionOf,
  PreDispatchRefusal,
  type ActionHandler,
  type ActionRegistry,
  type VerifiedAuthorization,
} from "@decionis/agent-safe-pipeline";
import { EFFECT_RECEIPT_HEADER } from "../verify/EffectReceipt.js";
import { dispatchActionHandler } from "../adapters/DispatchActionHandler.js";
import { HttpForwardExecutor, httpOutcomeOf } from "../adapters/http/HttpForwardExecutor.js";
import { CONSEQUENTIAL_METHODS } from "./GatewayConfig.js";
import { PolicyIdSchema, PolicyVersionSchema } from "./PolicySelector.js";
import {
  bodyDigest,
  keyedRequestDigest,
  requestDigest,
  type HttpActionParameters,
  type HttpFactsParameters,
  type InterceptedRequest,
} from "./InterceptedRequest.js";
import type { Upstream, UpstreamResult } from "./Upstream.js";

/** The parameters an HTTP action carries; anything else the registry refuses before a grant is spent. */
export const HttpActionParametersSchema = z.strictObject({
  method: z.enum(CONSEQUENTIAL_METHODS),
  path: z.string().min(1).max(500),
  query: z.record(z.string(), z.union([z.string(), z.array(z.string())])),
  body: JsonValueSchema.optional(),
  policy_id: PolicyIdSchema.optional(),
  policy_version: PolicyVersionSchema.optional(),
});

/** A facts-only HTTP action's parameters: the profile operation and its template, nothing more. */
export const HttpFactsParametersSchema = z.strictObject({
  method: z.enum(CONSEQUENTIAL_METHODS),
  operation: z.string().min(1).max(120),
  path_template: z.string().min(1).max(500),
});

/** Either shape; a facts-only one is told apart by its `operation`. */
export type HttpParameters = HttpActionParameters | HttpFactsParameters;

/** What the registry admits an HTTP action's parameters against: either shape, nothing else. */
export const HttpParametersSchema = z.union([
  HttpActionParametersSchema,
  HttpFactsParametersSchema,
]) as z.ZodType<HttpParameters>;

/**
 * The header a write carries the target version its intent bound in, as a
 * verifying hop sets it after checking an attestation: an upstream that takes
 * writes only through the gateway's credential, and honours it, refuses a
 * write whose target has moved since the decision.
 */
export const EXPECTED_STATE_VERSION_HEADER = "x-agent-safe-expected-state-version";

/**
 * Told when the upstream answered a forwarded write with a `2xx`, after the
 * point of no return and before the attempt is finalized, so what it does
 * rides on the finalization. It never throws.
 */
export type Landed = (authorization: VerifiedAuthorization) => Promise<void>;

/**
 * Asked after the grant is claimed and the bytes are checked, immediately
 * before the point of no return: a last check of the gateway's own (a
 * payment's cumulative limits) that refuses by throwing a
 * `PreDispatchRefusal`, so nothing is sent and the attempt is finalized as
 * not executed.
 */
export type BeforeDispatch = (authorization: VerifiedAuthorization) => Promise<void>;

/** What the handler leaves behind for the relay, whichever way the attempt ended. */
export interface ForwardOutcome {
  readonly response: UpstreamResult | null;
  /** Why the upstream's answer was not a commit, when it was not. */
  readonly failure:
    "UPSTREAM_REFUSED" | "UPSTREAM_ERROR" | "TRANSPORT" | "RESPONSE_TOO_LARGE" | null;
}

interface Held {
  readonly request: InterceptedRequest;
  readonly extraHeaders: Readonly<Record<string, string>>;
  readonly landed: Landed | null;
  readonly before: BeforeDispatch | null;
  outcome: ForwardOutcome;
}

/**
 * The bytes and headers of each request in flight, keyed by intent id. The
 * intent carries the digest of the bytes and never the bytes, so the handler
 * looks them up here; nothing about a request outlives its run.
 */
export class RequestHolder {
  private readonly held = new Map<string, Held>();

  public hold(
    intentId: string,
    request: InterceptedRequest,
    extraHeaders: Readonly<Record<string, string>>,
    landed: Landed | null = null,
    before: BeforeDispatch | null = null,
  ): void {
    this.held.set(intentId, {
      request,
      extraHeaders,
      landed,
      before,
      outcome: { response: null, failure: null },
    });
  }

  /** @internal */
  public get(intentId: string): Held | undefined {
    return this.held.get(intentId);
  }

  /** The outcome the handler recorded, and the end of the hold. */
  public release(intentId: string): ForwardOutcome {
    const held = this.held.get(intentId);
    this.held.delete(intentId);
    return held?.outcome ?? { response: null, failure: null };
  }
}

/** What the gateway stages: the held request, the headers it is forwarded with. */
interface StagedGatewayForward {
  readonly method: string;
  readonly request: InterceptedRequest;
  readonly headers: Record<string, string>;
}

/** The platform the gateway's executor names: the upstream API an agent's request is forwarded to. */
export const GATEWAY_FORWARD_PLATFORM = "gateway-forward";

/**
 * The gateway's exact forward as the HTTP family of
 * `agent-safe.executors.native/1` (`GatewayForwardExecutor` in the
 * outcome-infrastructure plan, §3.3). It runs only behind a claimed
 * single-use grant, with the parameters the authority evaluated.
 *
 * Staging, after the claim and before the point of no return, recomputes the
 * digest of the bytes about to be sent and refuses if they are not the bytes
 * the intent bound; the request forwarded is therefore the request
 * authorized, and a payload that changed between the two is a failure before
 * dispatch, not an execution. A facts-only intent carries no path to compare:
 * the held request is bound by its keyed digest instead, which covers the
 * same bytes. The gateway's own last check runs on the bytes just verified.
 *
 * The upstream's status is the attempt's outcome: `2xx` and `3xx` commit,
 * `4xx` is the provider's own refusal, `5xx`, a `408` and a lost connection
 * are unknown. When the intent bound its target's version, the write says so
 * to the upstream, and a `2xx` is handed to whoever held the request before
 * the runner finalizes the attempt.
 */
export function gatewayForwardExecutor(
  upstream: Upstream,
  holder: RequestHolder,
  digestKey: Uint8Array,
): HttpForwardExecutor<HttpParameters, StagedGatewayForward, UpstreamResult, UpstreamResult> {
  const heldFor = (run: { readonly intent: { readonly intent: { readonly intentId: string } } }) =>
    holder.get(run.intent.intent.intentId);
  return new HttpForwardExecutor({
    platform: GATEWAY_FORWARD_PLATFORM,
    timeoutMs: upstream.timeoutMs,
    // The gateway relays the upstream's answer, a redirect included.
    redirectsCommit: true,
    stage: async ({ action, intent, authorization }) => {
      const held = heldFor({ intent });
      if (held === undefined) throw new Error("REQUEST_NOT_HELD");
      const { parameters } = action;
      const request = held.request;
      const context = intent.intent.context;
      const bound =
        "operation" in parameters
          ? context["request_hmac_sha256"] === keyedRequestDigest(request, digestKey)
          : request.path === parameters.path &&
            context["request_sha256"] === requestDigest(request) &&
            context["body_bytes"] === request.body.length &&
            context["body_sha256"] === bodyDigest(request.body);
      if (request.method.toUpperCase() !== parameters.method || !bound) {
        throw new PreDispatchRefusal("PAYLOAD_BINDING_MISMATCH");
      }
      // The gateway's own last check runs on the bytes just verified, and
      // before the dispatch budget is taken, so its time is not the upstream's.
      if (held.before !== null) await held.before(authorization);
      const precondition = preconditionOf(context);
      return {
        request: {
          method: parameters.method,
          request,
          headers: upstream.headersFor(request, {
            ...held.extraHeaders,
            "x-agent-safe-intent-hash": intent.intentHash,
            "x-agent-safe-decision-id": authorization.decisionId,
            "x-agent-safe-dossier-id": authorization.dossierId,
            ...(precondition === null
              ? {}
              : { [EXPECTED_STATE_VERSION_HEADER]: precondition.version }),
          }),
        },
      };
    },
    send: async ({ request: staged }, deadline) => {
      const response = await upstream.send(
        staged.method,
        staged.request.path,
        staged.request.search,
        staged.headers,
        staged.request.body,
        upstream.signal(deadline.remainingMs),
      );
      // The upstream's signed receipt of the effect, when it is a verifying
      // provider, whichever way it answered: it accompanies the finalization
      // and the authority verifies it. The relay carries it to the caller
      // like any other upstream header.
      const receipt = response.headers.find(([name]) => name === EFFECT_RECEIPT_HEADER);
      return { status: response.status, receipt: receipt?.[1] ?? null, response };
    },
    resultOf: (answer) => answer.response,
    // The relay hands back whatever the upstream said, whichever way the
    // attempt ends, so it is kept before anything interprets it.
    answered: (run, receipt) => {
      const held = heldFor(run);
      if (held === undefined) return;
      if (!receipt.answered) {
        held.outcome = {
          response: null,
          failure:
            receipt.failure === "UPSTREAM_RESPONSE_TOO_LARGE" ? "RESPONSE_TOO_LARGE" : "TRANSPORT",
        };
        return;
      }
      const { status, response } = receipt.answer;
      held.outcome = {
        response,
        failure:
          httpOutcomeOf(status, true) === "INDETERMINATE"
            ? "UPSTREAM_ERROR"
            : httpOutcomeOf(status, true) === "FAILED"
              ? "UPSTREAM_REFUSED"
              : null,
      };
    },
    // Past the point of no return: what follows observes the write, and can
    // change neither its outcome nor whether it happened.
    landed: async (run) => {
      await heldFor(run)?.landed?.(run.authorization);
    },
  });
}

/**
 * The one handler every HTTP action runs through: the gateway's executor,
 * bridged into the registry the gateway runs through the one runner.
 */
export function httpForwardHandler(
  upstream: Upstream,
  holder: RequestHolder,
  digestKey: Uint8Array,
): ActionHandler<HttpParameters, UpstreamResult> {
  return dispatchActionHandler(gatewayForwardExecutor(upstream, holder, digestKey), {
    schema: HttpParametersSchema,
    reconciles: false,
  });
}

/** Registers the one handler under every name the route table can produce, then seals. */
export function registerHttpActions(
  registry: ActionRegistry,
  actions: readonly string[],
  handler: ActionHandler<HttpParameters, UpstreamResult>,
): ActionRegistry {
  for (const action of actions) registry.register(action, handler);
  return registry.seal();
}
