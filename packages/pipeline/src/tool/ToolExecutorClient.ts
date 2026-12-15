import { z } from "zod";
import { BoundedResponseBody } from "../http/BoundedResponseBody.js";
import { credentialReader, type Credential } from "../http/Credential.js";
import type { JsonObject } from "../intent/JsonValue.js";

/** Where an `executor` placement sends a call: `agentsafe serve`, and the proposer's credential. */
export interface ExecutorPlacement {
  readonly url: string;
  readonly credential: Credential;
}

/** What `POST /v1/actions` takes: the proposal and the caller's own keys, nothing the model sent beside them. */
export interface ExecutorProposal {
  readonly proposal: {
    readonly action: string;
    readonly target: string;
    readonly parameters: JsonObject;
  };
  readonly idempotency_key: string;
  readonly correlation_id?: string;
}

const VERDICT = z.enum(["ALLOW", "ESCALATE", "BLOCK"]);

/**
 * The part of the executor's `ActionResponse` a governed tool reads. Not
 * strict: the executor answers with more (finalization, effect, recovery,
 * escalation) than a tool hands back to its model.
 */
const ExecutorActionResponseSchema = z.object({
  mode: z.enum(["SHADOW", "ENFORCEMENT"]),
  intent_hash: z.string().min(1).max(200),
  verdict: VERDICT.nullable(),
  decision_id: z.string().min(1).max(200).nullable(),
  dossier_id: z.string().min(1).max(200).nullable(),
  reason_codes: z.array(z.string().min(1).max(200)).max(50),
  fail_closed: z.boolean(),
  outcome: z.string().min(1).max(200),
  executed: z.boolean().nullable(),
  result: z.unknown(),
});

export type ExecutorActionResponse = z.infer<typeof ExecutorActionResponseSchema>;

/**
 * What became of one request to the executor:
 *
 * - `ANSWERED`: a well-formed action response;
 * - `REFUSED`: an error status the executor answers before it acts, with its code;
 * - `UNREACHED`: the connection was never made, so nothing was sent;
 * - `LOST`: the request may have been acted on and its answer is not known.
 */
export type ExecutorAnswer =
  | { readonly kind: "ANSWERED"; readonly response: ExecutorActionResponse }
  | { readonly kind: "REFUSED"; readonly status: number; readonly code: string }
  | { readonly kind: "UNREACHED" }
  | { readonly kind: "LOST"; readonly code: string };

const MAX_RESPONSE_BYTES = 1024 * 1024;
const CODE = /^[A-Z][A-Z0-9_]{2,63}$/;
/** Connection failures that happen before a byte of the request is written. */
const NOT_SENT = new Set(["ECONNREFUSED", "ENOTFOUND", "EAI_AGAIN", "EHOSTUNREACH", "ENETUNREACH"]);

/**
 * The executor placement's one call, `POST /v1/actions`, read in the
 * executor's own vocabulary. The proposer's bearer credential is read at the
 * moment of use, so a rotated credential needs no new governor.
 *
 * The answer errs towards "it may have run": an executor reports an outcome
 * after dispatch with a `200` whose `executed` is `null`, so a response it
 * did not finish, or a `5xx` it did not choose, is `LOST`, never a refusal.
 * Only a `4xx` and its own `503` say nothing was done.
 */
export class ToolExecutorClient {
  private readonly endpoint: string;
  private readonly credential: () => string;

  public constructor(placement: ExecutorPlacement) {
    this.endpoint = `${ToolExecutorClient.normalize(placement.url)}/v1/actions`;
    this.credential = credentialReader(placement.credential);
  }

  public static normalize(value: string): string {
    let url: URL;
    try {
      url = new URL(value.trim());
    } catch {
      throw new Error("TOOL_EXECUTOR_URL_INVALID");
    }
    if (url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") {
      throw new Error("TOOL_EXECUTOR_URL_INVALID");
    }
    const loopback =
      url.hostname === "127.0.0.1" || url.hostname === "localhost" || url.hostname === "[::1]";
    if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) {
      throw new Error("TOOL_EXECUTOR_URL_MUST_USE_HTTPS");
    }
    const href = url.href;
    let end = href.length;
    while (href.charCodeAt(end - 1) === 47) end -= 1;
    return href.slice(0, end);
  }

  public async propose(request: ExecutorProposal, signal?: AbortSignal): Promise<ExecutorAnswer> {
    let response: Response;
    try {
      response = await fetch(this.endpoint, {
        method: "POST",
        headers: {
          authorization: `Bearer ${this.credential()}`,
          "content-type": "application/json",
        },
        body: JSON.stringify(request),
        redirect: "error",
        ...(signal === undefined ? {} : { signal }),
      });
    } catch (error) {
      const code = (error as { readonly cause?: { readonly code?: unknown } }).cause?.code;
      return typeof code === "string" && NOT_SENT.has(code)
        ? { kind: "UNREACHED" }
        : { kind: "LOST", code: "EXECUTOR_UNAVAILABLE" };
    }
    let text: string | null;
    try {
      text = await BoundedResponseBody.read(response, MAX_RESPONSE_BYTES);
    } catch {
      text = null;
    }
    const body = ToolExecutorClient.parse(text);
    if (response.status === 200) {
      const parsed = ExecutorActionResponseSchema.safeParse(body);
      return parsed.success
        ? { kind: "ANSWERED", response: parsed.data }
        : { kind: "LOST", code: "EXECUTOR_RESPONSE_INVALID" };
    }
    if (response.status < 400 || (response.status >= 500 && response.status !== 503)) {
      return { kind: "LOST", code: `EXECUTOR_HTTP_${String(response.status)}` };
    }
    const stated = (body as { readonly code?: unknown } | null)?.code;
    return {
      kind: "REFUSED",
      status: response.status,
      code:
        typeof stated === "string" && CODE.test(stated)
          ? stated
          : `EXECUTOR_HTTP_${String(response.status)}`,
    };
  }

  private static parse(text: string | null): unknown {
    if (text === null) return null;
    try {
      return JSON.parse(text) as unknown;
    } catch {
      return null;
    }
  }
}
