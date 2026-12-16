import { randomInt } from "node:crypto";
import type { FetchLike } from "../../handlers/HandlerRegistration.js";
import { EgressError, type EgressCode } from "../../egress/EgressError.js";
import {
  JSON_RPC_ERRORS,
  errorLine,
  notificationLine,
  parseMessage,
  requestLine,
  resultLine,
  type JsonRpcId,
  type JsonRpcMessage,
} from "./McpJsonRpc.js";
import { McpPeerLost, McpRpcError, McpUpstreamRefused, type McpClient } from "./McpPeer.js";
import type { McpSessionState } from "./McpSessionSeal.js";

/** The header a streamable-HTTP server names its session in, on its answer to `initialize`. */
export const MCP_SESSION_HEADER = "mcp-session-id";
/** The header a client names the negotiated revision in, on every request after `initialize`. */
export const MCP_PROTOCOL_VERSION_HEADER = "mcp-protocol-version";
/** What a streamable-HTTP client accepts: one JSON answer, or a stream of events. */
export const MCP_ACCEPT = "application/json, text/event-stream";

const DEFAULT_TIMEOUT_MS = 60_000;
/** The longest the DELETE that ends a session may take: it is sent on the way out. */
const END_TIMEOUT_MS = 5_000;
/** A session id is visible ASCII (the transport's rule), and bounded here. */
const SESSION_ID = /^[\x21-\x7e]{1,256}$/;
/**
 * Refusals the guarded egress makes before a request leaves this process: no
 * socket, or no TLS session, so nothing reached the server. Any other failure
 * may come after the request was written.
 */
const BEFORE_SENDING: ReadonlySet<EgressCode> = new Set<EgressCode>([
  "EGRESS_SCHEME_NOT_ALLOWED",
  "EGRESS_ORIGIN_NOT_ALLOWED",
  "EGRESS_PATH_NOT_ALLOWED",
  "EGRESS_ADDRESS_REFUSED",
  "EGRESS_TLS_REJECTED",
  "EGRESS_INIT_UNSUPPORTED",
  "EGRESS_GLOBAL_FETCH_LOCKED",
]);

export interface McpHttpClientOptions {
  /** The server's MCP endpoint: one URL, every message POSTed to it. */
  readonly url: string;
  /** The transport, normally the guarded egress sealed to the endpoint's origin. */
  readonly fetch: FetchLike;
  /** The longest one request waits for its answer, the whole body included. */
  readonly timeoutMs?: number;
  /**
   * A header presented to the server, its value read at the moment of use,
   * so a rotated file takes effect at once: the gateway's own credential, or
   * in shadow the caller's, forwarded. No header is sent while it is null.
   */
  readonly credential?: { readonly header: string; readonly value: () => string | null };
  /**
   * An upstream session already open, continued rather than initialized:
   * an agent session another process opened (`McpSessionSeal`).
   */
  readonly resume?: McpSessionState;
  /** A notification the server sent on an answer's event stream. */
  readonly onNotification?: (method: string, params: Record<string, unknown> | undefined) => void;
}

/**
 * The client side of MCP's streamable-HTTP transport, for one session with an
 * upstream server. Every message is one POST to the endpoint. A request's
 * answer is either one JSON message or an event stream that carries it,
 * possibly after notifications and requests of the server's own; the stream
 * is read once the server ends it (the egress returns a body whole). The
 * session the server names on `initialize` and the revision it negotiated
 * are sent on every request after it, and the session is ended with a DELETE
 * on `close`.
 *
 * Not here: the standalone GET stream (nothing is relayed from it, so the
 * server's own notifications arrive only on an answer's stream) and resuming
 * a broken stream with `Last-Event-ID`: a stream that ends without the
 * answer is a request whose outcome nobody can say.
 */
export class McpHttpClient implements McpClient {
  private next: number;
  private closed = false;
  private session: string | null = null;
  private protocolVersion: string | null = null;
  private ending: Promise<void> = Promise.resolve();
  private readonly timeoutMs: number;

  public constructor(private readonly options: McpHttpClientOptions) {
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    // A continued session's requests are numbered from a random point, so
    // they never reuse an id another process's requests on it used.
    this.next = options.resume === undefined ? 1 : randomInt(1, 2 ** 47);
    if (options.resume !== undefined) {
      this.session = options.resume.upstreamSession;
      this.protocolVersion = options.resume.protocolVersion;
    }
  }

  /** What another process continues this session from. */
  public get state(): McpSessionState {
    return { upstreamSession: this.session, protocolVersion: this.protocolVersion };
  }

  /** The session the server named, when it named one. */
  public get sessionId(): string | null {
    return this.session;
  }

  public async request(method: string, params?: Record<string, unknown>): Promise<unknown> {
    if (this.closed) throw new McpPeerLost("MCP_UPSTREAM_CLOSED");
    const id = this.next;
    this.next += 1;
    const response = await this.post(requestLine(id, method, params));
    if (method === "initialize") this.remember(response);
    const text = await this.text(response);
    const answer = this.answerIn(response, text, id);
    if (answer.kind === "error") {
      throw new McpRpcError(answer.error.code, answer.error.message, answer.error.data);
    }
    if (method === "initialize") {
      const version = (answer.result as { protocolVersion?: unknown } | undefined)?.protocolVersion;
      if (typeof version === "string") this.protocolVersion = version;
    }
    return answer.result;
  }

  /** Sends a notification; the server's 202 is all it answers, and a failure changes nothing here. */
  public notify(method: string, params?: Record<string, unknown>): void {
    if (this.closed) return;
    void this.post(notificationLine(method, params)).catch(() => undefined);
  }

  /**
   * Ends the session: the server is told with a DELETE, which it may refuse
   * with 405. `ended` settles once that has been answered or given up on.
   */
  public close(): void {
    if (this.closed) return;
    this.closed = true;
    if (this.session === null) return;
    this.ending = this.options
      .fetch(this.options.url, {
        method: "DELETE",
        headers: this.headers(),
        redirect: "manual",
        signal: AbortSignal.timeout(Math.min(this.timeoutMs, END_TIMEOUT_MS)),
      })
      .then(
        async (response) => {
          await response.body?.cancel().catch(() => undefined);
        },
        () => undefined,
      );
  }

  /** Settles once the DELETE `close` sent has been answered, or at once when it sent none. */
  public async ended(): Promise<void> {
    await this.ending;
  }

  private headers(): Record<string, string> {
    const headers: Record<string, string> = {
      "content-type": "application/json",
      accept: MCP_ACCEPT,
    };
    if (this.session !== null) headers[MCP_SESSION_HEADER] = this.session;
    if (this.protocolVersion !== null) {
      headers[MCP_PROTOCOL_VERSION_HEADER] = this.protocolVersion;
    }
    const credential = this.options.credential;
    const value = credential?.value() ?? null;
    if (credential !== undefined && value !== null) headers[credential.header] = value;
    return headers;
  }

  /**
   * One message, POSTed. A refusal by status is read here: a 4xx other than
   * 408 is the server turning the request away before handling it; a 408 or
   * a 5xx does not say whether it acted.
   */
  private async post(line: string): Promise<Response> {
    let response: Response;
    try {
      response = await this.options.fetch(this.options.url, {
        method: "POST",
        headers: this.headers(),
        body: line,
        redirect: "manual",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (error) {
      throw McpHttpClient.lost(error);
    }
    const status = response.status;
    if (status >= 200 && status < 300) return response;
    await response.body?.cancel().catch(() => undefined);
    if (status === 404 && this.session !== null) {
      // The server no longer knows the session: it handled nothing under it.
      throw new McpUpstreamRefused("MCP_UPSTREAM_SESSION_EXPIRED");
    }
    if (status >= 400 && status < 500 && status !== 408) {
      throw new McpUpstreamRefused(`MCP_UPSTREAM_HTTP_${String(status)}`);
    }
    throw new McpPeerLost("MCP_UPSTREAM_FAILED");
  }

  private remember(response: Response): void {
    const session = response.headers.get(MCP_SESSION_HEADER);
    if (session !== null && SESSION_ID.test(session)) this.session = session;
  }

  private async text(response: Response): Promise<string> {
    try {
      return await response.text();
    } catch (error) {
      throw McpHttpClient.lost(error);
    }
  }

  /**
   * The answer to request `id`, from a JSON body or an event stream. On a
   * stream, the server's notifications are passed on and its requests are
   * answered (a ping with an empty result, anything else as not found),
   * since this side advertises no capability to serve them.
   */
  private answerIn(
    response: Response,
    text: string,
    id: JsonRpcId,
  ): Extract<JsonRpcMessage, { kind: "result" | "error" }> {
    const type = (response.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
    const messages =
      type === "text/event-stream"
        ? McpHttpClient.events(text).map((data) => parseMessage(data))
        : type === "application/json"
          ? [parseMessage(text)]
          : [];
    for (const message of messages) {
      if ((message.kind === "result" || message.kind === "error") && message.id === id) {
        return message;
      }
      if (message.kind === "notification") {
        this.options.onNotification?.(message.method, message.params);
      } else if (message.kind === "request") {
        void this.post(
          message.method === "ping"
            ? resultLine(message.id, {})
            : errorLine(message.id, {
                code: JSON_RPC_ERRORS.METHOD_NOT_FOUND,
                message: "Method not found",
              }),
        ).catch(() => undefined);
      }
    }
    // A body that does not carry the answer: the request was taken, and what
    // the server did with it is not known.
    throw new McpPeerLost("MCP_UPSTREAM_FAILED");
  }

  /** The data of each event in a `text/event-stream` body, in order; comments and other fields are skipped. */
  public static events(text: string): string[] {
    const events: string[] = [];
    let data: string[] = [];
    for (const raw of text.split(/\r\n|\r|\n/)) {
      if (raw === "") {
        if (data.length > 0) events.push(data.join("\n"));
        data = [];
        continue;
      }
      if (raw.startsWith(":")) continue;
      const colon = raw.indexOf(":");
      const field = colon === -1 ? raw : raw.slice(0, colon);
      let value = colon === -1 ? "" : raw.slice(colon + 1);
      if (value.startsWith(" ")) value = value.slice(1);
      if (field === "data") data.push(value);
    }
    if (data.length > 0) events.push(data.join("\n"));
    return events;
  }

  /** A request that left no answer: refused before it was sent, timed out, or lost. */
  private static lost(error: unknown): Error {
    if (error instanceof EgressError) {
      if (BEFORE_SENDING.has(error.code)) return new McpUpstreamRefused(error.code);
      if (error.code === "EGRESS_TIMEOUT") return new McpPeerLost("MCP_UPSTREAM_TIMEOUT");
      return new McpPeerLost("MCP_UPSTREAM_CLOSED");
    }
    const name = (error as { name?: unknown } | null)?.name;
    if (name === "TimeoutError" || name === "AbortError") {
      return new McpPeerLost("MCP_UPSTREAM_TIMEOUT");
    }
    return new McpPeerLost("MCP_UPSTREAM_CLOSED");
  }
}
