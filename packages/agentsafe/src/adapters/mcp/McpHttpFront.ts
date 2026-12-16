import { randomUUID } from "node:crypto";
import {
  JSON_RPC_ERRORS,
  MCP_PROTOCOL_VERSIONS,
  errorLine,
  parseMessage,
  resultLine,
  type JsonRpcId,
} from "./McpJsonRpc.js";
import { MCP_PROTOCOL_VERSION_HEADER, MCP_SESSION_HEADER } from "./McpHttpClient.js";
import { McpRpcError } from "./McpPeer.js";
import type { McpProxy } from "./McpProxy.js";
import type { McpSession } from "./McpGuard.js";
import type { McpSessionSeal, McpSessionState } from "./McpSessionSeal.js";

/** How many agent sessions one endpoint holds at once, by default. */
export const DEFAULT_MAX_MCP_SESSIONS = 256;
/** How long an agent session lives without a request, by default: then its upstream session is ended. */
export const DEFAULT_MCP_SESSION_IDLE_MS = 30 * 60_000;

/** One HTTP request to the endpoint: the method, the headers lower-cased, and the body read in full. */
export interface McpHttpRequest {
  readonly method: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
}

/** What the endpoint answers: a status, its headers, and a JSON body or none. */
export interface McpHttpAnswer {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string | null;
}

/** How long a sealed session can be continued after it was opened, by default. */
export const DEFAULT_MCP_SESSION_MAX_AGE_MS = 24 * 60 * 60_000;

/** One agent session's proxy, over an upstream session of its own. */
export interface McpFrontSession {
  readonly proxy: McpProxy;
  /** What another process continues the session from: its upstream session and revision. */
  readonly state: () => McpSessionState;
  /** The caller's forwarded credential for the request about to be handled, or null. */
  readonly forward: (value: string | null) => void;
  /** Ends the upstream session; settles once it is ended. */
  close(): void | Promise<void>;
}

export interface McpHttpFrontOptions {
  /**
   * Opens one agent session: a new upstream session, initialized, and the
   * proxy over it. Throws when the upstream server cannot be reached or
   * speaks no revision the proxy does.
   */
  readonly open: (forwarded: string | null) => Promise<McpFrontSession>;
  /**
   * With a seal, the agent's session id carries its state, sealed, and a
   * process that does not hold a session continues it from its id: the
   * replicas of one gateway serve each other's sessions. A session is then
   * ended only by the agent's DELETE: dropped when idle here, or when this
   * process stops, it is continued elsewhere.
   */
  readonly seal?: McpSessionSeal;
  /** A session continued from its sealed state, over the upstream session it names. */
  readonly resume?: (state: McpSessionState) => McpFrontSession;
  /** How long after it was opened a sealed session can be continued. */
  readonly maxAgeMs?: number;
  /**
   * The caller's header passed to the upstream server on each request, in
   * shadow: the credential stays the caller's, and is never kept.
   */
  readonly forwardHeader?: string;
  /**
   * The browser origins allowed to call the endpoint. A request that names
   * an origin not here is refused (MCP's guidance against DNS rebinding); a
   * request that names none, as a client outside a browser sends, is not.
   */
  readonly allowedOrigins: ReadonlySet<string>;
  /** The headers a caller's credentials travel in, named to a browser's preflight. */
  readonly credentialHeaders?: readonly string[];
  readonly maxSessions?: number;
  readonly idleMs?: number;
  readonly clock?: () => number;
}

interface Held {
  readonly session: McpFrontSession;
  lastUsed: number;
  inFlight: number;
}

const JSON_HEADERS = { "content-type": "application/json" } as const;
/** What a browser's call may carry, besides the caller's credentials: the transport's headers. */
const TRANSPORT_HEADERS = [
  "content-type",
  "accept",
  MCP_SESSION_HEADER,
  MCP_PROTOCOL_VERSION_HEADER,
];

/**
 * The server side of MCP's streamable-HTTP transport, in front of
 * `McpProxy`: the gateway's `/mcp`. Every message is one POST; a request is
 * answered with one JSON message (this endpoint opens no event stream, so a
 * GET is 405), and a notification or a response with 202. `initialize`
 * opens a session, named in `Mcp-Session-Id`, with an upstream session of
 * its own; every later request names it, and a DELETE ends both.
 *
 * Who the caller is, is the gateway's to say before a request reaches this:
 * its tenant key and its subject session. Only the origin is checked here.
 */
export class McpHttpFront {
  private readonly sessions = new Map<string, Held>();
  private readonly maxSessions: number;
  private readonly idleMs: number;
  private readonly maxAgeMs: number;
  private readonly clock: () => number;
  private closing = false;

  public constructor(private readonly options: McpHttpFrontOptions) {
    this.maxSessions = options.maxSessions ?? DEFAULT_MAX_MCP_SESSIONS;
    this.idleMs = options.idleMs ?? DEFAULT_MCP_SESSION_IDLE_MS;
    this.maxAgeMs = options.maxAgeMs ?? DEFAULT_MCP_SESSION_MAX_AGE_MS;
    this.clock = options.clock ?? (() => Date.now());
  }

  /** The sessions open now. */
  public get size(): number {
    return this.sessions.size;
  }

  /**
   * One request, answered. `subject` is the caller's session as the gateway
   * resolved it for this request, so a governed call is checked against the
   * subject of the request that made it.
   */
  public async handle(request: McpHttpRequest, subject: McpSession = {}): Promise<McpHttpAnswer> {
    const origin = request.headers["origin"];
    if (origin !== undefined && !this.options.allowedOrigins.has(origin)) {
      return McpHttpFront.refuse(403, "MCP_ORIGIN_REFUSED");
    }
    const answer = await this.answer(request, subject);
    // An allowed browser origin may read the answer and the session it names.
    return origin === undefined
      ? answer
      : {
          ...answer,
          headers: {
            ...answer.headers,
            "access-control-allow-origin": origin,
            "access-control-expose-headers": MCP_SESSION_HEADER,
            vary: "origin",
          },
        };
  }

  /**
   * A browser's preflight for an allowed origin: answered before the
   * gateway's admission, since a preflight carries no credential, and
   * naming the headers a call may carry, the credentials' among them.
   */
  public preflight(request: McpHttpRequest): McpHttpAnswer {
    const origin = request.headers["origin"];
    if (origin === undefined || !this.options.allowedOrigins.has(origin)) {
      return McpHttpFront.refuse(403, "MCP_ORIGIN_REFUSED");
    }
    return {
      status: 204,
      headers: {
        "access-control-allow-origin": origin,
        "access-control-allow-methods": "POST, DELETE",
        "access-control-allow-headers": [
          ...TRANSPORT_HEADERS,
          ...(this.options.credentialHeaders ?? []),
        ].join(", "),
        "access-control-max-age": "600",
        vary: "origin",
      },
      body: null,
    };
  }

  private async answer(request: McpHttpRequest, subject: McpSession): Promise<McpHttpAnswer> {
    const method = request.method.toUpperCase();
    if (method === "DELETE") return this.end(request);
    if (method !== "POST") {
      return McpHttpFront.refuse(405, "METHOD_NOT_ALLOWED", { allow: "POST, DELETE" });
    }
    if (!McpHttpFront.acceptsJson(request.headers["accept"])) {
      return McpHttpFront.refuse(406, "MCP_NOT_ACCEPTABLE");
    }
    const type = request.headers["content-type"]?.split(";")[0]?.trim().toLowerCase();
    if (type !== "application/json") return McpHttpFront.refuse(415, "MCP_CONTENT_TYPE");
    const version = request.headers[MCP_PROTOCOL_VERSION_HEADER];
    if (version !== undefined && !MCP_PROTOCOL_VERSIONS.some((known) => known === version)) {
      return McpHttpFront.refuse(400, "MCP_PROTOCOL_VERSION_UNSUPPORTED");
    }
    const message = parseMessage(request.body.toString("utf8"));
    if (message.kind === "invalid") {
      return { status: 400, headers: JSON_HEADERS, body: errorLine(message.id, message.error) };
    }
    if (message.kind === "request" && message.method === "initialize") {
      return await this.initialize(message.id, message.params, this.forwarded(request));
    }
    const held = this.held(request);
    if (!("session" in held)) return held;
    held.lastUsed = this.clock();
    held.session.forward(this.forwarded(request));
    // A notification, or an answer to a request this side never sends, is taken and dropped.
    if (message.kind !== "request") return { status: 202, headers: {}, body: null };
    held.inFlight += 1;
    try {
      return McpHttpFront.json(
        resultLine(
          message.id,
          await held.session.proxy.handle(message.method, message.params, subject),
        ),
      );
    } catch (error) {
      return McpHttpFront.json(
        errorLine(
          message.id,
          error instanceof McpRpcError
            ? error.toJson()
            : { code: JSON_RPC_ERRORS.INTERNAL_ERROR, message: "Internal error" },
        ),
      );
    } finally {
      held.inFlight -= 1;
      held.lastUsed = this.clock();
    }
  }

  /**
   * Ends every session, after the shadow observations still out are
   * reported. A sealed session is only let go: another process continues it.
   */
  public async close(): Promise<void> {
    this.closing = true;
    const held = [...this.sessions.values()];
    this.sessions.clear();
    const sealed = this.options.seal !== undefined;
    await Promise.all(
      held.map(async (entry) => {
        await entry.session.proxy.idle();
        if (!sealed) await entry.session.close();
      }),
    );
  }

  private async initialize(
    id: JsonRpcId,
    params: Record<string, unknown> | undefined,
    forwarded: string | null,
  ): Promise<McpHttpAnswer> {
    const full = this.room();
    if (full !== null) return full;
    let session: McpFrontSession;
    try {
      session = await this.options.open(forwarded);
    } catch {
      return McpHttpFront.json(
        errorLine(id, {
          code: JSON_RPC_ERRORS.INTERNAL_ERROR,
          message: "MCP_UPSTREAM_UNAVAILABLE",
        }),
      );
    }
    const answer = await session.proxy.handle("initialize", params);
    const seal = this.options.seal;
    const sessionId =
      seal === undefined ? randomUUID() : seal.seal({ ...session.state(), issuedAt: this.clock() });
    this.sessions.set(sessionId, { session, lastUsed: this.clock(), inFlight: 0 });
    return {
      status: 200,
      headers: { ...JSON_HEADERS, [MCP_SESSION_HEADER]: sessionId },
      body: resultLine(id, answer),
    };
  }

  /**
   * Whether a session can be opened or continued here now: null when it
   * can, the refusal when this endpoint is closing or full.
   */
  private room(): McpHttpAnswer | null {
    this.sweep();
    if (this.closing) return McpHttpFront.refuse(503, "MCP_CLOSING");
    if (this.sessions.size >= this.maxSessions) {
      return McpHttpFront.refuse(503, "MCP_SESSIONS_FULL", { "retry-after": "30" });
    }
    return null;
  }

  /**
   * The session a request names: held here, or continued from its sealed
   * id; the refusal when it names none, or one that cannot be continued.
   */
  private held(request: McpHttpRequest): Held | McpHttpAnswer {
    const id = request.headers[MCP_SESSION_HEADER];
    if (id === undefined) return McpHttpFront.refuse(400, "MCP_SESSION_REQUIRED");
    const local = this.sessions.get(id);
    if (local !== undefined) return local;
    const sealed = this.options.seal?.open(id) ?? null;
    if (
      sealed === null ||
      this.options.resume === undefined ||
      this.clock() - sealed.issuedAt >= this.maxAgeMs
    ) {
      return McpHttpFront.refuse(404, "MCP_SESSION_UNKNOWN");
    }
    const full = this.room();
    if (full !== null) return full;
    const held = { session: this.options.resume(sealed), lastUsed: this.clock(), inFlight: 0 };
    this.sessions.set(id, held);
    return held;
  }

  /** The caller's forwarded credential, when the endpoint forwards one and the request carries it. */
  private forwarded(request: McpHttpRequest): string | null {
    const header = this.options.forwardHeader;
    return header === undefined ? null : (request.headers[header] ?? null);
  }

  private end(request: McpHttpRequest): McpHttpAnswer {
    const held = this.held(request);
    if (!("session" in held)) return held;
    const id = request.headers[MCP_SESSION_HEADER] as string;
    this.sessions.delete(id);
    held.session.forward(this.forwarded(request));
    // A call still in flight finishes on the upstream session; it is ended after.
    void held.session.proxy
      .idle()
      .then(async () => await held.session.close())
      .catch(() => undefined);
    return { status: 204, headers: {}, body: null };
  }

  /** Ends the sessions nobody has used for the idle period and that have no call in flight. */
  private sweep(): void {
    const now = this.clock();
    for (const [id, held] of this.sessions) {
      if (held.inFlight === 0 && now - held.lastUsed >= this.idleMs) {
        this.sessions.delete(id);
        // A sealed session may go on elsewhere; only its agent's DELETE ends it.
        if (this.options.seal !== undefined) continue;
        void held.session.proxy
          .idle()
          .then(async () => await held.session.close())
          .catch(() => undefined);
      }
    }
  }

  /** Whether an Accept header admits a JSON answer; no header admits anything. */
  private static acceptsJson(accept: string | undefined): boolean {
    if (accept === undefined) return true;
    return accept
      .split(",")
      .map((range) => range.split(";")[0]?.trim().toLowerCase())
      .some(
        (range) => range === "application/json" || range === "application/*" || range === "*/*",
      );
  }

  private static json(body: string): McpHttpAnswer {
    return { status: 200, headers: JSON_HEADERS, body };
  }

  private static refuse(
    status: number,
    code: string,
    headers: Readonly<Record<string, string>> = {},
  ): McpHttpAnswer {
    return { status, headers: { ...JSON_HEADERS, ...headers }, body: JSON.stringify({ code }) };
  }
}
