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

/** One agent session's proxy, over an upstream session of its own. */
export interface McpFrontSession {
  readonly proxy: McpProxy;
  /** Ends the upstream session; settles once it is ended. */
  close(): void | Promise<void>;
}

export interface McpHttpFrontOptions {
  /**
   * Opens one agent session: a new upstream session, initialized, and the
   * proxy over it. Throws when the upstream server cannot be reached or
   * speaks no revision the proxy does.
   */
  readonly open: () => Promise<McpFrontSession>;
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
  private readonly clock: () => number;
  private closing = false;

  public constructor(private readonly options: McpHttpFrontOptions) {
    this.maxSessions = options.maxSessions ?? DEFAULT_MAX_MCP_SESSIONS;
    this.idleMs = options.idleMs ?? DEFAULT_MCP_SESSION_IDLE_MS;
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
      return await this.initialize(message.id, message.params);
    }
    const id = request.headers[MCP_SESSION_HEADER];
    if (id === undefined) return McpHttpFront.refuse(400, "MCP_SESSION_REQUIRED");
    const held = this.sessions.get(id);
    if (held === undefined) return McpHttpFront.refuse(404, "MCP_SESSION_UNKNOWN");
    held.lastUsed = this.clock();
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

  /** Ends every session, after the shadow observations still out are reported. */
  public async close(): Promise<void> {
    this.closing = true;
    const held = [...this.sessions.values()];
    this.sessions.clear();
    await Promise.all(
      held.map(async (entry) => {
        await entry.session.proxy.idle();
        await entry.session.close();
      }),
    );
  }

  private async initialize(
    id: JsonRpcId,
    params: Record<string, unknown> | undefined,
  ): Promise<McpHttpAnswer> {
    this.sweep();
    if (this.closing) return McpHttpFront.refuse(503, "MCP_CLOSING");
    if (this.sessions.size >= this.maxSessions) {
      return McpHttpFront.refuse(503, "MCP_SESSIONS_FULL", { "retry-after": "30" });
    }
    let session: McpFrontSession;
    try {
      session = await this.options.open();
    } catch {
      return McpHttpFront.json(
        errorLine(id, {
          code: JSON_RPC_ERRORS.INTERNAL_ERROR,
          message: "MCP_UPSTREAM_UNAVAILABLE",
        }),
      );
    }
    const answer = await session.proxy.handle("initialize", params);
    const sessionId = randomUUID();
    this.sessions.set(sessionId, { session, lastUsed: this.clock(), inFlight: 0 });
    return {
      status: 200,
      headers: { ...JSON_HEADERS, [MCP_SESSION_HEADER]: sessionId },
      body: resultLine(id, answer),
    };
  }

  private end(request: McpHttpRequest): McpHttpAnswer {
    const id = request.headers[MCP_SESSION_HEADER];
    if (id === undefined) return McpHttpFront.refuse(400, "MCP_SESSION_REQUIRED");
    const held = this.sessions.get(id);
    if (held === undefined) return McpHttpFront.refuse(404, "MCP_SESSION_UNKNOWN");
    this.sessions.delete(id);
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
