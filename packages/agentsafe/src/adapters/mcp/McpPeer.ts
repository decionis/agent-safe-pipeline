import {
  JSON_RPC_ERRORS,
  errorLine,
  notificationLine,
  parseMessage,
  requestLine,
  resultLine,
  type JsonRpcError,
  type JsonRpcId,
} from "./McpJsonRpc.js";

/** A JSON-RPC error a handler answers with, or a peer answered with. */
export class McpRpcError extends Error {
  public constructor(
    public readonly code: number,
    message: string,
    public readonly data?: unknown,
  ) {
    super(message);
    this.name = "McpRpcError";
  }

  public toJson(): JsonRpcError {
    return {
      code: this.code,
      message: this.message,
      ...(this.data === undefined ? {} : { data: this.data }),
    };
  }
}

/**
 * A request that got no answer: the peer closed, or did not answer in time.
 * The message is a code. For a call that was sent, nobody can say whether the
 * peer acted on it.
 */
export class McpPeerLost extends Error {
  /**
   * `MCP_UPSTREAM_CLOSED`: the peer went away, or the connection to it broke.
   * `MCP_UPSTREAM_TIMEOUT`: it did not answer in time. `MCP_UPSTREAM_FAILED`:
   * over HTTP, it answered with a failure that does not say whether it acted
   * (a 5xx, a 408, or a body that is not an answer).
   */
  public constructor(code: "MCP_UPSTREAM_CLOSED" | "MCP_UPSTREAM_TIMEOUT" | "MCP_UPSTREAM_FAILED") {
    super(code);
    this.name = "McpPeerLost";
  }
}

/**
 * A request the upstream server turned away before it was handled: over
 * HTTP, a 4xx other than 408 (`MCP_UPSTREAM_HTTP_<status>`). The message is
 * that code. The server did not act on it, and the same request will be
 * turned away the same way.
 */
export class McpUpstreamRefused extends Error {
  public constructor(code: string) {
    super(code);
    this.name = "McpUpstreamRefused";
  }
}

/**
 * The client side of one MCP session with an upstream server, whatever the
 * transport: a child process's stdio (`McpPeer`) or streamable HTTP
 * (`McpHttpClient`). A request is answered, or rejected with `McpRpcError`
 * (the server answered an error), `McpUpstreamRefused` (it turned the request
 * away) or `McpPeerLost` (nobody can say what became of it).
 */
export interface McpClient {
  request(method: string, params?: Record<string, unknown>): Promise<unknown>;
  notify(method: string, params?: Record<string, unknown>): void;
  close(): void;
}

export interface McpPeerOptions {
  /** Answers the peer's requests; throw `McpRpcError` for a JSON-RPC error. None: every request is `METHOD_NOT_FOUND`. */
  readonly onRequest?: (
    method: string,
    params: Record<string, unknown> | undefined,
  ) => Promise<unknown>;
  readonly onNotification?: (method: string, params: Record<string, unknown> | undefined) => void;
  /** The longest this side waits for an answer it asked for. */
  readonly timeoutMs?: number;
}

const DEFAULT_TIMEOUT_MS = 60_000;

interface Pending {
  readonly resolve: (value: unknown) => void;
  readonly reject: (error: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

/**
 * One side of a JSON-RPC 2.0 connection over lines: the requests it sends and
 * the answers it waits for, and the requests and notifications it receives.
 * The proxy holds two: the agent's, where it is the server, and the upstream
 * server's, where it is the client.
 */
export class McpPeer implements McpClient {
  private readonly pending = new Map<JsonRpcId, Pending>();
  private next = 1;
  private closed = false;
  private readonly timeoutMs: number;

  public constructor(
    private readonly send: (line: string) => void,
    private readonly options: McpPeerOptions = {},
  ) {
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  /** One line from the peer. */
  public receive(line: string): void {
    const message = parseMessage(line);
    switch (message.kind) {
      case "request":
        void this.answer(message.id, message.method, message.params);
        return;
      case "notification":
        this.options.onNotification?.(message.method, message.params);
        return;
      case "result": {
        const pending = this.settle(message.id);
        pending?.resolve(message.result);
        return;
      }
      case "error": {
        const pending = message.id === null ? undefined : this.settle(message.id);
        pending?.reject(
          new McpRpcError(message.error.code, message.error.message, message.error.data),
        );
        return;
      }
      case "invalid":
        this.write(errorLine(message.id, message.error));
        return;
    }
  }

  /** A line longer than a message may be: answered as the parse error it is. */
  public overflow(): void {
    this.write(
      errorLine(null, { code: JSON_RPC_ERRORS.PARSE_ERROR, message: "Message too large" }),
    );
  }

  /** Sends a request and waits for its answer. */
  public async request(method: string, params?: Record<string, unknown>): Promise<unknown> {
    if (this.closed) throw new McpPeerLost("MCP_UPSTREAM_CLOSED");
    const id = this.next;
    this.next += 1;
    const answer = new Promise<unknown>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new McpPeerLost("MCP_UPSTREAM_TIMEOUT"));
      }, this.timeoutMs);
      timer.unref();
      this.pending.set(id, { resolve, reject, timer });
    });
    this.write(requestLine(id, method, params));
    return await answer;
  }

  public notify(method: string, params?: Record<string, unknown>): void {
    this.write(notificationLine(method, params));
  }

  /** The peer is gone: every request still waiting is lost. */
  public close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const [id, pending] of this.pending) {
      clearTimeout(pending.timer);
      this.pending.delete(id);
      pending.reject(new McpPeerLost("MCP_UPSTREAM_CLOSED"));
    }
  }

  private settle(id: JsonRpcId): Pending | undefined {
    const pending = this.pending.get(id);
    if (pending === undefined) return undefined;
    this.pending.delete(id);
    clearTimeout(pending.timer);
    return pending;
  }

  private async answer(
    id: JsonRpcId,
    method: string,
    params: Record<string, unknown> | undefined,
  ): Promise<void> {
    if (this.options.onRequest === undefined) {
      this.write(
        errorLine(id, { code: JSON_RPC_ERRORS.METHOD_NOT_FOUND, message: "Method not found" }),
      );
      return;
    }
    try {
      this.write(resultLine(id, await this.options.onRequest(method, params)));
    } catch (error) {
      this.write(
        errorLine(
          id,
          error instanceof McpRpcError
            ? error.toJson()
            : { code: JSON_RPC_ERRORS.INTERNAL_ERROR, message: "Internal error" },
        ),
      );
    }
  }

  private write(line: string): void {
    if (!this.closed) this.send(line);
  }
}
