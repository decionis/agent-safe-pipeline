/**
 * The part of JSON-RPC 2.0 the MCP proxy speaks, and the MCP revisions it
 * negotiates. Written here rather than taken from an MCP SDK: the runtime
 * ships as one executable with a small, audited dependency set, and what the
 * proxy needs of the protocol is this file (ADR 0013).
 *
 * Over stdio, MCP frames each message as one line of JSON with no embedded
 * newline. A batch (a JSON array) is refused: the revisions that allowed one
 * (2025-03-26) are negotiated, but a batch is answered as an invalid request.
 */

/** The MCP revisions this proxy speaks, newest first. */
export const MCP_PROTOCOL_VERSIONS = [
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
] as const;
export type McpProtocolVersion = (typeof MCP_PROTOCOL_VERSIONS)[number];
export const LATEST_MCP_PROTOCOL_VERSION: McpProtocolVersion = MCP_PROTOCOL_VERSIONS[0];

/**
 * The revision to answer an `initialize` with: the one asked for when this
 * proxy speaks it, else the newest it speaks, which the client may then refuse.
 */
export function negotiateProtocolVersion(requested: unknown): McpProtocolVersion {
  return (
    MCP_PROTOCOL_VERSIONS.find((version) => version === requested) ?? LATEST_MCP_PROTOCOL_VERSION
  );
}

/** JSON-RPC's own error codes. */
export const JSON_RPC_ERRORS = {
  PARSE_ERROR: -32_700,
  INVALID_REQUEST: -32_600,
  METHOD_NOT_FOUND: -32_601,
  INVALID_PARAMS: -32_602,
  INTERNAL_ERROR: -32_603,
} as const;

/** The longest line read from a peer. A longer one is refused, never buffered without bound. */
export const MAX_MESSAGE_BYTES = 4 * 1024 * 1024;

export type JsonRpcId = string | number;

export interface JsonRpcError {
  readonly code: number;
  readonly message: string;
  readonly data?: unknown;
}

export type JsonRpcMessage =
  | {
      readonly kind: "request";
      readonly id: JsonRpcId;
      readonly method: string;
      readonly params: Record<string, unknown> | undefined;
    }
  | {
      readonly kind: "notification";
      readonly method: string;
      readonly params: Record<string, unknown> | undefined;
    }
  | { readonly kind: "result"; readonly id: JsonRpcId; readonly result: unknown }
  | { readonly kind: "error"; readonly id: JsonRpcId | null; readonly error: JsonRpcError }
  /** A line that is not one message: answered, when it can be, with `error`. */
  | { readonly kind: "invalid"; readonly id: JsonRpcId | null; readonly error: JsonRpcError };

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const isId = (value: unknown): value is JsonRpcId =>
  typeof value === "string" || (typeof value === "number" && Number.isInteger(value));

const invalid = (id: JsonRpcId | null, code: number, message: string): JsonRpcMessage => ({
  kind: "invalid",
  id,
  error: { code, message },
});

/** One line, read as one JSON-RPC 2.0 message, or as the error that answers it. */
export function parseMessage(line: string): JsonRpcMessage {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return invalid(null, JSON_RPC_ERRORS.PARSE_ERROR, "Parse error");
  }
  if (Array.isArray(value)) {
    return invalid(null, JSON_RPC_ERRORS.INVALID_REQUEST, "Batches are not accepted");
  }
  if (!isRecord(value) || value["jsonrpc"] !== "2.0") {
    return invalid(null, JSON_RPC_ERRORS.INVALID_REQUEST, "Invalid Request");
  }
  const id = value["id"];
  const hasId = Object.hasOwn(value, "id");
  if (hasId && id !== null && !isId(id)) {
    return invalid(null, JSON_RPC_ERRORS.INVALID_REQUEST, "Invalid Request");
  }
  const method = value["method"];
  if (typeof method === "string") {
    const params = value["params"];
    if (params !== undefined && !isRecord(params)) {
      return invalid(isId(id) ? id : null, JSON_RPC_ERRORS.INVALID_PARAMS, "Invalid params");
    }
    if (!hasId) return { kind: "notification", method, params };
    if (!isId(id)) return invalid(null, JSON_RPC_ERRORS.INVALID_REQUEST, "Invalid Request");
    return { kind: "request", id, method, params };
  }
  if (method !== undefined)
    return invalid(null, JSON_RPC_ERRORS.INVALID_REQUEST, "Invalid Request");
  if (Object.hasOwn(value, "result") && isId(id)) {
    return { kind: "result", id, result: value["result"] };
  }
  const error = value["error"];
  if (
    isRecord(error) &&
    typeof error["code"] === "number" &&
    typeof error["message"] === "string" &&
    (id === null || isId(id))
  ) {
    return {
      kind: "error",
      id: id ?? null,
      error: {
        code: error["code"],
        message: error["message"],
        ...(error["data"] === undefined ? {} : { data: error["data"] }),
      },
    };
  }
  return invalid(null, JSON_RPC_ERRORS.INVALID_REQUEST, "Invalid Request");
}

/** A message as the one line that carries it. `JSON.stringify` escapes every newline. */
export function requestLine(id: JsonRpcId, method: string, params?: unknown): string {
  return JSON.stringify({
    jsonrpc: "2.0",
    id,
    method,
    ...(params === undefined ? {} : { params }),
  });
}

export function notificationLine(method: string, params?: unknown): string {
  return JSON.stringify({ jsonrpc: "2.0", method, ...(params === undefined ? {} : { params }) });
}

export function resultLine(id: JsonRpcId, result: unknown): string {
  return JSON.stringify({ jsonrpc: "2.0", id, result });
}

export function errorLine(id: JsonRpcId | null, error: JsonRpcError): string {
  return JSON.stringify({ jsonrpc: "2.0", id, error });
}

/**
 * Splits a byte stream into lines, holding at most `MAX_MESSAGE_BYTES` of an
 * unfinished one. A longer line is reported to `onOverflow` and skipped to its
 * end, so one oversized message cannot exhaust memory or desynchronize the
 * frames after it.
 */
export class LineSplitter {
  private buffer = "";
  private skipping = false;

  public constructor(
    private readonly onLine: (line: string) => void,
    private readonly onOverflow: () => void,
    private readonly maxBytes: number = MAX_MESSAGE_BYTES,
  ) {}

  public push(chunk: string): void {
    let text = chunk;
    for (;;) {
      const newline = text.indexOf("\n");
      if (newline === -1) {
        if (!this.skipping) this.buffer += text;
        if (Buffer.byteLength(this.buffer, "utf8") > this.maxBytes) {
          this.buffer = "";
          this.skipping = true;
          this.onOverflow();
        }
        return;
      }
      const end = text.slice(0, newline);
      text = text.slice(newline + 1);
      if (this.skipping) {
        this.skipping = false;
        continue;
      }
      const line = (this.buffer + end).replace(/\r$/, "");
      this.buffer = "";
      if (Buffer.byteLength(line, "utf8") > this.maxBytes) {
        this.onOverflow();
        continue;
      }
      if (line.trim().length > 0) this.onLine(line);
    }
  }
}
