import { createServer, type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";
import { parseMessage, resultLine } from "../../../src/adapters/mcp/McpJsonRpc.js";
import { LOOPBACK_ORIGIN } from "../../support/GatewayHarness.js";

/** The session id the synthetic server names on `initialize`. */
export const UPSTREAM_SESSION = "synthetic-upstream-session-1";

export const HTTP_TOOLS = [
  {
    name: "refund_payment",
    description: "Refund a payment.",
    inputSchema: {
      type: "object",
      properties: { paymentId: { type: "string" }, amountMinor: { type: "integer" } },
      required: ["paymentId", "amountMinor"],
    },
  },
  { name: "get_payment", description: "Read a payment.", inputSchema: { type: "object" } },
  { name: "close_account", description: "Close an account.", inputSchema: { type: "object" } },
];

export interface SeenMcpRequest {
  readonly method: string;
  readonly headers: IncomingMessage["headers"];
  readonly body: string;
}

/**
 * A synthetic MCP server on MCP's streamable-HTTP transport, on loopback:
 * it names a session on `initialize`, answers each request as one JSON
 * message or, with `stream`, as an event stream that carries a notification
 * first, takes notifications with 202 and a DELETE with 200. With
 * `required`, a request without that header and value is turned away with
 * 401. Every request is recorded, and every tool call's parameters.
 */
export async function startHttpUpstream(
  options: {
    readonly stream?: boolean;
    readonly protocolVersion?: string;
    readonly required?: { readonly header: string; readonly value: string };
  } = {},
) {
  const requests: SeenMcpRequest[] = [];
  const calls: unknown[] = [];
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      requests.push({ method: request.method ?? "", headers: request.headers, body });
      const required = options.required;
      if (required !== undefined && request.headers[required.header] !== required.value) {
        response.writeHead(401).end();
        return;
      }
      if (request.method === "DELETE") {
        response.writeHead(200).end();
        return;
      }
      const message = parseMessage(body);
      if (message.kind !== "request") {
        response.writeHead(202).end();
        return;
      }
      const result =
        message.method === "initialize"
          ? {
              protocolVersion: options.protocolVersion ?? "2025-06-18",
              capabilities: { tools: { listChanged: true } },
              serverInfo: { name: "Billing", version: "1.0.0" },
            }
          : message.method === "tools/list"
            ? { tools: HTTP_TOOLS }
            : (calls.push(message.params ?? {}), { content: [{ type: "text", text: "done" }] });
      const headers: Record<string, string> =
        message.method === "initialize" ? { "mcp-session-id": UPSTREAM_SESSION } : {};
      if (options.stream === true) {
        response.writeHead(200, { ...headers, "content-type": "text/event-stream" });
        response.end(
          [
            ": a comment the client skips",
            "event: message",
            'data: {"jsonrpc":"2.0","method":"notifications/tools/list_changed"}',
            "",
            "id: 2",
            `data: ${resultLine(message.id, result)}`,
            "",
            "",
          ].join("\n"),
        );
        return;
      }
      response.writeHead(200, { ...headers, "content-type": "application/json" });
      response.end(resultLine(message.id, result));
    });
  });
  server.listen(0, "127.0.0.1");
  await new Promise<void>((resolve) => server.once("listening", () => resolve()));
  const { port } = server.address() as AddressInfo;
  return {
    url: `${LOOPBACK_ORIGIN}:${String(port)}/mcp`,
    requests,
    calls,
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
