import { randomUUID } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { billingServer } from "./Billing.js";

/** Loopback only: the interoperability run names no other host. */
export const LOOPBACK_ORIGIN = "http://127.0.0.1";

export interface HttpBilling {
  /** The server's MCP endpoint. */
  readonly url: string;
  /** The tools called on it, in order. */
  readonly reached: string[];
  /** The headers each request carried, lower-cased, in order. */
  readonly headers: Record<string, string | string[] | undefined>[];
  close(): Promise<void>;
}

/**
 * The synthetic billing server over the MCP SDK's own streamable-HTTP
 * transport, with a session per client and its answers as event streams
 * (the SDK's default). When `required` is given, a request without that
 * header and value is turned away with 401 before the SDK sees it, as a
 * server behind its own credential would.
 */
export async function startHttpBilling(
  required: { readonly header: string; readonly value: string } | null,
): Promise<HttpBilling> {
  const reached: string[] = [];
  const headers: Record<string, string | string[] | undefined>[] = [];
  const transports = new Map<string, StreamableHTTPServerTransport>();
  const handle = async (request: IncomingMessage, response: ServerResponse): Promise<void> => {
    headers.push({ ...request.headers });
    if (required !== null && request.headers[required.header] !== required.value) {
      response.writeHead(401).end();
      return;
    }
    const named = request.headers["mcp-session-id"];
    let transport = typeof named === "string" ? transports.get(named) : undefined;
    if (transport === undefined) {
      if (typeof named === "string" || request.method !== "POST") {
        response.writeHead(404).end();
        return;
      }
      const created = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => randomUUID(),
        onsessioninitialized: (id) => {
          transports.set(id, created);
        },
      });
      created.onclose = () => {
        if (created.sessionId !== undefined) transports.delete(created.sessionId);
      };
      // The SDK's transport types its optional handlers loosely for exactOptionalPropertyTypes.
      await billingServer((tool) => reached.push(tool)).connect(created as Transport);
      transport = created;
    }
    await transport.handleRequest(request, response);
  };
  const server = createServer((request, response) => {
    handle(request, response).catch(() => {
      if (!response.headersSent) response.writeHead(500);
      response.end();
    });
  });
  server.listen(0, "127.0.0.1");
  await new Promise<void>((resolve) => server.once("listening", () => resolve()));
  const { port } = server.address() as AddressInfo;
  return {
    url: `${LOOPBACK_ORIGIN}:${String(port)}/mcp`,
    reached,
    headers,
    close: async () => {
      for (const transport of transports.values()) await transport.close();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
