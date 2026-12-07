import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { edgeBundle } from "./EdgeModuleDouble.js";
import { LOOPBACK_ORIGIN } from "./GatewayHarness.js";

/** One `POST /v1/native/records` request, as the edge sent it. */
export interface NativeRecordBatch {
  readonly installation_id: string;
  readonly records: Record<string, unknown>[];
}

/**
 * The Decionis routes an edge gateway calls: the current bundle (with its
 * digest claim) and the native records it seals. Everything else is 404, so
 * the licence check warns and nothing else is asked.
 *
 * `cut()` closes the listener and drops every open connection, so a call is
 * refused as it would be with the network gone; `restore()` listens again on
 * the same port, so the gateway reaches Decionis where it was configured.
 */
export class DecionisEdgeDouble {
  public readonly batches: NativeRecordBatch[] = [];
  private server: Server | null = null;
  private port = 0;

  public constructor(
    private readonly tenantId: string,
    private readonly bundleDigest: string,
  ) {}

  public get baseUrl(): string {
    return `${LOOPBACK_ORIGIN}:${this.port}`;
  }

  /** Every record sealed so far, in the order the edge sent them. */
  public get records(): Record<string, unknown>[] {
    return this.batches.flatMap((batch) => batch.records);
  }

  public async start(): Promise<void> {
    const server = createServer((request, response) => void this.handle(request, response));
    await new Promise<void>((resolve) => server.listen(this.port, "127.0.0.1", () => resolve()));
    const address = server.address();
    this.port = typeof address === "object" && address !== null ? address.port : 0;
    this.server = server;
  }

  public async stop(): Promise<void> {
    const server = this.server;
    if (server === null) return;
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    this.server = null;
  }

  /** The network to Decionis goes away: every call from now on is refused. */
  public cut(): Promise<void> {
    return this.stop();
  }

  /** The network comes back, at the same address. */
  public restore(): Promise<void> {
    return this.start();
  }

  private async handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk as Buffer);
    const path = new URL(request.url ?? "/", this.baseUrl).pathname;
    const reply = (status: number, body: unknown): void => {
      response.writeHead(status, { "content-type": "application/json" });
      response.end(JSON.stringify(body));
    };
    if (request.method === "GET" && path === "/v1/edge/policy-bundles/current") {
      return reply(200, {
        signed_bundle: edgeBundle({ aud: this.tenantId, bundle_digest: this.bundleDigest }),
      });
    }
    if (request.method === "POST" && path === "/v1/native/records") {
      const batch = JSON.parse(Buffer.concat(chunks).toString("utf8")) as NativeRecordBatch;
      this.batches.push(batch);
      return reply(200, {
        results: batch.records.map((record) => ({
          record_id: record["record_id"],
          status: "sealed",
        })),
      });
    }
    return reply(404, { error: "not_found" });
  }
}
