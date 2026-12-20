/**
 * Legacy system demo: an AI agent in front of an unchanged SOAP maintenance
 * system, governed by `agentsafe proxy`.
 *
 * The system of record is a simulated maintenance, repair and overhaul (MRO)
 * service of the kind aviation and automotive teams run: SOAP over HTTP, one
 * shared service key, and no idea who is calling or why. It executes any
 * well-formed request that carries the key. Nothing about it changes here.
 *
 * What runs, all on loopback:
 *
 *   - the MRO service, which records every request that reaches it;
 *   - a local Decionis double with this demo's synthetic policy, and a local
 *     Presence double standing in for the maintenance supervisor's device;
 *   - the real `agentsafe` binary, `proxy --config agentsafe.yaml`, a child
 *     process the way an operator runs it. Its routes read the SOAP bodies
 *     (`xml:` with the namespaces they use), and it alone holds the MRO
 *     service key (`upstreamCredential`): the agent never sees it;
 *   - the agent, a scripted session of the calls a maintenance assistant
 *     would make, sending them to the gateway instead of the MRO service.
 *
 * The run is a self-checking proof and exits 0 only when every expectation
 * holds. It proves the integration shape, not a deployment, and not that the
 * agent cannot reach the service some other way: that is the network's job.
 * All identities, parts and records are synthetic.
 */
import { type ChildProcess, spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import type { JsonObject, JsonValue } from "@decionis/agent-safe-pipeline";
import {
  LOCAL_AUTHORITY_API_KEY,
  LocalAuthority,
  LocalPresence,
  type LocalAuthorityPolicyInput,
} from "@decionis/agent-safe-pipeline/testing";

const LOOPBACK = "127.0.0.1";
const LOOPBACK_ORIGIN = "http://127.0.0.1";
const TENANT_ID = "00000000-0000-4000-8000-00000000000e";
const SOAP = "http://schemas.xmlsoap.org/soap/envelope/";
const MRO = "urn:synthetic:mro";
const SUPERVISOR = "synthetic-maintenance-supervisor";
const KEY_HEADER = "x-mro-service-key";
/** Allocations an agent may make alone: at most this value, in minor units (5,000.00). */
const AUTONOMOUS_LIMIT_MINOR = 500_000;

/** The service's stock records, which a read answers from. */
const STOCK = [
  { part: "TRB-9042", onHand: 14 },
  { part: "FST-M6-20", onHand: 2_400 },
] as const;

interface Received {
  readonly method: string;
  readonly path: string;
  readonly body: string;
  readonly keyed: boolean;
}

/**
 * The legacy MRO service. It trusts one shared key and executes whatever a
 * keyed request says, as such systems do; it is the observer every count
 * below comes from.
 */
class MroService {
  public readonly received: Received[] = [];
  public origin = "";
  private server: Server | null = null;

  public constructor(private readonly key: string) {}

  /** Writes that the service executed: keyed requests other than reads. */
  public writes(path?: string): Received[] {
    return this.received.filter(
      (entry) =>
        entry.keyed && entry.method !== "GET" && (path === undefined || entry.path === path),
    );
  }

  public async start(): Promise<void> {
    const server = createServer((request, response) => {
      void this.handle(request, response);
    });
    await new Promise<void>((resolve) => server.listen(0, LOOPBACK, () => resolve()));
    this.origin = `${LOOPBACK_ORIGIN}:${portOf(server)}`;
    this.server = server;
  }

  public async stop(): Promise<void> {
    this.server?.closeAllConnections();
    await new Promise<void>((resolve) => this.server?.close(() => resolve()));
  }

  private async handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk as Buffer);
    const keyed = request.headers[KEY_HEADER] === this.key;
    const path = request.url ?? "/";
    this.received.push({
      method: request.method ?? "",
      path,
      body: Buffer.concat(chunks).toString("utf8"),
      keyed,
    });
    if (!keyed) {
      response.writeHead(401, { "content-type": "text/xml", connection: "close" });
      response.end(fault("Client", "service key required"));
      return;
    }
    if (request.method === "GET") {
      // Answered from the service's own records, never by echoing the request.
      const stock = STOCK.find((entry) => path === `/erp/v1/parts/${entry.part}`);
      response.writeHead(stock === undefined ? 404 : 200, {
        "content-type": "text/xml; charset=utf-8",
        connection: "close",
      });
      response.end(
        stock === undefined
          ? fault("Client", "unknown part")
          : `<stock xmlns="${MRO}"><part>${stock.part}</part><onHand>${String(stock.onHand)}</onHand></stock>`,
      );
      return;
    }
    response.writeHead(200, { "content-type": "text/xml; charset=utf-8", connection: "close" });
    response.end(envelope(`<m:Ack xmlns:m="${MRO}"><m:status>DONE</m:status></m:Ack>`));
  }
}

function envelope(body: string): string {
  return `<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="${SOAP}"><s:Body>${body}</s:Body></s:Envelope>`;
}

function fault(code: string, text: string): string {
  return envelope(
    `<s:Fault><faultcode>s:${code}</faultcode><faultstring>${text}</faultstring></s:Fault>`,
  );
}

function allocation(
  workOrder: string,
  part: string,
  qty: number,
  unitMinor: number,
  serialized = false,
): string {
  return envelope(
    `<m:Allocate xmlns:m="${MRO}"><m:workOrder>${workOrder}</m:workOrder>` +
      `<m:part serialized="${String(serialized)}">${part}</m:part><m:qty>${String(qty)}</m:qty>` +
      `<m:unitValueMinor>${String(unitMinor)}</m:unitValueMinor></m:Allocate>`,
  );
}

const object = (value: JsonValue | undefined): JsonObject | undefined =>
  value !== null && typeof value === "object" && !Array.isArray(value) ? value : undefined;

/** The text of a projected element: itself, or its `#text` when it carries attributes. */
const text = (value: JsonValue | undefined): string | undefined =>
  typeof value === "string" ? value : (object(value)?.["#text"] as string | undefined);

/**
 * The demo's synthetic policy, as the operator would write it in Decionis:
 * an agent may allocate stock parts up to 5,000.00 on its own; a serialized
 * part, or more than that, waits for the maintenance supervisor; nobody's
 * agent ever releases an aircraft to service; and a body the boundary could
 * not read is refused, because nobody can say what it would have done.
 */
function mroPolicy(request: LocalAuthorityPolicyInput): "ALLOW" | "ESCALATE" | "BLOCK" {
  if (request.context["body_refusal"] !== undefined) return "BLOCK";
  if (request.action.type === "aircraft.release") return "BLOCK";
  if (request.action.type !== "parts.allocate") return "ESCALATE";
  const soapBody = object(
    object(object(request.action.parameters["body"] as JsonValue | undefined)?.["soap:Envelope"])?.[
      "soap:Body"
    ],
  );
  const allocate = object(soapBody?.["mro:Allocate"]);
  if (allocate === undefined) return "ESCALATE";
  const part = object(allocate["mro:part"]);
  const qty = Number(text(allocate["mro:qty"]));
  const unit = Number(text(allocate["mro:unitValueMinor"]));
  if (!Number.isSafeInteger(qty) || !Number.isSafeInteger(unit) || qty < 1 || unit < 0) {
    return "ESCALATE";
  }
  if (part?.["@serialized"] === "true") return "ESCALATE";
  return qty * unit > AUTONOMOUS_LIMIT_MINOR ? "ESCALATE" : "ALLOW";
}

function portOf(server: Server): number {
  const address = server.address();
  return typeof address === "object" && address !== null ? address.port : 0;
}

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, LOOPBACK, () => resolve()));
  const port = portOf(server);
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return port;
}

/** The operator's `agentsafe.yaml`: the MRO service upstream, its key held here, two routes that read SOAP. */
function configFile(upstream: string, port: number, keyFile: string): string {
  const namespaces = [`          soap: "${SOAP}"`, `          mro: "${MRO}"`];
  return [
    "version: 1",
    "gateway:",
    `  listen: "${LOOPBACK}:${String(port)}"`,
    `  upstream: "${upstream}"`,
    "  upstreamCredential:",
    `    header: ${KEY_HEADER}`,
    `    file: ${JSON.stringify(keyFile)}`,
    "authority:",
    "  mode: enforcement",
    "interception:",
    "  routes:",
    "    - path: /erp/v1/work-orders/allocate",
    "      action: parts.allocate",
    "      methods: [POST]",
    "      xml:",
    "        namespaces:",
    ...namespaces,
    "    - path: /erp/v1/aircraft/*/release",
    "      action: aircraft.release",
    "      methods: [POST]",
    "      xml:",
    "        namespaces:",
    ...namespaces,
    "",
  ].join("\n");
}

async function startGateway(config: string, env: Record<string, string>): Promise<ChildProcess> {
  const cli = join(dirname(fileURLToPath(import.meta.resolve("@decionis/agentsafe"))), "Cli.js");
  const child = spawn(process.execPath, [cli, "proxy", "--config", config], {
    env: { PATH: process.env["PATH"] ?? "", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let printed = "";
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`the gateway did not report READY:\n${printed}`));
    }, 30_000);
    const read = (chunk: Buffer): void => {
      printed += chunk.toString();
      if (printed.includes("READY")) {
        clearTimeout(timer);
        resolve();
      }
    };
    child.stdout?.on("data", read);
    child.stderr?.on("data", read);
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`the gateway exited (${String(code)}) before READY:\n${printed}`));
    });
  });
  child.removeAllListeners("exit");
  return child;
}

async function stopGateway(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null) return;
  await new Promise<void>((resolve) => {
    child.once("exit", () => resolve());
    child.kill("SIGTERM");
  });
}

interface Answer {
  readonly status: number;
  readonly state: string;
  readonly execution: string;
  readonly dossier: string;
  readonly body: string;
}

async function send(
  origin: string,
  method: string,
  path: string,
  body?: string,
  headers: Record<string, string> = {},
): Promise<Answer> {
  const response = await fetch(`${origin}${path}`, {
    method,
    headers: {
      ...(body === undefined ? {} : { "content-type": "text/xml; charset=utf-8" }),
      ...headers,
    },
    ...(body === undefined ? {} : { body }),
  });
  return {
    status: response.status,
    state: response.headers.get("agentsafe-state") ?? "-",
    execution: response.headers.get("agentsafe-execution") ?? "-",
    dossier: response.headers.get("agentsafe-dossier-id") ?? "-",
    body: await response.text(),
  };
}

const failures: string[] = [];
function expect(claim: string, holds: boolean): void {
  process.stdout.write(`      ${holds ? "ok  " : "FAIL"} ${claim}\n`);
  if (!holds) failures.push(claim);
}

function step(title: string, answer: Answer): void {
  process.stdout.write(
    `\n  ${title}\n      -> ${[String(answer.status), answer.state, answer.execution, answer.dossier === "-" ? "-" : `dossier ${answer.dossier}`].filter((part) => part !== "-").join(" ")}\n`,
  );
}

async function main(): Promise<void> {
  const home = mkdtempSync(join(tmpdir(), "agentsafe-legacy-demo-"));
  const key = randomBytes(24).toString("base64url");
  const keyFile = join(home, "mro-service-key");
  writeFileSync(keyFile, key, { mode: 0o600 });
  const mro = new MroService(key);
  const presence = new LocalPresence({
    autoComplete: "MANUAL",
    roles: { [SUPERVISOR]: "MAINTENANCE_SUPERVISOR" },
  });
  const authority = new LocalAuthority({ presence, policy: mroPolicy });
  await mro.start();
  await presence.start();
  await authority.start();
  const port = await freePort();
  const configPath = join(home, "agentsafe.yaml");
  writeFileSync(configPath, configFile(mro.origin, port, keyFile));
  const gateway = await startGateway(configPath, {
    HOME: home,
    XDG_CONFIG_HOME: home,
    DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
    DECIONIS_API_URL: authority.baseUrl,
    DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
    DECIONIS_TENANT_ID: TENANT_ID,
    AGENTSAFE_PRESENCE_MANAGED: "true",
    PRESENCE_APPROVER_ID: SUPERVISOR,
    PRESENCE_APPROVER_ROLE: "MAINTENANCE_SUPERVISOR",
  });
  const origin = `${LOOPBACK_ORIGIN}:${String(port)}`;
  const allocate = "/erp/v1/work-orders/allocate";

  try {
    process.stdout.write(
      "\nA maintenance assistant in front of an unchanged SOAP MRO service, through `agentsafe proxy`\n",
    );

    // 1. A read passes through, and the gateway adds the key the agent does not have.
    const read = await send(origin, "GET", "/erp/v1/parts/TRB-9042");
    step("1. GET /erp/v1/parts/TRB-9042 (stock lookup)", read);
    expect(
      "the read passed through untouched",
      read.status === 200 && read.body.includes("<onHand>"),
    );

    // 2. A routine allocation, within what the agent may do alone.
    const routine = allocation("WO-1001", "FST-M6-20", 2, 42);
    const allowed = await send(origin, "POST", allocate, routine);
    step("2. Allocate 2 x FST-M6-20 fastener to WO-1001 (0.84)", allowed);
    expect(
      "ALLOW: forwarded once, byte for byte",
      allowed.status === 200 && mro.writes(allocate).length === 1,
    );
    expect(
      "what reached the service is exactly what the agent sent",
      mro.writes(allocate)[0]?.body === routine,
    );

    // 3. A serialized engine part: held until the supervisor approves that exact request.
    const engine = allocation("WO-1002", "ENG-HPT-7781", 1, 18_000_000, true);
    const held = await send(origin, "POST", allocate, engine);
    step("3. Allocate 1 x ENG-HPT-7781 serialized turbine module to WO-1002 (180,000.00)", held);
    const hold = JSON.parse(held.body) as { intent_id?: string; resume_token?: string };
    expect(
      "ESCALATE: held, nothing reached the service",
      held.status === 202 && mro.writes(allocate).length === 1,
    );
    const requestId = [...authority.escalations.values()].at(-1)?.presenceRequestId ?? "";
    process.stdout.write(
      `      the supervisor approves on their device (Presence request ${requestId})\n`,
    );
    expect("the supervisor's approval was recorded", presence.approve(requestId) !== null);
    let resumed: Answer = held;
    for (let attempt = 0; attempt < 10 && resumed.status === 202; attempt += 1) {
      resumed = await send(
        origin,
        "POST",
        `/_agentsafe/v1/escalations/${hold.intent_id ?? ""}/resume`,
        undefined,
        { "agentsafe-resume-token": hold.resume_token ?? "" },
      );
      if (resumed.status === 202) await new Promise((resolve) => setTimeout(resolve, 100));
    }
    process.stdout.write(
      `      -> resumed: ${[String(resumed.status), resumed.state, resumed.execution].filter((part) => part !== "-").join(" ")}\n`,
    );
    expect(
      "approved: the held request ran once, as held",
      resumed.status === 200 &&
        mro.writes(allocate).length === 2 &&
        mro.writes(allocate)[1]?.body === engine,
    );

    // 4. An aircraft release to service: never an agent's act, whatever its credential.
    const release = await send(
      origin,
      "POST",
      "/erp/v1/aircraft/TAIL-SYN-01/release",
      envelope(
        `<m:Release xmlns:m="${MRO}"><m:workOrder>WO-1002</m:workOrder><m:signedBy>agent</m:signedBy></m:Release>`,
      ),
    );
    step("4. Release aircraft TAIL-SYN-01 to service", release);
    expect(
      "BLOCK: refused, nothing reached the service",
      release.status === 403 && mro.writes("/erp/v1/aircraft/TAIL-SYN-01/release").length === 0,
    );

    // 5. A quantity smuggled in a namespace the route does not name.
    const smuggled = await send(
      origin,
      "POST",
      allocate,
      envelope(
        `<m:Allocate xmlns:m="${MRO}" xmlns:e="urn:synthetic:other"><m:workOrder>WO-1003</m:workOrder>` +
          `<m:part serialized="false">FST-M6-20</m:part><m:qty>2</m:qty><e:qty>400</e:qty>` +
          `<m:unitValueMinor>42</m:unitValueMinor></m:Allocate>`,
      ),
    );
    step("5. Allocate with a second quantity in another namespace", smuggled);
    expect(
      "BLOCK: a body policy could not fully read is refused",
      smuggled.status === 403 && mro.writes(allocate).length === 2,
    );

    // 6. An entity-expansion payload aimed at the service's XML parser.
    const entities = await send(
      origin,
      "POST",
      allocate,
      '<!DOCTYPE l [<!ENTITY a "aaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]><l>&b;</l>',
    );
    step("6. Allocate with a DOCTYPE and entities", entities);
    expect(
      "BLOCK: the document type is refused before anything expands, and never reaches the service",
      entities.status === 403 && mro.writes(allocate).length === 2,
    );

    // 7. Around the gateway: the agent calls the service directly, without the key it never had.
    const direct = await send(
      mro.origin,
      "POST",
      allocate,
      allocation("WO-1004", "ENG-HPT-7781", 1, 18_000_000, true),
    );
    step("7. The agent calls the MRO service directly, around the gateway", {
      ...direct,
      state: "-",
      execution: "no gateway",
    });
    expect(
      "refused by the service: the key lives only in the gateway",
      direct.status === 401 && mro.writes(allocate).length === 2,
    );

    const writes = mro.writes();
    expect("exactly the two authorized writes reached the service", writes.length === 2);
    process.stdout.write(
      `\nMRO service    ${String(writes.length)} writes executed, both authorized; ` +
        `${String(mro.received.filter((entry) => !entry.keyed).length)} unkeyed request refused by the service itself\n` +
        "Agent          held no service key; every keyed request came through the gateway\n" +
        `Verdict        ${failures.length === 0 ? "LEGACY BOUNDARY HOLDS" : "EXPOSED"}\n\n`,
    );
  } finally {
    await stopGateway(gateway);
    await authority.stop();
    await presence.stop();
    await mro.stop();
    rmSync(home, { recursive: true, force: true });
  }
  if (failures.length > 0) {
    process.stderr.write(`${String(failures.length)} expectation(s) failed\n`);
    process.exitCode = 1;
  }
}

await main();
