/**
 * Python agent demo: a Python agent's tool calls governed by `agentsafe proxy`.
 *
 * The agent is `agent.py`: standard library only, no SDK, no framework, no
 * model. Its tools send writes to the gateway instead of the API and turn the
 * gateway's answer into the result a model reads. This harness starts what
 * the agent talks to and checks what reached the target:
 *
 *   - a recording target on loopback, the observer every count below comes from;
 *   - the real `agentsafe` binary, `proxy --authority local`, a child process the
 *     way a developer runs it, deciding with the synthetic demo policy (above
 *     100 escalates, above 1,000 blocks);
 *   - `python3 agent.py`, a scripted session of the calls a model would make.
 *
 * Then once more with the authority unreachable, to show that an outage is
 * not a reason for the agent to retry around it.
 *
 * The run is a self-checking proof and exits 0 only when each expectation
 * holds. It proves the integration shape, not a deployment. All identities
 * and records are synthetic.
 */
import { type ChildProcess, execFile, spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const LOOPBACK = "127.0.0.1";
const LOOPBACK_ORIGIN = "http://127.0.0.1";
const TENANT_ID = "00000000-0000-4000-8000-00000000000d";
const PYTHON = process.env["PYTHON"]?.trim() || "python3";
const AGENT = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "agent.py");

interface Received {
  readonly method: string;
  readonly path: string;
  readonly body: string;
}

/** The system of record: answers every request and remembers what reached it. */
class Target {
  public readonly received: Received[] = [];
  public origin = "";
  private server: Server | null = null;

  public count(method: string, path: string): number {
    return this.received.filter((entry) => entry.method === method && entry.path === path).length;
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
    const path = request.url ?? "/";
    this.received.push({
      method: request.method ?? "",
      path,
      body: Buffer.concat(chunks).toString(),
    });
    const status = request.method === "GET" ? 200 : 201;
    response.writeHead(status, { "content-type": "application/json", connection: "close" });
    response.end(JSON.stringify({ ok: true, path }));
  }
}

function portOf(server: Server): number {
  const address = server.address();
  return typeof address === "object" && address !== null ? address.port : 0;
}

/** A port nothing listens on right now. */
async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, LOOPBACK, () => resolve()));
  const port = portOf(server);
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return port;
}

/** `agentsafe proxy` as a developer runs it, with a home of its own so no stored login is read. */
async function startGateway(
  args: readonly string[],
  env: Record<string, string>,
): Promise<{ readonly origin: string; readonly child: ChildProcess }> {
  const cli = join(dirname(fileURLToPath(import.meta.resolve("@decionis/agentsafe"))), "Cli.js");
  const port = await freePort();
  const child = spawn(process.execPath, [cli, "proxy", "--port", String(port), ...args], {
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
  return { origin: `${LOOPBACK_ORIGIN}:${port}`, child };
}

async function stopGateway(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null) return;
  await new Promise<void>((resolve) => {
    child.once("exit", () => resolve());
    child.kill("SIGTERM");
  });
}

interface ToolCall {
  readonly tool: string;
  readonly arguments: Record<string, unknown>;
  readonly result: Record<string, unknown>;
}

/** The Python agent, one scripted session; one JSON line per tool call. */
async function runAgent(
  gateway: string,
  session: string,
): Promise<{ calls: ToolCall[]; raw: string }> {
  return await new Promise((resolve, reject) => {
    execFile(
      PYTHON,
      [AGENT, gateway, session],
      { env: { PATH: process.env["PATH"] ?? "", PYTHONDONTWRITEBYTECODE: "1" }, timeout: 60_000 },
      (error, stdout, stderr) => {
        if (error !== null) {
          const missing = (error as { code?: unknown }).code === "ENOENT";
          reject(
            new Error(
              missing
                ? `${PYTHON} was not found: this demo needs Python 3 (set PYTHON to its path)`
                : `the agent failed: ${stderr || error.message}`,
            ),
          );
          return;
        }
        const calls = stdout
          .split("\n")
          .filter((line) => line.trim().length > 0)
          .map((line) => JSON.parse(line) as ToolCall);
        resolve({ calls, raw: stdout });
      },
    );
  });
}

const failures: string[] = [];
function expect(claim: string, holds: boolean): void {
  process.stdout.write(`  ${holds ? "ok  " : "FAIL"} ${claim}\n`);
  if (!holds) failures.push(claim);
}

function show(call: ToolCall): void {
  const { state, executed, retry, dossier_id: dossier } = call.result;
  process.stdout.write(
    `  ${call.tool}(${JSON.stringify(call.arguments)})\n` +
      `      -> ${String(state)}, executed ${String(executed)}, retry ${String(retry ?? "-")}` +
      `${typeof dossier === "string" ? `, dossier ${dossier}` : ""}\n`,
  );
}

async function main(): Promise<void> {
  const home = mkdtempSync(join(tmpdir(), "agentsafe-python-demo-"));
  const target = new Target();
  await target.start();
  const isolated = { HOME: home, XDG_CONFIG_HOME: home };

  try {
    process.stdout.write(
      "\nThe agent's session, through `agentsafe proxy` (local/demo authority)\n\n",
    );
    const local = await startGateway(
      ["--upstream", target.origin, "--authority", "local", "--mode", "enforcement"],
      isolated,
    );
    let session: Awaited<ReturnType<typeof runAgent>>;
    try {
      session = await runAgent(local.origin, "session");
    } finally {
      await stopGateway(local.child);
    }
    session.calls.forEach(show);
    const [allow, escalate, block, read] = session.calls;
    process.stdout.write("\n");

    expect("the agent made four tool calls", session.calls.length === 4);
    expect(
      "refund 50: ALLOW, executed, with a dossier",
      allow?.result["state"] === "ALLOW" &&
        allow.result["executed"] === true &&
        typeof allow.result["dossier_id"] === "string",
    );
    expect(
      "refund 50 reached the target exactly once, byte for byte",
      target.count("POST", "/orders/A-1001/refunds") === 1 &&
        target.received.find((entry) => entry.path === "/orders/A-1001/refunds")?.body ===
          // agent.py's bytes: json.dumps writes ", " and ": " separators.
          '{"amount": 50}',
    );
    expect(
      "refund 500: ESCALATE, held, retry only after approval",
      escalate?.result["state"] === "ESCALATE" &&
        escalate.result["executed"] === false &&
        escalate.result["retry"] === "after-approval",
    );
    expect(
      "refund 500 reached the target zero times",
      target.count("POST", "/orders/A-1002/refunds") === 0,
    );
    expect(
      "refund 5000: BLOCK, not executed, never retried",
      block?.result["state"] === "BLOCK" &&
        block.result["executed"] === false &&
        block.result["retry"] === "never",
    );
    expect(
      "refund 5000 reached the target zero times",
      target.count("POST", "/orders/A-1003/refunds") === 0,
    );
    expect(
      "the read passed through untouched",
      read?.result["state"] === "PASSTHROUGH" && target.count("GET", "/orders/A-1004") === 1,
    );
    expect(
      "the hold's resume token stayed with the host; the model never saw it",
      !session.raw.includes("resume_token"),
    );

    process.stdout.write("\nThe same agent, with the authority unreachable (fail-closed)\n\n");
    const unreachable = await freePort();
    const outage = await startGateway(
      ["--upstream", target.origin, "--authority", "decionis", "--mode", "enforcement"],
      {
        ...isolated,
        DECIONIS_API_URL: `${LOOPBACK_ORIGIN}:${unreachable}`,
        DECIONIS_API_KEY: "synthetic-python-demo-key",
        DECIONIS_TENANT_ID: TENANT_ID,
        DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      },
    );
    let down: Awaited<ReturnType<typeof runAgent>>;
    try {
      down = await runAgent(outage.origin, "outage");
    } finally {
      await stopGateway(outage.child);
    }
    down.calls.forEach(show);
    const [refused] = down.calls;
    process.stdout.write("\n");
    expect(
      "refund 50 with no authority: not executed, safe to try later",
      refused?.result["state"] === "AUTHORITY_UNAVAILABLE" &&
        refused.result["executed"] === false &&
        refused.result["retry"] === "later",
    );
    expect(
      "refund 50 with no authority reached the target zero times",
      target.count("POST", "/orders/A-1005/refunds") === 0,
    );
  } finally {
    await target.stop();
    rmSync(home, { recursive: true, force: true });
  }

  const writes = target.received.filter((entry) => entry.method !== "GET").length;
  process.stdout.write(
    `\n${failures.length === 0 ? "PROVEN" : "NOT PROVEN"}: 5 writes proposed by a Python agent, ${writes} reached the target; ${failures.length} failed expectations.\n`,
  );
  process.exitCode = failures.length === 0 ? 0 : 1;
}

await main().catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
