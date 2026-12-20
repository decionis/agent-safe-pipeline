/**
 * What `agentsafe proxy` adds to a request's latency, measured at a constant
 * rate on loopback.
 *
 * Four paths, each at the same fixed request rate:
 *
 *   direct      the load generator calls the upstream itself;
 *   passthrough a read through the gateway, which no route governs;
 *   governed    a write through the gateway: intent capture, a decision from
 *               the local Decionis double (ALLOW, over loopback), the grant
 *               checked, and the exact request forwarded once;
 *   refused     a write the same double blocks: the gateway answers before
 *               anything reaches the upstream.
 *
 * Requests are sent on a fixed schedule whatever the answers do (an open
 * loop), and each latency is measured from the moment the request was due,
 * not the moment it went out, so a slow answer cannot hide the requests
 * queued behind it (coordinated omission).
 *
 * What it does not measure: the network between a gateway and Decionis, and
 * the time Decionis takes to decide. A hosted decision adds that round trip.
 *
 *   node scripts/benchmark/Overhead.mjs [--rate 200] [--seconds 30] [--warmup 5] [--out file.json]
 *
 * Build first: pnpm --filter @decionis/agent-safe-pipeline build && pnpm --filter @decionis/agentsafe build
 */
import { spawn } from "node:child_process";
import { execFileSync } from "node:child_process";
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { Agent, request } from "node:http";
import { cpus, platform, release, tmpdir, totalmem, arch } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const { values } = parseArgs({
  options: {
    rate: { type: "string", default: "200" },
    seconds: { type: "string", default: "30" },
    warmup: { type: "string", default: "5" },
    out: { type: "string" },
  },
});
const rate = Number(values.rate);
const seconds = Number(values.seconds);
const warmup = Number(values.warmup);
if (![rate, seconds, warmup].every((value) => Number.isFinite(value) && value > 0)) {
  throw new Error("--rate, --seconds and --warmup must be positive numbers");
}

/** Starts a child and resolves with the first line it prints that `ready` accepts. */
function child(args, env, ready) {
  const process_ = spawn(process.execPath, args, {
    env: { PATH: process.env.PATH ?? "", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let printed = "";
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`no ready line:\n${printed}`)), 30_000);
    const read = (chunk) => {
      printed += chunk.toString();
      const line = printed.split("\n").find((candidate) => ready(candidate) !== undefined);
      if (line === undefined) return;
      clearTimeout(timer);
      process_.stdout.removeAllListeners("data");
      process_.stdout.resume();
      process_.stderr.resume();
      resolve({ process: process_, value: ready(line) });
    };
    process_.stdout.on("data", read);
    process_.stderr.on("data", read);
    process_.once("exit", (code) =>
      reject(new Error(`exited ${String(code)} before ready:\n${printed}`)),
    );
  });
}

async function stop(process_) {
  if (process_.exitCode !== null) return;
  await new Promise((resolve) => {
    process_.once("exit", resolve);
    process_.kill("SIGTERM");
  });
}

const agent = new Agent({ keepAlive: true, maxSockets: 512 });

function send(origin, method, path, body) {
  return new Promise((resolve) => {
    const url = new URL(path, origin);
    const outgoing = request(
      {
        agent,
        host: url.hostname,
        port: url.port,
        method,
        path: url.pathname,
        headers:
          body === undefined
            ? {}
            : { "content-type": "application/json", "content-length": Buffer.byteLength(body) },
      },
      (response) => {
        response.resume();
        response.on("end", () =>
          resolve({
            status: response.statusCode ?? 0,
            execution: response.headers["agentsafe-execution"] ?? null,
          }),
        );
      },
    );
    outgoing.on("error", () => resolve({ status: 0, execution: null }));
    outgoing.end(body);
  });
}

/** How many refused writes reached the upstream, as the upstream counted them. */
function refundArrivals(origin) {
  return new Promise((resolve, reject) => {
    const outgoing = request(`${origin}/__stats`, { method: "GET" }, (incoming) => {
      let body = "";
      incoming.setEncoding("utf8");
      incoming.on("data", (chunk) => (body += chunk));
      incoming.on("end", () => {
        if (incoming.statusCode !== 200) {
          reject(new Error(`the upstream stats answered ${String(incoming.statusCode)}`));
          return;
        }
        try {
          resolve(JSON.parse(body).refund_arrivals);
        } catch (cause) {
          reject(new Error("the upstream stats are not JSON", { cause }));
        }
      });
    });
    outgoing.on("error", reject);
    outgoing.end();
  });
}

/** Sends at `rate` per second for `duration` seconds; latencies in ms from each request's due time. */
async function run({ origin, method, path, body, expected, execution }, duration) {
  const total = Math.round(rate * duration);
  const interval = 1000 / rate;
  const latencies = new Array(total);
  let failures = 0;
  const start = performance.now();
  const pending = [];
  for (let index = 0; index < total; index += 1) {
    const due = start + index * interval;
    const wait = due - performance.now();
    // Never early: a request sent before it was due would report less than its latency. A timer
    // never fires before its delay, so a late send is measured as late, as it should be.
    if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait));
    pending.push(
      send(origin, method, path, body).then((answer) => {
        latencies[index] = performance.now() - due;
        // A request that did not take its path (refused, or not governed) is a failure, not a sample.
        if (answer.status !== expected || answer.execution !== execution) failures += 1;
      }),
    );
  }
  await Promise.all(pending);
  return { latencies, failures, achieved: total / ((performance.now() - start) / 1000) };
}

function summary(latencies) {
  const sorted = [...latencies].sort((left, right) => left - right);
  const at = (quantile) =>
    sorted[Math.min(sorted.length - 1, Math.ceil(quantile * sorted.length) - 1)];
  const round = (value) => Math.round(value * 1000) / 1000;
  return {
    requests: sorted.length,
    p50_ms: round(at(0.5)),
    p90_ms: round(at(0.9)),
    p99_ms: round(at(0.99)),
    max_ms: round(sorted.at(-1)),
  };
}

const home = mkdtempSync(join(tmpdir(), "agentsafe-overhead-"));
const servers = await child([join(here, "Servers.mjs")], {}, (line) => {
  try {
    const parsed = JSON.parse(line);
    return typeof parsed.upstream === "string" ? parsed : undefined;
  } catch {
    return undefined;
  }
});
const { upstream, authority } = servers.value;
const port = 20_000 + Math.floor(Math.random() * 20_000);
const config = join(home, "agentsafe.yaml");
writeFileSync(
  config,
  [
    "version: 1",
    "gateway:",
    `  listen: "127.0.0.1:${String(port)}"`,
    `  upstream: "${upstream}"`,
    "authority:",
    "  mode: enforcement",
    "interception:",
    "  routes:",
    "    - path: /orders",
    "      action: order.create",
    "      methods: [POST]",
    "    - path: /refunds",
    "      action: refund.create",
    "      methods: [POST]",
    "",
  ].join("\n"),
);
const cli = join(root, "packages", "agentsafe", "dist", "Cli.js");
const gateway = await child(
  [cli, "proxy", "--config", config],
  {
    HOME: home,
    XDG_CONFIG_HOME: home,
    DECIONIS_API_KEY: "test-key",
    DECIONIS_API_URL: authority,
    DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
    DECIONIS_TENANT_ID: "00000000-0000-4000-8000-00000000000b",
  },
  (line) => (line.includes("READY") ? true : undefined),
);
const proxy = `http://127.0.0.1:${String(port)}`;
const order = '{"order_id":"synthetic-order-1","amount_minor":4200,"currency":"usd"}';
const refund = '{"refund_id":"synthetic-refund-1","amount_minor":4200,"currency":"usd"}';
const paths = [
  {
    name: "direct",
    origin: upstream,
    method: "POST",
    path: "/orders",
    body: order,
    expected: 201,
    execution: null,
  },
  {
    name: "passthrough",
    origin: proxy,
    method: "GET",
    path: "/orders/synthetic-order-1",
    body: undefined,
    expected: 200,
    execution: "PASSTHROUGH",
  },
  {
    name: "governed",
    origin: proxy,
    method: "POST",
    path: "/orders",
    body: order,
    expected: 201,
    execution: "FORWARDED",
  },
  {
    name: "refused",
    origin: proxy,
    method: "POST",
    path: "/refunds",
    body: refund,
    expected: 403,
    execution: "NOT_FORWARDED",
  },
];

const results = {};
try {
  for (const path of paths) {
    await run(path, warmup);
    const measured = await run(path, seconds);
    if (measured.failures > 0)
      throw new Error(
        `${path.name}: ${String(measured.failures)} requests did not take their path`,
      );
    results[path.name] = {
      ...summary(measured.latencies),
      failures: measured.failures,
      achieved_rate: Math.round(measured.achieved),
    };
    process.stderr.write(`${path.name.padEnd(12)} ${JSON.stringify(results[path.name])}\n`);
  }
  const arrivals = await refundArrivals(upstream);
  if (arrivals !== 0)
    throw new Error(`the refused write reached the upstream ${String(arrivals)} time(s)`);
} finally {
  agent.destroy();
  await stop(gateway.process);
  await stop(servers.process);
  rmSync(home, { recursive: true, force: true });
}

const added = (name) => Math.round((results[name].p50_ms - results.direct.p50_ms) * 1000) / 1000;
const report = {
  benchmark: "agentsafe-proxy-overhead/1",
  method:
    "open loop at a constant rate on loopback; latency from each request's due time; the upstream and the local Decionis double in a separate process; ALLOW for the governed write, BLOCK for the refused one",
  rate_per_second: rate,
  seconds,
  warmup_seconds: warmup,
  results,
  added_p50_ms: {
    passthrough: added("passthrough"),
    governed: added("governed"),
  },
  environment: {
    agentsafe: JSON.parse(readFileSync(join(root, "packages", "agentsafe", "package.json"), "utf8"))
      .version,
    commit: execFileSync("git", ["rev-parse", "--short=8", "HEAD"], { cwd: root })
      .toString()
      .trim(),
    node: process.version,
    platform: `${platform()} ${release()} ${arch()}`,
    cpu: cpus()[0]?.model ?? "unknown",
    cpus: cpus().length,
    memory_gib: Math.round(totalmem() / 2 ** 30),
  },
};
const text = `${JSON.stringify(report, null, 2)}\n`;
if (values.out === undefined) {
  process.stdout.write(text);
} else {
  mkdirSync(dirname(values.out), { recursive: true });
  writeFileSync(values.out, text);
}
// In GitHub Actions, the run's summary page shows the table.
if (process.env.GITHUB_STEP_SUMMARY !== undefined) {
  const rows = Object.entries(results).map(
    ([name, row]) =>
      `| ${name} | ${String(row.requests)} | ${String(row.p50_ms)} | ${String(row.p90_ms)} | ${String(row.p99_ms)} | ${String(row.max_ms)} |`,
  );
  appendFileSync(
    process.env.GITHUB_STEP_SUMMARY,
    [
      `### agentsafe proxy overhead, ${String(rate)} requests per second for ${String(seconds)} s`,
      "",
      "| Path | Requests | p50 ms | p90 ms | p99 ms | max ms |",
      "| ---- | -------: | -----: | -----: | -----: | -----: |",
      ...rows,
      "",
      `Added at p50: ${String(report.added_p50_ms.passthrough)} ms passing through, ${String(report.added_p50_ms.governed)} ms governed; a refused write answered in ${String(results.refused.p50_ms)} ms. ${report.environment.cpu}, ${String(report.environment.cpus)} CPUs, Node ${report.environment.node}, commit ${report.environment.commit}.`,
      "",
    ].join("\n"),
  );
}
