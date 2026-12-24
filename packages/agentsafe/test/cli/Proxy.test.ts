import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  GatewayConfigError,
  GatewayConfigLoader,
  loopbackUpstream,
} from "../../src/gateway/GatewayConfig.js";
import { ConfigFileError } from "../../src/cli/ConfigFile.js";
import {
  DEMO_ENFORCING,
  demoEnforcementRefusal,
  explainRefusal,
  gatewayFlags,
  refusalLine,
  resolveGateway,
  runProxy,
  speaksJson,
} from "../../src/cli/Proxy.js";
import { parseArguments } from "../../src/cli/Arguments.js";
import { closedPort, startOnFreePorts } from "../support/Environment.js";
import { fakeProcess, UpstreamDouble, LOOPBACK_ORIGIN } from "../support/GatewayHarness.js";

const TENANT_ID = "00000000-0000-4000-8000-000000000009";
const settle = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 50));

describe("agentsafe proxy", () => {
  const upstream = new UpstreamDouble();
  beforeAll(() => upstream.start());
  afterAll(() => upstream.stop());

  it("resolves the configuration from flags, environment, file and the stored login", () => {
    const io = fakeProcess({
      env: { AGENTSAFE_MODE: "shadow" },
      files: {
        "/work/agentsafe.yaml": "version: 1\ngateway:\n  upstream: https://api.example\n",
        "/home/synthetic/.config/agentsafe/credentials.json": JSON.stringify({
          version: 1,
          decionis: {
            apiKey: "synthetic-login-key-aaaaaaaa",
            tenantId: TENANT_ID,
            endpoint: null,
          },
        }),
      },
    });
    const parsed = parseArguments(
      [
        "--port",
        "9001",
        "--verbose",
        "--json",
        "--failure-policy",
        "failOpen",
        "--authority",
        "decionis",
        "--listen",
        "127.0.0.1:9002",
        "--mode",
        "enforcement",
      ],
      {
        valued: ["port", "failure-policy", "authority", "listen", "mode"],
        flags: ["verbose", "json"],
      },
    );
    expect(gatewayFlags(parsed)).toEqual({
      port: 9001,
      verbose: true,
      json: true,
      failurePolicy: "failOpen",
      authority: "decionis",
      listen: "127.0.0.1:9002",
      mode: "enforcement",
    });
    const resolved = resolveGateway(io, parseArguments([], { valued: [], flags: [] }));
    expect(resolved.configPath).toBe("/work/agentsafe.yaml");
    expect(resolved.config.authority).toMatchObject({
      kind: "DECIONIS",
      mode: "SHADOW",
      tenantId: TENANT_ID,
    });
    expect(resolved.env["DECIONIS_API_KEY"]).toBe("synthetic-login-key-aaaaaaaa");
    const own = fakeProcess({
      env: { DECIONIS_API_KEY: "synthetic-env-key", DECIONIS_TENANT_ID: TENANT_ID },
      files: {
        "/home/synthetic/.config/agentsafe/credentials.json": JSON.stringify({
          version: 1,
          decionis: { apiKey: "synthetic-login-key-aaaaaaaa", tenantId: null, endpoint: null },
        }),
      },
    });
    expect(
      resolveGateway(
        own,
        parseArguments(["--upstream", "https://api.example"], { valued: ["upstream"], flags: [] }),
      ).env["DECIONIS_API_KEY"],
    ).toBe("synthetic-env-key");
  });

  it("explains every refusal on one line that names the setting", () => {
    expect(explainRefusal(new GatewayConfigError("CONFIG_MISSING", "DECIONIS_API_KEY"))).toContain(
      "agentsafe login",
    );
    expect(explainRefusal(new GatewayConfigError("CONFIG_MISSING", "upstream"))).toContain(
      "--upstream http://localhost:3000",
    );
    expect(
      explainRefusal(new GatewayConfigError("CONFIG_INVALID", "PORT", "an integer")),
    ).toContain("CONFIG_INVALID: PORT (an integer)");
    expect(explainRefusal(new ConfigFileError("CONFIG_FILE_NOT_YAML", "/x.yaml"))).toContain(
      "CONFIG_FILE_NOT_YAML: /x.yaml",
    );
    expect(explainRefusal(new Error("OTHER"))).toContain("OTHER");
    expect(explainRefusal("string")).toContain("UNKNOWN");
  });

  it("starts, prints the banner, governs a request, and stops on a signal", async () => {
    const {
      ports: { port },
      started: io,
    } = await startOnFreePorts(["port"], async ({ port }) => {
      const attempt = fakeProcess();
      await runProxy(attempt, ["--upstream", upstream.baseUrl, "--port", String(port), "--json"]);
      return attempt;
    });
    expect(io.exits).toEqual([]);
    const banner = JSON.parse(io.out[0] ?? "{}") as Record<string, unknown>;
    expect(banner).toMatchObject({
      event: "GATEWAY_STARTED",
      gateway: `${LOOPBACK_ORIGIN}:${port}`,
      mode: "ENFORCEMENT",
    });
    const response = await fetch(`${LOOPBACK_ORIGIN}:${port}/payments`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: '{"amount": 1}',
    });
    expect(response.status).toBe(201);
    expect(response.headers.get("agentsafe-decision")).toBe("ALLOW");
    expect([...io.signals.keys()]).toEqual(["SIGTERM", "SIGINT"]);
    io.signals.get("SIGTERM")?.();
    io.signals.get("SIGINT")?.();
    for (let attempt = 0; attempt < 40 && io.exits.length === 0; attempt += 1) await settle();
    expect(io.exits).toEqual([0]);
    expect(io.out.at(-1)).toContain('"event":"GATEWAY_STOPPED"');
    await expect(fetch(`${LOOPBACK_ORIGIN}:${port}/_agentsafe/healthz`)).rejects.toThrow();
  });

  it("refuses as one JSON line where a log pipeline listens, in the executor's own shape", async () => {
    const production = fakeProcess({ env: { NODE_ENV: "production" } });
    await runProxy(production, []);
    expect(production.exits).toEqual([2]);
    expect(JSON.parse(production.err.join(""))).toEqual({
      event: "REFUSED_TO_START",
      reason: "CONFIG_MISSING: upstream (--upstream, AGENTSAFE_UPSTREAM or gateway.upstream)",
    });
    const asked = fakeProcess();
    await runProxy(asked, [
      "--json",
      "--upstream",
      upstream.baseUrl,
      "--listen",
      `127.0.0.1:${new URL(upstream.baseUrl).port}`,
    ]);
    expect(asked.exits).toEqual([1]);
    expect((JSON.parse(asked.err.join("")) as { reason: string }).reason).toContain("EADDRINUSE");
    expect(speaksJson(fakeProcess({ env: { AGENTSAFE_LOG_FORMAT: "JSON" } }), [])).toBe(true);
    expect(speaksJson(fakeProcess(), [])).toBe(false);
    expect(JSON.parse(refusalLine("x"))).toEqual({ event: "REFUSED_TO_START", reason: "UNKNOWN" });
    expect(JSON.parse(refusalLine(new ConfigFileError("CONFIG_FILE_NOT_YAML", "/f")))).toEqual({
      event: "REFUSED_TO_START",
      reason: "CONFIG_FILE_NOT_YAML: /f",
    });
  });

  it("refuses to start on a bad argument, a bad configuration, or a port that is taken", async () => {
    const argument = fakeProcess();
    await runProxy(argument, ["--upstream"]);
    expect(argument.exits).toEqual([2]);
    expect(argument.err.join("")).toContain("VALUE_REQUIRED");
    const config = fakeProcess();
    await runProxy(config, []);
    expect(config.exits).toEqual([2]);
    expect(config.err.join("")).toContain("CONFIG_MISSING: upstream");
    const taken = fakeProcess();
    await runProxy(taken, [
      "--upstream",
      upstream.baseUrl,
      "--listen",
      `127.0.0.1:${new URL(upstream.baseUrl).port}`,
    ]);
    expect(taken.exits).toEqual([1]);
    expect(taken.err.join("")).toContain("EADDRINUSE");
    expect(taken.err.join("")).toContain("--port");
  });

  it("explains an upstream given without its scheme with a whole URL", async () => {
    const example = "\n\nGive the whole URL, e.g. --upstream http://localhost:4100\n";
    const io = fakeProcess();
    await runProxy(io, ["--upstream", "localhost:4100"]);
    expect(io.exits).toEqual([2]);
    expect(io.err.join("")).toBe(
      `AgentSafe refused to start.\n\nCONFIG_INVALID: upstream (http or https)${example}`,
    );
    expect(
      explainRefusal(
        new GatewayConfigError("CONFIG_INVALID", "upstream", "an absolute http(s) URL"),
      ),
    ).toContain(example);
    // A URL refused for its host, or another setting refused for its form, gets no example.
    expect(
      explainRefusal(
        new GatewayConfigError(
          "CONFIG_INVALID",
          "upstream",
          "plain http off loopback needs gateway.upstreamInsecure: true",
        ),
      ),
    ).not.toContain("e.g.");
    expect(
      explainRefusal(new GatewayConfigError("CONFIG_INVALID", "authority", "http or https")),
    ).not.toContain("e.g.");
    expect(
      explainRefusal(new GatewayConfigError("CONFIG_MISSING", "upstream", "http or https")),
    ).not.toContain("e.g.");
  });

  it("knows loopback upstreams: localhost, 127.0.0.0/8 and ::1, and nothing that only looks like one", () => {
    for (const url of [
      "http://localhost:4100",
      "http://LOCALHOST",
      "http://127.0.0.1:3000",
      "https://127.10.20.30",
      "https://127.1",
      "http://[::1]:8080",
    ]) {
      expect(loopbackUpstream(url), url).toBe(true);
    }
    for (const url of [
      "https://api.example",
      "https://localhost.example",
      "https://127.0.0.1.example",
      "https://a127.0.0.1.example",
      "https://192.0.2.127",
      "https://10.0.0.1",
      "https://[2001:db8::1]",
    ]) {
      expect(loopbackUpstream(url), url).toBe(false);
    }
  });

  it("keeps the demo authority's synthetic policy from enforcing in front of a real service", async () => {
    const refusal =
      "AgentSafe refused to start.\n\nPROXY_AUTHORITY_DEMO_ENFORCING: authority.mode (the local demo authority's synthetic policy enforces only in front of a loopback stand-in)\n\nConnect Decionis to enforce (agentsafe login), enforce your own signed policy (agentsafe policy init, then policy sign and --policy-bundle), or run --mode SHADOW to see what it would decide while every request goes through.\n";
    // Enforcement is the demo authority's default: the refusal covers it unasked.
    const implicit = fakeProcess();
    await runProxy(implicit, ["--upstream", "https://api.your-service.example"]);
    expect(implicit.exits).toEqual([2]);
    expect(implicit.out).toEqual([]);
    expect(implicit.err.join("")).toBe(refusal);
    const asked = fakeProcess();
    await runProxy(asked, ["--upstream", "https://api.example", "--mode", "enforcement"]);
    expect(asked.exits).toEqual([2]);
    expect(asked.err.join("")).toBe(refusal);
    const environment = fakeProcess({
      env: { AGENTSAFE_UPSTREAM: "https://api.example", AGENTSAFE_MODE: "enforcement" },
    });
    await runProxy(environment, []);
    expect(environment.exits).toEqual([2]);
    expect(environment.err.join("")).toBe(refusal);
    const file = fakeProcess({
      files: {
        "/work/agentsafe.yaml":
          "version: 1\ngateway:\n  upstream: https://api.example\nauthority:\n  mode: enforcement\n",
      },
    });
    await runProxy(file, ["--json"]);
    expect(file.exits).toEqual([2]);
    expect(JSON.parse(file.err.join(""))).toEqual({
      event: "REFUSED_TO_START",
      reason: `${DEMO_ENFORCING}: authority.mode (the local demo authority's synthetic policy enforces only in front of a loopback stand-in)`,
    });
  });

  it("refuses the demo's enforcement only off loopback, only in enforcement, only for the demo authority", () => {
    const load = (env: Record<string, string>) =>
      GatewayConfigLoader.load({ env, version: "0.0.0" });
    const refused = demoEnforcementRefusal(load({ AGENTSAFE_UPSTREAM: "https://api.example" }));
    expect(refused).toBeInstanceOf(GatewayConfigError);
    expect(refused).toMatchObject({ code: DEMO_ENFORCING, setting: "authority.mode" });
    for (const upstream of [
      "http://localhost:4100",
      "http://127.0.0.1:4100",
      "https://127.0.0.2",
      "http://[::1]:4100",
    ]) {
      expect(demoEnforcementRefusal(load({ AGENTSAFE_UPSTREAM: upstream })), upstream).toBeNull();
    }
    expect(
      demoEnforcementRefusal(
        load({ AGENTSAFE_UPSTREAM: "https://api.example", AGENTSAFE_MODE: "shadow" }),
      ),
    ).toBeNull();
    expect(
      demoEnforcementRefusal(
        load({
          AGENTSAFE_UPSTREAM: "https://api.example",
          AGENTSAFE_MODE: "enforcement",
          DECIONIS_API_KEY: "synthetic-decionis-key-aaaaaaaa",
          DECIONIS_TENANT_ID: TENANT_ID,
        }),
      ),
    ).toBeNull();
  });

  it("starts in shadow in front of a real service without a key, changing nothing", async () => {
    const { started: io } = await startOnFreePorts(["port"], async ({ port }) => {
      const attempt = fakeProcess();
      await runProxy(attempt, [
        "--upstream",
        "https://api.example",
        "--mode",
        "shadow",
        "--port",
        String(port),
        "--json",
      ]);
      return attempt;
    });
    expect(io.exits).toEqual([]);
    expect(JSON.parse(io.out[0] ?? "{}")).toMatchObject({
      event: "GATEWAY_STARTED",
      upstream: "https://api.example",
      mode: "SHADOW",
      authority: "local/demo (synthetic policy on loopback; not Decionis)",
    });
    io.signals.get("SIGTERM")?.();
    for (let attempt = 0; attempt < 40 && io.exits.length === 0; attempt += 1) await settle();
    expect(io.exits).toEqual([0]);
  });

  it("refuses to start when the secrets it needs cannot be opened", async () => {
    const io = fakeProcess({
      env: { DECIONIS_API_KEY_FILE: "/run/secrets/missing", DECIONIS_TENANT_ID: TENANT_ID },
    });
    await runProxy(io, ["--upstream", "https://api.example", "--port", String(await closedPort())]);
    expect(io.exits).toEqual([1]);
    expect(io.err.join("")).toContain("DECIONIS_API_KEY");
  });
});
