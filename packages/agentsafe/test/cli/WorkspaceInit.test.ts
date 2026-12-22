import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { parse } from "yaml";
import { nodeFiles } from "../../src/cli/CliProcess.js";
import { runGatewayCommand } from "../../src/cli/Commands.js";
import { credentialsPath, writeCredentials } from "../../src/cli/Credentials.js";
import { GatewayConfigLoader } from "../../src/gateway/GatewayConfig.js";
import { fakeProcess } from "../support/GatewayHarness.js";

const org = "11111111-1111-4111-8111-111111111111";
const key = "synthetic-test-key";
const env = { DECIONIS_API_KEY: key, DECIONIS_API_URL: "https://authority.example" };
const output = "/work/agentsafe.workspace.yaml";
const args = ["--workspace-default"];

describe("agentsafe init --workspace-default", () => {
  it.each(["SHADOW", "ENFORCEMENT"])(
    "pins %s to a fresh config with only one authenticated read",
    async (mode) => {
      const fetch = vi
        .fn<typeof globalThis.fetch>()
        .mockResolvedValue(Response.json({ org_id: org, mode }));
      const io = fakeProcess({ env, fetch });
      await runGatewayCommand("init", args, io);
      expect(io.exits).toEqual([]);
      expect(fetch).toHaveBeenCalledExactlyOnceWith(
        env.DECIONIS_API_URL + "/v1/authority/workspace-mode",
        {
          method: "GET",
          headers: { authorization: "Bearer " + key, accept: "application/json" },
          redirect: "error",
          signal: expect.any(AbortSignal),
        },
      );
      const text = io.stored.get(output)?.text ?? "";
      expect(io.stored.has("/work/agentsafe.yaml")).toBe(false);
      expect(text + io.out.join("") + io.err.join("")).not.toContain(key);
      const file = parse(text) as unknown;
      const config = GatewayConfigLoader.load({
        env: { DECIONIS_API_KEY: key },
        file,
        version: "1",
      });
      expect(config.authority).toMatchObject({
        kind: "DECIONIS",
        mode,
        tenantId: org,
        endpoint: env.DECIONIS_API_URL,
      });
      expect(
        GatewayConfigLoader.load({
          env: { DECIONIS_API_KEY: key, AGENTSAFE_MODE: "shadow" },
          file,
          version: "1",
        }).authority.mode,
      ).toBe("SHADOW");
      expect(fetch).toHaveBeenCalledTimes(1);
    },
  );

  it.each([
    ["--mode", "shadow"],
    ["--force"],
    ["--config", "/work/agentsafe.yaml"],
    ["--config", "/work/existing.yaml"],
  ])("preserves existing choices and files for %j", async (...options) => {
    const fetch = vi.fn<typeof globalThis.fetch>();
    const io = fakeProcess({ env, fetch, files: { "/work/existing.yaml": "keep" } });
    await runGatewayCommand("init", [...args, ...options], io);
    expect(io.exits[0]).toBeGreaterThan(0);
    expect(fetch).not.toHaveBeenCalled();
    expect([...io.stored.keys()]).toEqual(["/work/existing.yaml"]);
    expect(io.stored.get("/work/existing.yaml")?.text).toBe("keep");
  });

  it.each([
    () => Promise.reject(new Error("network " + key)),
    () => Promise.resolve(new Response(key, { status: 403 })),
    () => Promise.resolve(new Response(null, { status: 503 })),
    () => Promise.resolve(Response.json({ org_id: org, mode: "UNKNOWN" })),
    () =>
      Promise.resolve(
        Response.json({ org_id: "33333333-3333-4333-8333-333333333333", mode: "ENFORCEMENT" }),
      ),
    () => Promise.resolve(new Response("x".repeat(4097))),
  ])("leaves no config on lookup failure, malformed data or a foreign workspace", async (fetch) => {
    const io = fakeProcess({ env: { ...env, DECIONIS_TENANT_ID: org }, fetch });
    await runGatewayCommand("init", args, io);
    expect(io.exits).toEqual([1]);
    expect(io.stored.size).toBe(0);
    expect(io.err.join("")).not.toContain(key);
  });

  it("uses a stored login only at its HTTPS origin and keeps provisional keys shadow-only", async () => {
    const fetch = vi
      .fn<typeof globalThis.fetch>()
      .mockResolvedValueOnce(Response.json({ org_id: org, mode: "ENFORCEMENT" }))
      .mockResolvedValueOnce(Response.json({ org_id: org, mode: "SHADOW" }));
    const io = fakeProcess({ fetch });
    writeCredentials(io, {
      apiKey: key,
      endpoint: env.DECIONIS_API_URL,
      tenantId: org,
      provisional: true,
    });
    await runGatewayCommand("init", args, {
      ...io,
      env: { DECIONIS_API_URL: "https://other.example" },
    });
    await runGatewayCommand("init", args, { ...io, env: { DECIONIS_API_URL: "http://localhost" } });
    expect(fetch).not.toHaveBeenCalled();
    await runGatewayCommand("init", args, io);
    expect([...io.stored.keys()]).toEqual([credentialsPath(io)]);
    await runGatewayCommand("init", args, io);
    expect(io.stored.get(output)?.text).toContain("mode: shadow");
  });

  it("requires a mounted key in production and never replaces a file raced into place", async () => {
    const directory = mkdtempSync(join(tmpdir(), "agentsafe-workspace-test-"));
    try {
      const secret = join(directory, "key");
      const target = join(directory, "new.yaml");
      writeFileSync(secret, key, { mode: 0o600 });
      const files = nodeFiles();
      const fetch = vi.fn<typeof globalThis.fetch>().mockImplementation(async () => {
        symlinkSync(secret, target);
        return Response.json({ org_id: org, mode: "SHADOW" });
      });
      const io = { ...fakeProcess({ env: { ...env, NODE_ENV: "production" }, fetch }), files };
      await runGatewayCommand("init", [...args, "--config", target], io);
      expect(fetch).not.toHaveBeenCalled();
      await runGatewayCommand("init", [...args, "--config", target], {
        ...io,
        env: { NODE_ENV: "production", DECIONIS_API_KEY_FILE: secret },
      });
      expect(fetch).toHaveBeenCalledTimes(1);
      expect(io.exits).toEqual([1, 1]);
      expect(readFileSync(target, "utf8")).toBe(key);
      expect(() => files.create?.(target, "replacement")).toThrow();
      expect(readFileSync(secret, "utf8")).toBe(key);
      const fresh = join(directory, "fresh.yaml");
      files.create?.(fresh, "complete");
      expect(readFileSync(fresh, "utf8")).toBe("complete");
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});
