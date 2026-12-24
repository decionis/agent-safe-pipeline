import { describe, expect, it } from "vitest";
import { GATEWAY_COMMANDS, isGatewayCommand, runGatewayCommand } from "../../src/cli/Commands.js";
import { commandUsage, helpFor, usage } from "../../src/cli/Help.js";
import { packageVersion } from "../../src/Version.js";
import { fakeProcess } from "../support/GatewayHarness.js";

describe("the command dispatch", () => {
  it("knows its commands and no others", () => {
    for (const command of GATEWAY_COMMANDS) expect(isGatewayCommand(command)).toBe(true);
    expect(isGatewayCommand("serve")).toBe(false);
    expect(isGatewayCommand(undefined)).toBe(false);
  });

  it("prints the version and the usage", async () => {
    const version = fakeProcess();
    await runGatewayCommand("version", [], version);
    expect(version.out).toEqual([`${packageVersion()}\n`]);
    expect(version.exits).toEqual([0]);
    expect(packageVersion()).toMatch(/^\d+\.\d+\.\d+/);
    const help = fakeProcess();
    await runGatewayCommand("help", [], help);
    expect(help.out.join("")).toBe(usage(packageVersion()));
    expect(usage("9.9.9")).toContain("agentsafe 9.9.9");
    for (const name of [
      "init",
      "proxy",
      "run",
      "intercept",
      "status",
      "doctor",
      "test",
      "identity",
      "config",
      "login",
      "logout",
      "dossier",
      "version",
      "verify chain",
      "verify bundle",
      "serve",
      "probe-containment",
    ]) {
      expect(usage("1")).toContain(name);
    }
  });

  it("routes each command to its implementation", async () => {
    const init = fakeProcess();
    await runGatewayCommand("init", ["--config", "/work/a.yaml"], init);
    expect(init.stored.has("/work/a.yaml")).toBe(true);
    for (const command of ["proxy", "gateway", "run"] as const) {
      const io = fakeProcess();
      await runGatewayCommand(command, [], io);
      expect(io.exits).toEqual([2]);
      expect(io.err.join("")).toContain("upstream");
    }
    const intercept = fakeProcess();
    await runGatewayCommand("intercept", ["--nope"], intercept);
    expect(intercept.exits).toEqual([2]);
    const status = fakeProcess();
    await runGatewayCommand("status", [], status);
    expect(status.exits).toEqual([1]);
    const doctor = fakeProcess();
    await runGatewayCommand("doctor", ["--nope"], doctor);
    expect(doctor.exits).toEqual([2]);
    const identity = fakeProcess();
    await runGatewayCommand("identity", ["--nope"], identity);
    expect(identity.exits).toEqual([2]);
    const config = fakeProcess();
    await runGatewayCommand("config", ["--upstream", "http://localhost:1"], config);
    expect(config.exits).toEqual([0]);
    const login = fakeProcess({ lines: ["short"] });
    await runGatewayCommand("login", [], login);
    expect(login.exits).toEqual([1]);
    const logout = fakeProcess();
    await runGatewayCommand("logout", [], logout);
    expect(logout.exits).toEqual([0]);
    const dossier = fakeProcess();
    await runGatewayCommand("dossier", [], dossier);
    expect(dossier.exits).toEqual([2]);
    expect(dossier.err.join("")).toContain("dossier <dossier-id>");
  });
});

describe("a command's own help", () => {
  const lines = (text: string | null): string[] => (text ?? "").split("\n");

  it("prints mcp's lines, every continuation of them, and nothing of any other command", () => {
    const text = commandUsage("9.9.9", "mcp");
    const mcp = usage("9.9.9")
      .split("\n")
      .filter((_line, index, all) => {
        const start = all.findIndex((entry) => entry.startsWith("  mcp "));
        const end = all.findIndex((entry) => entry.startsWith("  connector "));
        return index >= start && index < end;
      });
    expect(lines(text)).toEqual([
      "agentsafe 9.9.9",
      "",
      ...mcp,
      "",
      "Every command: agentsafe help",
      "",
    ]);
    expect(text).toContain("--evidence-file PATH");
  });

  it("gathers every line of a command named more than once, and of a subcommand alone", () => {
    const test = lines(commandUsage("1", "test")).filter((line) => line.startsWith("  test"));
    expect(test).toHaveLength(3);
    expect(
      lines(commandUsage("1", "edge")).filter((line) => line.startsWith("  edge")),
    ).toHaveLength(5);
    expect(lines(commandUsage("1", "edge usage-key"))[2]).toMatch(/^ {2}edge usage-key /);
    expect(lines(commandUsage("1", "edge usage-key"))[3]).toBe("");
    expect(lines(commandUsage("1", "logout"))[2]).toMatch(/^ {2}login \| logout /);
  });

  it("knows the commands spelled two ways", () => {
    expect(commandUsage("1", "gateway")).toBe(commandUsage("1", "proxy"));
    expect(commandUsage("1", "verify-chain")).toBe(commandUsage("1", "verify chain"));
    expect(commandUsage("1", "verify-bundle")).toBe(commandUsage("1", "verify bundle"));
    expect(commandUsage("1", "verify-intent")).toBe(commandUsage("1", "verify intent"));
    expect(commandUsage("1", "verify-acceptance")).toBe(commandUsage("1", "verify acceptance"));
    expect(lines(commandUsage("1", "verify-acceptance"))[2]).toMatch(/^ {2}verify acceptance /);
  });

  it("adds the shared options to the commands that take them, and to no other", () => {
    for (const command of ["proxy", "run", "status", "doctor", "config"]) {
      const text = lines(commandUsage("1", command));
      expect(text.slice(-11, -2)).toEqual([
        "",
        "Options shared by proxy, run, status, doctor and config:",
        "  --config <file>  --upstream <url>  --port <n>  --listen <host:port>",
        "  --mode <SHADOW|ENFORCEMENT>  --failure-policy <failClosed|failOpen>",
        "  --authority <local|decionis|edge>  --verbose  --json",
        "  --policy-bundle <file>  --trust-jwks <file>  (your own signed policy; no Decionis key)",
        "",
        "Precedence: flags, then environment, then the file, then defaults.",
        "",
      ]);
    }
    expect(commandUsage("1", "mcp")).not.toContain("Options shared by");
  });

  it("reads a command's name from its own line only, up to the gap before its description", () => {
    const text = [
      "agentsafe 1",
      "Note:  mcp  is not a command line",
      "  mcp",
      "  run  start | stop the gateway",
      "                       again",
    ].join("\n");
    expect(lines(commandUsage("1", "mcp", text)).slice(2, -3)).toEqual(["  mcp"]);
    expect(lines(commandUsage("1", "run", text)).slice(2, 4)).toEqual([
      "  run  start | stop the gateway",
      "                       again",
    ]);
    expect(commandUsage("1", "stop", text)).toBeNull();
  });

  it("names no command the usage does not", () => {
    expect(commandUsage("1", "nothing")).toBeNull();
    expect(commandUsage("1", "mc")).toBeNull();
  });

  it("answers --help and -h before any --, and only then", () => {
    expect(helpFor("1", "mcp", ["--help"])).toBe(commandUsage("1", "mcp"));
    expect(helpFor("1", "mcp", ["--mode", "SHADOW", "-h"])).toBe(commandUsage("1", "mcp"));
    expect(helpFor("1", "mcp", ["--mode", "SHADOW", "--", "node", "s.js", "--help"])).toBeNull();
    expect(helpFor("1", "mcp", ["--mode", "SHADOW"])).toBeNull();
    expect(helpFor("1", "test", ["-h"])).toBe(commandUsage("1", "test"));
    expect(helpFor("1", "proxy", ["--help"])).toBe(commandUsage("1", "proxy"));
    expect(helpFor("1", "edge", ["usage-report", "--help"])).toBe(
      commandUsage("1", "edge usage-report"),
    );
    expect(helpFor("1", "edge", ["nothing", "--help"])).toBe(commandUsage("1", "edge"));
    expect(helpFor("1", "nothing", ["--help"])).toBeNull();
  });

  it("prints a named command's lines for agentsafe help <command>, and all of them otherwise", async () => {
    const named = fakeProcess();
    await runGatewayCommand("help", ["verify", "chain"], named);
    expect(named.out.join("")).toBe(commandUsage(packageVersion(), "verify chain"));
    expect(named.exits).toEqual([0]);
    for (const argv of [["nothing"], ["--config"]]) {
      const all = fakeProcess();
      await runGatewayCommand("help", argv, all);
      expect(all.out.join("")).toBe(usage(packageVersion()));
    }
  });
});
