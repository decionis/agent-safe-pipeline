import { describe, expect, it } from "vitest";
import { runInit } from "../../src/cli/Init.js";
import { INSTALLED_COMMAND, NPX_COMMAND, invocationCommand } from "../../src/cli/Invocation.js";
import { fakeProcess } from "../support/GatewayHarness.js";

describe("the command a Next: line names", () => {
  it("says agentsafe from every installed form", () => {
    expect(invocationCommand({}, "/opt/homebrew/Cellar/agentsafe/0.9.0/bin/agentsafe")).toBe(
      INSTALLED_COMMAND,
    );
    expect(invocationCommand({}, "/usr/lib/node_modules/@decionis/agentsafe/dist/Cli.js")).toBe(
      INSTALLED_COMMAND,
    );
    expect(invocationCommand({ npm_command: "run-script" }, undefined)).toBe(INSTALLED_COMMAND);
  });

  it("says npx @decionis/agentsafe when npm fetched the package or ran it through exec", () => {
    expect(
      invocationCommand(
        {},
        "/home/dev/.npm/_npx/1a2b3c/node_modules/@decionis/agentsafe/dist/Cli.js",
      ),
    ).toBe(NPX_COMMAND);
    expect(
      invocationCommand(
        {},
        "C:\\Users\\dev\\AppData\\Local\\npm-cache\\_npx\\1a2b3c\\node_modules\\@decionis\\agentsafe\\dist\\Cli.js",
      ),
    ).toBe(NPX_COMMAND);
    expect(invocationCommand({ npm_command: "exec" }, "/work/node_modules/.bin/agentsafe")).toBe(
      NPX_COMMAND,
    );
  });

  it("carries into what init prints next", () => {
    const io = fakeProcess({ env: { npm_command: "exec" } });
    runInit(io, ["--port", "8099"]);
    expect(io.out.join("")).toContain("  npx @decionis/agentsafe proxy --config ");
  });
});
