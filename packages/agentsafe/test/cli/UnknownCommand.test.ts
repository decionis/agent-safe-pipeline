import { describe, expect, it } from "vitest";
import {
  closestCommand,
  editDistance,
  refuseUnknownCommand,
  unknownCommandMessage,
} from "../../src/cli/UnknownCommand.js";
import { fakeProcess } from "../support/GatewayHarness.js";

const COMMANDS = ["proxy", "status", "test", "login", "logout", "mcp", "verify"];

describe("an unknown command", () => {
  it("counts the steps between two words, a swap of neighbours as one", () => {
    expect(editDistance("", "")).toBe(0);
    expect(editDistance("", "test")).toBe(4);
    expect(editDistance("test", "")).toBe(4);
    expect(editDistance("test", "test")).toBe(0);
    expect(editDistance("tset", "test")).toBe(1);
    expect(editDistance("tes", "test")).toBe(1);
    expect(editDistance("tests", "test")).toBe(1);
    expect(editDistance("text", "test")).toBe(1);
    expect(editDistance("ab", "ba")).toBe(1);
    expect(editDistance("abc", "ca")).toBe(3);
    expect(editDistance("stauts", "status")).toBe(1);
    expect(editDistance("kitten", "sitting")).toBe(3);
  });

  it("suggests the closest command a slip away, and none when nothing is close", () => {
    expect(closestCommand("tset", COMMANDS)).toBe("test");
    expect(closestCommand("TSET", COMMANDS)).toBe("test");
    expect(closestCommand("stauts", COMMANDS)).toBe("status");
    expect(closestCommand("prxy", COMMANDS)).toBe("proxy");
    // Two steps are a slip in a longer word, not in a short one.
    expect(closestCommand("statsu", COMMANDS)).toBe("status");
    expect(closestCommand("loggot", COMMANDS)).toBe("logout");
    expect(closestCommand("mxx", COMMANDS)).toBeNull();
    expect(closestCommand("lgo", COMMANDS)).toBeNull();
    expect(closestCommand("deploy", COMMANDS)).toBeNull();
    expect(closestCommand("", COMMANDS)).toBeNull();
    // The nearer wins over the first, and the first of equals wins.
    expect(closestCommand("logot", ["login", "logout"])).toBe("logout");
    expect(closestCommand("logn", ["login", "logon"])).toBe("login");
  });

  it("says what was typed, the likely command, and where the list is", () => {
    expect(unknownCommandMessage("tset", COMMANDS, "agentsafe")).toBe(
      "Unknown command 'tset'. Did you mean 'test'? Run 'agentsafe help' for the list.\n",
    );
    expect(unknownCommandMessage("deploy", COMMANDS, "npx @decionis/agentsafe")).toBe(
      "Unknown command 'deploy'. Run 'npx @decionis/agentsafe help' for the list.\n",
    );
  });

  it("refuses with exit 2: a sentence for a person, the stable JSON line where JSON is spoken", () => {
    const person = fakeProcess();
    refuseUnknownCommand(person, ["tset"], "tset", ["proxy"], ["test", "proxy"]);
    expect(person.exits).toEqual([2]);
    expect(person.out).toEqual([]);
    expect(person.err.join("")).toBe(
      "Unknown command 'tset'. Did you mean 'test'? Run 'agentsafe help' for the list.\n",
    );
    const alone = fakeProcess();
    refuseUnknownCommand(alone, ["tset"], "tset", ["test"]);
    expect(alone.err.join("")).toContain("Did you mean 'test'?");
    const asked = fakeProcess();
    refuseUnknownCommand(asked, ["tset", "--json"], "tset", ["proxy", "test"], ["help"]);
    expect(asked.exits).toEqual([2]);
    expect(asked.err.join("")).toBe(
      `${JSON.stringify({ event: "UNKNOWN_COMMAND", command: "tset", commands: ["proxy", "test"] })}\n`,
    );
    const logged = fakeProcess({ env: { AGENTSAFE_LOG_FORMAT: "json" } });
    refuseUnknownCommand(logged, ["tset"], "tset", ["test"]);
    expect(JSON.parse(logged.err.join(""))).toEqual({
      event: "UNKNOWN_COMMAND",
      command: "tset",
      commands: ["test"],
    });
  });
});
