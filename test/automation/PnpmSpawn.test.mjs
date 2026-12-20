import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { quoteForCmd, spawnPnpm } from "../../scripts/PnpmSpawn.mjs";

describe("spawning pnpm", () => {
  it("starts pnpm and reports its version", () => {
    // On Windows this is the case that used to fail: node refuses to start a .cmd without a shell.
    const result = spawnPnpm(["--version"], { encoding: "utf8" });
    assert.equal(result.error, undefined);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout.trim(), /^\d+\.\d+\.\d+$/u);
  });

  it("delivers an argument with a space as one argument", () => {
    const result = spawnPnpm(
      ["exec", "node", "-p", "process.argv.slice(1).join('|')", "--", "a b", "c"],
      { encoding: "utf8" },
    );
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), "a b|c");
  });

  it("leaves a plain argument alone and quotes what cmd.exe would split", () => {
    assert.equal(quoteForCmd("--check"), "--check");
    assert.equal(quoteForCmd("@decionis/agent-safe-pipeline"), "@decionis/agent-safe-pipeline");
    assert.equal(quoteForCmd("docs/my file.md"), '"docs/my file.md"');
    assert.equal(quoteForCmd("a&b.md"), '"a&b.md"');
    assert.equal(quoteForCmd('a"b'), '"a""b"');
  });
});
