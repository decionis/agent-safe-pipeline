import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { describe, it } from "node:test";
import { parse } from "yaml";
import { lockfileSections, mutationScope, specifiers } from "../../scripts/MutationScope.mjs";

/** A small repository: one guarded file, what it imports, a test of it, and bystanders. */
const files = {
  "packages/core/src/Guard.ts": 'import { helper } from "./Helper.js";\nexport const guard = 1;',
  "packages/core/src/Helper.ts": 'import { z } from "zod";\nexport const helper = 1;',
  "packages/core/src/Other.ts": "export const other = 1;",
  "packages/core/test/Guard.test.ts":
    'import { guard } from "../src/Guard.js";\nimport { fixture } from "./support/Fixture.js";',
  "packages/core/test/support/Fixture.ts": "export const fixture = 1;",
  "packages/core/test/Other.test.ts": 'import { other } from "../src/Other.js";',
  "packages/edge/src/Guard.ts": 'import { thing } from "@example/core";\nexport const edge = 1;',
  "packages/edge/test/Guard.test.ts": 'import { edge } from "../src/Guard.js";',
  "docs/page.md": "# A page",
};
const read = (path) => files[path] ?? null;
const workspaces = { "@example/core": "packages/core", "@example/edge": "packages/edge" };
const tests = (directory) =>
  Object.keys(files).filter(
    (path) => path.startsWith(`${directory}/test/`) && path.endsWith(".test.ts"),
  );

function scope(directory, changed, lockfile) {
  return mutationScope({
    directory,
    mutate: ["src/Guard.ts"],
    changed,
    tests: tests(directory),
    read,
    workspaces,
    lockfile,
  });
}

describe("MutationScope", () => {
  it("reads static, dynamic, side-effect and re-export specifiers", () => {
    assert.deepEqual(
      specifiers(
        'import a from "./a.js";\nimport {\n  b,\n} from "../b.js";\nexport * from "./c.js";\nimport "./d.js";\nconst e = await import("./e.js");',
      ),
      ["./a.js", "../b.js", "./c.js", "./d.js", "./e.js"],
    );
  });

  it("runs for the guarded file, what it imports, its tests and what they import", () => {
    for (const path of [
      "packages/core/src/Guard.ts",
      "packages/core/src/Helper.ts",
      "packages/core/test/Guard.test.ts",
      "packages/core/test/support/Fixture.ts",
    ]) {
      const decision = scope("packages/core", [path]);
      assert.equal(decision.run, true, path);
      assert.match(decision.reason, /is what the gate tests/);
    }
  });

  it("skips what the gate does not depend on", () => {
    const decision = scope("packages/core", [
      "docs/page.md",
      "packages/core/src/Other.ts",
      "packages/core/test/Other.test.ts",
    ]);
    assert.equal(decision.run, false);
    assert.match(decision.reason, /none of the 3 changed files/);
  });

  it("follows a guarded file into the workspace package it imports by name", () => {
    assert.equal(scope("packages/edge", ["packages/core/src/Other.ts"]).run, true);
    assert.equal(scope("packages/edge", ["packages/core/test/Other.test.ts"]).run, false);
  });

  it("runs for the gate's own files, and for a deleted file in the package", () => {
    for (const path of [
      ".github/workflows/deploy.yml",
      "scripts/MutationShard.mjs",
      "scripts/MutationScope.mjs",
      "packages/core/stryker.config.mjs",
      "packages/core/vitest.config.ts",
      "packages/core/package.json",
    ]) {
      assert.equal(scope("packages/core", [path]).run, true, path);
    }
    assert.equal(scope("packages/core", ["packages/edge/package.json"]).run, false);
    const deleted = scope("packages/core", ["packages/core/test/Removed.test.ts"]);
    assert.equal(deleted.run, true);
    assert.match(deleted.reason, /was deleted/);
  });

  it("runs for the lockfile only where the gate resolves through it", () => {
    const lock = ["pnpm-lock.yaml"];
    assert.equal(scope("packages/core", lock, ["importers:examples/demo"]).run, false);
    assert.equal(scope("packages/core", lock, ["importers:packages/core"]).run, true);
    assert.equal(scope("packages/core", lock, ["importers:."]).run, true);
    assert.equal(scope("packages/core", lock, ["snapshots"]).run, true);
    assert.equal(scope("packages/edge", lock, ["importers:packages/core"]).run, true);
    // A lockfile whose sections could not be read runs the gate.
    assert.equal(scope("packages/core", lock, undefined).run, true);
  });

  it("runs when the change could not be listed", () => {
    const decision = scope("packages/core", []);
    assert.equal(decision.run, true);
    assert.match(decision.reason, /could not be listed/);
  });

  it("names the section of every lockfile line", () => {
    const text = [
      "lockfileVersion: '9.0'",
      "",
      "importers:",
      "",
      "  .:",
      "    devDependencies: {}",
      "",
      "  examples/demo:",
      "    dependencies: {}",
      "packages:",
      "  zod@4.0.0: {}",
    ].join("\n");
    assert.deepEqual(lockfileSections(text), [
      "lockfileVersion",
      "lockfileVersion",
      "importers",
      "importers",
      "importers:.",
      "importers:.",
      "importers:.",
      "importers:examples/demo",
      "importers:examples/demo",
      "packages",
      "packages",
    ]);
  });

  it("asks before every shard installs or mutates anything, and outside a pull request always runs", async () => {
    const workflow = parse(
      await readFile(new URL("../../.github/workflows/deploy.yml", import.meta.url), "utf8"),
    );
    const steps = workflow.jobs.mutation.steps;
    const checkout = steps.find((step) => step.name === "Check out repository");
    assert.equal(checkout.with["fetch-depth"], 2);
    const at = (name) => steps.findIndex((step) => step.name === name);
    const scopeStep = steps[at("Decide whether this change touches the gate")];
    assert.equal(scopeStep.id, "scope");
    assert.match(scopeStep.run, /node scripts\/MutationScope\.mjs "\$DIRECTORY"/);
    for (const name of [
      "Install dependencies without lifecycle scripts",
      "Mutation-test this shard of the trust-boundary files",
    ]) {
      assert.ok(at(name) > at("Decide whether this change touches the gate"), name);
      assert.equal(steps[at(name)].if, "steps.scope.outputs.run == 'true'", name);
    }
  });
});
