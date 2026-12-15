import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { describe, it } from "node:test";
import { parse } from "yaml";
import { PLATFORM_INPUTS, platformScope } from "../../scripts/PlatformScope.mjs";

const runs = (build, changed) => platformScope({ build, changed }).run;

describe("platform scope", () => {
  it("builds the runtime when its source, packaging, scripts or dependencies change", () => {
    for (const path of [
      "packages/agentsafe/src/cli/Main.ts",
      "packages/pipeline/package.json",
      "packaging/install.sh",
      "packaging/sea/node.json",
      "scripts/BuildExecutable.mjs",
      "scripts/ArchiveExecutable.mjs",
      "package.json",
      "pnpm-lock.yaml",
      "pnpm-workspace.yaml",
      ".npmrc",
      "tsconfig.json",
      "scripts/PlatformScope.mjs",
      ".github/workflows/deploy.yml",
    ]) {
      assert.equal(runs("runtime", [path]), true, path);
    }
  });

  it("builds govern only for its own source and what packages it", () => {
    for (const path of [
      "govern/cmd/govern/main.go",
      "govern/go.mod",
      "packaging/smoke/Govern.sh",
      "scripts/ArchiveExecutable.mjs",
      ".github/workflows/deploy.yml",
    ]) {
      assert.equal(runs("govern", [path]), true, path);
    }
    for (const path of ["packages/agentsafe/src/cli/Main.ts", "packaging/install.sh"]) {
      assert.equal(runs("govern", [path]), false, path);
    }
  });

  it("skips a change that touches nothing a build reads, and says why", () => {
    const changed = ["docs/glossary.md", "README.md", "examples/python/agent.py"];
    for (const build of Object.keys(PLATFORM_INPUTS)) {
      const decision = platformScope({ build, changed });
      assert.equal(decision.run, false, build);
      assert.match(decision.reason, /none of the 3 changed files/);
    }
  });

  it("does not take a sibling path for a directory input", () => {
    assert.equal(runs("runtime", ["packages/agentsafe-extra/README.md"]), false);
    assert.equal(runs("govern", ["governance.md"]), false);
  });

  it("builds when the change could not be listed, and refuses an unknown build", () => {
    assert.equal(runs("runtime", []), true);
    assert.throws(() => platformScope({ build: "other", changed: ["README.md"] }), /unknown build/);
  });

  it("gates only the macOS legs' build steps on the decision", async () => {
    const workflow = parse(
      await readFile(new URL("../../.github/workflows/deploy.yml", import.meta.url), "utf8"),
    );
    for (const [job, build] of [
      ["distribution", "runtime"],
      ["govern-distribution", "govern"],
    ]) {
      const steps = workflow.jobs[job].steps;
      const checkout = steps.find((step) => step.name === "Check out repository");
      assert.equal(checkout.with["fetch-depth"], 2, job);
      const at = steps.findIndex(
        (step) => step.name === "Decide whether this change touches what this job builds",
      );
      assert.ok(at > steps.indexOf(checkout), job);
      assert.equal(steps[at].id, "scope", job);
      assert.equal(steps[at].if, "runner.os == 'macOS'", job);
      assert.equal(steps[at].run, `node scripts/PlatformScope.mjs ${build}`, job);
      for (const step of steps.slice(at + 1)) {
        const linuxOnly = step.if === "runner.os == 'Linux'";
        assert.ok(
          linuxOnly || String(step.if).includes("steps.scope.outputs.run != 'false'"),
          `${job}: ${step.name}`,
        );
      }
    }
  });
});
