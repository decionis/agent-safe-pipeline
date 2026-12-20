import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { describe, it } from "node:test";
import { parse } from "yaml";
import { AREAS, SHARED_PATHS, changedAreas, everyArea } from "../../scripts/ChangedAreas.mjs";

const running = (decisions) =>
  Object.entries(decisions)
    .filter(([, decision]) => decision.run)
    .map(([area]) => area)
    .sort();

describe("the changed areas", () => {
  it("runs none of the language and packaging jobs for a docs change", () => {
    assert.deepEqual(running(changedAreas(["README.md", "docs/shadow-mode.md"])), []);
  });

  it("runs only the verifier whose directory changed", () => {
    assert.deepEqual(running(changedAreas(["verifiers/rust/src/lib.rs"])), ["verifiers_rust"]);
    assert.deepEqual(running(changedAreas(["verifiers/kong/main.go"])), ["verifiers_go"]);
  });

  it("runs every verifier when the profile's vectors change", () => {
    assert.deepEqual(running(changedAreas(["conformance/provider/vectors/allow.json"])), [
      "govern",
      "verifiers_dotnet",
      "verifiers_go",
      "verifiers_java",
      "verifiers_rust",
    ]);
  });

  it("runs govern, the image and the runtime builds for a pipeline change", () => {
    assert.deepEqual(running(changedAreas(["packages/pipeline/src/SafeExecutor.ts"])), [
      "distribution",
      "govern",
      "image",
    ]);
  });

  it("runs the image for an example's manifest, which the image installs", () => {
    assert.deepEqual(running(changedAreas(["examples/basic-agent/package.json"])), ["image"]);
  });

  it("runs govern's builds for a govern change and not the runtime's", () => {
    assert.deepEqual(running(changedAreas(["govern/cmd/govern/main.go"])), [
      "govern",
      "govern_distribution",
    ]);
  });

  it("runs every area when a shared path changes", () => {
    for (const shared of [
      ".github/workflows/deploy.yml",
      "pnpm-lock.yaml",
      "package.json",
      "scripts/ArchiveExecutable.mjs",
    ]) {
      assert.deepEqual(
        running(changedAreas(["docs/page.md", shared])),
        Object.keys(AREAS).sort(),
        shared,
      );
    }
  });

  it("matches a file entry exactly and a directory entry by prefix", () => {
    // A sibling whose name starts like a shared file is not that file.
    assert.deepEqual(running(changedAreas(["package.json.md"])), []);
    // A directory entry does not match a path that only shares its name.
    assert.deepEqual(running(changedAreas(["verifiers/rustdoc.md"])), []);
  });

  it("runs every area when the change could not be listed", () => {
    assert.deepEqual(running(changedAreas([])), Object.keys(AREAS).sort());
    assert.deepEqual(running(everyArea("outside a pull request")), Object.keys(AREAS).sort());
  });
});

describe("the workflow's use of the areas", () => {
  it("gates each area's job on its own output and exposes every area", async () => {
    const workflow = parse(await readFile(".github/workflows/deploy.yml", "utf8"));
    const changes = workflow.jobs.changes;
    assert.deepEqual(Object.keys(changes.outputs).sort(), Object.keys(AREAS).sort());
    const gated = Object.entries(workflow.jobs)
      .filter(([, job]) => job.needs === "changes")
      .map(([name, job]) => [name, job.if]);
    assert.deepEqual(Object.fromEntries(gated), {
      verifiers: "needs.changes.outputs.verifiers_go == 'true'",
      "verifiers-java": "needs.changes.outputs.verifiers_java == 'true'",
      "verifiers-rust": "needs.changes.outputs.verifiers_rust == 'true'",
      "verifiers-dotnet": "needs.changes.outputs.verifiers_dotnet == 'true'",
      govern: "needs.changes.outputs.govern == 'true'",
      image: "needs.changes.outputs.image == 'true'",
      distribution: "needs.changes.outputs.distribution == 'true'",
      "govern-distribution": "needs.changes.outputs.govern_distribution == 'true'",
    });
  });

  it("treats every script a gated job, the image or a package build calls as shared", async () => {
    const workflow = parse(await readFile(".github/workflows/deploy.yml", "utf8"));
    const sources = [
      ...Object.values(workflow.jobs)
        .filter((job) => job.needs === "changes")
        .map((job) => JSON.stringify(job)),
      await readFile("packages/agentsafe/Dockerfile", "utf8"),
      await readFile("packages/agentsafe/package.json", "utf8"),
      await readFile("packages/pipeline/package.json", "utf8"),
      ...(await Promise.all(
        (await readdir("govern"))
          .filter((name) => name.endsWith(".sh"))
          .map((name) => readFile(`govern/${name}`, "utf8")),
      )),
    ];
    const named = new Set(
      sources.flatMap((source) => source.match(/scripts\/[\w./-]+\.mjs/g) ?? []),
    );
    for (const script of named) assert.ok(SHARED_PATHS.includes(script), script);
  });

  it("never gates the required checks", async () => {
    const workflow = parse(await readFile(".github/workflows/deploy.yml", "utf8"));
    for (const required of ["verify", "mutation", "assurance"])
      assert.equal(workflow.jobs[required].needs === "changes", false, required);
  });
});
