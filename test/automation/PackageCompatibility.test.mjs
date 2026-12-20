import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { comparePackageTypes, packageEntries } from "../../scripts/ComparePackageTypes.mjs";
import { baselines } from "../../scripts/CheckPackageCompatibility.mjs";

test("chooses the latest applicable stable and release-series prerelease", () => {
  const versions = ["1.0.0", "1.1.0", "2.0.0-rc.1", "2.0.0-rc.2", "2.0.0", "2.1.0-alpha.1"];
  assert.deepEqual(baselines(versions, "2.0.0-rc.2"), ["1.1.0", "2.0.0-rc.2"]);
  assert.deepEqual(baselines(versions, "2.0.0"), ["2.0.0", "2.0.0-rc.2"]);
  assert.deepEqual(baselines(versions, "1.0.1"), ["1.0.0"]);
});
test("compares declarations of packed entry points with strict function variance", () => {
  const temp = mkdtempSync(join(tmpdir(), "api-compat-fixture-"));
  const api = `export declare function run(input: string | number): string;
 export interface Reader { read(input:string | number): string }
 export interface Envelope<T> { readonly value: T }
 export type Status = "ready" | "done";`;
  function write(name, source) {
    const dir = join(temp, name);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "index.d.ts"), source);
    writeFileSync(join(dir, "index.js"), "export {};");
    writeFileSync(
      join(dir, "package.json"),
      JSON.stringify({
        name,
        type: "module",
        main: "./index.js",
        types: "./index.d.ts",
        sideEffects: false,
        exports: { ".": { types: "./index.d.ts", import: "./index.js" } },
      }),
    );
    return dir;
  }
  try {
    const old = write("before", api);
    const added = write("after", api + "\nexport interface Extra { value: string }");
    assert.deepEqual(comparePackageTypes(old, added), []);
    const changed = write(
      "after",
      api
        .replace("run(input: string | number): string", "run(input: string): number")
        .replace("read(input:string | number)", "read(input:string)")
        .replace("value: T", "value: T[]")
        .replace('export type Status = "ready" | "done";', ""),
    );
    const failures = comparePackageTypes(old, changed).join("\n");
    for (const name of ["run", "Reader", "Envelope", "Status"])
      assert.match(failures, new RegExp(name));
    writeFileSync(
      join(changed, "package.json"),
      JSON.stringify({
        type: "module",
        sideEffects: false,
        exports: { ".": { types: "./absent.d.ts", import: "./index.js" } },
      }),
    );
    assert.throws(() => packageEntries(changed), /Broken package target/);
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});
