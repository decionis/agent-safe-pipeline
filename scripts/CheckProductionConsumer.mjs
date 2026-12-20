import assert from "node:assert/strict";
import { resolve } from "node:path";
import { build } from "esbuild";

const consumer = resolve(process.argv[2]);
const options = {
  bundle: true,
  write: false,
  metafile: true,
  platform: "node",
  format: "esm",
  conditions: ["production"],
  logLevel: "silent",
};
const root = "@decionis/agent-safe-pipeline";
const entry = (contents) => ({ contents, resolveDir: consumer, loader: "js" });
const compiled = await build({
  ...options,
  stdin: entry(`export { DecionisGate, DecionisGrantVerifier } from "${root}";`),
});
assert.ok(
  !Object.keys(compiled.metafile.inputs).some(
    (file) =>
      file.includes("/testing/") ||
      file.endsWith("/FixtureDecisionAuthority.js") ||
      file.endsWith("/ReplayStore.js"),
  ),
);
await assert.rejects(
  build({ ...options, stdin: entry(`export { FixtureDecisionAuthority } from "${root}";`) }),
  /No matching export/,
);
