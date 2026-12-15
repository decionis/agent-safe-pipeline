/**
 * Decides whether a pull request touches what a packaging job builds, so the
 * macOS legs of the Runtime and Govern jobs build only when the answer could
 * change. GitHub runs few macOS jobs at a time, and a leg that waits past its
 * timeout for a runner is cancelled; a pull request that changes nothing a
 * leg builds should not queue for one.
 *
 *   node scripts/PlatformScope.mjs <runtime|govern>
 *
 * Run from the repository root, on the pull request's merge commit (a
 * checkout with `fetch-depth: 2`).
 *
 * What each build depends on, and so what makes it run, is listed in
 * `PLATFORM_INPUTS`: the source it compiles, the scripts and packaging files
 * it runs, the dependency and toolchain files it resolves through, the
 * workflow and this script. Outside a pull request every leg builds, so a
 * release is always built on every platform. When the change cannot be
 * listed, the leg builds: a skip is only ever the answer to a change that was
 * read in full.
 *
 * Prints one line saying why, and writes `run=true|false` to GITHUB_OUTPUT
 * when that is set.
 */
import { appendFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { changedPaths } from "./MutationScope.mjs";

/** The files each build reads; an entry ending in `/` is a directory, whole. */
export const PLATFORM_INPUTS = {
  runtime: [
    "packages/pipeline/",
    "packages/agentsafe/",
    "packaging/",
    "scripts/BuildExecutable.mjs",
    "scripts/ArchiveExecutable.mjs",
    "package.json",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    ".npmrc",
    "tsconfig.json",
    "scripts/PlatformScope.mjs",
    "scripts/MutationScope.mjs",
    ".github/workflows/deploy.yml",
  ],
  govern: [
    "govern/",
    "packaging/smoke/Govern.sh",
    "scripts/ArchiveExecutable.mjs",
    "scripts/PlatformScope.mjs",
    "scripts/MutationScope.mjs",
    ".github/workflows/deploy.yml",
  ],
};

/** Whether a change touches what `build` reads. */
export function platformScope({ build, changed }) {
  const inputs = PLATFORM_INPUTS[build];
  if (inputs === undefined) throw new Error(`unknown build ${String(build)}`);
  if (changed.length === 0) return { run: true, reason: "the change could not be listed" };
  for (const path of changed) {
    const input = inputs.find((entry) =>
      entry.endsWith("/") ? path.startsWith(entry) : path === entry,
    );
    if (input !== undefined)
      return { run: true, reason: `${path} is something the ${build} build reads` };
  }
  return {
    run: false,
    reason: `none of the ${changed.length} changed files is one the ${build} build reads`,
  };
}

function main() {
  const [build] = process.argv.slice(2);
  if (build === undefined || !(build in PLATFORM_INPUTS))
    throw new Error("usage: node scripts/PlatformScope.mjs <runtime|govern>");
  const decision =
    process.env["GITHUB_EVENT_NAME"] === "pull_request"
      ? platformScope({ build, changed: changedPaths(process.cwd()) })
      : { run: true, reason: "outside a pull request every platform builds" };
  process.stdout.write(`${decision.run ? "run" : "skip"}: ${decision.reason}\n`);
  const output = process.env["GITHUB_OUTPUT"];
  if (output !== undefined && output !== "") appendFileSync(output, `run=${decision.run}\n`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    main();
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    // A leg that cannot decide builds.
    const output = process.env["GITHUB_OUTPUT"];
    if (output !== undefined && output !== "") appendFileSync(output, "run=true\n");
  }
}
