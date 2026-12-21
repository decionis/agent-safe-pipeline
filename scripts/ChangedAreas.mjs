/**
 * Decides which of the continuous-integration workflow's language and
 * packaging jobs a pull request could change the answer of, so a change to
 * the docs does not queue a Java, Rust, .NET and Docker build behind the
 * organization's shared runners.
 *
 *   node scripts/ChangedAreas.mjs
 *
 * Run from the repository root, on the pull request's merge commit, checked
 * out with its base (`fetch-depth: 2`).
 *
 * Each area lists the paths its jobs read. A change to any shared path (the
 * workflow, the workspace and TypeScript roots, the lockfile, the scripts the
 * jobs call) runs every area. test/automation/ChangedAreas.test.mjs holds the
 * list of scripts to what the gated jobs, the image and the packages name. Outside a pull request every area runs, so a
 * push to master and a release always build everything. When the change
 * cannot be listed, every area runs: a skip is only ever the answer to a
 * change that was read in full.
 *
 * None of these jobs is a required check, so a skipped one does not hold a
 * pull request; the required checks (verify, the mutation assurance and the
 * security workflows) run on every change.
 *
 * Prints one line per area and writes `<area>=true|false` to GITHUB_OUTPUT
 * when that is set.
 */
import { appendFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { changedPaths } from "./MutationScope.mjs";

/** Paths every area's jobs depend on: a change to one runs them all. */
export const SHARED_PATHS = [
  ".github/workflows/deploy.yml",
  ".dockerignore",
  ".nvmrc",
  "package.json",
  "pnpm-lock.yaml",
  "pnpm-workspace.yaml",
  "tsconfig.json",
  // The area decision itself, and the scripts the gated jobs, the image and
  // the package builds call. The other scripts (benchmarks, docs, release
  // follow-ups) are exercised by verify, which always runs.
  "scripts/ChangedAreas.mjs",
  "scripts/MutationScope.mjs",
  "scripts/ArchiveExecutable.mjs",
  "scripts/AssertReleaseSbom.mjs",
  "scripts/BuildExecutable.mjs",
  "scripts/CleanBuildOutput.mjs",
  "scripts/GovernSbom.mjs",
  "scripts/RenderGovernRelease.mjs",
  "scripts/RenderHomebrewFormula.mjs",
  "scripts/ResolveBaseImages.mjs",
];

/**
 * The paths each area's jobs read. A path ending in `/` is a directory and
 * covers everything under it; any other path is one file.
 */
export const AREAS = {
  // The four Verifying Provider implementations test against the profile's
  // vectors, which live outside their own directories.
  verifiers_go: ["verifiers/envoy/", "verifiers/kong/", "conformance/provider/"],
  verifiers_java: ["verifiers/spring/", "conformance/provider/"],
  verifiers_rust: ["verifiers/rust/", "conformance/provider/"],
  verifiers_dotnet: ["verifiers/dotnet/", "conformance/provider/"],
  // Govern's Node test runs the binary against the pipeline's loopback
  // Decionis, so the pipeline's source is one of its inputs.
  govern: ["govern/", "packages/pipeline/", "conformance/", "spec/"],
  // The image copies every workspace package's manifest, so an example's
  // package.json changes the install the image runs.
  image: ["packages/", "packaging/", "deploy/", "examples/", "test/integration/"],
  distribution: ["packages/", "packaging/"],
  govern_distribution: ["govern/", "packaging/smoke/"],
};

function covers(path, entry) {
  return entry.endsWith("/") ? path.startsWith(entry) : path === entry;
}

/** Every area, running, for `reason`. */
export function everyArea(reason) {
  return Object.fromEntries(Object.keys(AREAS).map((area) => [area, { run: true, reason }]));
}

/**
 * Which areas run for a pull request that changed `changed`. An empty list
 * means the change could not be read, and runs everything.
 */
export function changedAreas(changed) {
  if (changed.length === 0) return everyArea("the change could not be listed");
  const shared = changed.find((path) => SHARED_PATHS.some((entry) => covers(path, entry)));
  if (shared !== undefined) return everyArea(`${shared} is shared by every area`);
  return Object.fromEntries(
    Object.entries(AREAS).map(([area, entries]) => {
      const hit = changed.find((path) => entries.some((entry) => covers(path, entry)));
      return [
        area,
        hit === undefined
          ? { run: false, reason: "nothing it reads changed" }
          : { run: true, reason: `${hit} changed` },
      ];
    }),
  );
}

function main() {
  const decisions =
    process.env["GITHUB_EVENT_NAME"] === "pull_request"
      ? changedAreas(changedPaths(process.cwd()))
      : everyArea("outside a pull request every area runs");
  const output = process.env["GITHUB_OUTPUT"];
  for (const [area, decision] of Object.entries(decisions)) {
    process.stdout.write(`${area}: ${decision.run ? "run" : "skip"} (${decision.reason})\n`);
    if (output !== undefined && output !== "") appendFileSync(output, `${area}=${decision.run}\n`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    main();
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    // Areas that cannot be decided run.
    const output = process.env["GITHUB_OUTPUT"];
    if (output !== undefined && output !== "")
      for (const area of Object.keys(AREAS)) appendFileSync(output, `${area}=true\n`);
  }
}
