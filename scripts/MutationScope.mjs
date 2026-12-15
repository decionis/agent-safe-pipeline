/**
 * Decides whether a pull request touches what a package's mutation gate
 * guards, so the gate runs Stryker only when the answer could change.
 *
 *   node scripts/MutationScope.mjs <package directory>
 *
 * Run from the repository root, on the pull request's merge commit.
 *
 * What the gate's result depends on, and so what makes it run:
 *
 * - the files the package's `stryker.config.mjs` mutates, and every file they
 *   import, followed through relative imports to the end;
 * - every test that reaches one of those, and everything that test imports,
 *   since a weaker test or fixture is a mutant that would now survive;
 * - the source of a workspace package any of those imports by name;
 * - the gate itself: the package's Stryker, Vitest, TypeScript and package
 *   files, the workspace and TypeScript roots, the scripts and the workflow;
 * - the parts of the lockfile they resolve through: the root's importer, the
 *   package's, those of the workspace packages it imports, and every section
 *   that is not an importer (resolved versions, overrides, settings). An
 *   example added elsewhere changes only its own importer, and runs nothing.
 *
 * A deleted file under the package's src or test runs it too, since what it
 * was can no longer be read. Outside a pull request the gate always runs,
 * so whatever a skipped pull request left unkilled is found on the merge to
 * master. When the change cannot be listed, the gate runs: a skip is only
 * ever the answer to a change that was read in full.
 *
 * Prints one line saying why, and writes `run=true|false` to GITHUB_OUTPUT
 * when that is set.
 */
import { spawnSync } from "node:child_process";
import { appendFileSync, existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, posix, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";

/** The paths, relative to the repository, every package's gate depends on. */
export const SHARED_GATE_FILES = [
  "pnpm-workspace.yaml",
  "tsconfig.json",
  "scripts/MutationShard.mjs",
  "scripts/MutationScope.mjs",
  ".github/workflows/deploy.yml",
];

/** The paths, relative to the package, its own gate depends on. */
export const PACKAGE_GATE_FILES = [
  "package.json",
  "stryker.config.mjs",
  "vitest.config.ts",
  "tsconfig.json",
  "tsconfig.build.json",
];

const SPECIFIER = /(?:\bfrom\s*|\bimport\s*\(\s*|^[ \t]*import[ \t]+)["']([^"']+)["']/gm;

/**
 * The section of a pnpm lockfile each line belongs to: `importers:<path>` for
 * a workspace importer's block, the top-level key for every other line.
 */
export function lockfileSections(text) {
  let top = "";
  let section = "";
  return text.split("\n").map((line) => {
    const key = /^([^\s#][^:]*):/.exec(line);
    if (key !== null) {
      top = key[1];
      section = top;
    } else if (top === "importers") {
      const importer = /^ {2}(\S[^:]*):\s*$/.exec(line);
      if (importer !== null) section = `importers:${importer[1].replace(/^'|'$/g, "")}`;
    }
    return section;
  });
}

/** Every specifier a source file imports or re-exports. */
export function specifiers(source) {
  return [...source.matchAll(SPECIFIER)].map((match) => match[1]);
}

/**
 * The repository paths a file depends on: relative imports resolved to the
 * file that exists (`.js` written for a `.ts` source), and workspace packages
 * named by import as `{ workspace }`.
 */
function dependencies(path, source, exists, workspaces) {
  const files = [];
  const named = [];
  for (const specifier of specifiers(source)) {
    if (specifier.startsWith(".")) {
      const target = posix.normalize(posix.join(posix.dirname(path), specifier));
      const candidates = target.endsWith(".js")
        ? [`${target.slice(0, -3)}.ts`, target]
        : [target, `${target}.ts`];
      const found = candidates.find(exists);
      if (found !== undefined) files.push(found);
      continue;
    }
    for (const [name, directory] of Object.entries(workspaces)) {
      if (specifier === name || specifier.startsWith(`${name}/`)) named.push(directory);
    }
  }
  return { files, named };
}

/** Everything `start` reaches through relative imports, and the workspaces it names. */
function closure(start, read, exists, workspaces) {
  const seen = new Set();
  const named = new Set();
  const queue = [...start];
  while (queue.length > 0) {
    const path = queue.pop();
    if (seen.has(path)) continue;
    seen.add(path);
    const source = read(path);
    if (source === null) continue;
    const found = dependencies(path, source, exists, workspaces);
    for (const directory of found.named) named.add(directory);
    queue.push(...found.files);
  }
  return { files: seen, named };
}

/**
 * Whether a change touches a package's gate.
 *
 * `read(path)` returns a repository file's text, or null when it does not
 * exist; `tests` lists the package's test files; `workspaces` maps a
 * workspace package's name to its directory; `lockfile` lists the lockfile
 * sections the change touched, and when it is absent a changed lockfile runs
 * the gate.
 */
export function mutationScope({ directory, mutate, changed, tests, read, workspaces, lockfile }) {
  if (changed.length === 0) return { run: true, reason: "the change could not be listed" };
  const exists = (path) => read(path) !== null;
  const own = Object.fromEntries(
    Object.entries(workspaces).filter(([, workspace]) => workspace !== directory),
  );
  const guarded = closure(
    mutate.map((file) => posix.join(directory, file)),
    read,
    exists,
    own,
  );
  const relevant = new Set(guarded.files);
  const named = new Set(guarded.named);
  for (const test of tests) {
    const reached = closure([test], read, exists, own);
    if (![...reached.files].some((path) => guarded.files.has(path))) continue;
    for (const path of reached.files) relevant.add(path);
    for (const workspace of reached.named) named.add(workspace);
  }
  const gate = new Set([
    ...SHARED_GATE_FILES,
    ...PACKAGE_GATE_FILES.map((file) => posix.join(directory, file)),
  ]);
  const resolvedThrough = new Set([
    "importers:.",
    `importers:${directory}`,
    ...[...named].map((workspace) => `importers:${workspace}`),
  ]);
  for (const path of changed) {
    if (gate.has(path)) return { run: true, reason: `${path} is part of the gate` };
    if (path === "pnpm-lock.yaml") {
      const touched = (lockfile ?? ["unknown"]).find(
        (section) => !section.startsWith("importers:") || resolvedThrough.has(section),
      );
      if (touched !== undefined)
        return {
          run: true,
          reason: `pnpm-lock.yaml changed in ${touched}, which the gate resolves through`,
        };
      continue;
    }
    if (relevant.has(path)) return { run: true, reason: `${path} is what the gate tests` };
    for (const workspace of named) {
      if (path.startsWith(`${workspace}/src/`))
        return { run: true, reason: `${path} is in ${workspace}, which the gate imports` };
    }
    const inPackage = [`${directory}/src/`, `${directory}/test/`].some((prefix) =>
      path.startsWith(prefix),
    );
    if (inPackage && !exists(path))
      return { run: true, reason: `${path} was deleted, so what it was cannot be read` };
  }
  return {
    run: false,
    reason: `none of the ${changed.length} changed files is one the ${directory} gate depends on`,
  };
}

function listFiles(root, directory) {
  const found = [];
  const walk = (current) => {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      const path = join(current, entry.name);
      if (entry.isDirectory()) {
        if (entry.name !== "node_modules") walk(path);
      } else found.push(relative(root, path).split("\\").join("/"));
    }
  };
  if (existsSync(join(root, directory))) walk(join(root, directory));
  return found;
}

function workspacePackages(root) {
  const map = {};
  for (const parent of ["packages", "examples"]) {
    if (!existsSync(join(root, parent))) continue;
    for (const entry of readdirSync(join(root, parent), { withFileTypes: true })) {
      const manifest = join(root, parent, entry.name, "package.json");
      if (!entry.isDirectory() || !existsSync(manifest)) continue;
      const { name } = JSON.parse(readFileSync(manifest, "utf8"));
      if (typeof name === "string") map[name] = `${parent}/${entry.name}`;
    }
  }
  return map;
}

function git(root, args) {
  const result = spawnSync("git", args, { cwd: root, encoding: "utf8", maxBuffer: 1 << 28 });
  return result.status === 0 ? result.stdout : null;
}

/** The lockfile sections the merge commit changed, old lines and new, or undefined. */
function lockfileChanges(root) {
  const diff = git(root, ["diff", "-U0", "HEAD^1", "HEAD", "--", "pnpm-lock.yaml"]);
  const before = git(root, ["show", "HEAD^1:pnpm-lock.yaml"]);
  const after = git(root, ["show", "HEAD:pnpm-lock.yaml"]);
  if (diff === null || before === null || after === null) return undefined;
  const sections = { old: lockfileSections(before), new: lockfileSections(after) };
  const touched = new Set();
  for (const hunk of diff.matchAll(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/gm)) {
    const ranges = [
      ["old", Number(hunk[1]), hunk[2] === undefined ? 1 : Number(hunk[2])],
      ["new", Number(hunk[3]), hunk[4] === undefined ? 1 : Number(hunk[4])],
    ];
    for (const [side, start, count] of ranges) {
      for (let line = start; line < start + count; line += 1)
        touched.add(sections[side][line - 1] ?? "unknown");
    }
  }
  return [...touched];
}

/** The pull request's changed paths: the merge commit against its base. */
export function changedPaths(root) {
  const diff = git(root, ["diff", "--name-only", "--no-renames", "HEAD^1", "HEAD"]);
  return diff === null ? [] : diff.split("\n").filter((line) => line.length > 0);
}

async function main() {
  const [directory] = process.argv.slice(2);
  if (directory === undefined)
    throw new Error("usage: node scripts/MutationScope.mjs <package directory>");
  // The repository the step runs in, which is where its merge commit is.
  const root = process.cwd();
  const packageDirectory = posix.normalize(directory.split("\\").join("/")).replace(/\/$/, "");
  let decision;
  if (process.env["GITHUB_EVENT_NAME"] !== "pull_request") {
    decision = { run: true, reason: "outside a pull request the gate always runs" };
  } else {
    const { default: config } = await import(
      pathToFileURL(resolve(root, packageDirectory, "stryker.config.mjs")).href
    );
    const changed = changedPaths(root);
    decision = mutationScope({
      directory: packageDirectory,
      mutate: config.mutate,
      changed,
      tests: listFiles(root, `${packageDirectory}/test`).filter((path) =>
        /\.test\.[cm]?[jt]s$/.test(path),
      ),
      read: (path) => {
        const absolute = join(root, path);
        return existsSync(absolute) && statSync(absolute).isFile()
          ? readFileSync(absolute, "utf8")
          : null;
      },
      workspaces: workspacePackages(root),
      lockfile: changed.includes("pnpm-lock.yaml") ? lockfileChanges(root) : undefined,
    });
  }
  process.stdout.write(`${decision.run ? "run" : "skip"}: ${decision.reason}\n`);
  const output = process.env["GITHUB_OUTPUT"];
  if (output !== undefined && output !== "") appendFileSync(output, `run=${decision.run}\n`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    // A gate that cannot decide runs.
    const output = process.env["GITHUB_OUTPUT"];
    if (output !== undefined && output !== "") appendFileSync(output, "run=true\n");
  });
}
