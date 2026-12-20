import { execFileSync } from "node:child_process";
import {
  mkdtempSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
  cpSync,
} from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import semver from "semver";
import { build } from "esbuild";
import { comparePackageTypes, packageEntries } from "./ComparePackageTypes.mjs";

export function baselines(versions, candidate) {
  if (!semver.valid(candidate)) throw Error("Invalid candidate version " + candidate);
  const sorted = versions
    .filter((v) => semver.valid(v) && semver.lte(v, candidate))
    .sort(semver.rcompare);
  const stable = sorted.find((v) => !semver.prerelease(v));
  const series = (v) => semver.major(v) + "." + semver.minor(v) + "." + semver.patch(v);
  const prerelease = sorted.find((v) => semver.prerelease(v) && series(v) === series(candidate));
  return [...new Set([stable, prerelease].filter(Boolean))];
}

const packageName = "@decionis/agent-safe-pipeline";
const command = (program, args, options = {}) =>
  execFileSync(program, args, { encoding: "utf8", ...options });
const root = fileURLToPath(new URL("../", import.meta.url));

async function check() {
  const requested = process.argv[2];
  const temp = mkdtempSync(join(tmpdir(), "agentsafe-public-api-"));
  try {
    const unpack = (archive, dir) => {
      mkdirSync(dir, { recursive: true });
      command("tar", ["-xzf", archive, "-C", dir, "--strip-components=1"]);
    };
    let tar;
    if (requested) tar = resolve(requested);
    else {
      command("pnpm", ["--filter", packageName, "build"], { cwd: root, stdio: "inherit" });
      const packed = command("pnpm", ["pack", "--pack-destination", temp], {
        cwd: join(root, "packages/pipeline"),
      });
      tar = join(temp, basename(packed.trim().split("\n").at(-1)));
    }
    const after = join(temp, "candidate");
    unpack(tar, after);
    const manifest = JSON.parse(readFileSync(join(after, "package.json"), "utf8"));
    if (manifest.name !== packageName) throw Error("Unexpected packed package name");
    const modules = join(temp, "node_modules");
    mkdirSync(join(modules, "@decionis"), { recursive: true });
    for (const name of Object.keys(manifest.dependencies)) {
      const dest = join(modules, name);
      mkdirSync(dirname(dest), { recursive: true });
      symlinkSync(realpathSync(join(root, "packages/pipeline/node_modules", name)), dest, "dir");
    }
    symlinkSync(realpathSync(join(root, "node_modules/@types")), join(modules, "@types"), "dir");
    symlinkSync(after, join(modules, packageName), "dir");
    writeFileSync(join(temp, "package.json"), '{"private":true,"type":"module"}');
    cpSync(join(root, "test/automation/consumers/PublicApi.mts"), join(temp, "consumer.mts"));
    const entries = packageEntries(after);
    for (const compiler of ["typescript-min", "typescript"]) {
      command(
        process.execPath,
        [
          join(root, "node_modules", compiler, "bin/tsc"),
          "--noEmit",
          "--strict",
          "--module",
          "nodenext",
          "--target",
          "es2022",
          "--types",
          "node",
          "consumer.mts",
        ],
        { cwd: temp, stdio: "inherit" },
      );
    }
    for (const [key] of entries) {
      const [subpath, ...conditions] = key.split(" ");
      const spec = packageName + subpath.slice(1);
      command(
        process.execPath,
        [
          ...conditions.map((c) => "--conditions=" + c),
          "--input-type=module",
          "-e",
          "await import(" + JSON.stringify(spec) + ")",
        ],
        { cwd: temp },
      );
      const bundle = await build({
        absWorkingDir: temp,
        stdin: { contents: "import " + JSON.stringify(spec), resolveDir: temp },
        platform: "node",
        format: "esm",
        bundle: true,
        write: false,
        conditions,
        logLevel: "silent",
      });
      if (bundle.outputFiles[0].text.trim())
        throw Error("Packed side-effect-only import did not tree-shake: " + key);
    }
    const meta = await (
      await fetch("https://registry.npmjs.org/" + encodeURIComponent(packageName))
    ).json();
    const selected = baselines(Object.keys(meta.versions), manifest.version);
    if (!selected.length) throw Error("No applicable published baseline for " + manifest.version);
    for (const version of selected) {
      const dist = meta.versions[version].dist;
      const url = new URL(dist.tarball);
      if (url.origin !== "https://registry.npmjs.org" || !dist.integrity?.startsWith("sha512-"))
        throw Error("Unexpected published artifact metadata");
      const response = await fetch(url);
      if (!response.ok) throw Error("Cannot fetch published " + version);
      const bytes = Buffer.from(await response.arrayBuffer());
      if ("sha512-" + createHash("sha512").update(bytes).digest("base64") !== dist.integrity)
        throw Error("Published tarball integrity mismatch");
      const archive = join(temp, basename(url.pathname));
      writeFileSync(archive, bytes);
      const before = join(temp, "published-" + version);
      unpack(archive, before);
      const published = JSON.parse(readFileSync(join(before, "package.json"), "utf8"));
      if (published.name !== manifest.name || published.version !== version)
        throw Error("Baseline identity mismatch");
      const differences = comparePackageTypes(before, after);
      const runtimeExports = (file) =>
        JSON.parse(
          command(process.execPath, [
            "--input-type=module",
            "-e",
            "console.log(JSON.stringify(Object.keys(await import(" +
              JSON.stringify(pathToFileURL(file).href) +
              "))))",
          ]),
        );
      for (const [key, entry] of packageEntries(before)) {
        if (!entries.has(key)) continue;
        const current = new Set(runtimeExports(entries.get(key).runtime));
        for (const name of runtimeExports(entry.runtime))
          if (!current.has(name)) differences.push("Removed ESM export: " + key + " " + name);
      }
      const major = semver.major(manifest.version);
      if (
        differences.length &&
        (major <= semver.major(version) ||
          !readFileSync(join(root, "COMPATIBILITY.md"), "utf8").includes(
            "## Breaking changes in " + major + ".0.0",
          ))
      )
        throw Error("Incompatible with published " + version + "\n" + differences.join("\n"));
      console.log(
        packageName +
          "@" +
          manifest.version +
          " compared with published " +
          version +
          ": " +
          differences.length +
          " incompatible signatures.",
      );
    }
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await check();
