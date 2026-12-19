import assert from "node:assert/strict";
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { spawnSync } from "node:child_process";
import { describe, it } from "node:test";
import { parse } from "yaml";

const read = async (path) => await readFile(new URL(`../../${path}`, import.meta.url), "utf8");
const deployText = await read(".github/workflows/deploy.yml");
const deploy = parse(deployText);
const verifiers = parse(await read(".github/workflows/verifiers-publish.yml"));
const zenodo = parse(await read(".github/workflows/zenodo-release.yml"));
const releaseSteps = deploy.jobs.release.steps;
const step = (name) => {
  const found = releaseSteps.find((candidate) => candidate.name === name);
  assert.ok(found, `the release job has the step "${name}"`);
  return found;
};
const stepIndex = (name) => releaseSteps.findIndex((candidate) => candidate.name === name);

describe("what the release does after it creates a release", () => {
  it("tells the jobs after it whether this run created the release", () => {
    const outputs = deploy.jobs.release.outputs;
    assert.equal(
      outputs.created,
      "${{ steps.release.outputs.exists != 'true' && github.event_name == 'push' }}",
    );
    assert.equal(outputs.prerelease, "${{ contains(steps.release.outputs.version, '-') }}");
    assert.equal(outputs.release_version, "${{ steps.release.outputs.version }}");
  });

  it("publishes every verifier in another language, from the run that created the release", () => {
    const call = deploy.jobs["verifiers-publish"];
    assert.ok(call, "the release publishes the verifiers");
    assert.deepEqual(call.needs, ["release"]);
    assert.equal(call.if, "needs.release.outputs.created == 'true'");
    assert.equal(call.uses, "./.github/workflows/verifiers-publish.yml");
    assert.deepEqual(call.with, { verifier: "all", mode: "publish" });
    // Trusted publishing to NuGet and crates.io needs the job's identity.
    assert.deepEqual(call.permissions, { contents: "read", "id-token": "write" });
    const declared = Object.keys(verifiers.on.workflow_call.secrets).sort();
    assert.deepEqual(Object.keys(call.secrets).sort(), declared);
    for (const name of declared) {
      assert.equal(call.secrets[name], `\${{ secrets.${name} }}`);
      // A registry whose credential is missing fails its own job, not the call.
      assert.equal(verifiers.on.workflow_call.secrets[name].required, false);
    }
  });

  it("checks the Zenodo record of every release that is not a prerelease", () => {
    const call = deploy.jobs.zenodo;
    assert.ok(call, "the release starts the Zenodo check");
    assert.deepEqual(call.needs, ["release"]);
    assert.match(call.if, /needs\.release\.outputs\.created == 'true'/);
    assert.match(call.if, /needs\.release\.outputs\.prerelease != 'true'/);
    assert.equal(call.uses, "./.github/workflows/zenodo-release.yml");
    assert.equal(call.with.version, "${{ needs.release.outputs.release_version }}");
    assert.deepEqual(call.permissions, { contents: "read" });
    assert.equal(zenodo.on.workflow_call.inputs.version.required, true);
    // Called from a push, the event is not `release`, so the prerelease guard is the caller's.
    assert.equal(
      zenodo.jobs.verify.if,
      "github.event_name != 'release' || github.event.release.prerelease == false",
    );
  });
});

describe("the verifiers workflow", () => {
  const jobs = verifiers.jobs;

  it("can be called by the release and run by hand, for one verifier or all", () => {
    assert.deepEqual(Object.keys(verifiers.on).sort(), ["workflow_call", "workflow_dispatch"]);
    assert.equal(verifiers.on.workflow_call.inputs.verifier.default, "all");
    assert.equal(verifiers.on.workflow_call.inputs.mode.default, "publish");
    assert.deepEqual(verifiers.on.workflow_dispatch.inputs.verifier.options, [
      "all",
      "spring",
      "dotnet",
      "rust",
    ]);
    // By hand, the safe mode is the default.
    assert.equal(verifiers.on.workflow_dispatch.inputs.mode.default, "verify");
    assert.deepEqual(verifiers.permissions, { contents: "read" });
  });

  for (const [name, registry] of [
    ["spring", "Maven Central"],
    ["dotnet", "NuGet"],
    ["rust", "crates.io"],
  ]) {
    it(`${name}: runs from master in package-publish, tests before it publishes, and never republishes`, () => {
      const job = jobs[name];
      assert.ok(job, `the ${name} job exists`);
      assert.match(
        job.if,
        new RegExp(`inputs\\.verifier == 'all' \\|\\| inputs\\.verifier == '${name}'`),
      );
      assert.match(
        job.if,
        /github\.ref == format\('refs\/heads\/\{0\}', github\.event\.repository\.default_branch\)/,
      );
      assert.equal(job.environment, "package-publish");
      const names = job.steps.map((candidate) => candidate.name ?? "");
      const check = names.indexOf(`Check ${registry} for this version`);
      assert.notEqual(check, -1, `${name} checks ${registry} first`);
      const publishes = job.steps.filter((candidate) =>
        /^(?:Sign and )?publish to /i.test(candidate.name ?? ""),
      );
      assert.ok(publishes.length > 0, `${name} has a publishing step`);
      for (const publish of publishes) {
        assert.ok(job.steps.indexOf(publish) > check, "the registry is checked before publishing");
        assert.match(publish.if, /inputs\.mode == 'publish'/);
        assert.match(publish.if, /steps\.registry\.outputs\.exists != 'true'/);
      }
      const tests = job.steps.findIndex((candidate) => /test|verify/.test(candidate.run ?? ""));
      assert.ok(tests !== -1 && tests < check, "the vectors run before anything is published");
    });
  }

  it("uses trusted publishing for NuGet and crates.io when no long-lived key is set", () => {
    for (const [name, action, key] of [
      ["dotnet", "NuGet/login@", "NUGET_API_KEY"],
      ["rust", "rust-lang/crates-io-auth-action@", "CARGO_REGISTRY_TOKEN"],
    ]) {
      const job = jobs[name];
      assert.equal(job.permissions["id-token"], "write");
      const exchange = job.steps.find((candidate) => candidate.uses?.startsWith(action));
      assert.ok(exchange, `${name} exchanges its identity`);
      assert.match(exchange.uses, /@[0-9a-f]{40}$/);
      assert.match(exchange.if, /steps\.registry\.outputs\.(key|token) != 'true'/);
      const publish = job.steps.find((candidate) => candidate.env?.[key]?.includes("||"));
      assert.ok(publish, `${name} publishes with the secret or the exchanged token`);
      assert.equal(
        publish.env[key],
        `\${{ secrets.${key} || steps.${exchange.id}.outputs.${name === "dotnet" ? "NUGET_API_KEY" : "token"} }}`,
      );
    }
  });
});

describe("the Go verifier's module tag", () => {
  it("is versioned in verifiers/envoy/VERSION", async () => {
    const version = (await read("verifiers/envoy/VERSION")).trim();
    assert.match(version, /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/);
    const goMod = await read("verifiers/envoy/go.mod");
    assert.match(goMod, /^module github\.com\/decionis\/agent-safe-pipeline\/verifiers\/envoy$/m);
    // `go install ...@version` refuses a module with a replace directive.
    assert.doesNotMatch(goMod, /^replace /m);
  });

  it("is signed and verified after govern's, before anything is built, by the run that creates the release", () => {
    const name = "Create and verify the signed Go verifier module tag";
    const tag = step(name);
    assert.ok(stepIndex(name) > stepIndex("Create and verify the signed govern module tag"));
    assert.ok(stepIndex(name) < stepIndex("Build package, SBOM, and license inventories"));
    assert.match(tag.if, /github\.event_name == 'push'/);
    assert.match(tag.if, /steps\.release\.outputs\.verifier_go_tag_exists != 'true'/);
    assert.match(tag.run, /git tag --sign "\$VERIFIER_TAG" "\$TARGET_SHA"/);
    assert.match(tag.run, /gitsign verify-tag/);
    assert.equal(
      tag.env.EXPECTED_IDENTITY,
      "https://github.com/decionis/agent-safe-pipeline/.github/workflows/deploy.yml@refs/heads/master",
    );
    assert.match(deployText, /verifier_go_tag="verifiers\/envoy\/v\$\{verifier_go_version\}"/);
  });

  it("is pushed with the release tag only when it is new", () => {
    const create = step("Create verified GitHub release");
    assert.match(
      create.run,
      /if \[\[ "\$VERIFIER_GO_TAG_EXISTS" != "true" \]\]; then\n\s+git push origin "refs\/tags\/\$VERIFIER_GO_TAG:refs\/tags\/\$VERIFIER_GO_TAG"/,
    );
  });
});

// The formula steps' shell, run against stand-ins for git and gh that record
// what they were asked to do.
const runFormulaStep = async (name, { branchExists, changesMaster, openPulls, botToken }) => {
  const directory = await mkdtemp(join(tmpdir(), "release-follow-up-"));
  try {
    const bin = join(directory, "bin");
    await mkdir(bin);
    await mkdir(join(directory, "release"));
    await mkdir(join(directory, "Formula"));
    await mkdir(join(directory, "govern"));
    for (const file of ["agentsafe.rb", "govern.rb", "govern-release.json"]) {
      await writeFile(join(directory, "release", file), "rendered\n");
    }
    const log = join(directory, "calls.log");
    await writeFile(
      join(bin, "git"),
      [
        "#!/usr/bin/env bash",
        `echo "git $*" >> "${log}"`,
        'case "$1" in',
        `  ls-remote) exit ${branchExists ? 0 : 2} ;;`,
        `  diff) exit ${changesMaster ? 1 : 0} ;;`,
        "esac",
        "exit 0",
      ].join("\n"),
    );
    await writeFile(
      join(bin, "gh"),
      [
        "#!/usr/bin/env bash",
        `echo "gh GH_TOKEN=$GH_TOKEN $*" >> "${log}"`,
        `if [[ "$1 $2" == "pr list" ]]; then echo ${openPulls}; fi`,
        "exit 0",
      ].join("\n"),
    );
    await chmod(join(bin, "git"), 0o755);
    await chmod(join(bin, "gh"), 0o755);
    const result = spawnSync("bash", ["-c", step(name).run], {
      cwd: directory,
      encoding: "utf8",
      env: {
        ...process.env,
        PATH: `${bin}:${process.env.PATH}`,
        GITHUB_SHA: "0123456789abcdef0123456789abcdef01234567",
        GH_TOKEN: "actions-token",
        GH_REPO: "decionis/agent-safe-pipeline",
        PR_BOT_TOKEN: botToken,
        RUNTIME_VERSION: "1.0.0",
        GOVERN_VERSION: "2.3.0",
        RELEASE_TAG: "v1.0.0",
      },
    });
    const calls = await readFile(log, "utf8").catch(() => "");
    return { status: result.status, stdout: result.stdout, calls };
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
};

describe("the formula pull requests", () => {
  const formulaSteps = [
    ["Open the Homebrew formula for review", "homebrew/agentsafe-1.0.0", "Formula/agentsafe.rb"],
    [
      "Open the govern formula and release manifest for review",
      "dist/govern-2.3.0",
      "Formula/govern.rb govern/release.json",
    ],
  ];

  it("are opened with the pull request bot's token, which only the run that creates the release mints", () => {
    const token = step("Create the pull request bot's token");
    assert.match(token.if, /github\.event_name == 'push'/);
    assert.match(token.if, /vars\.PR_BOT_ENABLED == 'true'/);
    assert.match(token.uses, /^actions\/create-github-app-token@[0-9a-f]{40}$/);
    assert.equal(token.with["permission-pull-requests"], "write");
    assert.equal(token.with["permission-contents"], "read");
    for (const [name] of formulaSteps) {
      assert.ok(stepIndex(name) > stepIndex("Create the pull request bot's token"));
      assert.equal(step(name).env.PR_BOT_TOKEN, "${{ steps.pr_bot.outputs.token }}");
    }
  });

  for (const [name, branch, files] of formulaSteps) {
    it(`${branch}: pushes a new branch and opens it under the bot`, async () => {
      const run = await runFormulaStep(name, {
        branchExists: false,
        changesMaster: true,
        openPulls: 0,
        botToken: "bot-token",
      });
      assert.equal(run.status, 0, run.stdout);
      assert.match(run.calls, new RegExp(`git push origin ${branch}`));
      assert.match(
        run.calls,
        new RegExp(`git diff --quiet origin/master origin/${branch} -- ${files}`),
      );
      assert.match(
        run.calls,
        new RegExp(`gh GH_TOKEN=bot-token pr create --base master --head ${branch} --title`),
      );
      assert.doesNotMatch(run.calls, /GH_TOKEN=actions-token pr create/);
    });

    it(`${branch}: opens nothing when the branch would change nothing on master`, async () => {
      const run = await runFormulaStep(name, {
        branchExists: true,
        changesMaster: false,
        openPulls: 0,
        botToken: "bot-token",
      });
      assert.equal(run.status, 0, run.stdout);
      assert.doesNotMatch(run.calls, /git push/);
      assert.doesNotMatch(run.calls, /pr create/);
      assert.match(run.stdout, /changes nothing on master/);
    });

    it(`${branch}: opens nothing when a pull request is already open`, async () => {
      const run = await runFormulaStep(name, {
        branchExists: true,
        changesMaster: true,
        openPulls: 1,
        botToken: "bot-token",
      });
      assert.equal(run.status, 0, run.stdout);
      assert.match(run.calls, new RegExp(`pr list --head ${branch} --state open`));
      assert.doesNotMatch(run.calls, /pr create/);
    });

    it(`${branch}: warns, and opens nothing, when the bot is not enabled`, async () => {
      const run = await runFormulaStep(name, {
        branchExists: false,
        changesMaster: true,
        openPulls: 0,
        botToken: "",
      });
      assert.equal(run.status, 0, run.stdout);
      assert.match(run.stdout, /::warning::The pull request bot is not enabled/);
      assert.doesNotMatch(run.calls, /^gh /m);
    });
  }
});
