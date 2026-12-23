import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { describe, it } from "node:test";
import { parse } from "yaml";
import { BUILD_COMMAND } from "../../scripts/GovernSbom.mjs";
import { TARGETS } from "../../scripts/RenderGovernRelease.mjs";

const read = (path) => readFile(new URL(`../../${path}`, import.meta.url), "utf8");

/**
 * The distribution surfaces are one runtime wrapped four ways. These gates
 * hold each wrapper to what the install pages promise: the installer verifies
 * before it installs and touches nothing else, the packages place the same
 * executable under the same hardened unit, the image's default command is the
 * gateway and its executor is named explicitly, and the workflow builds and
 * smoke-tests every target before a release can carry it.
 */
describe("the installer", () => {
  it("is POSIX sh, fails closed on verification, and modifies nothing but the executable", async () => {
    const script = await read("packaging/install.sh");
    assert.equal(spawnSync("sh", ["-n", "-"], { input: script, encoding: "utf8" }).status, 0);
    assert.match(script, /^set -eu$/m);
    assert.match(script, /curl --proto '=https' --tlsv1\.2/);
    assert.match(script, /checksum mismatch .* refusing to install/);
    assert.match(script, /does not list .* refusing to install/);
    assert.match(script, /^REPO="decionis\/agent-safe-pipeline"$/m);
    assert.match(script, /https:\/\/github\.com\/\$REPO\/releases\/download/);
    // The release is tagged by the library's version, not the runtime's: the
    // archive is fetched from the release the listing says carries it, and
    // never from a tag guessed out of the runtime version.
    assert.match(script, /"\$BASE\/\$tag\/\$archive"/);
    assert.match(script, /"\$BASE\/\$tag\/SHA256SUMS"/);
    assert.doesNotMatch(script, /\$BASE\/v\$version/);
    assert.match(script, /AGENTSAFE_RELEASE_TAG/);
    assert.doesNotMatch(script, /\bsudo\b/);
    assert.doesNotMatch(script, /\.bashrc|\.zshrc|\.profile|systemctl|launchctl/);
    assert.match(script, /lib="\$prefix\/lib\/agentsafe\/\$version"/);
    assert.match(script, /ln -sf "\$lib\/agentsafe"/);
    assert.match(script, /"\$bin\/agentsafe" version/);
    assert.match(script, /AGENTSAFE_INSTALL_PREFIX/);
  });
});

describe("the Linux packages", () => {
  it("place the executable, the unit and the examples where a distribution expects them", async () => {
    const config = parse(await read("packaging/linux/nfpm.yaml"));
    assert.equal(config.name, "agentsafe");
    assert.equal(config.license, "Apache-2.0");
    const destinations = config.contents.map((entry) => entry.dst);
    assert.deepEqual(destinations, [
      "/usr/bin/agentsafe",
      "/usr/share/doc/agentsafe/LICENSE",
      "/usr/share/doc/agentsafe/NOTICE",
      "/usr/lib/systemd/system/agentsafe.service",
      "/etc/agentsafe/agentsafe.yaml.example",
      "/etc/agentsafe/environment.example",
      "/etc/agentsafe",
    ]);
    assert.equal(config.contents[0].src, "./packaging/linux/build/agentsafe");
    assert.match(
      await read("packaging/linux/nfpm.yaml"),
      /dst: \/usr\/bin\/agentsafe\n\s+file_info:\n\s+mode: 0755/,
    );
    for (const entry of config.contents) {
      if (entry.dst.endsWith(".example")) assert.equal(entry.type, "config|noreplace");
    }
    // The service reads its configuration as a dynamic user, so the directory
    // is traversable by everyone; the secrets in it are root's 0600 files.
    assert.equal(config.contents.find((entry) => entry.dst === "/etc/agentsafe").type, "dir");
    assert.match(
      await read("packaging/linux/nfpm.yaml"),
      /dst: \/etc\/agentsafe\n\s+type: dir\n\s+file_info:\n\s+mode: 0755\n/,
    );
  });

  it("run the gateway under a hardened unit whose key is a systemd credential", async () => {
    const unit = await read("packaging/linux/agentsafe.service");
    assert.match(
      unit,
      /^ExecStart=\/usr\/bin\/agentsafe run --config \/etc\/agentsafe\/agentsafe\.yaml$/m,
    );
    assert.match(unit, /^LoadCredential=decionis-api-key:\/etc\/agentsafe\/decionis-api-key$/m);
    assert.match(unit, /^Environment=DECIONIS_API_KEY_FILE=%d\/decionis-api-key$/m);
    assert.match(unit, /^Environment=NODE_ENV=production$/m);
    assert.match(unit, /^Environment=AGENTSAFE_SURFACE=linux$/m);
    for (const key of [
      "DynamicUser=yes",
      "NoNewPrivileges=yes",
      "ProtectSystem=strict",
      "ProtectHome=yes",
      "CapabilityBoundingSet=",
      "KillSignal=SIGTERM",
    ]) {
      assert.ok(unit.includes(`\n${key}\n`), key);
    }
    assert.doesNotMatch(unit, /DECIONIS_API_KEY=/);
    const environment = await read("packaging/linux/environment.example");
    assert.doesNotMatch(environment, /^DECIONIS_API_KEY=/m);
    const example = parse(await read("packaging/linux/agentsafe.yaml.example"));
    assert.equal(example.version, 1);
    assert.equal(example.authority.mode, "shadow");
    assert.equal(example.authority.failurePolicy, "failClosed");
  });
});

describe("the image", () => {
  it("runs the gateway by default, the executor by name, and reads only what it is given", async () => {
    const dockerfile = await read("packages/agentsafe/Dockerfile");
    assert.match(dockerfile, /^ENTRYPOINT \["\/nodejs\/bin\/node", "--permission",/m);
    assert.match(dockerfile, /"\/app\/dist\/Cli\.js"\]$/m);
    assert.match(dockerfile, /^CMD \["proxy"\]$/m);
    assert.match(dockerfile, /--allow-fs-read=\/etc\/agentsafe/);
    assert.match(dockerfile, /--allow-fs-write=\/var\/lib\/agent-safe"/);
    assert.doesNotMatch(dockerfile, /--allow-fs-write=\/app|--allow-child-process|--allow-worker/);
    assert.match(dockerfile, /^ENV NODE_ENV=production$/m);
    assert.match(dockerfile, /^ENV AGENTSAFE_SURFACE=docker$/m);
    assert.match(dockerfile, /^EXPOSE 8080 8443$/m);
    const kit = await read("deploy/kubernetes/TrustedExecutor.yaml");
    assert.match(kit, /args: \["serve"\]/);
  });
});

describe("the workflow", () => {
  it("builds, archives and smoke-tests the runtime on every target before a release", async () => {
    const workflow = parse(await read(".github/workflows/deploy.yml"));
    const distribution = workflow.jobs.distribution;
    const targets = distribution.strategy.matrix.include.map((entry) => entry.target).sort();
    assert.deepEqual(targets, ["darwin-arm64", "darwin-x64", "linux-arm64", "linux-x64"]);
    const steps = distribution.steps.map((step) => step.name);

    assert.ok(steps.includes("Build, archive and smoke-test the executable"));
    assert.ok(steps.includes("Build, install and smoke-test the Linux packages"));
    // The .rpm is installed where .rpm files install, and the installer runs
    // against the build over a mirror it is told to trust, both on Linux only.
    const fedora = distribution.steps.find(
      (step) => step.name === "Install and check the .rpm on Fedora",
    );
    assert.equal(fedora.if, "startsWith(matrix.target, 'linux-')");
    // Fedora's own registry meters no anonymous pull; the digest pins the image.
    assert.match(
      fedora.env.FEDORA_IMAGE,
      /^registry\.fedoraproject\.org\/fedora:\d+@sha256:[0-9a-f]{64}$/,
    );
    assert.match(
      fedora.run,
      /for attempt in 1 2 3; do\n\s+if docker pull --quiet "\$FEDORA_IMAGE"; then break; fi/,
    );
    assert.match(fedora.run, /rpm -i \/release\/agentsafe-\*\.rpm/);
    assert.match(fedora.run, /rpm -ql agentsafe \| grep -qx \/usr\/bin\/agentsafe/);
    assert.match(fedora.run, /\[ "\$installed" -ef \/usr\/bin\/agentsafe \]/);
    assert.match(fedora.run, /agentsafe test --json/);
    assert.match(fedora.run, /rpm -e agentsafe/);
    const installer = distribution.steps.find(
      (step) => step.name === "Run the installer against this build over a local mirror",
    );
    assert.equal(installer.if, "startsWith(matrix.target, 'linux-')");
    assert.match(installer.run, /AGENTSAFE_RELEASE_BASE="https:\/\/127\.0\.0\.1:\$port\/download"/);
    assert.match(installer.run, /AGENTSAFE_RELEASE_CA="\$RUNNER_TEMP\/mirror\.crt"/);
    assert.match(installer.run, /sh packaging\/install\.sh/);
    assert.match(
      installer.run,
      /packaging\/smoke\/Smoke\.sh "\$prefix\/bin\/agentsafe" "\$version"/,
    );
    assert.match(installer.run, /grep -q "checksum mismatch"/);
    const build = distribution.steps.find(
      (step) => step.name === "Build, archive and smoke-test the executable",
    );
    assert.match(build.run, /scripts\/BuildExecutable\.mjs/);
    assert.match(build.run, /packaging\/smoke\/Smoke\.sh/);
    // The macOS targets are built and checked on Linux.
    assert.match(build.run, /packaging\/smoke\/Darwin\.sh runtime /);
    const packages = distribution.steps.find(
      (step) => step.name === "Build, install and smoke-test the Linux packages",
    );
    assert.match(
      packages.run,
      /echo "\$NFPM_SHA256 {2}\$RUNNER_TEMP\/nfpm\.tgz" \| sha256sum --check --strict/,
    );
    for (const entry of distribution.strategy.matrix.include) {
      if (entry.target.startsWith("linux-")) assert.match(entry.nfpm_sha256, /^[0-9a-f]{64}$/);
    }
    const pnpm = distribution.steps.find((step) => step.name === "Install pnpm");
    assert.equal(pnpm.with.standalone, false);
    assert.match(packages.run, /cp "\$extracted\/agentsafe" packaging\/linux\/build\/agentsafe/);
    assert.match(packages.run, /sudo dpkg -i/);
    assert.match(packages.run, /packaging\/smoke\/Smoke\.sh \/usr\/bin\/agentsafe/);
    assert.deepEqual(workflow.jobs.release.needs, [
      "verify",
      "assurance",
      "image",
      "distribution",
      "govern-distribution",
    ]);
    const releaseSteps = workflow.jobs.release.steps.map((step) => step.name);
    for (const name of [
      "Download the runtime artifacts",
      "Pack the runtime package and build its SBOM",
      "Attest runtime provenance",
      "Build the runtime image",
      "Package the Helm chart",
      "Push the Helm chart",
      "Render the Homebrew formula",
      "Open the Homebrew formula for review",
    ]) {
      assert.ok(releaseSteps.includes(name), name);
    }
    const image = workflow.jobs.release.steps.find(
      (step) => step.name === "Build the runtime image",
    );
    assert.match(
      image.run,
      /--platform linux\/amd64,linux\/arm64 --sbom=true --provenance=mode=max/,
    );
    assert.match(image.run, /\$image:\$minor" -t "\$image:\$major" -t "\$image:latest"/);
    // The interception init: built from the same file's `init` stage, pushed
    // under the same name with the `-init` suffix on every tag, its digest
    // recorded and attested beside the runtime's.
    assert.match(image.run, /--target init/);
    assert.match(
      image.run,
      /\$image:\$minor-init" -t "\$image:\$major-init" -t "\$image:latest-init"/,
    );
    assert.match(image.run, /init_digest=\$init_digest/);
    assert.match(image.run, /init_version=%s-init/);
    const attestInit = workflow.jobs.release.steps.find(
      (step) => step.name === "Attest the interception init image",
    );
    assert.equal(attestInit.with["subject-digest"], "${{ steps.image.outputs.init_digest }}");
    assert.equal(attestInit.with["push-to-registry"], true);
    const verifyImages = workflow.jobs.release.steps.find(
      (step) => step.name === "Verify the published image attestations",
    );
    assert.match(verifyImages.run, /gh attestation verify "oci:\/\/\$INIT_REFERENCE"/);
    const imageJobSteps = workflow.jobs.image.steps.map((step) => step.name);
    assert.ok(imageJobSteps.includes("Build the interception init image and run the redirect"));
    assert.ok(imageJobSteps.includes("Intercept a workload's connections transparently"));
    // The govern phase on a real kernel: the interceptor hardened as the
    // manifests run it, the workload as another user trusting the operator's
    // authority alone. Without a Decionis key the demo authority observes in
    // shadow, so every payment reaches the provider, and enforcing with it on
    // a governed host is refused at start.
    const govern = workflow.jobs.image.steps.find(
      (step) => step.name === "Govern a destination transparently",
    );
    assert.match(govern.run, /AGENTSAFE_INTERCEPT_GOVERN=provider\.example/);
    assert.match(
      govern.run,
      /AGENTSAFE_INTERCEPT_CA_CERT_FILE=\/var\/run\/agent-safe\/intercept\/ca\.crt/,
    );
    assert.match(
      govern.run,
      /AGENTSAFE_INTERCEPT_CA_KEY_FILE=\/var\/run\/agent-safe\/intercept\/ca\.key/,
    );
    assert.match(
      govern.run,
      /--read-only --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges/,
    );
    assert.match(govern.run, /--user 1000:1000/);
    assert.match(
      govern.run,
      /"amount":5000,"status":201,"mode":"SHADOW","execution":"PASSTHROUGH"/,
    );
    assert.match(govern.run, /\\"amount\\":5000\}"\}' <<<"\$reached"/);
    assert.match(govern.run, /-e AGENTSAFE_MODE=enforcement/);
    assert.match(govern.run, /grep -q 'PROXY_AUTHORITY_DEMO_ENFORCING' <<<"\$refused"/);
    assert.match(govern.run, /"governed":true/);
    assert.match(govern.run, /\\"governed\\":false/);
    for (const step of [...distribution.steps, ...workflow.jobs.release.steps]) {
      if (step.uses !== undefined) assert.match(step.uses, /@[0-9a-f]{40}( #|$)/, step.uses);
    }
    const imageJob = workflow.jobs.image.steps.map((step) => step.name);
    assert.ok(imageJob.includes("Run the gateway in the image and watch it fail closed"));
    const failClosed = workflow.jobs.image.steps.find(
      (step) => step.name === "Run the gateway in the image and watch it fail closed",
    );
    assert.match(failClosed.run, /AGENTSAFE_MODE=enforcement/);
    assert.match(failClosed.run, /test "\$status" = "503"/);
  });

  it("copies the attested manifest to Docker Hub by digest, after the release and only when enabled", async () => {
    const workflow = parse(await read(".github/workflows/deploy.yml"));
    const release = workflow.jobs.release;
    assert.equal(release.outputs.image_published, "${{ steps.image.outputs.published }}");
    assert.equal(release.outputs.runtime_version, "${{ steps.runtime.outputs.version }}");
    const notes = release.steps.find((step) => step.name === "Create verified GitHub release");
    assert.equal(notes.env.DOCKERHUB_PUBLISH_ENABLED, "${{ vars.DOCKERHUB_PUBLISH_ENABLED }}");
    assert.match(notes.run, /if \[\[ "\$DOCKERHUB_PUBLISH_ENABLED" == "true" \]\]; then/);
    assert.match(notes.run, /gh attestation verify oci:\/\/\$hub@\$IMAGE_DIGEST/);

    const hub = workflow.jobs.dockerhub;
    assert.deepEqual(hub.needs, ["release"]);
    assert.equal(
      hub.if,
      "needs.release.outputs.image_published == 'true' && vars.DOCKERHUB_PUBLISH_ENABLED == 'true'",
    );
    assert.equal(hub.uses, "./.github/workflows/dockerhub.yml");
    assert.equal(hub.with.version, "${{ needs.release.outputs.runtime_version }}");
    assert.deepEqual(Object.keys(hub.secrets).sort(), ["DOCKERHUB_TOKEN", "DOCKERHUB_USERNAME"]);
    assert.deepEqual(hub.permissions, {
      attestations: "write",
      contents: "read",
      "id-token": "write",
      packages: "read",
    });

    const publish = parse(await read(".github/workflows/dockerhub.yml"));
    assert.deepEqual(Object.keys(publish.on).sort(), ["workflow_call", "workflow_dispatch"]);
    assert.equal(publish.on.workflow_call.inputs.version.required, true);
    assert.equal(publish.on.workflow_dispatch.inputs.version.required, true);
    for (const secret of ["DOCKERHUB_USERNAME", "DOCKERHUB_TOKEN"]) {
      assert.equal(publish.on.workflow_call.secrets[secret].required, true);
    }
    assert.deepEqual(publish.permissions, { contents: "read" });
    const job = publish.jobs.publish;
    assert.deepEqual(job.permissions, hub.permissions);
    const names = job.steps.map((step) => step.name);
    assert.deepEqual(names, [
      "Harden runner",
      "Check out repository",
      "Resolve the attested GHCR image",
      "Copy the manifest to Docker Hub",
      "Attest the Docker Hub image",
      "Attest the Docker Hub init image",
      "Verify the published image attestation",
      "Publish the repository overview",
    ]);
    const checkout = job.steps.find((step) => step.name === "Check out repository");
    assert.equal(checkout.with["persist-credentials"], false);
    for (const step of job.steps) {
      if (step.uses !== undefined) assert.match(step.uses, /@[0-9a-f]{40}( #|$)/, step.uses);
    }
    const source = job.steps.find((step) => step.name === "Resolve the attested GHCR image");
    assert.equal(source.env.IMAGE_NAME, "ghcr.io/${{ github.repository_owner }}/agentsafe");
    assert.match(source.run, /--signer-workflow "\$RELEASE_WORKFLOW"/);
    assert.equal(
      source.env.RELEASE_WORKFLOW,
      "${{ github.repository }}/.github/workflows/deploy.yml",
    );
    const copy = job.steps.find((step) => step.name === "Copy the manifest to Docker Hub");
    assert.equal(copy.env.HUB_IMAGE_NAME, "docker.io/${{ github.repository_owner }}/agentsafe");
    assert.match(copy.run, /-z "\$DOCKERHUB_USERNAME" \|\| -z "\$DOCKERHUB_TOKEN"/);
    assert.match(
      copy.run,
      /\$hub:\$minor\$suffix" -t "\$hub:\$major\$suffix" -t "\$hub:latest\$suffix"/,
    );
    assert.match(
      copy.run,
      /docker buildx imagetools create "\$\{tags\[@\]\}" "\$SOURCE_IMAGE@\$source_digest"/,
    );
    assert.match(copy.run, /if \[\[ "\$digest" != "\$source_digest" \]\]; then/);
    assert.match(copy.run, /init_digest="\$\(copy "-init" "\$SOURCE_INIT_DIGEST"\)"/);
    assert.match(source.run, /\$image:\$RELEASE_VERSION-init/);
    assert.doesNotMatch(copy.run, /docker buildx build/);
    const attestInit = job.steps.find((step) => step.name === "Attest the Docker Hub init image");
    assert.equal(attestInit.if, "steps.hub.outputs.init_digest != ''");
    assert.equal(attestInit.with["subject-digest"], "${{ steps.hub.outputs.init_digest }}");
    assert.equal(attestInit.with["push-to-registry"], true);
    const attest = job.steps.find((step) => step.name === "Attest the Docker Hub image");
    assert.equal(attest.with["subject-name"], "${{ steps.hub.outputs.name }}");
    assert.equal(attest.with["subject-digest"], "${{ steps.hub.outputs.digest }}");
    assert.equal(attest.with["push-to-registry"], true);
    const verify = job.steps.find((step) => step.name === "Verify the published image attestation");
    assert.equal(
      verify.env.SIGNER_WORKFLOW,
      "${{ github.repository }}/.github/workflows/dockerhub.yml",
    );
    assert.match(verify.run, /gh attestation verify "oci:\/\/\$IMAGE_REFERENCE"/);
  });

  it("publishes the Docker Hub overview from the repository, a page whose links all leave Docker Hub", async () => {
    const publish = parse(await read(".github/workflows/dockerhub.yml"));
    const overview = publish.jobs.publish.steps.find(
      (step) => step.name === "Publish the repository overview",
    );
    assert.equal(overview.env.OVERVIEW_FILE, "packaging/dockerhub/README.md");
    assert.ok(
      overview.env.SHORT_DESCRIPTION.length <= 100,
      "the short description fits Docker Hub",
    );
    assert.match(overview.run, /--request POST https:\/\/hub\.docker\.com\/v2\/users\/login/);
    assert.match(
      overview.run,
      /--request PATCH "https:\/\/hub\.docker\.com\/v2\/repositories\/\$repository\/"/,
    );
    assert.match(overview.run, /umask 077/);
    assert.match(overview.run, /--header @"\$header"/);
    assert.match(overview.run, /rm -f "\$header"/);
    assert.doesNotMatch(
      overview.run,
      /\$DOCKERHUB_TOKEN/,
      "the token reaches curl through stdin only",
    );

    const page = await read(overview.env.OVERVIEW_FILE);
    assert.ok(page.length <= 25000, "the overview fits Docker Hub");
    assert.match(page, /^# AgentSafe/);
    const links = [...page.matchAll(/\]\(([^)]+)\)/g)].map((match) => match[1]);
    assert.ok(links.length >= 8);
    for (const link of links) {
      assert.match(
        link,
        /^https:\/\/(github\.com\/decionis\/agent-safe-pipeline|decionis\.com)/,
        link,
      );
    }
    for (const expectation of [
      "decionis/agentsafe:<version>     immutable",
      "ghcr.io/decionis/agentsafe",
      "gh attestation verify oci://docker.io/decionis/agentsafe:<version> --repo decionis/agent-safe-pipeline",
      "oci://ghcr.io/decionis/charts/agentsafe",
      "GATEWAY_STOPPED",
      "TRADEMARKS.md",
    ]) {
      assert.ok(page.includes(expectation), expectation);
    }
  });

  it("keeps the smoke test runnable", async () => {
    const smoke = await read("packaging/smoke/Smoke.sh");
    assert.equal(spawnSync("bash", ["-n", "-"], { input: smoke, encoding: "utf8" }).status, 0);
    for (const expectation of [
      "agentsafe-decision: ALLOW",
      "agentsafe-execution: HELD",
      "agentsafe-state: BLOCK",
      "verify chain",
      "GATEWAY_STOPPED",
    ]) {
      assert.ok(smoke.includes(expectation), expectation);
    }
  });
});

/**
 * Govern rides the same release: one static binary per target, archived the
 * way the runtime is, its installer and its formula verifying the same
 * SHA256SUMS, its Go module tag signed by the same identity as the release tag.
 */
describe("govern's distribution", () => {
  it("has an installer that is POSIX sh, fails closed on verification, and modifies nothing but the binary", async () => {
    const script = await read("govern/install.sh");
    assert.equal(spawnSync("sh", ["-n", "-"], { input: script, encoding: "utf8" }).status, 0);
    assert.match(script, /^set -eu$/m);
    assert.match(script, /curl --proto '=https' --tlsv1\.2/);
    assert.match(script, /checksum mismatch .* refusing to install/);
    assert.match(script, /does not list .* refusing to install/);
    assert.match(script, /^REPO="decionis\/agent-safe-pipeline"$/m);
    assert.match(script, /"\$BASE\/\$tag\/\$archive"/);
    assert.match(script, /"\$BASE\/\$tag\/SHA256SUMS"/);
    assert.doesNotMatch(script, /\$BASE\/v\$version/);
    assert.match(script, /GOVERN_RELEASE_TAG/);
    assert.match(script, /GOVERN_INSTALL_PREFIX/);
    assert.doesNotMatch(script, /\bsudo\b/);
    assert.doesNotMatch(script, /\.bashrc|\.zshrc|\.profile|systemctl|launchctl/);
    assert.match(script, /lib="\$prefix\/lib\/govern\/\$version"/);
    assert.match(script, /ln -sf "\$lib\/govern"/);
    assert.match(script, /"\$bin\/govern" version/);
    // The v1 onboarding installer wrote workflow files; this one never does.
    assert.doesNotMatch(script, /\.github\/workflows|DECIONIS_POLICY\.md|--inject|--pr\b/);
    // Windows has the zip and no installer; run there, it says so rather than guessing.
    assert.match(
      script,
      /MINGW\* \| MSYS\* \| CYGWIN\* \| Windows_NT\) die "on Windows, download govern-<version>-windows-x64\.zip/,
    );
  });

  it("asks no packaging leg for a macOS runner", async () => {
    // GitHub's macOS runners are scarce, and a leg that waits past its timeout
    // is cancelled; the macOS targets build on Linux instead.
    const workflow = parse(await read(".github/workflows/deploy.yml"));
    for (const name of ["distribution", "govern-distribution"]) {
      const job = workflow.jobs[name];
      for (const leg of job.strategy.matrix.include)
        assert.doesNotMatch(leg.runner, /^macos-/, `${name} ${leg.target}`);
      for (const step of job.steps)
        assert.notEqual(step.if, "runner.os == 'macOS'", `${name}: ${step.name}`);
    }
  });

  it("builds each target on its own runner, twice, and installs it over a mirror before a release", async () => {
    const workflow = parse(await read(".github/workflows/deploy.yml"));
    const job = workflow.jobs["govern-distribution"];
    const targets = job.strategy.matrix.include.map((entry) => entry.target).sort();
    assert.deepEqual(targets, [...TARGETS].sort());
    assert.equal(
      job.strategy.matrix.include.find((entry) => entry.target === "windows-x64").runner,
      "windows-latest",
    );
    const setupGo = job.steps.find((step) => step.name === "Set up Go");
    assert.equal(setupGo.with["go-version-file"], "govern/go.mod");
    const build = job.steps.find(
      (step) => step.name === "Build, archive and smoke-test the binary",
    );
    assert.equal(build.shell, "bash");
    assert.match(build.run, /CGO_ENABLED=0 GOOS="\$goos" GOARCH="\$goarch"/);
    assert.ok(build.run.includes(BUILD_COMMAND.replace("CGO_ENABLED=0 ", "")));
    assert.match(build.run, /windows-x64\) goos=windows; goarch=amd64/);
    assert.match(build.run, /cmp "\$RUNNER_TEMP\/govern\.first" "\$RUNNER_TEMP\/govern\.second"/);
    // The shells only Windows has are tested where they are.
    assert.match(build.run, /if \[ "\$goos" = windows \]; then go test -count=1 \.\/\.\.\.; fi/);
    assert.match(
      build.run,
      // The archive line wraps; the name and version follow on its continuation.
      /scripts\/ArchiveExecutable\.mjs .*\\\n\s+--out release --name govern --version "\$version"/,
    );
    // The zip is opened by Windows' own tar and smoke-tested as govern.exe.
    assert.match(
      build.run,
      /"\$\{SYSTEMROOT:-C:\/Windows\}\/System32\/tar\.exe" -xf "release\/govern-\$version-\$TARGET\.zip"/,
    );
    assert.match(build.run, /executable="\$extracted\/govern-\$version-\$TARGET\/govern\.exe"/);
    assert.match(build.run, /packaging\/smoke\/Govern\.sh "\$executable" "\$version"/);
    assert.match(
      build.run,
      /packaging\/smoke\/Darwin\.sh govern "\$extracted\/govern-\$version-\$TARGET" "\$version" "\$TARGET"/,
    );
    const installer = job.steps.find(
      (step) => step.name === "Run the installer against this build over a local mirror",
    );
    assert.equal(installer.if, "startsWith(matrix.target, 'linux-')");
    assert.match(installer.run, /GOVERN_RELEASE_BASE="https:\/\/127\.0\.0\.1:\$port\/download"/);
    assert.match(installer.run, /GOVERN_RELEASE_CA="\$RUNNER_TEMP\/mirror\.crt"/);
    assert.match(installer.run, /sh govern\/install\.sh/);
    assert.match(installer.run, /packaging\/smoke\/Govern\.sh "\$prefix\/bin\/govern" "\$version"/);
    assert.match(installer.run, /grep -q "checksum mismatch"/);
    const upload = job.steps.find((step) => step.name === "Upload govern artifacts");
    assert.equal(upload.with.name, "govern-${{ matrix.target }}");
    assert.equal(upload.with.path, "release/govern-*.tar.gz\nrelease/govern-*.zip\n");
    for (const step of job.steps) {
      if (step.uses !== undefined) assert.match(step.uses, /@[0-9a-f]{40}( #|$)/, step.uses);
    }
    const releaseSteps = workflow.jobs.release.steps;
    const names = releaseSteps.map((step) => step.name);
    for (const name of [
      "Create and verify the signed govern module tag",
      "Download the govern artifacts",
      "Check the govern artifacts and write the govern SBOM",
      "Attest govern provenance",
      "Attest govern SBOM",
      "Open the govern formula and release manifest for review",
    ]) {
      assert.ok(names.includes(name), name);
    }
    // The module tag is signed by the release identity, only when this
    // release is the first to ship govern's version, and pushed with the
    // release tag; `go install ...@v<version>` resolves it.
    const resolve = releaseSteps.find((step) => step.name === "Resolve release version");
    assert.match(resolve.run, /govern_version="\$\(tr -d '\[:space:\]' < govern\/VERSION\)"/);
    assert.match(resolve.run, /govern_tag="govern\/v\$\{govern_version\}"/);
    const tag = releaseSteps.find(
      (step) => step.name === "Create and verify the signed govern module tag",
    );
    assert.match(tag.if, /steps\.release\.outputs\.govern_tag_exists != 'true'/);
    assert.match(tag.run, /git tag --sign "\$GOVERN_TAG" "\$TARGET_SHA"/);
    assert.match(tag.run, /gitsign verify-tag/);
    assert.equal(
      tag.env.EXPECTED_IDENTITY,
      "https://github.com/decionis/agent-safe-pipeline/.github/workflows/deploy.yml@refs/heads/master",
    );
    const create = releaseSteps.find((step) => step.name === "Create verified GitHub release");
    assert.match(create.run, /git push origin "refs\/tags\/\$GOVERN_TAG:refs\/tags\/\$GOVERN_TAG"/);
    assert.match(create.run, /govern\/install\.sh \| sh/);
    assert.match(
      create.run,
      /go install github\.com\/\$GH_REPO\/govern\/v2\/cmd\/govern@v\$GOVERN_VERSION/,
    );
    const check = releaseSteps.find(
      (step) => step.name === "Check the govern artifacts and write the govern SBOM",
    );
    assert.match(check.run, /for target in linux-x64 linux-arm64 darwin-arm64 darwin-x64/);
    assert.match(check.run, /test -s "release\/govern-\$GOVERN_VERSION-windows-x64\.zip"/);
    assert.match(check.run, /unzip -tq "release\/govern-\$GOVERN_VERSION-windows-x64\.zip"/);
    assert.match(check.run, /packaging\/smoke\/Govern\.sh/);
    // The SBOM is read from every archive, then held to the release's own SBOM rules.
    assert.match(
      check.run,
      /for archive in release\/govern-"\$GOVERN_VERSION"-\*\.tar\.gz release\/govern-"\$GOVERN_VERSION"-\*\.zip; do/,
    );
    assert.match(
      check.run,
      /node scripts\/GovernSbom\.mjs --version "\$GOVERN_VERSION" --tag "\$RELEASE_TAG" \\\n\s+--out "release\/govern-\$GOVERN_VERSION\.cdx\.json" "\$\{archives\[@\]\}"/,
    );
    assert.match(
      check.run,
      /node scripts\/AssertReleaseSbom\.mjs "release\/govern-\$GOVERN_VERSION\.cdx\.json" govern "\$GOVERN_VERSION" 2/,
    );
    assert.equal(check.env.RELEASE_TAG, "${{ steps.release.outputs.tag }}");
    const attest = releaseSteps.find((step) => step.name === "Attest govern provenance");
    assert.equal(attest.with["subject-path"], "release/govern-*.tar.gz\nrelease/govern-*.zip\n");
    const sbom = releaseSteps.find((step) => step.name === "Attest govern SBOM");
    assert.equal(sbom.with["subject-path"], "release/govern-*.tar.gz\nrelease/govern-*.zip\n");
    assert.equal(
      sbom.with["sbom-path"],
      "release/govern-${{ steps.release.outputs.govern_version }}.cdx.json",
    );
    assert.match(sbom.uses, /^actions\/attest@[0-9a-f]{40}/);
    assert.ok(
      names.indexOf("Attest govern SBOM") < names.indexOf("Prepare offline attestation assets"),
    );
    const notes = releaseSteps.find((step) => step.name === "Create verified GitHub release");
    assert.match(notes.run, /govern-<version>-windows-x64\.zip/);
    assert.match(notes.run, /govern-<version>\.cdx\.json/);
    const formula = releaseSteps.find((step) => step.name === "Render the Homebrew formula");
    assert.match(
      formula.run,
      /RenderHomebrewFormula\.mjs --product govern --version "\$GOVERN_VERSION"/,
    );
    assert.match(formula.run, /ruby -c release\/govern\.rb/);
    const open = releaseSteps.find(
      (step) => step.name === "Open the govern formula and release manifest for review",
    );
    assert.match(open.run, /branch="dist\/govern-\$GOVERN_VERSION"/);
    assert.match(open.run, /cp release\/govern\.rb Formula\/govern\.rb/);
    assert.match(open.run, /cp release\/govern-release\.json govern\/release\.json/);
    assert.match(formula.run, /RenderGovernRelease\.mjs --version "\$GOVERN_VERSION"/);
    assert.match(formula.run, /\(\.sha256 \| length\) == 5/);
    // The govern job runs the release's SBOM step on every change, against
    // every target's archive, cross-compiled with the release's build.
    const dryRun = workflow.jobs.govern.steps.find(
      (step) => step.name === "Archive every target and write the SBOM the release would",
    );
    assert.match(
      dryRun.run,
      /for target in linux-x64 linux-arm64 darwin-arm64 darwin-x64 windows-x64; do/,
    );
    assert.ok(dryRun.run.includes(BUILD_COMMAND.replace("CGO_ENABLED=0 ", "")));
    assert.match(
      dryRun.run,
      /node scripts\/GovernSbom\.mjs --version "\$version" --tag v0\.0\.0-check/,
    );
    assert.match(
      dryRun.run,
      /node scripts\/AssertReleaseSbom\.mjs "\$RUNNER_TEMP\/govern\.cdx\.json" govern "\$version" 2/,
    );
    assert.match(dryRun.run, /unzip -tq/);
  });

  it("keeps the smoke test runnable and the module's toolchain pinned", async () => {
    const smoke = await read("packaging/smoke/Govern.sh");
    assert.equal(spawnSync("bash", ["-n", "-"], { input: smoke, encoding: "utf8" }).status, 0);
    assert.match(smoke, /^set -euo pipefail$/m);
    assert.match(smoke, /--mode shadow/);
    assert.match(smoke, /enforcement needs DECIONIS_API_KEY/);
    // The gated commands are bash's wherever the smoke runs, Windows included,
    // and a Windows executable is handed a Windows path.
    assert.match(smoke, /^export GOVERN_SHELL=bash$/m);
    assert.match(smoke, /cygpath -w/);
    const mod = await read("govern/go.mod");
    assert.match(mod, /^module github\.com\/decionis\/agent-safe-pipeline\/govern\/v2$/m);
    assert.match(mod, /^toolchain go\d+\.\d+\.\d+$/m);
    const version = (await read("govern/VERSION")).trim();
    assert.match(version, /^2\.\d+\.\d+(?:-[\w.-]+)?$/);
  });
});
