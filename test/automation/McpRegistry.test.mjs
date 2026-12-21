import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { describe, it } from "node:test";
import { parse } from "yaml";

const read = async (path) => await readFile(new URL(`../../${path}`, import.meta.url), "utf8");
const json = async (path) => JSON.parse(await read(path));

describe("the MCP Registry entry", () => {
  it("names the runtime package, at its version, as the package names the entry", async () => {
    const entry = await json("packages/agentsafe/server.json");
    const runtime = await json("packages/agentsafe/package.json");
    assert.equal(
      entry.$schema,
      "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
    );
    assert.equal(entry.name, "com.decionis/agentsafe");
    // The registry admits the npm package only when the package names the entry.
    assert.equal(runtime.mcpName, entry.name);
    assert.ok(entry.description.length <= 100, "the registry's limit");
    assert.equal(entry.version, runtime.version);
    assert.equal(entry.packages.length, 1);
    const [npm] = entry.packages;
    assert.equal(npm.registryType, "npm");
    assert.equal(npm.identifier, runtime.name);
    assert.equal(npm.version, runtime.version);
    assert.deepEqual(npm.transport, { type: "stdio" });
    assert.equal(entry.repository.subfolder, "packages/agentsafe");
  });

  it("starts `agentsafe mcp`, with only flags the command takes", async () => {
    const [npm] = (await json("packages/agentsafe/server.json")).packages;
    const [first, ...named] = npm.packageArguments;
    assert.deepEqual(first, { type: "positional", value: "mcp" });
    const command = await read("packages/agentsafe/src/cli/Mcp.ts");
    for (const argument of named) {
      assert.equal(argument.type, "named");
      assert.match(command, new RegExp(`optionValues?\\(parsed, "${argument.name.slice(2)}"\\)`));
    }
    const required = named
      .filter((argument) => argument.isRequired)
      .map((argument) => argument.name);
    // A registry form cannot express a child process after `--`, so the entry
    // fronts a server by its URL, and `--upstream` is required.
    assert.deepEqual(required, ["--mode", "--profile", "--upstream"]);
    const mode = named.find((argument) => argument.name === "--mode");
    assert.deepEqual(mode.choices, ["SHADOW", "ENFORCEMENT"]);
    // The command refuses a missing mode (MCP_MODE_REQUIRED), so the entry declares no default.
    assert.equal(mode.default, undefined);
    assert.match(command, /there is no default/);
    assert.ok(named.some((argument) => argument.name === "--upstream-credential"));
    const key = npm.environmentVariables.find((variable) => variable.name === "DECIONIS_API_KEY");
    assert.equal(key.isSecret, true);
    assert.notEqual(key.isRequired, true, "without a key, the demo authority decides");
  });

  it("is published by the release, after the runtime package is on npm, with a pinned publisher", async () => {
    const deploy = parse(await read(".github/workflows/deploy.yml"));
    const call = deploy.jobs["mcp-registry"];
    assert.ok(call, "the release publishes the entry");
    assert.deepEqual(call.needs, ["release"]);
    assert.equal(call.uses, "./.github/workflows/mcp-registry.yml");
    assert.match(call.if, /needs\.release\.outputs\.runtime_published == 'true'/);
    assert.match(call.if, /vars\.MCP_REGISTRY_PUBLISH_ENABLED == 'true'/);
    assert.equal(call.with.tag, "${{ needs.release.outputs.release_tag }}");
    // The secret Decionis's own entries are published with, for the key decionis.com serves.
    assert.equal(call.secrets.MCP_PRIVATE_KEY, "${{ secrets.MCP_PRIVATE_KEY }}");
    const outputs = deploy.jobs.release.outputs;
    assert.equal(outputs.release_tag, "${{ steps.release.outputs.tag }}");
    // Published only by a run that created the release and published the runtime to npm.
    assert.match(outputs.runtime_published, /steps\.release\.outputs\.exists != 'true'/);
    assert.match(outputs.runtime_published, /github\.event_name == 'push'/);
    assert.match(outputs.runtime_published, /vars\.NPM_PUBLISH_RUNTIME_ENABLED == 'true'/);
    assert.ok(
      deploy.jobs.release.steps.every((step) => !/MCP Registry/.test(step.name ?? "")),
      "one place publishes the entry",
    );
  });

  it("can be published by hand for a release that is already out, from that release's tag", async () => {
    const workflow = parse(await read(".github/workflows/mcp-registry.yml"));
    assert.deepEqual(Object.keys(workflow.on).sort(), ["workflow_call", "workflow_dispatch"]);
    assert.equal(workflow.on.workflow_call.secrets.MCP_PRIVATE_KEY.required, true);
    assert.deepEqual(workflow.permissions, { contents: "read" });
    const steps = workflow.jobs.publish.steps;
    const at = (name) => steps.findIndex((step) => step.name === name);
    const checkout = steps[at("Check out the release tag")];
    assert.equal(checkout.with.ref, "refs/tags/${{ inputs.tag }}");
    assert.equal(checkout.with["persist-credentials"], false);
    assert.ok(at("Check the release tag") < at("Check out the release tag"));
    assert.match(steps[at("Check the release tag")].run, /\^v\[0-9\]\+/);
    const publish = steps[at("Publish the entry")];
    assert.equal(publish.env.MCP_PRIVATE_KEY, "${{ secrets.MCP_PRIVATE_KEY }}");
    assert.match(publish.env.MCP_PUBLISHER_SHA256, /^[0-9a-f]{64}$/);
    const run = publish.run;
    assert.match(run, /sha256sum --check --strict/);
    assert.match(run, /npm view "\$NPM_PACKAGE@\$release_version" mcpName/);
    assert.match(run, /mcp-publisher" validate/);
    // mcp-publisher reads MCP_PRIVATE_KEY from the environment when no key flag is given.
    assert.match(run, /mcp-publisher" login http --domain decionis\.com\n/);
    assert.doesNotMatch(run, /--private-key/);
    assert.match(run, /mcp-publisher" publish/);
    assert.match(run, /registry\.modelcontextprotocol\.io\/v0\/servers\?search=/);
    assert.match(run, /a prerelease; the MCP Registry lists releases only/);
    // A second run for a listed version does nothing, before it needs the key.
    assert.ok(run.indexOf("is already listed") < run.indexOf("MCP_PRIVATE_KEY is not set"));
    assert.ok(run.indexOf("is already listed") < run.indexOf('mcp-publisher" publish'));
  });
});
