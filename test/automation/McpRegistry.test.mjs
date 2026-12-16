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
    assert.deepEqual(required, ["--mode", "--profile"]);
    const mode = named.find((argument) => argument.name === "--mode");
    assert.deepEqual(mode.choices, ["SHADOW", "ENFORCEMENT"]);
    assert.equal(mode.default, "SHADOW");
    const key = npm.environmentVariables.find((variable) => variable.name === "DECIONIS_API_KEY");
    assert.equal(key.isSecret, true);
    assert.notEqual(key.isRequired, true, "without a key, the demo authority decides");
  });

  it("is published by the release, after the runtime package is on npm, with a pinned publisher", async () => {
    const workflow = parse(await read(".github/workflows/deploy.yml"));
    const steps = workflow.jobs.release.steps;
    const at = (name) => steps.findIndex((step) => step.name === name);
    const publish = steps[at("Publish the MCP server entry to the MCP Registry")];
    assert.ok(publish, "the release publishes the entry");
    assert.ok(
      at("Publish the MCP server entry to the MCP Registry") >
        at("Publish the runtime package to npm through trusted publishing"),
    );
    assert.match(publish.if, /vars\.NPM_PUBLISH_RUNTIME_ENABLED == 'true'/);
    assert.match(publish.if, /vars\.MCP_REGISTRY_PUBLISH_ENABLED == 'true'/);
    assert.match(publish.if, /github\.event_name == 'push'/);
    // The secret Decionis's own entries are published with, for the key decionis.com serves.
    assert.equal(publish.env.MCP_PRIVATE_KEY, "${{ secrets.MCP_PRIVATE_KEY }}");
    assert.match(publish.env.MCP_PUBLISHER_SHA256, /^[0-9a-f]{64}$/);
    assert.match(publish.run, /sha256sum --check --strict/);
    assert.match(publish.run, /npm view "\$NPM_PACKAGE@\$RELEASE_VERSION" mcpName/);
    assert.match(publish.run, /mcp-publisher" validate/);
    assert.match(publish.run, /mcp-publisher" login http --domain decionis\.com\n/);
    assert.doesNotMatch(publish.run, /--private-key/);
    assert.match(publish.run, /registry\.modelcontextprotocol\.io\/v0\/servers\?search=/);
    assert.match(publish.run, /mcp-publisher" publish/);
    assert.match(publish.run, /a prerelease; the MCP Registry lists releases only/);
  });
});
