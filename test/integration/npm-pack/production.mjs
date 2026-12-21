import assert from "node:assert/strict";
import * as production from "@decionis/agent-safe-pipeline";
import * as testing from "@decionis/agent-safe-pipeline/testing";
for (const name of [
  "FixtureDecisionAuthority",
  "FixtureAuthorizationVerifier",
  "createFixtureAuthorityPair",
  "InMemoryReplayStore",
]) {
  assert.equal(name in production, false, name);
  assert.equal(typeof testing[name], "function", name);
}
assert.equal(typeof production.DecionisGrantVerifier, "function");
assert.throws(() =>
  testing.createFixtureAuthorityPair(() => "ALLOW", { unsafeAllowDevelopmentFixture: true }),
);
