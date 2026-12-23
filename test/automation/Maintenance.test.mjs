import assert from "node:assert/strict";
import test from "node:test";
import { checkIssue, checkMaintenance } from "../../scripts/CheckMaintenance.mjs";

const remote = "https://github.com/decionis/agent-safe-pipeline";
const input = {
  workspace: "1.2.0",
  library: "1.2.0",
  runtime: "1.1.0",
  support:
    "Current library version: `1.2.0`. Current runtime version: `1.1.0`.\n| Latest `1.x` minor release | Supported | fixes |",
  today: "2026-04-01",
  tags: new Set(["v1.2.0"]),
  roadmap:
    "This roadmap is current as of 2026-01-01.\n## Released\n- `v1.2.0` shipped\n  ([release](" +
    remote +
    "/releases/tag/v1.2.0)).\n## Committed next work\n- Work\n  [#90](" +
    remote +
    "/issues/90).\n## Exploratory\n- Maybe in 2010, see [#999](" +
    remote +
    "/issues/999).",
};
test("includes day 90, respects independent runtime version and ignores exploration", () => {
  assert.deepEqual(checkMaintenance(input), ["90"]);
  checkIssue("90", { state: "open", number: 90 });
});
test("reports stale or impossible dates, missing tags, untracked work and mismatched versions", () => {
  for (const patch of [
    { today: "2026-04-02" },
    { today: "2025-12-31" },
    { roadmap: input.roadmap.replace("2026-01-01", "2026-02-30") },
    { tags: new Set() },
    { roadmap: input.roadmap.replace("releases/tag/v1.2.0", "releases/tag/v1.1.0") },
    { roadmap: input.roadmap.replace("/issues/90", "/pull/90") },
    { runtime: "2.0.0" },
    { workspace: "2.0.0" },
    { support: input.support.replace("Latest `1.x`", "Latest `2.x`") },
  ])
    assert.throws(() => checkMaintenance({ ...input, ...patch }));
  assert.throws(() => checkIssue("90", { state: "closed", number: 90 }));
  assert.throws(() => checkIssue("90", { state: "open", number: 90, pull_request: {} }));
});
