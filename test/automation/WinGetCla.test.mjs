import assert from "node:assert/strict";
import { test } from "node:test";
import { readCla } from "../../scripts/cli/WinGetCla.mjs";

const number = "509868";
const createdAt = "2026-12-17T21:56:29Z";
const now = Date.parse(createdAt) + 180_000;
const sha = "a".repeat(40);
const open = { state: "open", merged: false, created_at: createdAt, sha, labels: [] };
const passed = {
  id: 100,
  name: "license/cla",
  app: "microsoft-github-policy-service",
  status: "completed",
  conclusion: "success",
};

function read(pull, runs, time = now) {
  return readCla(
    number,
    (path) => {
      if (path === `pulls/${number}`) return JSON.stringify(pull);
      assert.equal(
        path,
        `commits/${sha}/check-runs?check_name=license%2Fcla&filter=latest&per_page=100`,
      );
      assert.ok(runs, "a terminal PR or active Needs-CLA label should short-circuit");
      return JSON.stringify(runs);
    },
    time,
  );
}

test("WinGet's Needs-CLA label takes precedence over a green check on the submission", () => {
  assert.equal(read({ ...open, labels: ["New-Package", "Needs-CLA"] }, [passed]), "required");
  assert.equal(read(open, [passed]), "clear");
});

test("a new PR waits for Microsoft's labeling policy, even with a passing check", () => {
  assert.equal(read(open, [passed], Date.parse(createdAt) + 5_000), "pending");
});

test("only Microsoft's latest license/cla check at the PR head can clear it", () => {
  assert.equal(read(open, []), "pending");
  assert.equal(read(open, [{ ...passed, app: "another-app" }]), "pending");
  assert.equal(read(open, [{ ...passed, name: "another-check" }]), "pending");
  assert.equal(
    read(open, [passed, { ...passed, id: 101, status: "in_progress", conclusion: null }]),
    "pending",
  );
  assert.equal(read(open, [{ ...passed, conclusion: "neutral" }]), "pending");
  for (const conclusion of ["failure", "action_required"]) {
    assert.equal(read(open, [{ ...passed, conclusion }]), "required");
  }
});

test("merged and closed submissions do not ask the contributor for a signature", () => {
  assert.equal(read({ ...open, state: "closed", merged: true }), "merged");
  assert.equal(read({ ...open, state: "closed" }), "closed");
});

test("rejects invalid PR numbers and unreadable GitHub state", () => {
  assert.throws(() => readCla("../releases", () => assert.fail("unexpected API call")), /numeric/);
  assert.throws(() => read({ ...open, state: "unknown" }), /unknown pull request state/);
  assert.throws(() => read({ ...open, sha: "../master" }), /invalid head SHA/);
  assert.throws(
    () =>
      readCla(number, () => {
        throw new Error("API unavailable");
      }),
    /API unavailable/,
  );
});
