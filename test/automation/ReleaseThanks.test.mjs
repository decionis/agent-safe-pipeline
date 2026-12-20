import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { describe, it } from "node:test";

import { mergedSince, thanksSection } from "../../scripts/ReleaseThanks.mjs";

const merged = (number, login, mergedAt, authorAssociation = "CONTRIBUTOR", typename = "User") => ({
  number,
  mergedAt,
  authorAssociation,
  author: login === null ? null : { login, __typename: typename },
});

describe("the release notes' thanks", () => {
  it("names each outside author once, first merged first, with every pull request of theirs", () => {
    const section = thanksSection([
      merged(12, "returning-contributor", "2027-01-03T00:00:00Z"),
      merged(10, "first-timer", "2027-01-02T00:00:00Z", "FIRST_TIME_CONTRIBUTOR"),
      merged(11, "returning-contributor", "2027-01-01T00:00:00Z"),
    ]);
    assert.equal(
      section,
      "## Thanks\n\nThis release includes changes from 2 people outside the project: @returning-contributor (#11, #12), @first-timer (#10). Thank you.",
    );
  });

  it("leaves out the project itself, bots and deleted accounts", () => {
    assert.equal(
      thanksSection([
        merged(1, "maintainer", "2027-01-01T00:00:00Z", "OWNER"),
        merged(2, "member", "2027-01-01T00:00:00Z", "MEMBER"),
        merged(3, "collaborator", "2027-01-01T00:00:00Z", "COLLABORATOR"),
        merged(4, "dependabot", "2027-01-01T00:00:00Z", "NONE", "Bot"),
        merged(5, "release[bot]", "2027-01-01T00:00:00Z", "NONE"),
        merged(6, null, "2027-01-01T00:00:00Z", "NONE"),
      ]),
      "",
    );
  });

  it("thanks one person in the singular", () => {
    assert.match(
      thanksSection([merged(7, "only-one", "2027-01-01T00:00:00Z")]),
      /changes from someone outside the project: @only-one \(#7\)\./,
    );
  });
});

describe("reading the merged pull requests", () => {
  it("searches from the previous release on and follows cursors", async () => {
    const seen = [];
    const fetchImpl = async (_url, init) => {
      const { variables } = JSON.parse(init.body);
      seen.push(variables);
      const last = seen.length === 2;
      return new Response(
        JSON.stringify({
          data: {
            search: {
              nodes: [merged(seen.length, "someone", "2027-01-01T00:00:00Z"), {}],
              pageInfo: { hasNextPage: !last, endCursor: "c1" },
            },
          },
        }),
      );
    };
    const pulls = await mergedSince({
      repository: "example/repo",
      token: "t",
      since: "2027-01-01T12:34:56.789Z",
      fetchImpl,
    });
    assert.deepEqual(
      pulls.map((pull) => pull.number),
      [1, 2],
    );
    assert.equal(seen[0].search, "repo:example/repo is:pr is:merged merged:>=2027-01-01T12:34:56Z");
    assert.deepEqual(
      seen.map((variables) => variables.after),
      [null, "c1"],
    );
  });

  it("refuses bad input before calling GitHub, and fails on an error", async () => {
    const never = async () => assert.fail("no request expected");
    await assert.rejects(
      mergedSince({ repository: "bad", token: "t", since: "2027-01-01", fetchImpl: never }),
      /GITHUB_REPOSITORY/,
    );
    await assert.rejects(
      mergedSince({ repository: "o/r", token: "", since: "2027-01-01", fetchImpl: never }),
      /GH_TOKEN/,
    );
    await assert.rejects(
      mergedSince({ repository: "o/r", token: "t", since: "soon", fetchImpl: never }),
      /--since/,
    );
    await assert.rejects(
      mergedSince({
        repository: "o/r",
        token: "t",
        since: "2027-01-01",
        fetchImpl: async () =>
          new Response(JSON.stringify({ errors: [{ message: "rate limited" }] })),
      }),
      /rate limited/,
    );
  });
});

describe("the release workflow", () => {
  it("puts the thanks first in the notes, and never fails a release over it", async () => {
    const text = await readFile(
      new URL("../../.github/workflows/deploy.yml", import.meta.url),
      "utf8",
    );
    assert.match(
      text,
      /node scripts\/ReleaseThanks\.mjs --since "\$previous_published"\)" \|\|\n\s+\{ echo "::warning::/,
    );
    assert.ok(text.indexOf('echo "$thanks"') < text.indexOf('echo "## Install the runtime"'));
  });
});
