import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  collectCommunityLayers,
  communityLayers,
  markdown,
  outsider,
  readAll,
} from "../../scripts/CommunityLayers.mjs";

const person = (login) => ({ login, __typename: "User" });
const bot = (login) => ({ login, __typename: "Bot" });
const now = new Date("2027-03-31T00:00:00Z");
// The window is 2027-03-01 to 2027-03-31; the one before, 2027-01-30 to 2027-03-01.
const inWindow = "2027-03-10T12:00:00Z";
const before = "2027-02-10T12:00:00Z";
const longAgo = "2026-10-01T12:00:00Z";

const empty = {
  pulls: [],
  issues: [],
  comments: [],
  discussions: [],
  stars: [],
  forks: 0,
  watchers: 0,
  now,
  windowDays: 30,
};

describe("who counts as outside the project", () => {
  it("counts a contributor and nobody on the inside", () => {
    assert.equal(outsider(person("outside-one"), "CONTRIBUTOR"), "outside-one");
    assert.equal(outsider(person("outside-two"), "FIRST_TIME_CONTRIBUTOR"), "outside-two");
    assert.equal(outsider(person("outside-three"), "NONE"), "outside-three");
    for (const association of ["OWNER", "MEMBER", "COLLABORATOR"]) {
      assert.equal(outsider(person("maintainer"), association), null, association);
    }
  });

  it("never counts a bot or a deleted account", () => {
    assert.equal(outsider(bot("dependabot"), "NONE"), null);
    assert.equal(outsider(person("release[bot]"), "NONE"), null);
    assert.equal(outsider(null, "NONE"), null);
    assert.equal(outsider({ login: "" }, "NONE"), null);
  });
});

describe("the five layers", () => {
  it("counts contributors, new ones, merges, repeats and who came back", () => {
    const layers = communityLayers({
      ...empty,
      pulls: [
        // returning: one pull request in each window, both merged
        {
          author: person("returning"),
          authorAssociation: "CONTRIBUTOR",
          createdAt: before,
          mergedAt: before,
        },
        {
          author: person("returning"),
          authorAssociation: "CONTRIBUTOR",
          createdAt: inWindow,
          mergedAt: inWindow,
        },
        // newcomer: first ever pull request in the window, not merged
        {
          author: person("newcomer"),
          authorAssociation: "FIRST_TIME_CONTRIBUTOR",
          createdAt: inWindow,
          mergedAt: null,
        },
        // lapsed: the window before only
        {
          author: person("lapsed"),
          authorAssociation: "CONTRIBUTOR",
          createdAt: before,
          mergedAt: before,
        },
        // the project itself and a bot, never counted
        {
          author: person("maintainer"),
          authorAssociation: "OWNER",
          createdAt: inWindow,
          mergedAt: inWindow,
        },
        {
          author: bot("dependabot"),
          authorAssociation: "NONE",
          createdAt: inWindow,
          mergedAt: inWindow,
        },
      ],
    });
    assert.deepEqual(layers.code_contributors, {
      all_time: 3,
      in_window: 2,
      new_in_window: 1,
      merged: 2,
      repeat: 1,
      returned: 1,
      previous_window: 2,
      top_author_share_of_merged: 67,
    });
    assert.equal(layers.window_start, "2027-03-01");
    assert.equal(layers.window_end, "2027-03-31");
  });

  it("reports no top author share when nothing outside was merged", () => {
    const layers = communityLayers({
      ...empty,
      pulls: [
        {
          author: person("newcomer"),
          authorAssociation: "NONE",
          createdAt: inWindow,
          mergedAt: null,
        },
      ],
    });
    assert.equal(layers.code_contributors.top_author_share_of_merged, null);
  });

  it("counts issue creators and commentators once each, inside the window and in all", () => {
    const layers = communityLayers({
      ...empty,
      issues: [
        { author: person("reporter"), authorAssociation: "NONE", createdAt: inWindow },
        { author: person("reporter"), authorAssociation: "NONE", createdAt: longAgo },
        { author: person("maintainer"), authorAssociation: "MEMBER", createdAt: inWindow },
      ],
      comments: [
        { author: person("talker"), authorAssociation: "NONE", createdAt: longAgo },
        { author: person("maintainer"), authorAssociation: "OWNER", createdAt: inWindow },
      ],
      discussions: [{ author: person("asker"), authorAssociation: "NONE", createdAt: inWindow }],
    });
    assert.deepEqual(layers.issue_creators, { all_time: 1, in_window: 1 });
    assert.deepEqual(layers.commentators, { all_time: 2, in_window: 1 });
  });

  it("counts a conversion only when the pull request came after the conversation", () => {
    const layers = communityLayers({
      ...empty,
      comments: [
        // claimed an issue, then opened a pull request: converted
        { author: person("claimer"), authorAssociation: "NONE", createdAt: before },
        // commented only after opening a pull request: not a conversion
        { author: person("drive-by"), authorAssociation: "CONTRIBUTOR", createdAt: inWindow },
        // talked and never built
        { author: person("talker"), authorAssociation: "NONE", createdAt: inWindow },
      ],
      pulls: [
        {
          author: person("claimer"),
          authorAssociation: "CONTRIBUTOR",
          createdAt: inWindow,
          mergedAt: null,
        },
        {
          author: person("drive-by"),
          authorAssociation: "CONTRIBUTOR",
          createdAt: before,
          mergedAt: null,
        },
      ],
    });
    assert.deepEqual(layers.conversion, { participants: 3, went_on_to_open_a_pull_request: 1 });
  });

  it("counts stars in this window and the one before, and leaves content creators unmeasured", () => {
    const layers = communityLayers({
      ...empty,
      stars: [inWindow, inWindow, before, longAgo],
      forks: 7,
      watchers: 3,
    });
    assert.deepEqual(layers.followers, {
      stars: 4,
      stars_in_window: 2,
      stars_previous_window: 1,
      forks: 7,
      watchers: 3,
    });
    assert.deepEqual(layers.content_creators, { measured: false });
  });

  it("renders the table without inventing a content count", () => {
    const text = markdown("example/repo", communityLayers(empty));
    assert.match(text, /\| 2\. Content creators \| not measured \| not measured \|/);
    assert.match(text, /top author none merged/);
    assert.match(text, /^### Community layers: example\/repo, 2027-03-01 to 2027-03-31$/m);
  });
});

describe("reading GitHub", () => {
  const respond = (data) => new Response(JSON.stringify({ data }), { status: 200 });

  it("follows cursors to the last page", async () => {
    const afters = [];
    const fetchImpl = async (_url, init) => {
      const { variables } = JSON.parse(init.body);
      afters.push(variables.after);
      return respond({
        repository: {
          issues: {
            nodes: [{ n: afters.length }],
            pageInfo: { hasNextPage: afters.length < 3, endCursor: `c${afters.length}` },
          },
        },
      });
    };
    const nodes = await readAll({ fetchImpl, token: "t", owner: "o", name: "r", kind: "issues" });
    assert.deepEqual(nodes, [{ n: 1 }, { n: 2 }, { n: 3 }]);
    assert.deepEqual(afters, [null, "c1", "c2"]);
  });

  it("fails on a GraphQL error and on an HTTP error", async () => {
    await assert.rejects(
      readAll({
        fetchImpl: async () => new Response(JSON.stringify({ errors: [{ message: "nope" }] })),
        token: "t",
        owner: "o",
        name: "r",
        kind: "pulls",
      }),
      /GitHub GraphQL: nope/,
    );
    await assert.rejects(
      readAll({
        fetchImpl: async () => new Response("", { status: 502 }),
        token: "t",
        owner: "o",
        name: "r",
        kind: "pulls",
      }),
      /\(502\)/,
    );
  });

  it("refuses a malformed repository or a missing token before calling GitHub", async () => {
    const fetchImpl = async () => assert.fail("no request expected");
    await assert.rejects(
      collectCommunityLayers({ repository: "nope", token: "t", fetchImpl }),
      /GITHUB_REPOSITORY/,
    );
    await assert.rejects(
      collectCommunityLayers({ repository: "o/r", token: "", fetchImpl }),
      /GITHUB_TOKEN/,
    );
  });
});
