/**
 * Who takes part in this repository, by depth of engagement, counted from
 * GitHub once a day: the five layers an open-source investor scores a
 * community by (code contributors, content creators, issue creators,
 * commentators, followers), with the dynamics that matter more than the
 * totals: how many are new in the window, how many come back, and how many
 * people who joined a conversation went on to open a pull request.
 *
 *   node scripts/CommunityLayers.mjs [--dir metrics] [--window 30]
 *
 * Reads GITHUB_REPOSITORY (owner/name) and GITHUB_TOKEN (read access to
 * issues, pull requests and discussions). Prints a Markdown table, and with
 * --dir upserts the day's counts into community-layers.jsonl there, one JSON
 * line per day, beside the files scripts/CollectRepoMetrics.mjs keeps.
 *
 * Only people outside the project count: an author GitHub marks OWNER,
 * MEMBER or COLLABORATOR, and every bot, is the project talking to itself.
 * Content creators (articles, talks, videos) live outside GitHub, so that
 * layer is reported as not measured rather than as zero.
 */
import { mkdir, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { readBoundedJsonResponse } from "./BoundedJsonResponse.mjs";
import { readRows, upsert } from "./CollectRepoMetrics.mjs";

export const FILE = "community-layers.jsonl";
const GRAPHQL = "https://api.github.com/graphql";
const TIMEOUT_MS = 30_000;
const MAX_PAGES = 100;
const RESPONSE_MAX_BYTES = 16 * 1024 * 1024;
const REPOSITORY_PATTERN = /^[a-z0-9][\w.-]{0,99}\/[a-z0-9][\w.-]{0,99}$/i;
const INSIDE = new Set(["OWNER", "MEMBER", "COLLABORATOR"]);
const DAY_MS = 24 * 60 * 60 * 1000;

/** The login of an outside person, or null for the project itself, a bot, or a deleted account. */
export function outsider(author, association) {
  const login = author?.login;
  if (typeof login !== "string" || login === "") return null;
  if (author.__typename === "Bot" || login.endsWith("[bot]")) return null;
  if (INSIDE.has(association)) return null;
  return login;
}

const inRange = (iso, from, to) => {
  const at = Date.parse(iso);
  return Number.isFinite(at) && at >= from && at < to;
};

/**
 * The layers from what GitHub returned. Every input is a list of plain
 * records ({ author, authorAssociation, createdAt, ... }); `now` and
 * `windowDays` fix the window, so the same data always counts the same.
 */
export function communityLayers({
  pulls,
  issues,
  comments,
  discussions,
  stars,
  forks,
  watchers,
  now,
  windowDays,
}) {
  const end = now.getTime();
  const start = end - windowDays * DAY_MS;
  const previous = start - windowDays * DAY_MS;
  const people = (records, from = -Infinity, to = Infinity) =>
    new Set(
      records
        .filter((record) => from === -Infinity || inRange(record.createdAt, from, to))
        .map((record) => outsider(record.author, record.authorAssociation))
        .filter(Boolean),
    );

  const outsidePulls = pulls.filter((pull) => outsider(pull.author, pull.authorAssociation));
  const firstPull = new Map();
  const merged = new Map();
  for (const pull of outsidePulls) {
    const login = pull.author.login;
    if (!firstPull.has(login) || pull.createdAt < firstPull.get(login)) {
      firstPull.set(login, pull.createdAt);
    }
    if (pull.mergedAt) merged.set(login, (merged.get(login) ?? 0) + 1);
  }
  const contributors = people(pulls);
  const contributorsNow = people(pulls, start, end);
  const contributorsBefore = people(pulls, previous, start);
  const newContributors = [...firstPull].filter(([, at]) => inRange(at, start, end)).length;
  const mergedTotal = [...merged.values()].reduce((sum, value) => sum + value, 0);
  const topShare =
    mergedTotal === 0 ? null : Math.round((Math.max(...merged.values()) / mergedTotal) * 100);

  const conversation = [...comments, ...discussions];
  const participants = new Set([...people(issues), ...people(conversation)]);
  // A participant converted when their first pull request came after their
  // first issue, comment or discussion: talking first, then building.
  const firstSeen = new Map();
  for (const record of [...issues, ...conversation]) {
    const login = outsider(record.author, record.authorAssociation);
    if (login && (!firstSeen.has(login) || record.createdAt < firstSeen.get(login))) {
      firstSeen.set(login, record.createdAt);
    }
  }
  const converted = [...firstSeen].filter(
    ([login, seen]) => firstPull.has(login) && firstPull.get(login) > seen,
  ).length;

  const starredNow = stars.filter((at) => inRange(at, start, end)).length;
  const starredBefore = stars.filter((at) => inRange(at, previous, start)).length;

  return {
    window_days: windowDays,
    window_start: new Date(start).toISOString().slice(0, 10),
    window_end: new Date(end).toISOString().slice(0, 10),
    code_contributors: {
      all_time: contributors.size,
      in_window: contributorsNow.size,
      new_in_window: newContributors,
      merged: merged.size,
      repeat: [...merged.values()].filter((count) => count >= 2).length,
      returned: [...contributorsBefore].filter((login) => contributorsNow.has(login)).length,
      previous_window: contributorsBefore.size,
      top_author_share_of_merged: topShare,
    },
    content_creators: { measured: false },
    issue_creators: {
      all_time: people(issues).size,
      in_window: people(issues, start, end).size,
    },
    commentators: {
      all_time: people(conversation).size,
      in_window: people(conversation, start, end).size,
    },
    followers: {
      stars: stars.length,
      stars_in_window: starredNow,
      stars_previous_window: starredBefore,
      forks,
      watchers,
    },
    conversion: { participants: participants.size, went_on_to_open_a_pull_request: converted },
  };
}

/** The layers as a Markdown table for a run's summary. */
export function markdown(repository, layers) {
  const c = layers.code_contributors;
  const f = layers.followers;
  const share =
    c.top_author_share_of_merged === null ? "none merged" : `${c.top_author_share_of_merged}%`;
  return [
    `### Community layers: ${repository}, ${layers.window_start} to ${layers.window_end}`,
    "",
    "People outside the project only: owners, members, collaborators and bots are not counted.",
    "",
    `| Layer | Last ${layers.window_days} days | All time | Dynamics |`,
    "| ----- | ----: | ----: | ----- |",
    `| 1. Code contributors | ${c.in_window} (${c.new_in_window} new) | ${c.all_time} | ${c.merged} merged, ${c.repeat} with two or more; ${c.returned} of ${c.previous_window} from the window before came back; top author ${share} of merged |`,
    "| 2. Content creators | not measured | not measured | articles, talks and videos live outside GitHub: record them by hand |",
    `| 3. Issue creators | ${layers.issue_creators.in_window} | ${layers.issue_creators.all_time} | |`,
    `| 4. Commentators | ${layers.commentators.in_window} | ${layers.commentators.all_time} | issues, pull requests and Discussions |`,
    `| 5. Followers | +${f.stars_in_window} stars (+${f.stars_previous_window} the window before) | ${f.stars} stars, ${f.forks} forks, ${f.watchers} watching | |`,
    "",
    `Conversion: of ${layers.conversion.participants} people who opened an issue or joined a conversation, ${layers.conversion.went_on_to_open_a_pull_request} went on to open a pull request.`,
    "",
  ].join("\n");
}

const PAGES = {
  pulls: {
    connection: "pullRequests(first: 100, after: $after)",
    fields: `author { login __typename } authorAssociation createdAt mergedAt
      comments(first: 100) { nodes { author { login __typename } authorAssociation createdAt } }`,
  },
  issues: {
    connection: "issues(first: 100, after: $after)",
    fields: `author { login __typename } authorAssociation createdAt
      comments(first: 100) { nodes { author { login __typename } authorAssociation createdAt } }`,
  },
  discussions: {
    connection: "discussions(first: 20, after: $after)",
    fields: `author { login __typename } authorAssociation createdAt
      comments(first: 50) { nodes { author { login __typename } authorAssociation createdAt
        replies(first: 50) { nodes { author { login __typename } authorAssociation createdAt } } } }`,
  },
  stars: {
    connection: "stargazers(first: 100, after: $after)",
    fields: "starredAt",
    edges: true,
  },
};

async function graphql(fetchImpl, token, query, variables) {
  const response = await fetchImpl(GRAPHQL, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ query, variables }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error(`GitHub GraphQL request failed (${response.status})`);
  }
  const json = await readBoundedJsonResponse(response, { maxBytes: RESPONSE_MAX_BYTES });
  if (json.errors?.length) throw new Error(`GitHub GraphQL: ${json.errors[0].message}`);
  return json.data;
}

/** Every node of one connection, following cursors. */
export async function readAll({ fetchImpl, token, owner, name, kind }) {
  const { connection, fields, edges } = PAGES[kind];
  const selection = edges
    ? `edges { ${fields} } pageInfo { hasNextPage endCursor }`
    : `nodes { ${fields} } pageInfo { hasNextPage endCursor }`;
  const query = `query($owner: String!, $name: String!, $after: String) {
    repository(owner: $owner, name: $name) { ${connection} { ${selection} } } }`;
  const records = [];
  let after = null;
  for (let page = 0; page < MAX_PAGES; page += 1) {
    const data = await graphql(fetchImpl, token, query, { owner, name, after });
    const result = Object.values(data.repository)[0];
    records.push(...(edges ? result.edges : result.nodes));
    if (!result.pageInfo.hasNextPage) return records;
    after = result.pageInfo.endCursor;
  }
  throw new Error(`${kind}: more than ${MAX_PAGES} pages`);
}

export async function collectCommunityLayers({
  repository,
  token,
  fetchImpl = globalThis.fetch,
  now = new Date(),
  windowDays = 30,
}) {
  if (!REPOSITORY_PATTERN.test(repository ?? "")) throw new Error("GITHUB_REPOSITORY is invalid");
  if (!token) throw new Error("GITHUB_TOKEN is required");
  const [owner, name] = repository.split("/");
  const read = (kind) => readAll({ fetchImpl, token, owner, name, kind });
  const [pulls, issues, discussions, stars] = [
    await read("pulls"),
    await read("issues"),
    await read("discussions"),
    await read("stars"),
  ];
  const counts = await graphql(
    fetchImpl,
    token,
    `
      query ($owner: String!, $name: String!) {
        repository(owner: $owner, name: $name) {
          forkCount
          watchers {
            totalCount
          }
        }
      }
    `,
    { owner, name },
  );
  const comments = [
    ...pulls.flatMap((pull) => pull.comments.nodes),
    ...issues.flatMap((issue) => issue.comments.nodes),
    ...discussions.flatMap((discussion) =>
      discussion.comments.nodes.flatMap((comment) => [comment, ...comment.replies.nodes]),
    ),
  ];
  return communityLayers({
    pulls,
    issues,
    comments,
    discussions,
    stars: stars.map((edge) => edge.starredAt),
    forks: counts.repository.forkCount,
    watchers: counts.repository.watchers.totalCount,
    now,
    windowDays,
  });
}

function argument(argv, name, fallback) {
  const index = argv.indexOf(name);
  return index < 0 ? fallback : argv[index + 1];
}

async function main(argv) {
  const repository = process.env.GITHUB_REPOSITORY;
  const windowDays = Number(argument(argv, "--window", "30"));
  if (!Number.isInteger(windowDays) || windowDays < 1 || windowDays > 365) {
    throw new Error("--window must be a whole number of days from 1 to 365");
  }
  const layers = await collectCommunityLayers({
    repository,
    token: process.env.GITHUB_TOKEN,
    windowDays,
  });
  const dir = argument(argv, "--dir", undefined);
  if (dir !== undefined) {
    const path = join(resolve(dir), FILE);
    await mkdir(resolve(dir), { recursive: true });
    const rows = upsert(
      await readRows(path),
      [{ date: layers.window_end, ...layers }],
      (row) => row.date,
    );
    await writeFile(path, rows.map((row) => JSON.stringify(row)).join("\n") + "\n");
  }
  process.stdout.write(markdown(repository, layers));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((error) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(1);
  });
}
