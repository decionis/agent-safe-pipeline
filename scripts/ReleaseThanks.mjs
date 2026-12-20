/**
 * The release notes' thanks: everyone outside the project whose pull request
 * was merged since the previous release, first-time and returning alike.
 * GitHub's generated notes name only first-time contributors, so someone's
 * second and third contributions would otherwise go unthanked.
 *
 *   node scripts/ReleaseThanks.mjs --since <the previous release's published_at>
 *
 * Reads GITHUB_REPOSITORY (owner/name) and GH_TOKEN. Prints a Markdown
 * section, or nothing when no outside pull request was merged. Owners,
 * members, collaborators and bots are the project itself and are not listed.
 */
import process from "node:process";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { readBoundedJsonResponse } from "./BoundedJsonResponse.mjs";

const GRAPHQL = "https://api.github.com/graphql";
const TIMEOUT_MS = 30_000;
const MAX_PAGES = 10;
const RESPONSE_MAX_BYTES = 4 * 1024 * 1024;
const REPOSITORY_PATTERN = /^[a-z0-9][\w.-]{0,99}\/[a-z0-9][\w.-]{0,99}$/i;
const INSIDE = new Set(["OWNER", "MEMBER", "COLLABORATOR"]);

const outside = (pull) => {
  const login = pull.author?.login;
  return (
    typeof login === "string" &&
    login !== "" &&
    pull.author.__typename !== "Bot" &&
    !login.endsWith("[bot]") &&
    !INSIDE.has(pull.authorAssociation)
  );
};

/** The section for merged pull requests ({ number, author, authorAssociation, mergedAt }). */
export function thanksSection(pulls) {
  const byAuthor = new Map();
  for (const pull of [...pulls]
    .filter(outside)
    .sort((a, b) =>
      a.mergedAt < b.mergedAt ? -1 : a.mergedAt > b.mergedAt ? 1 : a.number - b.number,
    )) {
    const login = pull.author.login;
    if (!byAuthor.has(login)) byAuthor.set(login, []);
    byAuthor.get(login).push(pull.number);
  }
  if (byAuthor.size === 0) return "";
  const names = [...byAuthor].map(
    ([login, numbers]) => `@${login} (${numbers.map((number) => `#${number}`).join(", ")})`,
  );
  return [
    "## Thanks",
    "",
    `This release includes changes from ${names.length === 1 ? "someone" : `${names.length} people`} outside the project: ${names.join(", ")}. Thank you.`,
  ].join("\n");
}

/** Pull requests merged into the default branch at or after `since`. */
export async function mergedSince({ repository, token, since, fetchImpl = globalThis.fetch }) {
  if (!REPOSITORY_PATTERN.test(repository ?? "")) throw new Error("GITHUB_REPOSITORY is invalid");
  if (!token) throw new Error("GH_TOKEN is required");
  const at = new Date(since);
  if (Number.isNaN(at.getTime())) throw new Error("--since must be a date");
  const search = `repo:${repository} is:pr is:merged merged:>=${at.toISOString().replace(/\.\d{3}Z$/, "Z")}`;
  const query = `query($search: String!, $after: String) {
    search(type: ISSUE, query: $search, first: 100, after: $after) {
      nodes { ... on PullRequest { number mergedAt authorAssociation author { login __typename } } }
      pageInfo { hasNextPage endCursor } } }`;
  const pulls = [];
  let after = null;
  for (let page = 0; page < MAX_PAGES; page += 1) {
    const response = await fetchImpl(GRAPHQL, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ query, variables: { search, after } }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      throw new Error(`GitHub GraphQL request failed (${response.status})`);
    }
    const json = await readBoundedJsonResponse(response, { maxBytes: RESPONSE_MAX_BYTES });
    if (json.errors?.length) throw new Error(`GitHub GraphQL: ${json.errors[0].message}`);
    pulls.push(...json.data.search.nodes.filter((node) => typeof node.number === "number"));
    if (!json.data.search.pageInfo.hasNextPage) return pulls;
    after = json.data.search.pageInfo.endCursor;
  }
  throw new Error(`more than ${MAX_PAGES} pages of merged pull requests`);
}

async function main(argv) {
  const index = argv.indexOf("--since");
  const pulls = await mergedSince({
    repository: process.env.GITHUB_REPOSITORY,
    token: process.env.GH_TOKEN,
    since: index < 0 ? undefined : argv[index + 1],
  });
  const section = thanksSection(pulls);
  if (section) process.stdout.write(`${section}\n`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((error) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(1);
  });
}
