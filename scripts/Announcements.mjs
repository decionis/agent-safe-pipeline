// Announcements: what AgentSafe tells people when it ships something.
//
// A feature's pull request adds announcements/<yyyymmdd>/<slug>.md beside the
// change, so the words are reviewed with the code. The run that creates a
// release posts every announcement added since the previous release to this
// repository's Discussions and sends it to the organization's hub
// (decionis/.github), which shows it on github.com/decionis and, when it says
// `email: true`, has Decionis Accounts email the users who opted in. A release
// with no announcement gets a short post listing its CHANGELOG headings, never
// emailed. The contract is brief.release-announcements.md in the AgentSafe
// workspace; the hub re-validates everything this sends.
//
//   node scripts/Announcements.mjs check
//   node scripts/Announcements.mjs release --tag v1.0.0 --version 1.0.0 --date 20261219 [file...]
//   node scripts/Announcements.mjs discuss <payloads.json>     (GITHUB_TOKEN, GITHUB_REPOSITORY)
//   node scripts/Announcements.mjs dispatch <payloads.json>    (HUB_TOKEN)

import { readdir, readFile } from "node:fs/promises";
import { join, relative } from "node:path";
import process from "node:process";

export const PRODUCTS = ["agentsafe", "control", "commerce"];
const PATH = /^announcements\/(\d{4})(\d{2})(\d{2})\/([a-z0-9]{1,60})\.md$/;
const VERDICTS = /\b(?:ALLOW|ESCALATE|BLOCK)\b/;
const KEYS = ["title", "product", "summary", "url", "email"];
const REPOSITORY_URL = "https://github.com/decionis/agent-safe-pipeline";
const HUB = "decionis/.github";

// The front matter is a fixed set of keys in a small YAML subset: a plain
// value (a trailing " # comment" is dropped), a double- or single-quoted
// string, true or false, or a folded block (">-" with indented lines). A
// small reader of exactly that replaces a YAML parser.
function scalar(raw) {
  const value = raw.trim();
  if (value.startsWith('"')) return JSON.parse(value);
  if (value.startsWith("'")) {
    if (!value.endsWith("'") || value.length < 2) throw new Error(`unterminated quote: ${value}`);
    return value.slice(1, -1).replaceAll("''", "'");
  }
  const comment = value.search(/\s#/);
  const plain = (comment < 0 ? value : value.slice(0, comment)).trimEnd();
  if (plain === "true") return true;
  if (plain === "false") return false;
  return plain;
}

export function parseAnnouncement(text) {
  const match = /^---\r?\n([\s\S]*?)\r?\n---\r?\n([\s\S]*)$/.exec(text);
  if (!match) throw new Error("no front matter between --- lines");
  const fields = {};
  const lines = match[1].split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (line.trim() === "" || line.trimStart().startsWith("#")) continue;
    const keyMatch = /^([a-z]+):(.*)$/.exec(line);
    if (!keyMatch) throw new Error(`cannot read front matter line: ${line}`);
    const [, key, rest] = keyMatch;
    if (!KEYS.includes(key)) throw new Error(`unknown front matter key: ${key}`);
    if (Object.hasOwn(fields, key)) throw new Error(`repeated front matter key: ${key}`);
    if (rest.trim() === ">-" || rest.trim() === ">") {
      const folded = [];
      while (index + 1 < lines.length && /^\s+\S/.test(lines[index + 1])) {
        index += 1;
        folded.push(lines[index].trim());
      }
      fields[key] = folded.join(" ");
    } else {
      fields[key] = scalar(rest);
    }
  }
  return { fields, body: match[2].trim() };
}

const oneLine = (value) => typeof value === "string" && !/[\r\n]/.test(value);

/** Every reason the announcement at `path` (relative to the repository root) cannot be published. */
export function validateAnnouncement(path, { fields, body }) {
  const problems = [];
  const pathMatch = PATH.exec(path);
  if (!pathMatch) {
    problems.push(
      "the path must be announcements/<yyyymmdd>/<slug>.md, the slug lower-case letters and digits",
    );
  } else {
    const [, year, month, day] = pathMatch;
    const date = new Date(Date.UTC(Number(year), Number(month) - 1, Number(day)));
    if (date.getUTCMonth() !== Number(month) - 1 || date.getUTCDate() !== Number(day)) {
      problems.push("the path names a date that does not exist");
    }
  }
  for (const key of KEYS) {
    if (!Object.hasOwn(fields, key)) problems.push(`${key} is missing`);
  }
  const { title, product, summary, url, email } = fields;
  if (title !== undefined && (!oneLine(title) || title.trim() === "" || title.length > 120)) {
    problems.push("title must be one line of 1 to 120 characters");
  }
  if (product !== undefined && !PRODUCTS.includes(product)) {
    problems.push(`product must be one of ${PRODUCTS.join(", ")}`);
  }
  if (
    summary !== undefined &&
    (!oneLine(summary) || summary.trim() === "" || summary.length > 280)
  ) {
    problems.push("summary must be plain text of 1 to 280 characters");
  }
  for (const [name, value] of [
    ["title", title],
    ["summary", summary],
  ]) {
    if (typeof value === "string" && VERDICTS.test(value)) {
      problems.push(`${name} must not name a verdict (ALLOW, ESCALATE, BLOCK)`);
    }
  }
  if (url !== undefined) {
    let parsed = null;
    try {
      parsed = new URL(url);
    } catch {
      parsed = null;
    }
    if (!oneLine(url) || parsed?.protocol !== "https:" || /[\s()<>[\]]/.test(url)) {
      problems.push("url must be an https URL without spaces, brackets or parentheses");
    }
  }
  if (email !== undefined && typeof email !== "boolean")
    problems.push("email must be true or false");
  if (body.length === 0 || body.length > 20000)
    problems.push("the body must be 1 to 20,000 characters");
  return problems;
}

/** The dispatch payload for an announcement file. */
export function payloadFor(path, announcement) {
  const [, year, month, day, slug] = PATH.exec(path);
  const { fields, body } = announcement;
  return {
    id: `agentsafe/${year}${month}${day}/${slug}`,
    source: "agentsafe",
    product: fields.product,
    title: fields.title,
    summary: fields.summary,
    url: fields.url,
    email: fields.email,
    body,
  };
}

/** The `### ` headings of the CHANGELOG section for library `version`. */
export function releaseHeadings(changelog, version) {
  const lines = changelog.split("\n");
  const start = lines.findIndex(
    (line) => line.startsWith("## ") && line.includes(`Library ${version},`),
  );
  if (start < 0) return [];
  const headings = [];
  for (const line of lines.slice(start + 1)) {
    if (line.startsWith("## ")) break;
    if (line.startsWith("### ")) headings.push(line.slice(4).trim());
  }
  return headings;
}

/** The post for a release that brought no announcement of its own: never emailed. */
export function releaseSummary({ tag, version, date, changelog }) {
  const headings = releaseHeadings(changelog, version);
  const url = `${REPOSITORY_URL}/releases/tag/${tag}`;
  const listed = headings.length === 1 ? "1 change" : `${headings.length} changes`;
  const readable = headings
    .filter((heading) => !VERDICTS.test(heading))
    .map((heading) => heading.replaceAll("`", ""));
  let summary = `${listed}: ${readable.slice(0, 3).join("; ")}${readable.length > 3 ? "; and more" : ""}.`;
  if (readable.length === 0 || summary.length > 280)
    summary = `${listed}, listed in the release notes.`;
  const body = [
    `AgentSafe ${tag} is out.`,
    "",
    ...headings.map((heading) => `- ${heading}`),
    "",
    `Release notes, archives and checksums: ${url}`,
  ].join("\n");
  return {
    id: `agentsafe/${date}/release${version.toLowerCase().replace(/[^a-z0-9]/g, "")}`,
    source: "agentsafe",
    product: "agentsafe",
    title: `AgentSafe ${tag}`,
    summary,
    url,
    email: false,
    body,
  };
}

async function announcementFiles(root) {
  const files = [];
  const walk = async (directory) => {
    let entries;
    try {
      entries = await readdir(directory, { withFileTypes: true });
    } catch (error) {
      if (error.code === "ENOENT") return;
      throw error;
    }
    for (const entry of entries) {
      const path = join(directory, entry.name);
      if (entry.isDirectory()) await walk(path);
      else files.push(relative(root, path).split("\\").join("/"));
    }
  };
  await walk(join(root, "announcements"));
  return files.filter((path) => path !== "announcements/README.md").sort();
}

/** Every problem in every announcement file, as "path: problem" lines. */
export async function checkAll(root) {
  const problems = [];
  for (const path of await announcementFiles(root)) {
    if (!path.endsWith(".md")) {
      problems.push(`${path}: only .md files belong under announcements/`);
      continue;
    }
    try {
      for (const problem of validateAnnouncement(
        path,
        parseAnnouncement(await readFile(join(root, path), "utf8")),
      )) {
        problems.push(`${path}: ${problem}`);
      }
    } catch (error) {
      problems.push(`${path}: ${error.message}`);
    }
  }
  return problems;
}

const marker = (id) => `<!-- announcement:${id} -->`;

async function graphql(fetchImpl, token, query, variables) {
  const response = await fetchImpl("https://api.github.com/graphql", {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify({ query, variables }),
  });
  const result = await response.json();
  if (!response.ok || result.errors) {
    throw new Error(
      `GitHub GraphQL failed (${response.status}): ${JSON.stringify(result.errors ?? result)}`,
    );
  }
  return result.data;
}

/**
 * Posts each payload to the repository's Announcements discussions, once:
 * a payload whose marker a recent announcement already carries is skipped.
 */
export async function discuss({ payloads, repository, token, fetchImpl = fetch }) {
  const [owner, name] = repository.split("/");
  const data = await graphql(
    fetchImpl,
    token,
    `
      query ($owner: String!, $name: String!) {
        repository(owner: $owner, name: $name) {
          id
          discussionCategories(first: 25) {
            nodes {
              id
              name
            }
          }
          discussions(first: 50, orderBy: { field: CREATED_AT, direction: DESC }) {
            nodes {
              body
              url
            }
          }
        }
      }
    `,
    { owner, name },
  );
  const category = data.repository.discussionCategories.nodes.find(
    (node) => node.name === "Announcements",
  );
  if (!category) throw new Error(`${repository} has no Announcements discussion category`);
  const posted = [];
  for (const payload of payloads) {
    const existing = data.repository.discussions.nodes.find((node) =>
      node.body.includes(marker(payload.id)),
    );
    if (existing) {
      posted.push({ id: payload.id, url: existing.url, created: false });
      continue;
    }
    const created = await graphql(
      fetchImpl,
      token,
      `
        mutation ($repository: ID!, $category: ID!, $title: String!, $body: String!) {
          createDiscussion(
            input: { repositoryId: $repository, categoryId: $category, title: $title, body: $body }
          ) {
            discussion {
              url
            }
          }
        }
      `,
      {
        repository: data.repository.id,
        category: category.id,
        title: payload.title,
        body: `${payload.body}\n\n${marker(payload.id)}\n`,
      },
    );
    posted.push({ id: payload.id, url: created.createDiscussion.discussion.url, created: true });
  }
  return posted;
}

/** Sends each payload to the organization's hub as a repository_dispatch. */
export async function dispatch({ payloads, token, fetchImpl = fetch }) {
  for (const payload of payloads) {
    const response = await fetchImpl(`https://api.github.com/repos/${HUB}/dispatches`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        accept: "application/vnd.github+json",
        "content-type": "application/json",
      },
      body: JSON.stringify({ event_type: "announcement", client_payload: payload }),
    });
    if (response.status !== 204) {
      throw new Error(`the hub refused ${payload.id}: ${response.status} ${await response.text()}`);
    }
  }
}

function option(args, name) {
  const index = args.indexOf(name);
  if (index < 0 || index + 1 >= args.length) throw new Error(`${name} is required`);
  const value = args[index + 1];
  args.splice(index, 2);
  return value;
}

async function main([command, ...args]) {
  const root = process.cwd();
  if (command === "check") {
    const problems = await checkAll(root);
    for (const problem of problems) process.stderr.write(`${problem}\n`);
    if (problems.length > 0) process.exit(1);
    process.stdout.write("announcements: every file is valid\n");
    return;
  }
  if (command === "release") {
    const tag = option(args, "--tag");
    const version = option(args, "--version");
    const date = option(args, "--date");
    if (!/^\d{8}$/.test(date)) throw new Error("--date must be yyyymmdd");
    const payloads = [];
    for (const path of args) {
      const announcement = parseAnnouncement(await readFile(join(root, path), "utf8"));
      const problems = validateAnnouncement(path, announcement);
      if (problems.length > 0) throw new Error(`${path}: ${problems.join("; ")}`);
      payloads.push(payloadFor(path, announcement));
    }
    if (payloads.length === 0) {
      payloads.push(
        releaseSummary({
          tag,
          version,
          date,
          changelog: await readFile(join(root, "CHANGELOG.md"), "utf8"),
        }),
      );
    }
    process.stdout.write(`${JSON.stringify(payloads, null, 2)}\n`);
    return;
  }
  if (command === "discuss" || command === "dispatch") {
    const payloads = JSON.parse(await readFile(args[0], "utf8"));
    if (command === "discuss") {
      const token = process.env.GITHUB_TOKEN;
      if (!token) throw new Error("GITHUB_TOKEN is required");
      for (const { id, url, created } of await discuss({
        payloads,
        repository: process.env.GITHUB_REPOSITORY,
        token,
      })) {
        process.stdout.write(`${id}: ${created ? "posted" : "already posted"} ${url}\n`);
      }
    } else {
      const token = process.env.HUB_TOKEN;
      if (!token) throw new Error("HUB_TOKEN is required");
      await dispatch({ payloads, token });
      for (const payload of payloads) process.stdout.write(`${payload.id}: sent to ${HUB}\n`);
    }
    return;
  }
  throw new Error(
    "usage: Announcements.mjs check | release --tag <tag> --version <v> --date <yyyymmdd> [file...] | discuss <json> | dispatch <json>",
  );
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main(process.argv.slice(2)).catch((error) => {
    process.stderr.write(`${error.message}\n`);
    process.exit(1);
  });
}
