import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = "decionis/agent-safe-pipeline";
const repoUrl = "https://github.com/" + repo;
const read = (file) => readFileSync(file, "utf8");

function bullets(document, heading) {
  const section = document.split("## " + heading + "\n")[1]?.split(/^## /m)[0];
  const items =
    section
      ?.split(/^- /m)
      .slice(1)
      .map((item) => "- " + item.split(/\n\s*\n/)[0]) ?? [];
  if (items.length === 0) throw new Error("Restore roadmap entries under " + heading);
  return items;
}

export function checkMaintenance({ workspace, library, runtime, support, roadmap, today, tags }) {
  const fail = (message) => {
    throw new Error(message);
  };
  if (workspace !== library) fail("Align the workspace version with packages/pipeline.");
  for (const [kind, version] of Object.entries({ library, runtime })) {
    if (!support.includes("Current " + kind + " version: `" + version + "`.")) {
      fail("Update the current " + kind + " version in docs/project/maintenance.md to " + version);
    }
  }
  const stableMajor = /^\| Latest `(\d+)\.x` minor release\s*\| Supported\s*\|/m.exec(support)?.[1];
  if (!stableMajor || (!library.includes("-") && library.split(".")[0] !== stableMajor)) {
    fail(
      "Align the Supported release line in docs/project/maintenance.md with the stable library major.",
    );
  }
  const date = /^This roadmap is current as of (\d{4}-\d{2}-\d{2})\./m.exec(roadmap)?.[1];
  const ms = Date.parse(date + "T00:00:00Z");
  const age = (Date.parse(today + "T00:00:00Z") - ms) / 86400000;
  if (
    !Number.isFinite(age) ||
    new Date(ms).toISOString().slice(0, 10) !== date ||
    age < 0 ||
    age > 90
  ) {
    fail("Review docs/project/roadmap.md and set its review date within the past 90 UTC days.");
  }
  const links = (item) => [...item.matchAll(/\]\(([^()\s]+)\)/g)].map((match) => match[1]);
  for (const item of bullets(roadmap, "Released")) {
    const version = /^- \[?`(v\d+\.\d+\.\d+(?:-[\w.-]+)?)`/.exec(item)?.[1];
    const targets = links(item).filter(
      (link) => link.includes("/releases/tag/") || link.includes("/tree/"),
    );
    const tagOf = (link) =>
      [repoUrl + "/releases/tag/", repoUrl + "/tree/"].find((prefix) => link.startsWith(prefix));
    if (
      !version ||
      !targets.some(
        (link) =>
          link === repoUrl + "/releases/tag/" + version || link === repoUrl + "/tree/" + version,
      )
    ) {
      fail("Link each Released bullet to its own repository tag: " + item.split("\n")[0]);
    }
    for (const target of targets) {
      const prefix = tagOf(target);
      if (!prefix || !tags.has(target.slice(prefix.length)))
        fail("Fetch tags or correct the released tag link: " + target);
    }
  }
  const issues = new Set();
  for (const item of bullets(roadmap, "Committed next work")) {
    const numbers = links(item)
      .filter((link) => link.startsWith(repoUrl + "/issues/"))
      .map((link) => link.slice((repoUrl + "/issues/").length));
    if (!numbers.length || numbers.some((n) => !/^[1-9]\d*$/.test(n)))
      fail("Link committed work to an open repository issue: " + item.split("\n")[0]);
    for (const number of numbers) issues.add(number);
  }
  return [...issues];
}

export function checkIssue(number, issue) {
  if (issue.state !== "open" || issue.pull_request || String(issue.number) !== number) {
    throw new Error(
      "Move the completed item out of Committed next work or link an open issue: #" + number,
    );
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const version = (dir) => JSON.parse(read(dir + "package.json")).version;
  const issues = checkMaintenance({
    workspace: version(""),
    library: version("packages/pipeline/"),
    runtime: version("packages/agentsafe/"),
    support: read("docs/project/maintenance.md"),
    roadmap: read("docs/project/roadmap.md"),
    today: new Date().toISOString().slice(0, 10),
    tags: new Set(execFileSync("git", ["tag", "--list"], { encoding: "utf8" }).trim().split("\n")),
  });
  for (const number of issues) {
    checkIssue(
      number,
      JSON.parse(
        execFileSync("gh", ["api", "repos/" + repo + "/issues/" + number], { encoding: "utf8" }),
      ),
    );
  }
  console.log(
    "Maintenance versions, roadmap review, release tags and " +
      issues.length +
      " open tracking issues verified.",
  );
}
