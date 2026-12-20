import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { describe, it } from "node:test";
import { parse } from "yaml";
import {
  checkAll,
  discuss,
  dispatch,
  parseAnnouncement,
  payloadFor,
  releaseHeadings,
  releaseSummary,
  validateAnnouncement,
} from "../../scripts/Announcements.mjs";

const read = async (path) => await readFile(new URL(`../../${path}`, import.meta.url), "utf8");

const file = ({
  title = "Policy can read XML and SOAP bodies",
  product = "agentsafe # agentsafe, control or commerce",
  summary = ">-\n  A route with xml: shows policy the fields of an XML or SOAP body,\n  under the prefixes the operator names.",
  url = "https://github.com/decionis/agent-safe-pipeline/blob/master/docs/gateway/xml.md",
  email = "false",
  body = "From 1.0.0, a route with `xml:` shows policy the fields of a SOAP body.",
} = {}) =>
  `---\ntitle: ${title}\nproduct: ${product}\nsummary: ${summary}\nurl: ${url}\nemail: ${email}\n---\n\n${body}\n`;

const PATH = "announcements/20261219/xmlbodies.md";
const problemsOf = (text, path = PATH) => validateAnnouncement(path, parseAnnouncement(text));

describe("an announcement file", () => {
  it("reads plain, commented, folded, quoted and boolean values", () => {
    const { fields, body } = parseAnnouncement(
      file({ title: '"A \\"quoted\\" title"', email: "true" }),
    );
    assert.deepEqual(fields, {
      title: 'A "quoted" title',
      product: "agentsafe",
      summary:
        "A route with xml: shows policy the fields of an XML or SOAP body, under the prefixes the operator names.",
      url: "https://github.com/decionis/agent-safe-pipeline/blob/master/docs/gateway/xml.md",
      email: true,
    });
    assert.equal(body, "From 1.0.0, a route with `xml:` shows policy the fields of a SOAP body.");
  });

  it("is valid as the README's example writes it", () => {
    assert.deepEqual(problemsOf(file()), []);
  });

  for (const [name, text, path, problem] of [
    ["a hyphenated slug", file(), "announcements/20261219/xml-bodies.md", /the path must be/],
    [
      "a date that does not exist",
      file(),
      "announcements/20261231/x.md".replace("1231", "1332"),
      /does not exist/,
    ],
    ["a missing key", file().replace(/^email: .*\n/m, ""), PATH, /email is missing/],
    ["an unknown product", file({ product: "continuity" }), PATH, /product must be one of/],
    ["a long summary", file({ summary: "x".repeat(281) }), PATH, /summary must be plain text/],
    [
      "a verdict in the title",
      file({ title: "Agents now ESCALATE" }),
      PATH,
      /title must not name a verdict/,
    ],
    ["an http url", file({ url: "http://decionis.com" }), PATH, /https URL/],
    [
      "an email flag that is not a boolean",
      file({ email: "yes" }),
      PATH,
      /email must be true or false/,
    ],
    ["an empty body", file({ body: "" }), PATH, /the body must be/],
  ]) {
    it(`is refused for ${name}`, () => {
      const problems = problemsOf(text, path);
      assert.ok(
        problems.some((p) => problem.test(p)),
        `expected ${problem} in ${JSON.stringify(problems)}`,
      );
    });
  }

  it("is refused for an unknown or repeated key, or no front matter", () => {
    assert.throws(
      () => parseAnnouncement(file().replace("email:", "owner: x\nemail:")),
      /unknown front matter key: owner/,
    );
    assert.throws(
      () => parseAnnouncement(file().replace("email:", "title: again\nemail:")),
      /repeated front matter key/,
    );
    assert.throws(() => parseAnnouncement("no front matter"), /no front matter/);
  });

  it("becomes the dispatch payload the hub takes, with an agentsafe id", () => {
    assert.deepEqual(payloadFor(PATH, parseAnnouncement(file())), {
      id: "agentsafe/20261219/xmlbodies",
      source: "agentsafe",
      product: "agentsafe",
      title: "Policy can read XML and SOAP bodies",
      summary:
        "A route with xml: shows policy the fields of an XML or SOAP body, under the prefixes the operator names.",
      url: "https://github.com/decionis/agent-safe-pipeline/blob/master/docs/gateway/xml.md",
      email: false,
      body: "From 1.0.0, a route with `xml:` shows policy the fields of a SOAP body.",
    });
  });
});

describe("pnpm announcements:check", () => {
  it("passes on the repository as it is", async () => {
    assert.deepEqual(await checkAll(new URL("../../", import.meta.url).pathname), []);
  });

  it("names every bad file and skips the README", async () => {
    const root = await mkdtemp(join(tmpdir(), "announcements-"));
    try {
      await mkdir(join(root, "announcements", "20261219"), { recursive: true });
      await writeFile(join(root, "announcements", "README.md"), "# not an announcement\n");
      await writeFile(join(root, "announcements", "20261219", "good.md"), file());
      await writeFile(join(root, "announcements", "20261219", "bad.md"), file({ product: "x" }));
      await writeFile(join(root, "announcements", "20261219", "notes.txt"), "x");
      assert.deepEqual(await checkAll(root), [
        "announcements/20261219/bad.md: product must be one of agentsafe, control, commerce",
        "announcements/20261219/notes.txt: only .md files belong under announcements/",
      ]);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("runs in the pre-commit gate and in pnpm verify", async () => {
    const scripts = JSON.parse(await read("package.json")).scripts;
    assert.equal(scripts["announcements:check"], "node scripts/Announcements.mjs check");
    assert.match(scripts.precommit, /pnpm announcements:check/);
    assert.match(scripts.verify, /pnpm announcements:check/);
  });
});

const changelog = `# Changelog

## Library 1.0.0, runtime 1.0.0 — 2026-12-19

The first stable release.

### Runtime: a route can show policy the fields of an XML or SOAP body

Text.

### The 1.0 compatibility promise

### Verifiers: a provider answers \`DELEGATION_INVALID\` when the chain was not issued

### An approval now turns ESCALATE into a grant

## Library 0.8.0, runtime 0.11.2 — 2026-12-18

### Older
`;

describe("a release without an announcement", () => {
  it("lists the CHANGELOG headings of its own section only", () => {
    assert.deepEqual(releaseHeadings(changelog, "1.0.0"), [
      "Runtime: a route can show policy the fields of an XML or SOAP body",
      "The 1.0 compatibility promise",
      "Verifiers: a provider answers `DELEGATION_INVALID` when the chain was not issued",
      "An approval now turns ESCALATE into a grant",
    ]);
    assert.deepEqual(releaseHeadings(changelog, "9.9.9"), []);
  });

  it("gets a post that is never emailed and keeps verdict names out of its summary", () => {
    const summary = releaseSummary({
      tag: "v1.0.0",
      version: "1.0.0",
      date: "20261219",
      changelog,
    });
    assert.equal(summary.id, "agentsafe/20261219/release100");
    assert.equal(summary.title, "AgentSafe v1.0.0");
    assert.equal(summary.email, false);
    assert.equal(
      summary.url,
      "https://github.com/decionis/agent-safe-pipeline/releases/tag/v1.0.0",
    );
    assert.equal(
      summary.summary,
      "4 changes: Runtime: a route can show policy the fields of an XML or SOAP body; The 1.0 compatibility promise; Verifiers: a provider answers DELEGATION_INVALID when the chain was not issued.",
    );
    assert.doesNotMatch(summary.summary, /\b(ALLOW|ESCALATE|BLOCK)\b/);
    assert.match(summary.body, /- An approval now turns ESCALATE into a grant/);
    // The hub's own rules hold for what is generated.
    assert.ok(summary.summary.length <= 280);
    assert.match(summary.id, /^agentsafe\/\d{8}\/[a-z0-9]{1,60}$/);
  });

  it("falls back to the release notes when no heading can be shown", () => {
    const summary = releaseSummary({
      tag: "v1.0.1-rc.1",
      version: "1.0.1-rc.1",
      date: "20261220",
      changelog: "## Library 1.0.1-rc.1, runtime 1.0.1 — x\n\n### BLOCK is final\n",
    });
    assert.equal(summary.id, "agentsafe/20261220/release101rc1");
    assert.equal(summary.summary, "1 change, listed in the release notes.");
  });
});

// A stand-in for fetch that records each call and answers from a script.
const stubFetch = (answers) => {
  const calls = [];
  const impl = async (url, init) => {
    calls.push({ url, body: JSON.parse(init.body), headers: init.headers });
    const answer = answers.shift();
    return {
      ok: answer.status < 300,
      status: answer.status,
      json: async () => answer.json,
      text: async () => JSON.stringify(answer.json ?? ""),
    };
  };
  return { calls, impl };
};

const payload = (id) => ({ id, title: `Title ${id}`, body: `Body ${id}` });

describe("posting and sending", () => {
  it("posts each announcement once, skipping one whose marker is already there", async () => {
    const { calls, impl } = stubFetch([
      {
        status: 200,
        json: {
          data: {
            repository: {
              id: "R_1",
              discussionCategories: { nodes: [{ id: "C_2", name: "Announcements" }] },
              discussions: {
                nodes: [
                  {
                    body: "Old\n\n<!-- announcement:agentsafe/20261218/old -->\n",
                    url: "https://example.com/d/1",
                  },
                ],
              },
            },
          },
        },
      },
      {
        status: 200,
        json: { data: { createDiscussion: { discussion: { url: "https://example.com/d/2" } } } },
      },
    ]);
    const posted = await discuss({
      payloads: [payload("agentsafe/20261218/old"), payload("agentsafe/20261219/new")],
      repository: "decionis/agent-safe-pipeline",
      token: "t",
      fetchImpl: impl,
    });
    assert.deepEqual(posted, [
      { id: "agentsafe/20261218/old", url: "https://example.com/d/1", created: false },
      { id: "agentsafe/20261219/new", url: "https://example.com/d/2", created: true },
    ]);
    assert.equal(calls.length, 2);
    assert.equal(calls[1].body.variables.category, "C_2");
    assert.equal(
      calls[1].body.variables.body,
      "Body agentsafe/20261219/new\n\n<!-- announcement:agentsafe/20261219/new -->\n",
    );
  });

  it("refuses to post without an Announcements category", async () => {
    const { impl } = stubFetch([
      {
        status: 200,
        json: {
          data: {
            repository: {
              id: "R",
              discussionCategories: { nodes: [] },
              discussions: { nodes: [] },
            },
          },
        },
      },
    ]);
    await assert.rejects(
      discuss({
        payloads: [payload("agentsafe/20261219/x")],
        repository: "o/r",
        token: "t",
        fetchImpl: impl,
      }),
      /no Announcements discussion category/,
    );
  });

  it("sends each payload to the hub as an announcement dispatch, and fails on a refusal", async () => {
    const { calls, impl } = stubFetch([{ status: 204 }, { status: 422, json: { message: "no" } }]);
    await assert.rejects(
      dispatch({
        payloads: [payload("agentsafe/20261219/a"), payload("agentsafe/20261219/b")],
        token: "t",
        fetchImpl: impl,
      }),
      /the hub refused agentsafe\/20261219\/b: 422/,
    );
    assert.equal(calls[0].url, "https://api.github.com/repos/decionis/.github/dispatches");
    assert.deepEqual(calls[0].body, {
      event_type: "announcement",
      client_payload: payload("agentsafe/20261219/a"),
    });
  });
});

describe("the release's announce job", () => {
  it("runs after a release this run created, never for a prerelease, with only what it needs", async () => {
    const deploy = parse(await read(".github/workflows/deploy.yml"));
    const job = deploy.jobs.announce;
    assert.deepEqual(job.needs, ["release"]);
    assert.equal(
      job.if,
      "needs.release.outputs.created == 'true' && needs.release.outputs.prerelease != 'true'",
    );
    assert.deepEqual(job.permissions, { contents: "read", discussions: "write" });
    const names = job.steps.map((step) => step.name);
    assert.deepEqual(names.slice(-5), [
      "Collect this release's announcements",
      "Post to this repository's Announcements",
      "Create the hub token",
      "Send to the organization's hub",
      "Say what the hub needs",
    ]);
    const token = job.steps.find((step) => step.name === "Create the hub token");
    assert.equal(token.if, "vars.ANNOUNCE_APP_CLIENT_ID != ''");
    assert.match(token.uses, /^actions\/create-github-app-token@[0-9a-f]{40}$/);
    assert.equal(token.with.repositories, ".github");
    assert.equal(token.with["permission-contents"], "write");
    const collect = job.steps.find((step) => step.name === "Collect this release's announcements");
    assert.match(
      collect.run,
      /git diff --name-only --diff-filter=A "\$previous" HEAD -- announcements\//,
    );
  });

  it("counts from the previous release tag, never from a verifier's Go module tag", async () => {
    const workflow = parse(await read(".github/workflows/deploy.yml"));
    const collect = workflow.jobs.announce.steps.find(
      (step) => step.name === "Collect this release's announcements",
    );
    const lines = collect.run.split("\n");
    const from = lines.findIndex((line) => line.trim() === 'previous=""');
    const to = lines.findIndex((line) => line.includes("git tag --list"));
    assert.ok(from > 0 && to > from, "the previous-tag loop is where this test expects it");
    const select = [...lines.slice(from, to + 1), 'echo "$previous"'].join("\n");
    const repo = await mkdtemp(join(tmpdir(), "announce-tags-"));
    try {
      const git = (...args) =>
        execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", ...args], {
          cwd: repo,
          encoding: "utf8",
        });
      git("init", "-q");
      git("commit", "-q", "--allow-empty", "-m", "one");
      git("tag", "v0.9.0");
      git("commit", "-q", "--allow-empty", "-m", "two");
      git("tag", "verifiers/envoy/v0.1.0");
      git("commit", "-q", "--allow-empty", "-m", "three");
      git("tag", "v1.0.0");
      const previous = execFileSync("bash", ["-c", select], {
        cwd: repo,
        encoding: "utf8",
        env: { ...process.env, RELEASE_TAG: "v1.0.0" },
      });
      assert.equal(previous.trim(), "v0.9.0");
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });
});
