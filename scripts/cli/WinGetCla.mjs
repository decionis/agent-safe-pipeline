import { execFileSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { pathToFileURL } from "node:url";

const repository = "microsoft/winget-pkgs";
const instructions = "https://opensource.microsoft.com/cla/";

function github(path, filter, options = []) {
  return execFileSync("gh", ["api", `repos/${repository}/${path}`, ...options, "--jq", filter], {
    encoding: "utf8",
    timeout: 20_000,
  }).trim();
}

export function readCla(number, query = github, now = Date.now()) {
  if (!/^[1-9]\d{0,9}$/.test(number)) throw new Error("Enter a numeric WinGet PR number.");
  const pull = JSON.parse(
    query(
      `pulls/${number}`,
      "{state, merged, created_at, sha: .head.sha, labels: [.labels[].name]}",
    ),
  );
  if (pull.merged === true) return "merged";
  if (pull.state === "closed") return "closed";
  if (pull.state !== "open") throw new Error("GitHub returned an unknown pull request state.");
  // The policy service can post a successful check while its Needs-CLA label is still active.
  if (pull.labels.some((label) => label.toLowerCase() === "needs-cla")) return "required";
  if (!/^[a-f0-9]{40}$/.test(pull.sha)) throw new Error("GitHub returned an invalid head SHA.");
  const runs = JSON.parse(
    query(
      `commits/${pull.sha}/check-runs?check_name=license%2Fcla&filter=latest&per_page=100`,
      "[.check_runs[] | {id, name, app: .app.slug, status, conclusion}]",
    ),
  );
  const check = runs
    .filter((run) => run.name === "license/cla" && run.app === "microsoft-github-policy-service")
    .sort((left, right) => right.id - left.id)[0];
  if (check?.status === "completed") {
    if (["action_required", "failure"].includes(check.conclusion)) return "required";
    // Give Microsoft's independently queued labeling policy time to process a new PR.
    if (check.conclusion === "success" && now - Date.parse(pull.created_at) >= 120_000)
      return "clear";
  }
  return "pending";
}

function signingComment(number) {
  try {
    const ids = github(
      `issues/${number}/comments?per_page=100`,
      '.[] | select(.user.login == "microsoft-github-policy-service[bot]" and (.body | contains("msftbot/needsCLA"))) | .id',
      ["--paginate"],
    );
    const id = ids.split("\n").at(-1);
    if (/^[1-9]\d*$/.test(id)) return `#issuecomment-${id}`;
  } catch {
    // The label or failing check still requires action when a comment is unavailable.
  }
  return "";
}

async function main(number) {
  let state = readCla(number);
  for (let poll = 0; state === "pending" && poll < 10; poll++) {
    await delay(20_000);
    state = readCla(number);
  }
  const url = `https://github.com/${repository}/pull/${number}`;
  const messages = {
    required: `Microsoft requires the PR contributor to review and sign the CLA. Follow the bot’s instructions on the PR, then rerun this check. ${instructions}`,
    pending:
      "Microsoft’s CLA decision is still pending. Rerun this check once the PR shows a decision.",
    clear:
      "Microsoft’s CLA check passed and the PR has no active Needs-CLA label. WinGet catalog review continues on the PR.",
    closed:
      "Microsoft closed this submission without merging it. Review the PR before retrying the release.",
    merged: "Microsoft merged this submission. No CLA action remains on the PR.",
  };
  const link = state === "required" ? url + signingComment(number) : url;
  const message = messages[state];
  if (process.env.GITHUB_STEP_SUMMARY) {
    appendFileSync(
      process.env.GITHUB_STEP_SUMMARY,
      `[WinGet PR #${number}](${link})\n\n${message}\n`,
    );
  }
  if (state === "clear" || state === "merged") {
    console.log(`${message} ${link}`);
  } else {
    throw new Error(`${message} ${link}`);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  main(process.argv[2]).catch((error) => {
    console.error(`${process.env.GITHUB_ACTIONS ? "::error::" : ""}${error.message}`);
    process.exitCode = 1;
  });
}
