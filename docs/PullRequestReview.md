# Pull request review

The same GitHub App that [opens pull requests](./PullRequestBot.md) reviews every
pull request it did not open: an outside contributor's, Dependabot's or a
maintainer's. Each new commit gets one review, posted as a comment. It never
approves and never requests changes, so it cannot stand in for the CODEOWNER
approval `master` requires; a maintainer still reviews and decides.

The first review of a pull request is short, clear and encouraging, the way a
maintainer would write it:

- a line saying it is an automated first look that approves and blocks nothing,
  then one sentence of thanks that names something the change does well;
- **Required**: only what must change before it can merge, each with the file
  and line;
- **Optional**: at most three suggestions;
- **Repository checks**: the rules below that need attention, or "Nothing to
  fix".

A review of a later commit is a follow-up, shorter and focused. Claude gets the
bot's latest review, and the follow-up:

- has no courtesy line and no thanks, and starts at **Required**: what this
  commit still has to fix, from the last review or new;
- has **Optional** only for new suggestions, never one already made;
- repeats a repository check only while it still needs fixing, and a note only
  if the last review did not give it;
- says "Nothing new to fix since the last review." when there is nothing else.

## What it checks

`scripts/ReviewPullRequest.mjs` reads the pull request's metadata and diff from
the API and checks the rules it can see there:

| Check                                                                                    | Where the rule is                            |
| ---------------------------------------------------------------------------------------- | -------------------------------------------- |
| Every commit, except a merge, has a `Signed-off-by` matching its Git author              | CONTRIBUTING, "DCO sign-off and review"      |
| A new fixture-bearing file has an entry in `fixtures/manifest.json`                      | `pnpm fixture:check`                         |
| A change under `spec/<name>/v<n>/` comes with an entry in that version's `CHANGELOG.md`  | each specification's "Changes" section       |
| Source changes come with test changes                                                    | CONTRIBUTING: negative tests at the boundary |
| Workflows, scripts or packaging change: a maintainer reads them before approving CI runs | the workflow approval for forks              |
| Dependencies change: a maintainer checks what each adds and its licence                  | CONTRIBUTING: dependency and license impact  |
| A Markdown-only change takes the documentation path                                      | CONTRIBUTING, "Documentation-only changes"   |
| CI for a fork waits for a maintainer's approval                                          | GitHub's first-time contributor approval     |

Then Claude reviews the diff against `AGENTS.md` and `CONTRIBUTING.md`, on
Decionis's Azure AI Foundry resource (Claude Opus 5.5 by default). A diff over
about 400,000 characters is reviewed up to that point, and the review names the
files it left out. If the code review is not configured, is declined or fails,
the checklist is still posted with a line saying so.

## Why it is safe to run on a fork

`.github/workflows/PullRequestReview.yml` runs on `pull_request_target`, so it
runs the workflow and the script as they are on `master`, with the secrets, also
for a fork. It never checks out or runs the pull request's code. The diff, title,
description and commit messages reach Claude as untrusted text: the prompt says
so, and Claude has no tools, so the most a hostile pull request can do is change
the words of its own review. A pull request that edits the workflow or the script
changes nothing until a maintainer merges it.

The installation token is narrowed to Actions read (to see CI waiting for
approval), Contents read and Pull requests write. The script posts only `COMMENT`
reviews, and a test holds it to that.

The bot skips its own pull requests by comparing the author with its login, which
the workflow reads from the token (`<app slug>[bot]`), so renaming the App does
not make it review itself.

## Configuration

```sh
gh variable set AZURE_FOUNDRY_ENDPOINT --repo decionis/agent-safe-pipeline \
  --body "https://<resource>.services.ai.azure.com"
gh secret set AZURE_OPENAI_API_KEY --repo decionis/agent-safe-pipeline
gh variable set PR_REVIEW_ENABLED --repo decionis/agent-safe-pipeline --body "true"
```

These are the names Decionis's API uses for the same Azure resource; its key
authenticates the Foundry Anthropic endpoint. `PR_REVIEW_DEPLOYMENT` names the
Claude deployment when it is not `claude-opus-5-5`, and
`PR_REVIEW_FALLBACK_DEPLOYMENT`, when set, reviews a change the first deployment
declines. Without the endpoint or the key, only the checklist runs.

A review costs what its tokens cost on the Azure resource, at most about 100,000
input tokens. A push to an open pull request cancels a review still running for
it, and a commit already reviewed is not reviewed again.

GitHub restricts the secrets a workflow gets when Dependabot triggers it. If
Dependabot's pull requests get no review, add `PR_BOT_PRIVATE_KEY` and
`AZURE_OPENAI_API_KEY` as Dependabot secrets as well.
