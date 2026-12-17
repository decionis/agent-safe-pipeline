# Pull request bot

The repository uses a dedicated GitHub App to open pull requests without
rewriting commits. Existing commits retain their original author and committer
metadata. The App becomes the pull-request author, so `@ocularminds` can
provide the required CODEOWNER approval.

## Trust policy

The bot opens a pull request only when all of the following are true:

1. The head branch belongs to this repository and is ahead of `master`.
2. No pull request has previously targeted `master` from that branch.
3. Either:
   - GitHub recorded `@ocularminds` as the actor for the branch-creation
     event; or
   - every commit ahead of `master` is attributed by GitHub to
     `@ocularminds`.

Missing authorship, incomplete compare results, an untrusted creator, or mixed
commit authors fail closed. The bot can read Actions and repository contents
and create pull requests. It cannot push commits, approve reviews, merge pull
requests, or administer the repository. Each workflow token is narrowed to the
repository that requested it, even when the App installation includes another
repository.

API requests use bounded retry and timeout controls. Successful JSON responses
are streamed into a 100 KiB maximum buffer before parsing. The read-only compare
endpoint alone permits up to 512 KiB because GitHub embeds textual patches in its
JSON response, as does the commit listing, whose entries carry each commit's
message twice (once as the signature's payload), and a page of a pull request's
files, which carries each file's patch for the [review](./PullRequestReview.md). A comparison that outgrows
even that (a large change touching many files) is read instead from the two
commit listings, the branch's and the default branch's, in pages of twenty: the
commits ahead are the branch's newest commits up to the first one the default
branch's last hundred and twenty commits also have, and a base beyond that
history is an incomplete comparison the bot skips, exactly as it skips GitHub's
own. No patch is read on that path. Other oversized or malformed responses fail
closed with stable error codes, and failed GitHub responses retain only the
HTTP status rather than a downstream response body.

`PullRequestBot.yml` handles branch-creation events directly, so its default
`GITHUB_TOKEN` needs only Contents read. Its workflow and script are checked out
from the trusted default branch before the narrowly scoped App token is minted.
A scheduled scan covers branches that were created before the workflow existed
or received commits after creation.

## What the pull request says

The title is the newest commit's subject line, bounded to 72 characters. The
description is the newest commit's own body, with the subject and the commit
trailers (`Signed-off-by`, `Co-Authored-By`) removed, under a **What changed**
heading; a branch carrying several commits also gets a list of their subjects.
The bot's own provenance note follows that, so what the change is always comes
before who opened the pull request.

This puts the burden where it belongs: a commit message that explains the
change becomes a pull request that explains it, and a commit with only a
subject line becomes a pull request with only the bot's note. Nothing is
invented from the diff.

Because the workflow checks its script out of the default branch, a change to
the bot takes effect for branches created after it merges, not for the branch
that carries the change.

## GitHub App configuration

Create an organization-owned GitHub App named **Decionis Bot** with:

- Repository access: only `decionis/agent-safe-pipeline` and
  `decionis/steward`
- Actions: read
- Contents: read
- Pull requests: read and write
- Webhooks: disabled

Install the App on the two selected repositories, generate a private key, and
configure this repository:

```sh
gh variable set PR_BOT_CLIENT_ID \
  --repo decionis/agent-safe-pipeline \
  --body "<GitHub App client ID>"
gh secret set PR_BOT_PRIVATE_KEY \
  --repo decionis/agent-safe-pipeline \
  < "/secure/path/decionis-bot.pem"
gh variable set PR_BOT_ENABLED \
  --repo decionis/agent-safe-pipeline \
  --body "true"
```

The private key is never committed or stored as a repository variable. The
workflow requests a repository-scoped installation token, explicitly narrows
it to Actions read, Contents read, and Pull requests write, and lets the token
action revoke it when the job ends.

Installing the App on `decionis/steward` does not enable automation there.
Steward requires its own trusted workflow, repository variables, and encrypted
secret before it can request a repository-scoped token.

## Bootstrap and verification

1. Install and configure the App while `PR_BOT_ENABLED` remains absent or
   `false`.
2. Push the workflow implementation branch as `@ocularminds`.
3. Mint a one-time token from the installation and use it to open the bootstrap
   pull request. Do not rewrite the branch commits, and remove the downloaded
   private key after storing it as the Actions secret.
4. Confirm the PR author is the App's bot account (`<app slug>[bot]`), required CI runs, and
   `@ocularminds` can submit the counting CODEOWNER approval.
5. Merge the approved bootstrap pull request, then set `PR_BOT_ENABLED=true`.
6. Push a new branch created by `@ocularminds` with at least one commit ahead
   of `master` and verify the automated path end to end.
7. Remove the owner from the ruleset bypass list only after this path succeeds.

Rotate the App private key through GitHub App settings and update
`PR_BOT_PRIVATE_KEY` before revoking the old key. Set
`PR_BOT_ENABLED=false` before changing App permissions or installations.
