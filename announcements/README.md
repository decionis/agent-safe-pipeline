# Announcements

A feature worth telling people about ships with its announcement, in the same pull request, so the
words are reviewed with the code:

```text
announcements/<yyyymmdd>/<slug>.md
```

The date is the day it is written, the slug lower-case letters and digits (no hyphens).

```markdown
---
title: Policy can read XML and SOAP bodies
product: agentsafe # agentsafe, control or commerce
summary: >-
  One or two plain-text sentences, at most 280 characters. The organization page and the email
  show this.
url: https://github.com/decionis/agent-safe-pipeline/blob/master/docs/gateway/xml.md
email: false # true only for news a Decionis user would want in their inbox
---

The discussion post, in GitHub Markdown, at most 20,000 characters.
```

`pnpm announcements:check` (part of `pnpm precommit` and `pnpm verify`) refuses a file with a
missing or unknown key, a summary over 280 characters, a URL that is not https, a product outside
the three, or a verdict name (ALLOW, ESCALATE, BLOCK) in the title or summary.

## What happens when it ships

The run that creates a release takes every announcement file added since the previous release.
When there is none, it writes a short post listing the release's CHANGELOG headings, which is
never emailed. Then it:

1. posts each to this repository's
   [Announcements](https://github.com/decionis/agent-safe-pipeline/discussions/categories/announcements),
   once: a rerun finds its marker and posts nothing;
2. sends each to the organization's hub, [`decionis/.github`](https://github.com/decionis/.github),
   which adds it to "What's new" on [github.com/decionis](https://github.com/decionis), posts it to
   the organization's Discussions, and, for `email: true`, has Decionis Accounts email it to the
   canary list and then, after one approval, to every Decionis user who turned on product updates.

The id downstream is `agentsafe/<yyyymmdd>/<slug>`, and everything keyed by it happens once.
