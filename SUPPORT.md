# Support

Where to take each kind of question about AgentSafe. Support for the hosted Decionis service is
outside this repository.

| You have                     | Where it goes                                                                                                                                                                                                                                      |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A suspected vulnerability    | Privately, never in a public issue: the [reporting form](https://github.com/decionis/agent-safe-pipeline/security/advisories/new) or [security@decionis.com](mailto:security@decionis.com). [SECURITY.md](./SECURITY.md) has the response targets. |
| A question                   | [GitHub Discussions](https://github.com/decionis/agent-safe-pipeline/discussions): how to adopt AgentSafe, whether it fits, what a term or a verdict means. The [glossary](./docs/glossary.md) may answer it first.                                |
| A bug or a documentation gap | A [GitHub issue](https://github.com/decionis/agent-safe-pipeline/issues/new).                                                                                                                                                                      |
| A change you want to make    | A pull request, as [CONTRIBUTING.md](./CONTRIBUTING.md) describes.                                                                                                                                                                                 |
| The hosted Decionis service  | [decionis.com/contact](https://decionis.com/contact).                                                                                                                                                                                              |

## Before you open an issue

- Check that you run a supported release ([MAINTENANCE.md](./MAINTENANCE.md)): until `1.0.0`
  the latest published `0.x` release, and from `1.0.0` the latest `1.x` minor release. A report
  about an older one may be answered with a request to reproduce it on the latest.
- Say which distribution and version you run (the output of `agentsafe version`, and whether it is
  the Homebrew formula, a `.deb` or `.rpm`, a container image tag, the Helm chart or an npm
  package) and on which platform. [COMPATIBILITY.md](./COMPATIBILITY.md) lists what each release
  runs on.
- Leave secrets out. No API keys, grants, customer payloads or unredacted dossier contents belong
  in an issue, a log excerpt or a support bundle
  ([SECURITY.md](./SECURITY.md#integration-requirements)).

## What to expect

An issue, a discussion or a pull request from someone outside the maintainers is acknowledged
within 48 hours: thanked, and either reviewed or given a date by which it will be
([CONTRIBUTING.md](./CONTRIBUTING.md#acknowledgement-within-48-hours)). That is a commitment to
answer, not a resolution time. The targets in [SECURITY.md](./SECURITY.md) apply to vulnerability
reports. The maintenance policy is a
commitment for this public reference implementation, not a service-level agreement
([MAINTENANCE.md](./MAINTENANCE.md)).

Participation follows the [code of conduct](./CODE_OF_CONDUCT.md).
