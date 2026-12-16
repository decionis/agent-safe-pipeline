# The Compromised Principal Test v1: changes

Every entry names the pull request that made it. A result keeps the version it was reported
under (see §9 of the [test](./README.md)).

## 2026-12-15: first publication

- The test stated so that any boundary can run it and report a result: the adversary, the setup
  a run establishes, the oracle (effects read at the target), eight cases (CP-0, the control, and
  CP-1 to CP-7), the report a result states, what passing does not prove, and how the test
  changes.
- The cases are the ones `examples/infra-scale-demo` has run since the test was named
  (agent-safe-pipeline #207), written without reference to any authority, wire format or runner.

## 2026-12-16: result template (agent-safe-pipeline #529)

- Added [`result-template.md`](./result-template.md), a fill-in form with a place for each item
  §6 says a result MUST state, linked from §6. The template is non-normative and adds no
  requirement.
