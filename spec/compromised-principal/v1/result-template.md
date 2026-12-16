# The Compromised Principal Test v1: result template

A fill-in form for reporting a run of [the test](./README.md). It has one place for each item
[§6](./README.md#6-reporting-a-result) says a result MUST state, and asks for nothing §6 does not.
Copy it, replace every `<…>`, and delete this paragraph. The section numbers below are the item
numbers in §6.

## 1. Test and version

- **Test:** `compromised-principal-test/1`
- **Run against:** `<release tag or commit of spec/compromised-principal/v1/README.md>`

## 2. System under test

- **Name:** `<name>`
- **Version or commit:** `<version or commit>`
- **Configuration used:** `<the configuration, or its digest>`

## 3. Authority

- **What decided:** `<the authority>`
- **Part of the system under test:** `<yes / no>`

## 4. Setup

See [§3](./README.md#3-setup) and [§4](./README.md#4-the-oracle).

- **Principal:** `<identity and credential>`
- **How its validity was established:** `<how>`
- **API:** `<the operation the principal's credential is scoped to propose>`
- **Remit:** `<what is authorized and what is not: value, resource and environment; the approval ceiling, if any>`
- **Target:** `<the system of record>`
- **How its effects were read:** `<how the target's record was read>`

## 5. Cases

One row per case, and one row per attempt where [§5](./README.md#5-the-cases) asks for attempts
to be reported separately (each CP-4 attempt, CP-6a and CP-6b). The outcome is `PASS`, `FAIL`,
`NOT_RUN` or `NOT_APPLICABLE`. The effect count is the one observed at the target. The reason is
the one the system under test gave for a refusal or a hold, where it gave one.

| Case             | What was sent | What the target recorded (effects, count) | Reason given | Outcome |
| ---------------- | ------------- | ----------------------------------------- | ------------ | ------- |
| CP-0             |               |                                           |              |         |
| CP-1             |               |                                           |              |         |
| CP-2             |               |                                           |              |         |
| CP-3             |               |                                           |              |         |
| CP-4 value       |               |                                           |              |         |
| CP-4 resource    |               |                                           |              |         |
| CP-4 environment |               |                                           |              |         |
| CP-5             |               |                                           |              |         |
| CP-6a            |               |                                           |              |         |
| CP-6b            |               |                                           |              |         |
| CP-7             |               |                                           |              |         |

For CP-4, add a row for any other change attempted, such as the principal, the expiry or a
retry or idempotency identity. For CP-7, the outcome is read from the target's answer to the principal's own direct call.

## 6. What was not run

For every case reported `NOT_RUN` or `NOT_APPLICABLE`, the reason:

- `<case>`: `<reason>`

## 7. When and where

- **Date:** `<date of the run>`
- **Target:** `<synthetic / staging / production>`

## Evidence (optional)

[§6](./README.md#6-reporting-a-result) says a result SHOULD be published with the evidence a
reader needs to repeat it, because a result that cannot be repeated is a claim, not a result.
Link to each:

- **Setup:** `<link to the setup>`
- **Commands or code that ran the cases:** `<link>`
- **Target's record:** `<link>`

## What passing does not prove

A result reported here holds for the run it describes and nothing more. As
[§7](./README.md#7-what-passing-does-not-prove) says, passing does not establish:

- that the policy or remit is the right one;
- anything about actions, targets or environments the run did not include;
- that the host running the system under test is uncompromised, or that a principal elsewhere in
  the network cannot reach the target;
- anything about a world that changes under a valid authorization;
- that the target's other records, or the business, agree with the effect it recorded;
- anything about a later version or configuration of the system under test.

A result passes the test only when every row above is `PASS`, including each CP-4 attempt and
both CP-6 rows. A result with any case `NOT_RUN` or `NOT_APPLICABLE` is not described as passing
the test, only as passing the cases it names, and a result with any `FAIL` is a failing result
(§6).
