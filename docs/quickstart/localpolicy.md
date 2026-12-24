# Enforce your own policy, with no account

Write the rules yourself, sign them with a key of yours, and let AgentSafe enforce them in front of
your service or MCP server. Nothing here needs a Decionis account, a key or a network connection:
the policy kernel (`@decionis/policy-kernel`, the same core Decionis decides with, Apache-2.0)
decides inside the gateway's process, on a bundle it loads only because your key signed it.

What you get, and what you do not:

- **ALLOW and BLOCK are decided here, offline.** An `ALLOW` runs once, on a single-use grant held in
  the process; a `BLOCK` runs nothing.
- **An ESCALATE is held, and nobody can approve it in this mode yet.** Nothing runs it and nothing
  is kept to resume it. The HTTP gateway answers `202` with `execution: HELD`, no resume path and
  that sentence in `detail`; `agentsafe mcp` tells the model the call was not run and not to retry
  it (`retry: "never"`, `approver: "none"`).
- **Nothing is sent to Decionis.** With no key there is no entitlement to fetch, no usage to count or
  report and no licence to check, and the gateway does none of them. The evidence chain is written
  where you keep it, as it always is.
- **The trust is exactly the file you name.** The kernel's pinned Decionis keys are replaced by your
  JWKS, never merged with them, so a bundle signed by anyone else, Decionis included, is refused.

## Get the command

You need Node.js 22.14 or later, and the npm package or the container image. The single
executable (Homebrew, the Linux packages) does not carry the kernel and refuses to start
(`EDGE_KERNEL_NOT_IN_EXECUTABLE`), saying to run the npm package or the container image.

```bash
alias agentsafe="npx -y @decionis/agentsafe@1"
```

## Write the policy

```bash
agentsafe policy init
```

This writes `policy.yaml`: the demo's thresholds as four rules you can change. Amounts are in minor
units (cents), so `10000` is USD 100.00:

| Rule                             | When                           | Action                 |
| -------------------------------- | ------------------------------ | ---------------------- |
| `block-over-human-limit`         | an amount over 100000          | `AUTO_REJECT` (BLOCK)  |
| `escalate-over-autonomous-limit` | an amount over 10000           | `ESCALATE`             |
| `escalate-delete`                | the request's method is DELETE | `ESCALATE`             |
| `allow-the-rest`                 | anything else                  | `AUTO_APPROVE` (ALLOW) |

Rules are tried from the highest `priority` down, and the first that matches decides. An action
no rule matches is escalated, so keep a last rule that allows what you mean to allow. A rule reads
the captured intent: `context.agent_safe.action.type` is the action, and
`context.agent_safe.action.parameters` its parameters (for an HTTP request, `method`, `path`,
`query` and `body`; for an MCP tool, its arguments). The operators are `EQ`, `NEQ`, `STRICT_EQ`,
`STRICT_NEQ`, `GT`, `GTE`, `LT`, `LTE`, `IN`, `NOT_IN`, `EXISTS`, `CONTAINS`, `MATCHES`, `EQ_FACT`
and `NEQ_FACT`, and conditions combine with `all` and `any`.

## Sign it

```bash
agentsafe policy sign policy.yaml
```

The first time, this makes `policy.key`, an Ed25519 key readable by you alone (`0600`). Keep it: it
is never printed, and it is what makes the policy yours. Then it writes:

- `policy.jws`, the signed bundle, valid for 90 days (`--days`, at most 366);
- `policy.jwks.json`, the public half of your key, which the gateway trusts the bundle through.

Sign again whenever you change the rules; the key stays the same, so the JWKS does too. A policy
that does not check (an unknown operator, a duplicate `rule_id`) is refused, naming the rule, before
anything is signed. The bundle is in the format Decionis issues, so its issuer claim reads
`decionis`, as the kernel requires of every bundle; what makes it yours is the key.

## Run the gateway on it

In front of an HTTP service, in shadow first: every request goes through, and each line says what
your policy would have decided.

```bash
agentsafe proxy --upstream http://localhost:3000 \
  --policy-bundle policy.jws --trust-jwks policy.jwks.json
```

When the decisions look right, add `--mode enforcement`. The banner names the authority
`local/policy`, and each decision line (`EDGE_DECISION`) carries your key's `kid`.

In front of an MCP server, the same two options:

```bash
agentsafe mcp --mode enforcement --profile billing.profile.json \
  --policy-bundle /abs/path/policy.jws --trust-jwks /abs/path/policy.jwks.json \
  -- node billing-server.js
```

An MCP client starts the process in a directory of its own choosing, so give absolute paths there.

In a configuration file, the same two settings are `authority.policyBundle` and
`authority.trustJwks` (absolute paths). The edge variables say the same thing:
`AGENTSAFE_AUTHORITY=edge`, `AGENTSAFE_EDGE_BUNDLE_SOURCE=file`, `AGENTSAFE_EDGE_BUNDLE_FILE` and
`AGENTSAFE_EDGE_BUNDLE_JWKS_PATH`, with no `DECIONIS_API_KEY`.

## When it refuses to start

The gateway does not start on a bundle it cannot use, and names why, under the setting you used:
`--policy-bundle` and `--trust-jwks`, the file's `authority.policyBundle` and
`authority.trustJwks`, or the variables.

| Refusal                                            | Meaning                                               |
| -------------------------------------------------- | ----------------------------------------------------- |
| `--policy-bundle (BUNDLE_KEY_UNKNOWN)`             | signed by a key the JWKS does not hold                |
| `--policy-bundle (BUNDLE_EXPIRED)`                 | past its `--days`; sign it again                      |
| `--policy-bundle (BUNDLE_AUDIENCE_MISMATCH)`       | signed for another organisation (`policy sign --org`) |
| `--policy-bundle (BUNDLE_RESPONSE_INVALID)`        | not a signed bundle                                   |
| `--policy-bundle (EDGE_KERNEL_NOT_IN_EXECUTABLE…)` | the single executable; run the npm package or image   |
| `--trust-jwks (no such file)` or `(no keys)`       | the JWKS is missing or empty                          |

`agentsafe mcp` refuses the same way, as `MCP_POLICY_INVALID` with the `setting`, the `reason` and,
for the single executable, a `detail`.

What asks Decionis is refused with your own policy, because there is no key to ask with: a route
with `exposure` (the exposure ledger), an acceptance run, Presence escalation
(`--presence-managed`, `presence.managed`), `AGENTSAFE_EDGE_ON_UNAVAILABLE=hosted`, usage reports
and an entitlement file.

## Moving to Decionis

Decionis decides with the same core. With a Decionis key (`agentsafe login`), the gateway uses the
bundle Decionis signs for your organization instead of yours, and a person can approve an
`ESCALATE` through Presence. See
[the gateway at the edge](../gateway/edge-authority.md) and the [quickstart](./README.md#connect-decionis).
