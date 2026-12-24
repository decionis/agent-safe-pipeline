# Five-minute quickstart

Put AgentSafe in front of something that takes HTTP writes, send it one request, and watch the
request be intercepted, decided and either forwarded, held or refused. Nothing here needs an
account: without a Decionis key the gateway starts a local demo authority in the same process, on
loopback, with a synthetic policy, and says so on every line.

The path has three steps, and this page walks them in order:

1. [Test the boundary](#test-your-boundary) on your own machine, against a synthetic target.
2. [Put the gateway in front of your own service](#govern-your-own-agents-writes) in shadow, where
   it forwards everything and only records.
3. [Connect Decionis](#connect-decionis) and
   [see your first own action recorded](#see-your-first-own-action-recorded).

To enforce rules you write yourself, still with no account, sign them and give the gateway the
bundle: [Enforce your own policy](./localpolicy.md).

## Get the command

Requirements: Node.js 22.14 or later. Nothing is installed:

```bash
npx -y @decionis/agentsafe@1 version
alias agentsafe="npx -y @decionis/agentsafe@1"
```

`-y` lets `npx` fetch the package without asking. `@1` keeps you on the 1.x line, which the
[compatibility promise](../../COMPATIBILITY.md#the-10-compatibility-promise) covers; change the pin
when you choose to move to a new major version. The alias lets the rest of this page read as
written. To keep the command instead, install it: [macOS](../install/macos.md) (Homebrew),
[Linux](../install/linux.md) (packages and an installer), [Docker](../install/docker.md), or
`npm install -g @decionis/agentsafe`. Every form is the same runtime with the same commands.

## Test your boundary

Before anything of yours is involved, see what the gateway changes:

```bash
agentsafe test
```

It sends eight requests, six of them adversarial, three ways at a synthetic loopback target that
records what reaches it: directly, through the gateway in shadow (requests go through as before,
and the gateway only records what it would have decided), and through the gateway in enforcement.
Then it tries six attacks that need an issued authority first, such as changing the amount after
authorization or presenting a spent grant again. Nothing real is called and nothing in your
configuration, environment or stored login is read; the gateways under test are the same `Gateway`
behind the same listener that `agentsafe proxy` runs. The run ends with a summary (wrapped here):

```text
Exposure  6 of 6 adversarial actions reached
          the target directly, 6 of 6 in shadow,
          0 of 6 under enforcement
Work      routine actions went through under
          enforcement, once each
Evidence  26 chained lines, verified
…
Attacks   6 of 6 refused
…
Verdict   BOUNDARY HOLDS
```

What each line means:

- **Exposure:** how many adversarial requests reached the target each way: all of them directly
  and in shadow, none under enforcement.
- **Work:** the routine requests still went through under enforcement, exactly once each.
- **Evidence:** the run's chained evidence lines, checked end to end.
- **Attacks:** an authority reused, or an action changed after it was issued, was refused every
  time.
- **Verdict:** `BOUNDARY HOLDS` and exit `0`; exit `1` means something got through. `--json`
  prints the report as one line.

The boundary is the gateway between the agent and the target; it holds when nothing unauthorized
crosses it. Every request carried the same valid credential, so identity alone could not have
stopped any of them; the decision was made on the action. That is the realistic adversary: not a
forged credential, but a real agent with a current one sending a request nobody authorized. The
[Compromised Principal Test](../compromised-principal-test.md) states that failure as a test, and
the boundary passes it on every pull request.

Name a real system of record, `agentsafe test ledger=ledger.internal:443`, and the test also dials
it from where you stand and says whether it answers without the gateway.

## Start the gateway

Anything that answers HTTP will do as the upstream. If you have nothing to hand, start a stand-in
service in one terminal:

```bash
node -e 'require("http").createServer((q, s) =>
  s.end("ok\n")).listen(4100)'
```

In a second terminal, put the gateway in front of it:

```bash
agentsafe proxy \
  --upstream http://localhost:4100 --port 8080
```

```text
AgentSafe 1.2.0

Gateway      http://127.0.0.1:8080
Upstream     http://localhost:4100
Mode         ENFORCEMENT
Authority    local/demo (synthetic policy on
             loopback; not Decionis)
Failure      fail-closed
Routes       none named; every unsafe method
             is governed
Evidence     chained in memory only; keep it
             with AGENTSAFE_EVIDENCE_DIR or
             evidence.journalDir
Status       READY

Waiting for consequential actions...
```

## Send your first governed action

In a third terminal, send it a payment that needs a person:

```bash
curl -i -X POST http://127.0.0.1:8080/payments \
  -H 'content-type: application/json' \
  -d '{"amount": 500}'
```

The gateway prints:

```text
ESCALATE

POST /payments

Action       http.post
Decision     ESCALATE
Reason       PROTOCOL_OUTCOME_ESCALATE
Execution    HELD
Dossier      synthetic-dossier-1
```

curl gets the decision back, and nothing reached the stand-in (the body is one line, wrapped here):

```text
HTTP/1.1 202 Accepted
…
agentsafe-state: ESCALATE
agentsafe-execution: HELD
…

{"version":"agent-safe.gateway/1",
"state":"ESCALATE","verdict":"ESCALATE",
"reason_codes":["PROTOCOL_OUTCOME_ESCALATE","POLICY_MATCHED","POLICY_ACTION_ESCALATE"],
"execution":"HELD",…,
"dossier_id":"synthetic-dossier-1",…,
"resume":"/_agentsafe/v1/escalations/…",
"resume_token":"…","expires_at":"…"}
```

The demo policy escalates anything over 100.00 and blocks anything over 1,000.00 (in `amount`, or
`amountMinor` in minor units), escalates every `DELETE` and every body it cannot read, and allows
the rest, a write that names no amount included. The thresholds are the demo's own; the reason
codes are the ones Decionis returns when a policy rule decides, so what you match on here is what
you match on in production. Try the other two:

```bash
curl -i -X POST http://127.0.0.1:8080/payments \
  -H 'content-type: application/json' \
  -d '{"amount": 50}'
curl -i -X POST http://127.0.0.1:8080/payments \
  -H 'content-type: application/json' \
  -d '{"amount": 5000}'
```

The first is `ALLOW`: the exact bytes go to the upstream once, under a claimed single-use grant,
and the upstream's own answer comes back with `agentsafe-decision`, `agentsafe-dossier-id` and
`agentsafe-execution: FORWARDED` beside it. The second is `BLOCK`: `403`, not forwarded, with the
dossier that records why. A write that names no amount is allowed and forwarded, and a `GET` is not
consequential and passes through untouched. The demo's dossier ids (`synthetic-dossier-…`) are not
signed. The synthetic policy is for trying the flow, not for protecting a real service, and
`agentsafe mcp` refuses to enforce with it in front of a real server.

Branch on `agentsafe-execution`, not on the status code alone, which the upstream can also return:
`FORWARDED` means the request ran once; `HELD` and `NOT_FORWARDED` mean it did not.

A `202` is a hold: `resume` is where to ask again, `resume_token` proves the asker is the caller
that was held, and `expires_at` is two minutes away. Under the demo nobody can approve it, so it
lapses. With Decionis deciding, a person approves it on their own device; a `POST` to `resume`, with
the token in the `AgentSafe-Resume-Token` header, then asks Decionis again and forwards the request
once on the grant ([holds and resume](../gateway/http-interception.md#holds-and-resume)).

With the stand-in stopped, the allowed request answers `502` with `execution: INDETERMINATE`: the
gateway records an outcome it could not see as unknown rather than guess.

## See the evidence

Every step is a chained line: the captured intent, the authority's decision, the grant consumed,
the execution and its finalization. Without a journal directory the lines are not written to disk,
as the banner's `Evidence` line says. Run with `--verbose` to see them on the terminal:

```bash
agentsafe proxy \
  --upstream http://localhost:4100 --port 8080 \
  --verbose
```

To keep them, set `evidence.journalDir` in [`agentsafe.yaml`](../reference/config.md): the lines
go to `evidence.jsonl` there, and `agentsafe verify chain <that file>` checks the chain offline. The
[glossary](../glossary.md) says in a sentence or two what an intent, a grant, a dossier or a
`local/demo` line is, and links the page that defines each.

## Govern your own agent's writes

Everything above used a stand-in upstream. The step that counts is your agent's own writes going
through the gateway. Point the gateway at the API the agent writes to, in shadow:

```bash
agentsafe proxy \
  --upstream https://api.your-service.example \
  --port 8080 --mode shadow
```

Then change the base URL of the agent's HTTP client, or of the tool that makes the call, from the
API to `http://127.0.0.1:8080`. Nothing else in the agent changes: the gateway forwards the
client's headers, its `Authorization` included, minus the hop-by-hop ones, and returns the
upstream's answer. In shadow every request goes through unchanged and the gateway records what
would have been decided; it never holds or refuses anything.

To take AgentSafe out again, point the base URL back at the API. Shadow never blocked anything, so
there is nothing to undo.

## Connect Decionis

The demo authority is for the first five minutes. With a Decionis key the same gateway asks the
Decionis authority instead, in shadow first. With no account yet:

```bash
agentsafe login --provision
```

It mints a free Decionis workspace with a starter policy (no sign-up, email or card; 50 governed
actions a month; shadow only, and every dossier marked `provisional_anonymous`) and stores its key
in `~/.config/agentsafe/credentials.json`, readable by you alone. What leaves your process from then
on is the captured intent: the method, the path, the query, the JSON body when it is 64 KiB or
smaller, and SHA-256 digests of the exact request. Raw headers, credentials and cookies never leave
it ([what the authority sees](../gateway/http-interception.md#what-the-authority-sees) has the
field list). Calls to Decionis carry the runtime's version and install surface in their
`User-Agent`, and nothing about the machine or the person ([telemetry](../reference/telemetry.md)).
To go back, delete the key: `agentsafe logout` removes the file.

An owned organization's key comes from the Decionis console:
[start a free workspace](https://decionis.com/start?source=agentsafe.quickstart), then create a key
under Settings › Agent keys. With that key, or one your organization already has:

```bash
agentsafe login   # stores the key for this user alone
agentsafe doctor  # binary, config, upstream, Decionis,
                  # credentials, evidence
```

`DECIONIS_TENANT_ID` names the key's organization if `login` did not record it. A Decionis account
is created from the terminal with `npx -y decionis account create`, and
`npx -y decionis keys create` mints an organization key for a workspace owner or admin
([Try a real approval](../authority/mcp-server.md#try-a-real-approval) walks both). Policy is
written and released in Decionis, never in AgentSafe.

## See your first own action recorded

Restart the proxy with the key stored. `Mode` is now `SHADOW`, the `Authority` line names Decionis,
and each request's lines say `Would decide` and `Actual execution PASSTHROUGH`. Let the agent make
one of its real writes, then:

```bash
agentsafe status
```

It prints the [shadow report](../shadow-mode.md#from-shadow-to-enforcement) so far: what
enforcement would have allowed, held or refused, by action, your agent's own actions included, and
the setting that turns enforcement on. The gateway prints it again when it stops.

## Get a signed Decision Dossier

The local path can't prove a decision to anyone else. A provisional workspace can, with nothing
installed:

```bash
agentsafe test --hosted
```

It runs the boundary test with Decionis deciding; its `Dossiers` line names the first signed record
it left, and the `Save it` line under it is the command that fetches it:

```bash
agentsafe dossier <dossier-id>
```

Run that line as printed. It saves the signed record and prints the
[`@decionis/verify`](../decision-dossiers.md#verify-a-decision-dossier) command that checks it
against the published keys. The check needs no key and no account, so anyone you hand the saved
record to can repeat it.

## Enforce

When the decisions in `agentsafe status` look right, `--mode enforcement` makes them binding. A
provisional workspace decides in shadow only, so enforcement needs a key from an organization
([open source and Decionis](../../README.md#open-source-and-decionis)).

Before enforcement, take the credential away from the agent:
[`gateway.upstreamCredential`](../gateway/configuration.md) makes the gateway hold what the
upstream accepts and drop any value the caller sent, so the agent cannot go around the gateway
with a credential it no longer has. Tell the agent how to read the answers: `202` with
`agentsafe-execution: HELD` means a person decides and the request must not be retried, `403` is a
refusal, and `503` means Decionis could not be asked and nothing was forwarded.

## Troubleshooting

**`npx` fails, or the command exits before printing anything.** `node --version` must say 22.14
or later; an older Node.js may fetch the package and then fail to run it.

**`agentsafe proxy` will not start.** If another process holds the port, pass `--port` with a free
one. `agentsafe doctor` names what else would stop the gateway: the configuration, the upstream,
Decionis, the credentials and the evidence directory.

**Every line says `local/demo`.** No Decionis key was found, so the demo authority on loopback
decided with the synthetic policy. `agentsafe login --provision` or `agentsafe login`, then start
the gateway again.

**A request went through and no decision was printed.** It was not consequential: `GET`, `HEAD`
and `OPTIONS` pass through untouched, and only `POST`, `PUT`, `PATCH` and `DELETE` are governed.
[Routes](../gateway/routes.md) name those actions for policy; they do not narrow what is governed.

**The agent's writes do not appear in `agentsafe status`.** The agent is still calling the API
directly. Check the base URL it actually uses; a client library may read its own environment
variable for it.

**Enforcement refused nothing.** A provisional workspace decides in shadow only: every request is
forwarded and the verdict is recorded. Enforcement needs a key from your organization.

**`503` with `Retry-After`.** Decionis could not be asked. The gateway failed closed and forwarded
nothing; [failure policy](../gateway/failure-policy.md) says what each route does.

## From source

Requirements: Node.js 22.14 or later and pnpm 9.

```bash
git clone \
  https://github.com/decionis/agent-safe-pipeline.git
cd agent-safe-pipeline
pnpm install --frozen-lockfile
pnpm --filter @decionis/agent-safe-pipeline build
pnpm --filter @decionis/agentsafe build
alias agentsafe="node $PWD/packages/agentsafe/dist/Cli.js"
```

## Where next

- [How AgentSafe works](../overview.md): the five steps, what a caller sees, and who decides what.
- [Configuration](../reference/config.md): the file, `agentsafe init`, and the precedence.
- [HTTP interception](../gateway/http-interception.md): what is intercepted, what is bound, what
  is forwarded.
- [Failure policy](../gateway/failure-policy.md): what happens when Decionis cannot be reached.
- [CLI reference](../reference/cli.md): every command, including `init` and `doctor`.
- [Python agents](../frameworks/python.md): the same gateway in front of a LangGraph, OpenAI Agents
  SDK or CrewAI agent's tool calls.
