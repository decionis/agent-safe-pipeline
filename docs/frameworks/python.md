# Python agents

Most agent frameworks are Python: LangGraph, the OpenAI Agents SDK, CrewAI. You do not need an
SDK to put AgentSafe in front of their tool calls. The gateway speaks HTTP, so a tool's writes go
to `agentsafe proxy` instead of the API, and the tool reads the gateway's answer.
[`examples/python`](../../examples/python) proves the shape offline in seconds, with the standard
library and nothing to install.

## Introduction

Start the gateway in front of the API your tools call. With no Decionis key it decides with a
local demo authority, labelled `local/demo` on every line, whose synthetic policy enforces only in
front of a loopback stand-in; in front of a real API, run it in shadow:

```bash
npx @decionis/agentsafe proxy --upstream https://api.example.com --port 8080 --mode shadow
```

Point the tool's HTTP client at the gateway instead of the API, and turn its answer into a tool
result. The tools below are [`src/agent.py`](../../examples/python/src/agent.py), copied into your
project; `make_tools` returns plain functions with type hints and docstrings:

```python
from agent import Gateway, make_tools

tools = make_tools(Gateway("http://127.0.0.1:8080"))  # the gateway, not the API
refund_order, get_order = tools["refund_order"], tools["get_order"]
```

### Registering the tools in a framework

Hand those functions to the framework as they are. The snippets below were written against the
framework versions named with each and follow each framework's public documentation; they are not
run in CI, so check them against the version you use.

Each snippet registers `refund_order` and `get_order` unchanged. The tool's return value, the dict
from `governed_result`, is what the model reads, so return it as it is.

**LangChain** 1.7.0 (`langchain.agents`):

```python
from langchain.agents import create_agent

agent = create_agent(model, tools=[refund_order, get_order])
```

**OpenAI Agents SDK for Python** 0.28.0 (`openai-agents`):

```python
from agents import Agent, Runner, function_tool

agent = Agent(
    name="Support",
    instructions="Refund orders when the customer is owed money.",
    tools=[function_tool(refund_order), function_tool(get_order)],
)
result = Runner.run_sync(agent, "Refund 50.00 on order A-1001.")
```

**CrewAI** 1.15.54 (`crewai`):

```python
from crewai import Agent
from crewai.tools import tool

support = Agent(
    role="Support",
    goal="Refund orders when the customer is owed money.",
    backstory="Handles refunds.",
    tools=[tool("refund_order")(refund_order), tool("get_order")(get_order)],
)
```

To see the whole loop without a model or a key:

```bash
pnpm --filter @decionis/agent-safe-example-python demo
```

## Explanation

**What the gateway binds.** For each consequential request (every unsafe method unless routes say
otherwise), the gateway captures the method, the path, the query and the body as an
`agent-safe.intent/1` binding, asks the authority, and forwards the exact bytes once only on
`ALLOW` ([HTTP interception](../gateway/http-interception.md)). A `GET` passes through untouched.

**Where trusted context comes from.** The tool sends only what the model proposed: which order,
which amount. The tenant, the actor, the target and the expiry come from the gateway's own
configuration, never from the request, so a model that writes a different tenant or actor into its
arguments changes nothing it is authorized to do. Policy decides on the action and its parameters,
not on who asked ([the Compromised Principal Test](../compromised-principal-test.md)).

**Keep the credential on the gateway's side.** With `gateway.upstreamCredential`, the gateway sets
the API's credential on every request it forwards and drops any the caller sent, so the agent
process never holds it ([configuration](../gateway/configuration.md)). Then a direct call around
the gateway has nothing to authenticate with. That the agent's network can reach the API only
through the gateway is your deployment's to enforce ([trust boundary](../trust-boundary.md)).

**Shadow first.** `--mode shadow` forwards every request unchanged while the authority records what
it would have decided; `agentsafe status` prints that report. With `agentsafe login`, Decionis
decides instead of the demo authority, in shadow first; when its report reads right, `--mode
enforcement` makes it binding.

**What the model should read.** A refusal is not an error to work around. The tool result says
whether the action ran and whether trying again could help, so the model tells the user instead of
retrying, rephrasing or splitting the action into smaller ones.

## Reference

The gateway's answer, as `governed_result` reads it:

| Status        | `agentsafe-execution` | State                     | `executed` | `retry`          | What the tool tells the model                                       |
| ------------- | --------------------- | ------------------------- | ---------- | ---------------- | ------------------------------------------------------------------- |
| the API's own | `FORWARDED`           | `ALLOW`                   | `True`     | `never`          | done, once; doing it again is a new action and a new decision       |
| the API's own | `PASSTHROUGH`         | not consequential         | `True`     | n/a              | the API's answer                                                    |
| `202`         | `HELD`                | `ESCALATE`                | `False`    | `after-approval` | held for a person; do not retry or change it to get around the hold |
| `403`         | `NOT_FORWARDED`       | `BLOCK`                   | `False`    | `never`          | refused by policy; nothing was sent                                 |
| `503`         | `NOT_FORWARDED`       | `AUTHORITY_UNAVAILABLE`   | `False`    | `later`          | not sent; safe to try once more after `Retry-After` seconds         |
| `502`         | `INDETERMINATE`       | `EXECUTION_INDETERMINATE` | `None`     | `reconcile`      | it may have happened; never send it again, check first              |

Headers on a forwarded answer: `agentsafe-decision`, `agentsafe-dossier-id`,
`agentsafe-intent-hash` and `agentsafe-execution`. The gateway's own answers carry
`agentsafe-state` and `agentsafe-execution`, and a JSON body (`version: agent-safe.gateway/1`) with
`state`, `verdict`, `reason_codes`, `execution`, `intent_id`, `intent_hash`, `decision_id` and
`dossier_id`. The full list of states is in
[HTTP interception](../gateway/http-interception.md#responses-the-gateway-makes-itself).

A `202` also carries `resume`, the path to ask again once a person has approved, and
`resume_token`, which that request must send in the `AgentSafe-Resume-Token` header. The token is a
capability over the hold: `governed_result` keeps it in the host's `HELD` map and never returns it
to the model ([holds and resume](../gateway/http-interception.md#holds-and-resume)).

## Troubleshooting

**Every call comes back `PASSTHROUGH`.** The tool sent a `GET`. Only unsafe methods are governed
unless [routes](../gateway/routes.md) say otherwise.

**The demo says `python3 was not found`.** Set `PYTHON` to the interpreter's path and run it
again.

**`503` on every write.** The gateway could not ask the authority and fails closed. Run
`agentsafe doctor`; with a Decionis key, check the key and `DECIONIS_TENANT_ID`.

**The model retries a held or refused action.** Return the tool result as it is, including
`message` and `retry`; a result reduced to "failed" invites a retry. Instruct the agent that
`retry: never` and `retry: after-approval` are final for this turn.

**An `ESCALATE` never resumes.** Without Presence the hold is the answer, and resume says so with
`409`. A hold lives in the gateway's memory unless durable holds are configured, so a restart
loses it ([holds and resume](../gateway/http-interception.md#holds-and-resume)).

**The agent still reaches the API directly.** The gateway governs only what is sent to it. Give the
credential to the gateway (`gateway.upstreamCredential`) and deny the agent's network a route to
the API.
