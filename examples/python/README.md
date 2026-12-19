# Python agent demo: tool calls governed by `agentsafe proxy`

Most agent frameworks are Python. The gateway speaks HTTP, so a Python agent needs no SDK: its
tools send their writes to `agentsafe proxy` instead of the API, and read the gateway's answer.
This demo runs offline in a few seconds with no credentials and nothing to install beyond
Python 3, and exits 0 only when every expectation holds.

```bash
pnpm --filter @decionis/agent-safe-example-python demo
```

Set `PYTHON` if your interpreter is not `python3` on the `PATH`.

## What runs

- [`src/agent.py`](./src/agent.py): the agent's tools, standard library only. `refund_order` and
  `get_order` are plain functions that LangGraph, the OpenAI Agents SDK and CrewAI accept as tools
  unchanged; `governed_result` turns each answer into what a model reads: the state, whether the
  action ran, the dossier, and whether trying again could ever help. To register them as tools in
  LangGraph, the OpenAI Agents SDK or CrewAI, see [Registering the tools in a
  framework](../../docs/frameworks/python.md#registering-the-tools-in-a-framework). A session of
  the calls a model would make is scripted, so the run is the same every time.
- The real `agentsafe` binary, `proxy --authority local`, as a child process the way a developer
  runs it, deciding with the synthetic demo policy: above 100.00 escalates, above 1,000.00 blocks.
- A recording target on loopback. Every count below is what reached it.

## What it checks

1. Refund 50: `ALLOW`, executed, with a dossier, and the target received the agent's exact bytes
   once.
2. Refund 500: `ESCALATE`, held for a person, `retry: after-approval`; the target received nothing.
   The hold's resume token stays with the host and never reaches the model.
3. Refund 5000: `BLOCK`, `retry: never`; the target received nothing.
4. A read passes through untouched.
5. With the authority unreachable, a second gateway refuses the refund fail-closed (`503`,
   `retry: later`) and the target receives nothing.

It proves the integration shape on loopback, not a deployment, and not that the agent cannot reach
the API around the gateway: that is the network's job ([trust boundary](../../docs/trust-boundary.md)).
The page that goes with it is [Python agents](../../docs/frameworks/python.md). All identities and
records are synthetic.
