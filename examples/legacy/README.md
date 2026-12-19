# Legacy system demo: an agent in front of an unchanged SOAP service

Systems that predate JSON still run maintenance, parts and finance in aviation, automotive and
manufacturing. They speak SOAP or plain XML over HTTP, trust one shared service key, and execute
whatever a keyed request says. This demo puts an AI agent in front of one without changing it: the
agent sends its calls to `agentsafe proxy`, the gateway reads the XML bodies so policy can decide on
their fields, and only the gateway holds the service key. It runs offline in a few seconds with no
credentials, and exits 0 only when every expectation holds.

```bash
pnpm --filter @decionis/agent-safe-example-legacy demo
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../docs/images/legacy/dark.svg">
  <img alt="Terminal recording of the demo: a read passes, a fastener allocation is forwarded once, a turbine module is held until the supervisor approves and then runs once, an aircraft release, a smuggled quantity and a DOCTYPE are refused, and a direct call without the key fails. Verdict: legacy boundary holds." src="../../docs/images/legacy/light.svg">
</picture>

The recording is [`docs/images/legacy/demo.cast`](../../docs/images/legacy/demo.cast) too, for
`asciinema play`.

## What runs

- A simulated maintenance, repair and overhaul (MRO) service: SOAP over HTTP, one service key, and
  a record of every request that reaches it. Every count below comes from that record.
- The real `agentsafe` binary, `proxy --config agentsafe.yaml`, as a child process the way an
  operator runs it. The configuration the demo writes has two routes that read SOAP bodies
  (`xml:` with the namespaces the service uses) and an `upstreamCredential` naming the key file, so
  the gateway adds the key and the agent never has it.
- A local Decionis double deciding with this demo's synthetic policy, and a local Presence double
  standing in for the maintenance supervisor's device.
- The agent: a scripted session of the calls a maintenance assistant would make.

The policy, as an operator would write it in Decionis: the agent may allocate stock parts worth up
to 5,000.00 on its own; a serialized part, or more than that, waits for the maintenance supervisor;
no agent ever releases an aircraft to service; and a body the gateway could not read is refused.

## What it checks

1. A stock lookup passes through untouched.
2. Two fasteners (0.84): `ALLOW`, forwarded once, byte for byte.
3. A serialized turbine module (180,000.00): `ESCALATE`, held; the supervisor approves on their
   device, and the held request runs once, exactly as held.
4. An aircraft release to service: `BLOCK`; nothing reaches the service.
5. A second quantity smuggled into a namespace the route does not name: `BLOCK`, because policy
   could not read the whole body.
6. A document type with nested entities aimed at the service's XML parser: `BLOCK`; it is refused
   before anything expands and never reaches the service.
7. The agent calls the service directly, around the gateway: the service refuses it, because the
   key lives only in the gateway.

It proves the integration shape on loopback, not a deployment. Keeping the agent from reaching the
service by another path is the network's job ([trust boundary](../../docs/trust-boundary.md)). The
pages that go with it are [XML bodies](../../docs/gateway/xml.md) and
[routes](../../docs/gateway/routes.md). All identities, parts, aircraft and records are synthetic.
