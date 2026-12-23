# How AgentSafe works

AgentSafe, the open-source runtime for Decionis Control, stands between an agent and the API it
writes to. It decides nothing itself: for each consequential request it asks Decionis for a
decision under your organization's policy and does exactly what the decision says.

1. **The agent sends its write to AgentSafe** instead of to the API: an HTTP request to
   `agentsafe proxy`, an MCP tool call to `agentsafe mcp`, or a proposal to the trusted executor.
2. **AgentSafe captures the exact action as an intent** (`agent-safe.intent/1`): the method, the
   target, the parameters and digests of the exact request, hashed so that any change is another
   intent.
3. **Decionis, the Control module, decides** under the published policy: `ALLOW`, `ESCALATE` (a
   verified person must approve this exact action first, through Presence) or `BLOCK`. With the
   decision come a single-use grant for an `ALLOW` and a signed Decision Dossier.
4. **AgentSafe spends the grant and forwards the exact bytes once**, holds the request for the
   person, or refuses it. Nothing reaches the target without a claimed grant.
5. **The outcome is recorded** on the Decision Dossier, as `COMMITTED`, `FAILED` or
   `INDETERMINATE`, and chained into AgentSafe's own evidence where the action ran.

## What a gateway's caller sees

- **`ALLOW`:** the grant was claimed and the exact request forwarded once. The caller gets the
  upstream's response, plus `agentsafe-decision`, `agentsafe-dossier-id` and `agentsafe-execution`.
- **`ESCALATE`:** held for a person; once Presence (Decionis's verified human approval) records the
  approval, a resume asks Decionis again. The caller gets `202`, `execution: HELD` and a `resume`
  path ([holds and resume](./gateway/http-interception.md#holds-and-resume)).
- **`BLOCK`:** refused; nothing forwarded. The caller gets `403` with the dossier that records why.
- **`AUTHORITY_UNAVAILABLE`:** Decionis could not be asked: fail-closed refuses, fail-open forwards
  ungoverned and records it. The caller gets `503` with `Retry-After`, never a `BLOCK`.
- **`SHADOW`:** forwarded unchanged while Decionis recorded what it would have decided. The caller
  gets the upstream's response, with `agentsafe-mode: SHADOW`.

Every answer carries `agentsafe-execution`, so branch on that rather than on the status code
alone, which the upstream can also return: `FORWARDED` means the request ran once, `HELD` and
`NOT_FORWARDED` mean it did not. A forwarded response adds `agentsafe-decision`; an answer the
gateway gave itself (held, refused, unavailable, unknown outcome) adds `agentsafe-state`. The
[glossary](./glossary.md#outcome-words-side-by-side) sets this header beside the other outcome
words you will meet.

## Who does what

AgentSafe is not a second policy engine: it captures the request as an intent, enforces the
verdict, spends the grant before it forwards (so a grant works once), records what the target did,
and fails safe. Decionis evaluates and versions policy, binds the grant to the exact request,
verifies human approval with Presence and signs Decision Dossiers. The local demo authority is a
loopback double of the Decionis routes and is refused in production.

The promise holds as long as the agent's writes go through AgentSafe and nowhere else.
`agentsafe probe-containment`, run where the agent runs, reports whether the API also answers
without AgentSafe ([bypass resistance](./bypass-resistance.md)).

## Reference pages

- [HTTP interception](./gateway/http-interception.md): what is bound and forwarded, and what each
  outcome finalizes as.
- [Failure policy](./gateway/failure-policy.md): what happens when the authority cannot be reached.
  A route that releases money always fails closed.
- [XML bodies](./gateway/xml.md): a route can show policy the fields of a SOAP or XML request, so a
  service that predates JSON is governed without changing it.
- [Edge authority](./gateway/edge-authority.md): deciding inside your own deployment.
- [Configuration](./gateway/configuration.md): one schema for every distribution. A route's
  `policyId` or `policyVersion` [selects a published policy](./gateway/routes.md#selecting-a-policy);
  selectors come from operator configuration, never the caller's body.
- [Transparent interception](./gateway/transparent-interception.md): `agentsafe intercept`
  redirects a pod's or container's outbound 80 and 443 into AgentSafe without reconfiguring the
  workload.
- [Integration and deployment guide](./gateway/deployment.md) and
  [deployment strategies](./deployment/gateway-strategies.md): Docker with TLS ingress,
  Kubernetes, Istio, AWS and Azure network isolation.
