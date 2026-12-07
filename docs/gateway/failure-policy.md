# Failure policy

What the gateway does with a consequential request when the authority cannot be asked is a
setting, and it is explicit.

```yaml
authority:
  failurePolicy: failClosed # the default
```

## Fail closed

The request is not forwarded. The caller receives `503 Service Unavailable` with
`state: AUTHORITY_UNAVAILABLE`, the reason code the client saw (`AUTHORITY_UNAVAILABLE`,
`AUTHORITY_REQUEST_FAILED`, `AUTHORITY_RESPONSE_TOO_LARGE`, `AUTHORITY_BINDING_MISMATCH`, and so
on), `execution: NOT_FORWARDED`, and `Retry-After: 5`. The terminal shows the state under its own
heading; it is not a `BLOCK`, and neither the response, the report, the evidence nor the metrics
(`agentsafe_authority_errors_total{code=...}`) present it as one. The evidence chain carries an
`EXECUTION_BLOCKED` line with `AUTHORITY_FAILED_CLOSED` before it, the same shape the executor
records.

This is the recommended mode for every consequential action, and the only mode in which the
gateway's presence in front of a service is a guarantee about what reached it.

## Fail open

```yaml
authority:
  failurePolicy: failOpen
```

Only where an operator writes that down, an unreachable authority lets the request through. The
request is forwarded exactly as a passthrough would be, and every surface says what happened:

- the response carries `agentsafe-state: AUTHORITY_UNAVAILABLE` and `agentsafe-execution:
FORWARDED_UNGOVERNED`;
- the report shows `AUTHORITY UNAVAILABLE` with `Execution FORWARDED (fail-open, ungoverned)`;
- the gateway's evidence stream gains an `EXECUTION_UNGOVERNED` line with the intent id and hash
  and the reason codes, chained like every other line;
- `agentsafe_ungoverned_forwards_total` counts it.

Fail open is a decision about availability that a deployment makes for a specific service; it is
never a default, never inferred, and never chosen by the gateway on its own. A gateway that has
forwarded ungoverned traffic has evidence of every such request, which is the least an incident
review will want.

## Per route

A route may set its own failure policy, over the gateway's:

```yaml
authority:
  failurePolicy: failClosed # the gateway's default
interception:
  routes:
    - path: /search/reindex
      action: search.reindex
      failurePolicy: failOpen # this route alone forwards ungoverned when the authority is down
    - path: /orders
      action: order.create # no failurePolicy: the gateway's applies
```

The route's setting wins for requests it governs. Every other request, a profile operation or a
derived `http.*` action included, uses the gateway's. The deployment fingerprint reports each
governed row's policy.

Three rules hold whatever a route says:

- **Money out always fails closed.** A route with `exposure` releases money, and is never forwarded
  ungoverned, even under a gateway-wide `failOpen`. `failurePolicy: failOpen` on such a route is
  refused at start (`interception.routes[i].failurePolicy`). The ledger's own failure policy,
  `exposure.failurePolicy`, is a separate setting for when the exposure ledger cannot be asked
  ([cumulative limits](./exposure.md)).
- **A hosted gateway that enforces fails closed on every route.** A tenant entry whose route says
  `failOpen` is refused.
- **Fail open never overrides a verdict.** It applies only when the gateway reached no verdict at
  all: no usable bundle, no module, or an authority that could not be asked with nothing decided
  here. A verdict that cannot be carried out is refused on every route, `503` and
  `NOT_FORWARDED`, and never counted as ungoverned:
  - a local `ESCALATE`, or an intent the [edge](./edge-authority.md) module says only Decionis
    can decide (`*_requires_hosted`), when Decionis cannot be asked
    (`EDGE_ESCALATION_UNAVAILABLE`, then the client's own code);
  - an intent already claimed (`INTENT_ALREADY_CONSUMED`);
  - an edge decision that could not be recorded (`EDGE_RECORD_UNAVAILABLE`).

## What is not a failure

A `BLOCK` is the authority's answer, and so is an `ESCALATE`; neither is a failure. A grant the
verifier could not claim (`AUTHORIZATION_INVALID`), a handler that stopped before sending, an
upstream that answered `5xx` or not at all: each has its own state (`ERROR`, `EXECUTION_FAILED`,
`EXECUTION_INDETERMINATE`) and its own finalization with the authority, and none of them is
collapsed into a policy verdict. The states are listed in
[HTTP interception](./http-interception.md#responses-the-gateway-makes-itself).
