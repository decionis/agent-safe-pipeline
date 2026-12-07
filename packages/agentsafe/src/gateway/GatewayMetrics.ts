import { EdgeRecordMetrics } from "../incident/EdgeRecordMetrics.js";
import { Metrics, type Counter, type Gauge } from "../incident/Metrics.js";
import type { SecurityEvent } from "../incident/SecurityEvents.js";

/**
 * The gateway's families. Label values are verdicts, states, codes, and the
 * action names and fingerprint digest the configuration itself produced,
 * never anything a caller sent, so the cardinality is the configuration's and
 * no value can leak through a label. A latency is a running sum and a count, which is what a
 * scraper needs to compute a rate and a mean between two scrapes.
 */
export interface GatewayMetrics {
  readonly registry: Metrics;
  readonly requests: Counter;
  readonly interceptions: Counter;
  readonly decisions: Counter;
  readonly allows: Counter;
  readonly blocks: Counter;
  readonly escalations: Counter;
  readonly shadowDecisions: Counter;
  readonly authorityErrors: Counter;
  readonly indeterminate: Counter;
  readonly ungoverned: Counter;
  readonly effects: Counter;
  readonly refusalObservations: Counter;
  /** Money releases by what the exposure ledger said, and how their reservations ended. */
  readonly exposure: Counter;
  readonly held: Gauge;
  /** 1, labelled with the digest of what this gateway is; the label changes only with a rebuild. */
  readonly fingerprint: Gauge;
  /** 1 while the last decision that named one came from a release checked against another action space. */
  readonly actionSpaceDrift: Gauge;
  /** Edge decision records federated to Decionis, and those still queued. */
  readonly edgeRecords: Counter;
  readonly edgeRecordsBacklog: Gauge;
  /** Counts what the gateway's security events report, edge record federation among them. */
  observeSecurity(event: SecurityEvent): void;
  observeAuthorityLatency(ms: number): void;
  observeForwardLatency(ms: number): void;
}

function latency(registry: Metrics, name: string, help: string): (ms: number) => void {
  const sum = registry.gauge(`${name}_sum`, `${help}: sum.`);
  const count = registry.gauge(`${name}_count`, `${help}: count.`);
  return (ms) => {
    sum.set(sum.get() + Math.max(ms, 0));
    count.set(count.get() + 1);
  };
}

export function gatewayMetrics(registry: Metrics = new Metrics()): GatewayMetrics {
  const families = {
    registry,
    requests: registry.counter("agentsafe_requests", "Requests received, by kind.", ["kind"]),
    interceptions: registry.counter(
      "agentsafe_interceptions",
      "Consequential requests intercepted, by action.",
      ["action"],
    ),
    decisions: registry.counter(
      "agentsafe_decisions",
      "Authority decisions received in enforcement, by verdict.",
      ["verdict"],
    ),
    allows: registry.counter("agentsafe_allows", "ALLOW decisions enforced."),
    blocks: registry.counter("agentsafe_blocks", "BLOCK decisions enforced."),
    escalations: registry.counter("agentsafe_escalations", "ESCALATE decisions held."),
    shadowDecisions: registry.counter(
      "agentsafe_shadow_decisions",
      "What the authority would have decided in shadow, by verdict.",
      ["verdict"],
    ),
    authorityErrors: registry.counter(
      "agentsafe_authority_errors",
      "Fail-closed authority outcomes, by reason code.",
      ["code"],
    ),
    indeterminate: registry.counter(
      "agentsafe_execution_indeterminate",
      "Executions whose upstream outcome is unknown.",
    ),
    ungoverned: registry.counter(
      "agentsafe_ungoverned_forwards",
      "Requests forwarded under an explicit fail-open policy while the authority was unavailable.",
    ),
    effects: registry.counter(
      "agentsafe_effects",
      "Forwarded writes by what was read back of their effect: CONFIRMED, UNKNOWN or PENDING.",
      ["effect"],
    ),
    refusalObservations: registry.counter(
      "agentsafe_refusal_observations",
      "Refused writes whose target was read again: UNCHANGED, CHANGED or UNREADABLE.",
      ["outcome"],
    ),
    exposure: registry.counter(
      "agentsafe_exposure",
      "Money releases checked against cumulative limits, by outcome: WITHIN_LIMIT, EXCEEDED, UNAVAILABLE, UNGOVERNED, SETTLE_FAILED, RELEASE_FAILED and the rest.",
      ["outcome"],
    ),
    held: registry.gauge("agentsafe_escalations_held", "Escalations held for a human answer."),
    fingerprint: registry.gauge(
      "agentsafe_deployment_fingerprint",
      "The deployment fingerprint of this gateway, as its digest label.",
      ["digest"],
    ),
    actionSpaceDrift: registry.gauge(
      "agentsafe_action_space_drift",
      "1 while the release that last decided was checked against another action space than this gateway loaded.",
    ),
    observeAuthorityLatency: latency(
      registry,
      "agentsafe_authority_latency_ms",
      "Milliseconds spent waiting for the authority",
    ),
    observeForwardLatency: latency(
      registry,
      "agentsafe_forward_latency_ms",
      "Milliseconds spent waiting for the upstream",
    ),
  };
  // Registered last, so the families before it keep their order on the page.
  const edgeRecords = new EdgeRecordMetrics(registry);
  return {
    ...families,
    edgeRecords: edgeRecords.records,
    edgeRecordsBacklog: edgeRecords.backlog,
    observeSecurity: (event) => edgeRecords.observe(event),
  };
}
