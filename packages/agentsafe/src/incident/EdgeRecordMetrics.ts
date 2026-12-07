import type { Counter, Gauge, Metrics } from "./Metrics.js";
import type { SecurityEvent } from "./SecurityEvents.js";

/**
 * The native-record federation families, shared by the executor and the
 * gateway: what each round settled and how many records are still queued.
 */
export class EdgeRecordMetrics {
  public readonly records: Counter;
  public readonly backlog: Gauge;

  public constructor(registry: Metrics) {
    this.records = registry.counter(
      "agentsafe_edge_records",
      "Edge decision records federated to Decionis, by result: SEALED, DUPLICATE, DEAD_LETTERED or a batch failure code.",
      ["result"],
    );
    this.backlog = registry.gauge(
      "agentsafe_edge_records_backlog",
      "Edge decision records queued for Decionis, as of the last federation attempt.",
    );
  }

  /** Counts a federation round's outcome; any other event is left alone. */
  public observe(event: SecurityEvent): void {
    switch (event.event) {
      case "EDGE_RECORDS_FEDERATED":
        this.records.inc({ result: "SEALED" }, event.sealed);
        this.records.inc({ result: "DUPLICATE" }, event.duplicates);
        this.records.inc({ result: "DEAD_LETTERED" }, event.dead_lettered);
        return this.backlog.set(event.backlog);
      case "EDGE_RECORDS_FEDERATION_FAILED":
        this.records.inc({ result: event.code });
        return this.backlog.set(event.backlog);
      default:
        return undefined;
    }
  }
}
