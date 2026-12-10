import { z } from "zod";
import { HashChain, type ChainFields, type ChainHead } from "../audit/HashChain.js";
import type { LineWriter } from "../audit/LineAuditSink.js";

const code = z.string().regex(/^[A-Z][A-Z0-9_]{0,63}$/);
const name = z.string().min(1).max(64);
const origin = z.string().min(1).max(256);
const sequence = z.number().int().nonnegative();
const principal = z.string().min(1).max(200);
const identifier = z.string().min(1).max(200);
const count = z.number().int().nonnegative();
const currency = z.string().regex(/^[A-Z]{3}$/);
const period = z.string().regex(/^2\d{3}-(?:0[1-9]|1[0-2])$/);
/** An operator's words or a trigger's own description; never anything from a request. */
const reason = z.string().min(1).max(200);
const authMethod = z.enum(["bearer", "jwt", "mtls", "tenant_key", "none"]);

/**
 * What the security stream may say. Every field is an identifier, a code, an
 * origin, or a count; no value, parameter, header, path, or body has a place
 * in this schema, so an event cannot carry one by mistake.
 */
export const SecurityEventSchema = z.discriminatedUnion("event", [
  z.strictObject({
    event: z.literal("POSTURE_VERIFIED"),
    checks: z.number().int().nonnegative(),
    waived: z.number().int().nonnegative(),
  }),
  z.strictObject({ event: z.literal("POSTURE_WAIVED"), check: code }),
  z.strictObject({ event: z.literal("POSTURE_DRIFT"), check: code }),
  z.strictObject({ event: z.literal("POSTURE_RESTORED") }),
  z.strictObject({ event: z.literal("SECRET_ROTATED"), name }),
  z.strictObject({ event: z.literal("SECRET_RELOAD_REFUSED"), name, code }),
  z.strictObject({ event: z.literal("AUTHORITY_CLIENTS_REBUILT"), name }),
  z.strictObject({
    event: z.literal("LEAK_SUSPECTED"),
    patterns: z.array(z.string().max(32)).max(8),
  }),
  z.strictObject({ event: z.literal("EGRESS_REFUSED"), origin: origin.nullable(), code }),
  z.strictObject({
    // A tenant's upstream refused the handshake, or its certificate did not
    // verify: the tenant's configuration, not an attack on this process, so
    // it is apart from EGRESS_REFUSED and pages no one.
    event: z.literal("UPSTREAM_TLS_REFUSED"),
    origin,
    code,
  }),
  // A hosted gateway's proof that its tenant controls the upstream's origin
  // (gateway/UpstreamProof.ts): gone, with when forwarding stops; stopped;
  // and served again. Never the proof's text.
  z.strictObject({
    event: z.literal("UPSTREAM_PROOF_MISSING"),
    origin,
    stops_at: z.string().datetime(),
  }),
  z.strictObject({ event: z.literal("UPSTREAM_UNVERIFIED"), origin, code }),
  z.strictObject({
    event: z.literal("UPSTREAM_PROOF_RESTORED"),
    origin,
    method: z.enum(["file", "dns"]),
  }),
  z.strictObject({ event: z.literal("AUTH_FAILED"), method: authMethod, code }),
  z.strictObject({
    // Refusals a window did not write one line each, counted: a flood is a
    // line per window, not a line per request (gateway/RefusalSampler.ts).
    event: z.literal("AUTH_FAILED_SUPPRESSED"),
    method: authMethod,
    code,
    count,
  }),
  z.strictObject({ event: z.literal("PRINCIPAL_LOCKED"), principal }),
  z.strictObject({
    event: z.literal("PRINCIPALS_LOADED"),
    principals: count,
    proposers: count,
    operators: count,
  }),
  z.strictObject({ event: z.literal("LEGACY_PRINCIPAL_MODE") }),
  z.strictObject({ event: z.literal("BEARER_PRINCIPAL_CONFIGURED"), principal }),
  z.strictObject({ event: z.literal("JWKS_REFRESHED"), keys: count }),
  z.strictObject({ event: z.literal("JWKS_REFRESH_FAILED"), code }),
  z.strictObject({
    event: z.literal("OPERATOR_ACTION"),
    principal,
    action: z.enum(["status", "secrets.reload", "metrics", "halt", "resume"]),
  }),
  z.strictObject({ event: z.literal("TLS_CONTEXT_ROTATED") }),
  z.strictObject({ event: z.literal("CHAIN_RESUMED"), chain: name, head: sequence }),
  z.strictObject({ event: z.literal("CHAIN_CHECKPOINT"), chain: name, head: sequence }),
  z.strictObject({ event: z.literal("HALTED"), trigger: code, reason: reason }),
  z.strictObject({ event: z.literal("RESUMED"), trigger: code, reason: reason }),
  z.strictObject({
    event: z.literal("UNKNOWN_ATTEMPTS_OVERRIDDEN"),
    unknown: z.number().int().min(1),
    reason: reason,
  }),
  z.strictObject({ event: z.literal("HARD_LIMIT_REFUSED"), code, currency: currency.nullable() }),
  z.strictObject({ event: z.literal("CLOCK_SKEW_EXCEEDED"), skew_ms: z.number().int() }),
  z.strictObject({ event: z.literal("JOURNAL_WRITE_FAILED"), record: code }),
  z.strictObject({
    event: z.literal("OPEN_ATTEMPT_FOUND_AT_STARTUP"),
    intent_id: identifier,
    state: z.enum(["OPENED", "CLAIMED"]),
  }),
  z.strictObject({
    event: z.literal("OPEN_ATTEMPT_RESOLVED"),
    intent_id: identifier,
    resolution: code,
  }),
  z.strictObject({
    event: z.literal("EFFECT_OBSERVED"),
    intent_id: identifier,
    comparison: z.enum(["MATCH", "MISMATCH", "PENDING"]),
    confirmation: code,
    // The provider's receipt against this account; ABSENT when its answer carried none.
    receipt: z.enum(["MATCH", "MISMATCH", "SILENT", "ABSENT"]),
  }),
  z.strictObject({
    event: z.literal("EFFECT_MISMATCH"),
    intent_id: identifier,
    // Field names from the family's own projection, never their values.
    fields: z.array(name).max(16),
  }),
  z.strictObject({
    // The provider's signed receipt contradicts what this executor observed
    // or answered: two witnesses disagree, and someone must reconcile them.
    event: z.literal("EFFECT_RECEIPT_MISMATCH"),
    intent_id: identifier,
    receipt_status: code,
  }),
  z.strictObject({
    event: z.literal("EFFECT_PENDING_CONFIRMATION"),
    intent_id: identifier,
    method: code,
  }),
  z.strictObject({ event: z.literal("PROVIDER_REFUSED"), intent_id: identifier, code }),
  z.strictObject({
    event: z.literal("FINALIZATION_PENDING"),
    intent_id: identifier,
    outcome: code,
  }),
  z.strictObject({ event: z.literal("SEPARATION_OF_DUTIES_VIOLATED"), principal }),
  // The cards family: a grant held for the issuer, an authorization matched
  // to one or not, and what the issuer said it did. Identifiers and codes
  // only: never a card reference, an amount, or a merchant.
  z.strictObject({ event: z.literal("CARD_GRANT_HELD"), intent_id: identifier }),
  z.strictObject({ event: z.literal("CARD_AUTHORIZATION_MATCHED"), intent_id: identifier }),
  z.strictObject({ event: z.literal("CARD_AUTHORIZATION_INCREMENTED"), intent_id: identifier }),
  z.strictObject({ event: z.literal("CARD_CLAIM_RECORD_FAILED"), intent_id: identifier }),
  z.strictObject({ event: z.literal("CARD_AUTHORIZATION_PENDING"), intent_id: identifier }),
  // The issuer named the card's holder and the deployment did not take it: the commit actor decided.
  z.strictObject({
    event: z.literal("CARD_ISSUER_ACTOR_IGNORED"),
    reason: z.enum(["NOT_ENABLED", "TYPE_NOT_ALLOWED"]),
  }),
  z.strictObject({
    event: z.literal("CARD_AUTHORIZATION_NO_MATCH"),
    intent_id: identifier.nullable(),
    code,
  }),
  z.strictObject({
    event: z.literal("CARD_AUTHORIZATION_SETTLED"),
    intent_id: identifier,
    outcome: code,
  }),
  // The card purchases' outcome evidence, kept and stated after the fact:
  // facts that could not be kept, what a run stated to Decionis, and a run
  // Decionis, the store or the ledger refused. Counts and codes only.
  z.strictObject({ event: z.literal("CARD_OUTCOMES_DROPPED"), count, code }),
  z.strictObject({
    event: z.literal("CARD_OUTCOMES_PUBLISHED"),
    submitted: count,
    accepted: count,
    duplicates: count,
    conflicts: count,
  }),
  z.strictObject({ event: z.literal("CARD_OUTCOMES_REFUSED"), code, retry: z.boolean() }),
  z.strictObject({
    // The edge evaluator verified and loaded a signed policy bundle.
    event: z.literal("EDGE_BUNDLE_LOADED"),
    bundle_id: identifier,
    policy_version: identifier,
    kid: identifier,
    expires_at: z.string().datetime(),
  }),
  z.strictObject({
    // A fetch or a load failed; the last good bundle, if any, stays until its expiry.
    event: z.literal("EDGE_BUNDLE_REFRESH_FAILED"),
    code,
    failures: count,
    retry_ms: count,
    // Decionis refused a bundle this module cannot read, and named the ABI it needs.
    required_abi: z.number().int().positive().optional(),
  }),
  z.strictObject({
    // A bundle reached its expiry: nothing is decided on it from here.
    event: z.literal("EDGE_BUNDLE_EXPIRED"),
    bundle_id: identifier,
    policy_version: identifier,
  }),
  z.strictObject({
    // At start, on the deprecated `agentsafe` edge engine, removed in a
    // later release, when `kernel` (the default) is the only engine. The
    // setting that chose it: the engine, named, or the module file, from
    // which it was inferred.
    event: z.literal("EDGE_ENGINE_DEPRECATED"),
    engine: z.literal("agentsafe"),
    setting: z.enum([
      "EXECUTOR_EDGE_ENGINE",
      "AGENTSAFE_EDGE_ENGINE",
      "EXECUTOR_EDGE_WASM_PATH",
      "AGENTSAFE_EDGE_WASM_PATH",
    ]),
    inferred: z.boolean(),
    replacement: z.literal("kernel"),
  }),
  z.strictObject({
    // At start, the keys the kernel engine verifies a bundle against: the
    // pinned keys of the kernel release, or an operator's trust anchors that
    // replace them (with the file they were read from). Kids only.
    event: z.literal("EDGE_KERNEL_TRUST"),
    source: z.enum(["pinned", "trust_anchors"]),
    kernel_version: identifier,
    path: z.string().min(1).max(500).regex(/^\//).optional(),
    kids: z.array(identifier).max(100),
  }),
  z.strictObject({
    // The installation's usage-report key: the kid to register as a `usage_report` provider key.
    event: z.literal("EDGE_USAGE_KEY_LOADED"),
    kid: identifier,
    installation_id: identifier,
  }),
  z.strictObject({
    // A month's usage report was delivered: sent to Decionis, or written for an operator.
    event: z.literal("EDGE_USAGE_REPORTED"),
    period,
    destination: z.enum(["url", "file"]),
    total: count,
  }),
  z.strictObject({ event: z.literal("EDGE_USAGE_REPORT_FAILED"), period, code }),
  z.strictObject({
    // The persisted tally belonged to a chain that did not resume; the month is recounted from the log.
    event: z.literal("EDGE_USAGE_TALLY_RESET"),
    head: sequence,
  }),
  z.strictObject({ event: z.literal("EDGE_USAGE_PERSIST_FAILED") }),
  z.strictObject({ event: z.literal("EDGE_REPLAY_CLEANUP_FAILED") }),
  z.strictObject({
    // The installation's native-record key: the kid registered with the installation in Decionis.
    event: z.literal("EDGE_RECORDS_KEY_LOADED"),
    kid: identifier,
    installation_id: identifier,
  }),
  z.strictObject({
    // A decision whose native record could not be signed or kept was not made.
    event: z.literal("EDGE_RECORD_UNAVAILABLE"),
    code,
  }),
  z.strictObject({
    // Records Decionis sealed (or already held), records it refused, and what is still queued.
    event: z.literal("EDGE_RECORDS_FEDERATED"),
    sealed: count,
    duplicates: count,
    dead_lettered: count,
    backlog: count,
  }),
  z.strictObject({
    // Decionis refused one record for good: it is kept in the dead-letter file, never resent.
    event: z.literal("EDGE_RECORD_DEAD_LETTERED"),
    record_id: identifier,
    code,
  }),
  z.strictObject({
    // A batch was not delivered; the queue keeps it, in order, for the next attempt.
    event: z.literal("EDGE_RECORDS_FEDERATION_FAILED"),
    code,
    backlog: count,
  }),
  z.strictObject({
    // A licence condition stands. It never stops or changes a decision.
    event: z.literal("EDGE_LICENCE_WARNING"),
    code,
  }),
  z.strictObject({ event: z.literal("EDGE_LICENCE_CLEARED"), code }),
  z.strictObject({
    event: z.literal("EVIDENCE_EXPORTED"),
    principal,
    files: count,
    signed: z.boolean(),
  }),
]);

export type SecurityEvent = z.infer<typeof SecurityEventSchema>;

export const SECURITY_STREAM = "agent-safe.security/1";

export interface SecurityEventsOptions {
  readonly clock?: () => Date;
  /** The chain to link lines on; a fresh one from genesis when the process has no checkpoint. */
  readonly chain?: HashChain;
}

/**
 * The security stream: one JSON line per event on stderr, validated against
 * the schema before it is written and linked on its own hash chain. An
 * event that does not fit is dropped and counted rather than thrown,
 * because a request path must never fail on its own evidence. Subscribers
 * (the metrics) see each event after it is written.
 */
export class SecurityEvents {
  private droppedCount = 0;
  private readonly clock: () => Date;
  public readonly chain: HashChain;
  private readonly listeners: ((event: SecurityEvent) => void)[] = [];
  private readonly taps: ((line: string) => void)[] = [];

  public constructor(
    private readonly write: LineWriter,
    options: SecurityEventsOptions = {},
  ) {
    this.clock = options.clock ?? (() => new Date());
    this.chain = options.chain ?? new HashChain(SECURITY_STREAM);
  }

  public get dropped(): number {
    return this.droppedCount;
  }

  public get head(): ChainHead {
    return this.chain.head;
  }

  /**
   * Every line this stream writes, as written. The evidence export keeps a
   * bounded window of them; a subscriber that wants the event rather than
   * the line uses `subscribe`.
   */
  public tap(listener: (line: string) => void): () => void {
    this.taps.push(listener);
    return () => {
      const index = this.taps.indexOf(listener);
      if (index !== -1) this.taps.splice(index, 1);
    };
  }

  public subscribe(listener: (event: SecurityEvent) => void): () => void {
    this.listeners.push(listener);
    return () => {
      const index = this.listeners.indexOf(listener);
      if (index !== -1) this.listeners.splice(index, 1);
    };
  }

  public emit(event: SecurityEvent): void {
    const parsed = SecurityEventSchema.safeParse(event);
    if (!parsed.success) {
      this.droppedCount += 1;
      return;
    }
    // An optional field left out is absent from the line, never `undefined` in it.
    const fields = Object.fromEntries(
      Object.entries(parsed.data).filter(([, value]) => value !== undefined),
    ) as ChainFields;
    this.chain.link({ at: this.clock().toISOString(), ...fields }, (line) => {
      this.write(line);
      for (const tap of this.taps) tap(line);
    });
    for (const listener of this.listeners) listener(parsed.data);
  }
}
