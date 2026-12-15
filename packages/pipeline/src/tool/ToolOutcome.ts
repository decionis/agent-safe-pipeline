import type { DecisionVerdict } from "../decision/DecisionAuthority.js";

/**
 * Whether trying again can change the answer:
 *
 * - `never`: the same call will be refused the same way;
 * - `after-approval`: a person has to approve this action first, out of band,
 *   and a new call is then decided afresh;
 * - `later`: nothing decided against the call; the authority or the executor
 *   could not be reached;
 * - `reconcile`: the call may already have taken effect, so running it again
 *   would be a second attempt at an effect that may exist. Reconcile through
 *   the provider's idempotency instead.
 */
export type GovernedToolRetry = "never" | "after-approval" | "later" | "reconcile";

/** The wrapper's own reason codes. Every other `reason` is the authority's or the executor's. */
export type GovernedToolReason =
  | "TOOL_ARGUMENTS_INVALID"
  | "TOOL_TARGET_UNRESOLVED"
  | "TOOL_CONTEXT_UNRESOLVED"
  | "TOOL_ARGUMENTS_MISMATCH"
  | "GOVERNOR_MODE_MISMATCH";

/**
 * What a governed tool returns to the model in place of running: the
 * verdict, that nothing ran (`false`) or that nobody can say (`null`), why,
 * and whether a retry can change that. Small and fixed, so a model reads it
 * as the tool's answer rather than as an error to retry.
 */
export interface GovernedToolOutcome {
  /** Null when the call was refused before an authority decided it, or none could be reached. */
  readonly verdict: DecisionVerdict | null;
  /** `null`: dispatched and the outcome was lost. Never run it again; reconcile. */
  readonly executed: false | null;
  readonly reason: string;
  /** Null when the call was refused before an intent existed. */
  readonly intentHash: string | null;
  readonly dossierId: string | null;
  readonly retry: GovernedToolRetry;
}

export interface GovernedToolResult {
  readonly agentsafe: GovernedToolOutcome;
}

/** Thrown in place of a `GovernedToolResult` when the governor was built with `onRefusal: "throw"`. */
export class GovernedToolRefusal extends Error {
  public readonly agentsafe: GovernedToolOutcome;

  public constructor(outcome: GovernedToolOutcome) {
    super(outcome.reason);
    this.name = "GovernedToolRefusal";
    this.agentsafe = outcome;
  }
}

/** A frozen refusal, in the one shape every path returns it in. */
export function governedToolResult(outcome: GovernedToolOutcome): GovernedToolResult {
  return Object.freeze({ agentsafe: Object.freeze({ ...outcome }) });
}
