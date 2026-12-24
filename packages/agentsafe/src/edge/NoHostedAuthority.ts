import {
  FailClosedDecision,
  type CapturedIntent,
  type DecisionAuthority,
  type DecisionEvaluationMode,
  type DecisionGate,
} from "@decionis/agent-safe-pipeline";

/**
 * The hosted authority of a deployment of your own policy, which has none:
 * the edge authority hands it only what only Decionis could resolve
 * (approval evidence), and it refuses, failing closed with
 * `AUTHORITY_UNAVAILABLE`. An `ESCALATE` never reaches it: the edge authority
 * answers that itself (`escalation: "local"`). It asks nothing of the network, so a policy you
 * signed yourself sends nothing to Decionis.
 */
export class NoHostedAuthority implements DecisionAuthority {
  public constructor(public readonly evaluationMode: DecisionEvaluationMode) {}

  public evaluate(captured: CapturedIntent): Promise<DecisionGate> {
    return Promise.resolve(FailClosedDecision.create(captured.intentHash, "AUTHORITY_UNAVAILABLE"));
  }
}
