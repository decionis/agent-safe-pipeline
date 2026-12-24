import type { DecisionVerdict } from "./DecisionAuthority.js";

/**
 * The reason codes Decionis gives a decision a policy rule made, in the order
 * its execution route derives them from the evaluation: the outcome, then
 * `POLICY_MATCHED` for the matched rule, then that rule's action
 * (`buildProtocolDecisionReasonCodes` in Decionis). The local doubles answer
 * with these, so a test that reads a reason reads what Decionis says.
 */
export function ruleReasonCodes(verdict: DecisionVerdict): readonly [string, ...string[]] {
  switch (verdict) {
    case "ALLOW":
      return ["PROTOCOL_OUTCOME_APPROVE", "POLICY_MATCHED", "POLICY_ACTION_AUTO_APPROVE"];
    case "ESCALATE":
      return ["PROTOCOL_OUTCOME_ESCALATE", "POLICY_MATCHED", "POLICY_ACTION_ESCALATE"];
    case "BLOCK":
      return ["PROTOCOL_OUTCOME_REJECT", "POLICY_MATCHED", "POLICY_ACTION_AUTO_REJECT"];
  }
}
