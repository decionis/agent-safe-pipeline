# Content guardrails: a guardrail's verdict as a policy fact

A content guardrail tells you what a request carries: a prompt attack, personal data, a denied
topic. Decionis decides whether the action may run. With a guardrail configured, the gateway asks
it about every governed request before it asks Decionis. The verdict is then bound into the intent,
so your policy can read it like any other fact.

```text
agent ─▶ AgentSafe gateway ─┬─▶ guardrail (Amazon Bedrock Guardrails): what is in this request?
                            └─▶ Decionis: may it run, given that verdict?  ─▶ upstream, or not
```

The gateway asks the guardrail, never the agent, so the agent cannot skip it or forge its answer.
The verdict is inside the intent hash, so it cannot be changed after the decision.

## Configure Amazon Bedrock Guardrails

1. Create a guardrail in Amazon Bedrock with the policies you want: the prompt-attack filter,
   sensitive information (PII), denied topics. Publish a version.
2. Install the AWS SDK beside the gateway: `npm install @aws-sdk/client-bedrock-runtime`. The
   gateway image does not bundle it.
3. Give the gateway's role (task, pod or instance) `bedrock:ApplyGuardrail` on that guardrail. No
   model is invoked.
4. Name the guardrail in the configuration:

```yaml
version: 1
guardrail:
  provider: aws-bedrock
  guardrailId: "arn:aws:bedrock:eu-west-1:111122223333:guardrail/gr-abc123"
  guardrailVersion: "3"
  region: eu-west-1
  timeoutMs: 2000 # longer is UNAVAILABLE/TIMEOUT; up to 10000
  maxChars: 20000 # more is UNAVAILABLE/OVERSIZE, never judged on a prefix; up to 200000
```

The same settings can be given as `AGENTSAFE_GUARDRAIL_PROVIDER`, `AGENTSAFE_GUARDRAIL_ID`,
`AGENTSAFE_GUARDRAIL_VERSION` and `AGENTSAFE_GUARDRAIL_REGION`. A guardrail that is only partly
configured is refused when the gateway starts. You will never get a gateway that silently runs
without the guardrail you asked for.

## What the policy reads

The verdict arrives at `context.signals.guardrail` as a Decionis semantic signal:

- kind `decionis:guardrail`;
- producer `aws.bedrock`;
- `detector_version` set to the guardrail and its version.

Decionis checks the signal's digest and your admission settings, then exposes its value:

| Fact                                | Meaning                                                                                       |
| ----------------------------------- | --------------------------------------------------------------------------------------------- |
| `signals.guardrail.outcome`         | `PASSED`, `INTERVENED`, `UNAVAILABLE` (no verdict could be had) or `NOT_APPLICABLE` (no text) |
| `signals.guardrail.prompt_attack`   | the prompt-attack filter fired                                                                |
| `signals.guardrail.pii_detected`    | personal data was found                                                                       |
| `signals.guardrail.pii_types`       | which kinds, for example `EMAIL` or `US_SOCIAL_SECURITY_NUMBER`; never the values             |
| `signals.guardrail.harmful_content` | a content filter (hate, violence and so on) fired                                             |
| `signals.guardrail.denied_topic`    | a denied topic matched                                                                        |
| `signals.guardrail.findings`        | all of the above in one list, plus `DENIED_WORD`, `SENSITIVE_PATTERN`, `UNGROUNDED`, `OTHER`  |
| `signals.guardrail.reason`          | why there was no verdict: `TIMEOUT`, `PROVIDER_ERROR`, `OVERSIZE`, `NO_CONTENT`               |

A detection that Bedrock reports in detect mode, without intervening, is still a finding. What it
means is up to your policy.

## Rules to start from

In the policy bundle's `payload`:

```json
{
  "metadata": {
    "signal_admission": {
      "allowed_producers": ["aws.bedrock"],
      "allowed_detector_versions": ["gr-abc123:3"],
      "minimum_confidence_basis_points": 10000,
      "required_signal_paths": ["signals.guardrail"],
      "on_failure": "ESCALATE"
    }
  },
  "rules": [
    {
      "rule_id": "guardrail_prompt_attack",
      "decision_domain": "*",
      "when": {
        "all": [{ "field": "signals.guardrail.prompt_attack", "operator": "EQ", "value": true }]
      },
      "then": { "action": "AUTO_REJECT", "severity": "urgent" },
      "priority": 100,
      "enabled": true
    },
    {
      "rule_id": "guardrail_personal_data",
      "decision_domain": "*",
      "when": {
        "all": [{ "field": "signals.guardrail.pii_detected", "operator": "EQ", "value": true }]
      },
      "then": { "action": "ESCALATE" },
      "priority": 90,
      "enabled": true
    }
  ]
}
```

The admission settings do the fail-closed work:

- A verdict from any other producer is not admitted.
- So is a verdict from another guardrail version.
- `UNAVAILABLE` is reported at confidence 0, so the `minimum_confidence_basis_points` setting
  stops it too.
- Every one of these escalates to a person instead of passing.

## Privacy

Bedrock receives the request text, inside your AWS account. Decionis receives only the verdict:
booleans, finding names and PII types, plus a digest of the text that was judged. It never
receives a matched value. With facts-only privacy (`interception.privacy: facts`), the request
body never leaves your boundary at all.

## MCP tools

`McpGuard` takes the same check, and asks about the tool's arguments before capture:

```ts
import { BedrockGuardrailProvider, GuardrailCheck, McpGuard } from "@decionis/agentsafe";

const guard = new McpGuard({
  // …tools, authority, verifier, tenantId, actor
  guardrail: new GuardrailCheck({
    provider: new BedrockGuardrailProvider({ guardrailId: "gr-abc123", guardrailVersion: "3" }),
  }),
});
```

## Other guardrails

`GuardrailProvider` is one interface. Google Model Armor, Azure Prompt Shields and others each fit
it as a single file that maps their response onto the same assessment, so your policy does not
change. Today the gateway configuration accepts `aws-bedrock` only. See
[ADR 0010](../architecture/decisions/0010-guardrail-verdicts-as-signals.md).
