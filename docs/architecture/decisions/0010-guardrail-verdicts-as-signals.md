# ADR 0010: content guardrail verdicts as a bound semantic signal

Status: accepted, 2026-12-02.

## Problem

Content guardrails such as Amazon Bedrock Guardrails, Google Model Armor and Azure Prompt Shields
answer one question: is this text hostile or sensitive? That covers prompt attacks, personal
data, denied topics and ungrounded claims. Enterprises already run them. Decionis answers a
different question: may this exact action run now? The two meet at one point. A policy should be
able to say "block a refund whose arguments carry a prompt attack" or "escalate a payment whose
memo carries personal data". Before this ADR, nothing carried a guardrail's answer to the policy.

Two failure modes make the obvious implementations wrong:

1. **The agent reports its own guardrail result.** The agent is outside the trusted computing
   base (see [ARCHITECTURE](../../../ARCHITECTURE.md)). A verdict it supplies is a claim, and a
   compromised agent would always claim "passed".
2. **A guardrail that fails is treated as a pass.** If a timeout, throttle or outage leaves no
   verdict, and the intent carries nothing, the policy reads silence as "clean".

## Decision

1. **One interface, many implementations.** `GuardrailProvider` (`id`, `detectorVersion`,
   `inspect`) maps each guardrail's response onto one provider-neutral assessment. Amazon Bedrock
   Guardrails (`ApplyGuardrail`, no model invoked) is the first implementation. Others are files
   beside it. A policy written against one reads any other unchanged.
2. **The trusted runtime asks, never the agent.** The gateway asks about the body it will forward,
   and `McpGuard` asks about the tool arguments. Both ask before capture. The trusted executor is
   left for a later change.
3. **The verdict is a Decionis semantic signal.** It is schema 1.0, kind `decionis:guardrail`,
   carried at `context.signals.guardrail`, and its producer is the provider (`aws.bedrock`).
   - It is inside the intent hash, so a verdict changed after authorization no longer conforms.
   - The authority recomputes `value_digest` and admits the signal under the policy's
     `signal_admission` (`allowed_producers`, `allowed_detector_versions`,
     `minimum_confidence_basis_points`). It then exposes the value as `signals.guardrail.*`.
   - No change to the Decionis engine is needed: custom namespaced kinds are admitted as they are.
   - A `signals.guardrail` written by hand into a trusted context is refused
     (`INTENT_CONTEXT_KEY_RESERVED`).
4. **It always answers.**
   - When the guardrail fails, stalls, or is handed more than it may inspect, the verdict is
     `UNAVAILABLE` at confidence 0, with a reason (`TIMEOUT`, `PROVIDER_ERROR` or `OVERSIZE`).
     Over-size content is never judged on a prefix that an attacker could pad past.
   - Empty content is `NOT_APPLICABLE`.
   - Failing closed is then the policy's choice, made with one admission setting or one rule.
5. **Bounded values only.**
   - The value holds `outcome`, `findings` (one shared vocabulary), booleans for the common rules,
     and the PII entity types.
   - It never holds a matched value or any text from the request.
   - `evidence_digest` binds which text was judged.
6. **The AWS SDK is not a dependency.** It is loaded when first asked, with credentials from the
   default chain (the task, pod or instance role). If the SDK is missing, every check answers
   `UNAVAILABLE`.

## Consequences

- With facts-only privacy, the request body never leaves the boundary. The guardrail judges it
  locally, and only the verdict reaches Decionis.
- A new provider is a file and an entry in the configuration's `provider` list. When a second
  provider ships, `decionis:guardrail` becomes a candidate for a built-in Decionis kind.
- Hosted Edge tenants need a per-tenant guardrail and its cloud credential in their Key Vault
  custody before they can use this. That is a later change. This one covers self-hosted gateways
  and MCP hosts.
