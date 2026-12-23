/**
 * External consumer test for @decionis/agent-safe-pipeline.
 * Imports every public export and exercises one ALLOW + one BLOCK path.
 * This file runs against the *packed tarball*, not source.
 */
import assert from "node:assert";
import console from "node:console";

// --- 1. Import every public export (must not throw) ---
const mod = await import("@decionis/agent-safe-pipeline");
const exports = Object.keys(mod).sort();
console.log(`Imported ${exports.length} exports:`, exports);

// Verify all expected runtime exports are present (types are not in Object.keys)
const EXPECTED_RUNTIME = [
  "ACTION_MANIFEST_CONTRACT",
  "API_PROFILE_CONTRACT",
  "API_PROFILE_CONTRACTS",
  "API_PROFILE_CONTRACT_EFFECT",
  "API_PROFILE_METHODS",
  "API_PROFILE_READ_METHOD",
  "API_PROFILE_SCHEMA_ID",
  "ActionManifest",
  "ActionManifestEntrySchema",
  "ActionManifestError",
  "ActionManifestSchema",
  "ActionManifestSourceSchema",
  "ActionRegistry",
  "AgentProposalSchema",
  "ApiEffectSchema",
  "ApiOperationSchema",
  "ApiPolicyProjectionSchema",
  "ApiPreconditionSchema",
  "ApiProfile",
  "ApiProfileDefinitionSchema",
  "ApiProfileError",
  "ApiProfiles",
  "ApiSubjectSchema",
  "AuditPolicyRevisionVerifier",
  "AuditRecorder",
  "AuthorityIntentBindingSchema",
  "AuthorityPaths",
  "BATCH_ITEMS_MAX",
  "BATCH_ITEM_KEY_MAX_LENGTH",
  "BUILT_IN_API_PROFILES",
  "BoundaryPlacementSchema",
  "CONFIRMATION_DEADLINE_MAX_MS",
  "CONTEXT_SIGNALS_KEY",
  "CanonicalIntentHasher",
  "DEFAULT_JOURNAL_TABLE",
  "DEFAULT_REPLAY_TABLE",
  "DecionisGate",
  "DecionisGrantVerifier",
  "DossierFetchError",
  "DownstreamTargetSchema",
  "EDGE_MODULE_ABI",
  "EDGE_MODULE_ABI_VERSION",
  "EXECUTOR_EVIDENCE_VERSION",
  "EdgeBundleManager",
  "EdgeDecisionAuthority",
  "EdgeModule",
  "EdgeModuleError",
  "EnforcementBoundarySignalSchema",
  "ExecutionCapabilitySchema",
  "ExecutionIntentSchema",
  "ExecutionOutcomeSchema",
  "ExecutionRecoveryReferenceSchema",
  "ExecutionRequestSchema",
  "ExecutionResponseSchema",
  "ExecutionSignalsSchema",
  "ExecutorEvidenceLineSchema",
  "ExecutorIdentitySchema",
  "ExecutorVectorSchema",
  "FailClosedDecision",
  "FileBundleSource",
  "FixtureAuthorizationVerifier",
  "FixtureDecisionAuthority",
  "GOVERNED_PLAN_VERSION",
  "GUARDRAIL_FINDINGS",
  "GUARDRAIL_OUTCOMES",
  "GUARDRAIL_SIGNAL_KIND",
  "GUARDRAIL_SIGNAL_NAME",
  "GUARDRAIL_UNAVAILABLE_REASONS",
  "GovernedExecutionRunner",
  "GovernedPlanSchema",
  "GovernedToolRefusal",
  "GuardrailSignalSchema",
  "GuardrailVerdictSchema",
  "HOSTED_HINT",
  "IDEMPOTENCY_KEY_DISPATCHED",
  "INTENT_SCHEMA_ID",
  "InMemoryReplayStore",
  "IndeterminateOutcome",
  "IntentActorSchema",
  "IntentCapture",
  "JOURNAL_VERSION",
  "JournalError",
  "JournalRecordSchema",
  "JsonObjectSchema",
  "JsonValueSchema",
  "KERNEL_ENGINE_ABI",
  "KernelEdgeEngine",
  "KernelVerdict",
  "LocalAuthorizationVerifier",
  "LocalGrants",
  "MAX_ACTION_TARGETS",
  "MAX_FACT_ELEMENTS",
  "MAX_FACT_STRING",
  "MAX_MANIFEST_ACTIONS",
  "MAX_PLAN_EDGES",
  "MAX_PLAN_STEPS",
  "MAX_SUBJECT_LENGTH",
  "MAX_TARGET_PLACEHOLDERS",
  "MAX_TOOL_ARGUMENTS",
  "MCP_ARGUMENT_TYPES",
  "MCP_PROFILE_CONTRACT",
  "MCP_PROFILE_SCHEMA_ID",
  "McpArgumentSchema",
  "McpProfileDefinitionSchema",
  "McpProfileError",
  "McpToolProfile",
  "McpToolSchema",
  "MonotonicDeadline",
  "NATIVE_EXECUTOR_CONTRACT",
  "NATIVE_EXECUTOR_SCHEMA_ID",
  "NativeReceiptSchema",
  "PLAN_ADMISSIBILITY",
  "PLAN_COUPLINGS",
  "PLAN_REASON_CODES",
  "PLAN_STATES",
  "PLAN_STEP_SIGNAL_PREFIX",
  "PLAN_STEP_STATUSES",
  "PROVIDER_REFERENCE_MAX_LENGTH",
  "PartialCommitRuleSchema",
  "PlanEdgeSchema",
  "PlanStepReferenceSchema",
  "PlanStepSchema",
  "PolicyProjectionSchema",
  "PostgresExecutionJournal",
  "PostgresReplayStore",
  "PreDispatchRefusal",
  "PresenceApprovalCoordinator",
  "ProviderRefusal",
  "ProvisionError",
  "RESERVED_CONTEXT_AGENT_SAFE",
  "RESERVED_CONTEXT_BOUNDARY",
  "RESERVED_CONTEXT_IDEMPOTENCY_KEY",
  "RESERVED_CONTEXT_KEYS",
  "RESERVED_CONTEXT_WORKLOAD",
  "RESERVED_FACT_NAMES",
  "ReceiptResponseSchema",
  "ReconciliationRequestSchema",
  "ReconciliationResponseSchema",
  "RegistryExecutor",
  "Rfc8785",
  "SEMANTIC_SIGNAL_SCHEMA_VERSION",
  "STRICT_POSTURE",
  "SafeExecutor",
  "ShadowGate",
  "ShadowPipeline",
  "TargetPreconditionSchema",
  "TrustedIntentContextSchema",
  "UrlBundleSource",
  "WORKLOAD_TRUST_LEVELS",
  "WorkloadProvenanceSchema",
  "WorkloadSignalSchema",
  "apiProfileJsonSchema",
  "authorizationsFrom",
  "batchStatusOf",
  "boundaryOf",
  "confirmationFrom",
  "confirmationsFrom",
  "createFixtureAuthorityPair",
  "createGate",
  "createHostedGate",
  "createToolGovernor",
  "credentialsDirectory",
  "credentialsPath",
  "derivePlanStepFacts",
  "dispatchBudgetMs",
  "dispatchedUnderFrom",
  "evidenceScope",
  "fetchSignedDossier",
  "guardrailEvidenceDigest",
  "guardrailOf",
  "guardrailSignal",
  "guardrailValueDigest",
  "hostedRequested",
  "intentBindingJsonSchema",
  "matchPlanStep",
  "mcpProfileJsonSchema",
  "nativeExecutorJsonSchema",
  "nodeCredentialFiles",
  "openAttemptsFrom",
  "parseRecoveryReference",
  "pendingConfirmationsFrom",
  "planDigest",
  "planState",
  "planStepMismatch",
  "planStepSignalId",
  "planStepStatuses",
  "planTargetInScope",
  "preconditionOf",
  "printDecision",
  "printHostedOutcome",
  "printSignedDossier",
  "providerReferenceOf",
  "provisionWorkspace",
  "readStoredCredentials",
  "resolveHostedCredentials",
  "serializeRecoveryReference",
  "signalContext",
  "summarizeDossier",
  "unavailableDisposition",
  "withGuardrailSignal",
  "workloadOf",
  "writeStoredCredentials",
];
assert.deepStrictEqual(exports, EXPECTED_RUNTIME);
console.log(`All ${exports.length} runtime exports imported successfully.`);

// --- 1b. The local testing entry ships with the tarball ---
const testing = await import("@decionis/agent-safe-pipeline/testing");
for (const name of [
  "LocalAuthority",
  "LocalPresence",
  "createFixtureAuthorityPair",
  "InMemoryReplayStore",
  "hashBinding",
  "hashPayload",
]) {
  assert.ok(name in testing, `testing entry is missing ${name}`);
}
console.log("Testing entry exports present.");

// --- 1c. The framework tool entries ship with the tarball ---
for (const entry of ["vercel", "openai", "langchain"]) {
  const framework = await import(`@decionis/agent-safe-pipeline/${entry}`);
  assert.strictEqual(
    typeof framework.governTool,
    "function",
    `${entry} entry is missing governTool`,
  );
}
console.log("Framework tool entries present.");

// --- 2. ALLOW path: capture with valid binding ---
const { CanonicalIntentHasher } = mod;
const hasher = new CanonicalIntentHasher();
const validInput = { action: "test.op", resource: "test:res" };
hasher.assertInputBounded(validInput);
const valid = CanonicalIntentHasher.stringify(validInput);
assert.ok(typeof valid === "string" && valid.length > 0, "stringify returned empty");
console.log("ALLOW path passed:", valid.slice(0, 60));

// --- 3. BLOCK path: forbidden key must throw ---
const unsafeInput = JSON.parse('{"safe":{"__proto__":"injected"}}');
assert.throws(
  () => hasher.assertInputBounded(unsafeInput),
  (error) => error instanceof Error && error.message === "UNSAFE_INTENT_KEY",
);
console.log("BLOCK path passed: UNSAFE_INTENT_KEY");

const sample = new mod.IntentCapture().capture(
  { action: "test.op", target: "test:item", parameters: {} },
  {
    tenantId: "00000000-0000-4000-8000-000000000002",
    actor: { id: "synthetic-packed-agent", type: "AI_AGENT" },
    downstreamTarget: { system: "example", operation: "test.op" },
    idempotencyKey: "synthetic-packed",
    context: {},
  },
);
const evidenceGate = new mod.DecionisGate({
  baseUrl: "https://authority.example",
  apiKey: "synthetic",
  policyEvidenceVersion: 1,
  fetch: async (_url, init) => {
    assert.equal(new Headers(init.headers).get("x-decionis-policy-evidence"), "1");
    return Response.json({
      decision_id: "evaluation-1",
      chain_id: null,
      status: "BLOCK",
      should_execute: false,
      reason_codes: ["POLICY_BLOCK"],
      mode: "ENFORCEMENT",
      action_hash: sample.intentHash,
      execution_token: null,
      execution_token_expires_at: null,
      dossier_id: "dossier-1",
      dossier_url: null,
      policy_version: "1.0",
      evaluation_evidence: {
        version: 1,
        policy_id: "policy-1",
        revision_id: "revision-1",
        policy_version: "1.0",
        policy_digest: "sha256:" + "a".repeat(64),
        evaluation_id: "evaluation-1",
        material_input_digest: "sha256:" + "b".repeat(64),
        evidence_reference: "dossier-1",
      },
    });
  },
});
const pinned = await evidenceGate.evaluate(sample);
assert.equal(pinned.failClosed, false);
assert.equal(pinned.evaluation.policy.revisionId, "revision-1");
assert.ok(Object.isFrozen(pinned.evaluation.policy));
console.log("✅ consumer.mjs: all checks passed");
