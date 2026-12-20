export * from "./Index.js";

export {
  /** @deprecated Import from @decionis/agent-safe-pipeline/testing. Removed in 2.0. */
  FixtureAuthorizationVerifier,
  /** @deprecated Import from @decionis/agent-safe-pipeline/testing. Removed in 2.0. */
  FixtureDecisionAuthority,
  /** @deprecated Import from @decionis/agent-safe-pipeline/testing. Removed in 2.0. */
  createFixtureAuthorityPair,
  /** @deprecated Import from @decionis/agent-safe-pipeline/testing. Removed in 2.0. */
  type FixtureAuthorityPair,
  /** @deprecated Import from @decionis/agent-safe-pipeline/testing. Removed in 2.0. */
  type FixtureCommitRecord,
  /** @deprecated Import from @decionis/agent-safe-pipeline/testing. Removed in 2.0. */
  type FixtureVerdictResolver,
  /** @deprecated Import from @decionis/agent-safe-pipeline/testing. Removed in 2.0. */
  type UnsafeFixtureAuthorityOptions,
} from "./decision/FixtureDecisionAuthority.js";
export {
  /** @deprecated Import the process-local store from @decionis/agent-safe-pipeline/testing. Removed in 2.0. */
  InMemoryReplayStore,
} from "./execution/ReplayStore.js";
