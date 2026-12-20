import { DecionisGate, DecionisGrantVerifier } from "@decionis/agent-safe-pipeline";
// @ts-expect-error Production declarations expose no fixture authority.
import { FixtureDecisionAuthority } from "@decionis/agent-safe-pipeline";
// @ts-expect-error Production declarations expose no process-local replay store.
import { InMemoryReplayStore } from "@decionis/agent-safe-pipeline";
import {
  FixtureDecisionAuthority as TestAuthority,
  InMemoryReplayStore as TestStore,
} from "@decionis/agent-safe-pipeline/testing";
void [
  DecionisGate,
  DecionisGrantVerifier,
  FixtureDecisionAuthority,
  InMemoryReplayStore,
  TestAuthority,
  TestStore,
];
