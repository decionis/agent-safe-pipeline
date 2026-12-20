import {
  DecionisGate,
  IntentCapture,
  type DecisionAuthority,
  type DecisionGate,
} from "@decionis/agent-safe-pipeline";
import { createFixtureAuthorityPair } from "@decionis/agent-safe-pipeline/testing";
import * as openai from "@decionis/agent-safe-pipeline/openai";
import * as vercel from "@decionis/agent-safe-pipeline/vercel";
import * as langchain from "@decionis/agent-safe-pipeline/langchain";

const gate: DecisionAuthority = new DecionisGate({
  baseUrl: "https://authority.example",
  apiKey: "synthetic",
});
declare const intent: ReturnType<IntentCapture["capture"]>;
const decision: Promise<DecisionGate> = gate.evaluate(intent);
void [decision, createFixtureAuthorityPair, openai, vercel, langchain];
