import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as Ajv2020Module from "ajv/dist/2020.js";
import { describe, expect, it } from "vitest";
import {
  AuditRecorder,
  type AuditEventV1,
  type AuditRecordInput,
} from "../../src/audit/AuditRecorder.js";
import { IntentCapture } from "../../src/intent/IntentCapture.js";

// spec/audit/v1/README.md describes the contract; this test holds it to the
// schema and to the emitter. Each vector says what a hand-written or buggy
// producer might send (`event`), whether the schema accepts it, and, when it
// also gives an `input`, what the emitter does with it (`emitter`).
// Regenerate the emitter results with UPDATE_AUDIT_VECTORS=1; review the diff.

const root = join(dirname(fileURLToPath(import.meta.url)), "../../../..");
const vectorsDir = join(root, "conformance/audit/v1/vectors");
const schema = JSON.parse(readFileSync(join(root, "spec/audit/v1/schema.json"), "utf8"));
const update = process.env.UPDATE_AUDIT_VECTORS === "1";

const fixedDate = new Date("2026-09-07T10:00:00.000Z");

function captured() {
  return new IntentCapture({
    clock: () => fixedDate,
    createId: () => "00000000-0000-4000-8000-000000000001",
  }).capture(
    {
      action: "refund_order",
      target: "shopify:order:1",
      parameters: { amount: 10, secret: "must-not-appear" },
    },
    {
      tenantId: "00000000-0000-4000-8000-000000000002",
      actor: { id: "synthetic-audit-agent", type: "AI_AGENT" },
      downstreamTarget: { system: "shopify", operation: "refund" },
      correlationId: "correlation-1",
      idempotencyKey: "refund-audit-1",
      context: { credential: "must-not-appear" },
    },
  );
}

interface VectorInput {
  eventType: AuditRecordInput["eventType"];
  authority?: AuditRecordInput["authority"];
  decision?: Record<string, unknown>;
  authorization?: { grantId: string };
  evaluation?: AuditRecordInput["evaluation"];
  verdict?: AuditRecordInput["verdict"];
  reasonCodes?: string[];
  durationMs?: number;
  metadata?: Record<string, unknown>;
}

interface Vector {
  vector: string;
  group: "positive" | "negative";
  description: string;
  event: unknown;
  schemaValid: boolean;
  input?: VectorInput;
  emitter?: { accepted: boolean; emitted?: unknown };
}

async function emit(
  input: VectorInput,
): Promise<{ accepted: boolean; event: AuditEventV1 | undefined }> {
  const events: AuditEventV1[] = [];
  const recorder = new AuditRecorder({
    sink: {
      write: (event) => {
        events.push(event);
      },
    },
    clock: () => fixedDate,
    createId: () => "audit-event-1",
  });
  const intent = captured();
  const record = {
    eventType: input.eventType,
    captured: intent,
    ...(input.authority === undefined ? {} : { authority: input.authority }),
    ...(input.decision === undefined
      ? {}
      : { decision: { intentHash: intent.intentHash, failClosed: false, ...input.decision } }),
    ...(input.authorization === undefined ? {} : { authorization: input.authorization }),
    ...(input.evaluation === undefined ? {} : { evaluation: input.evaluation }),
    ...(input.verdict === undefined ? {} : { verdict: input.verdict }),
    ...(input.reasonCodes === undefined ? {} : { reasonCodes: input.reasonCodes }),
    ...(input.durationMs === undefined ? {} : { durationMs: input.durationMs }),
    ...(input.metadata === undefined ? {} : { metadata: input.metadata }),
  } as unknown as AuditRecordInput;
  const accepted = await recorder.record(record);
  return { accepted, event: events[0] };
}

// ajv is CommonJS; Node's interop puts its export on the namespace's `default`.
const Ajv2020 = (
  Ajv2020Module as unknown as {
    default: new (options?: object) => {
      addFormat: (name: string, format: object) => void;
      compile: (schema: object) => ((data: unknown) => boolean) & { errors?: unknown };
    };
  }
).default;
const ajv = new Ajv2020({ allErrors: true, strict: false });
ajv.addFormat("date-time", {
  type: "string",
  validate: (value: string) =>
    !Number.isNaN(Date.parse(value)) && value.includes("T") && value.endsWith("Z"),
});
const validate = ajv.compile(schema);

describe("agent-safe.audit/1 conformance", () => {
  const files = readdirSync(vectorsDir).filter((name) => name.endsWith(".json"));

  it("has the flows the contract requires", () => {
    expect(files.length).toBeGreaterThanOrEqual(12);
  });

  for (const file of files) {
    it(file.replace(/\.json$/, ""), async () => {
      const path = join(vectorsDir, file);
      const vector = JSON.parse(readFileSync(path, "utf8")) as Vector;

      if (update && vector.input !== undefined) {
        const actual = await emit(vector.input);
        vector.emitter!.accepted = actual.accepted;
        vector.emitter!.emitted = actual.event;
        if (vector.schemaValid) vector.event = actual.event;
        writeFileSync(path, JSON.stringify(vector, null, 2) + "\n", "utf8");
        return;
      }

      expect(validate(vector.event), JSON.stringify(validate.errors ?? [], null, 2)).toBe(
        vector.schemaValid,
      );

      if (vector.input === undefined) return;
      expect(vector.emitter).toBeDefined();
      const actual = await emit(vector.input);
      expect(actual.accepted).toBe(vector.emitter!.accepted);
      if (actual.accepted) expect(actual.event).toEqual(vector.emitter!.emitted);
    });
  }
});
