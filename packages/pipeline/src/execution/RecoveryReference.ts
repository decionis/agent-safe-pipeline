import { z } from "zod";
import type { CapturedIntent } from "../intent/ExecutionIntent.js";
import type { ExecutionRecoveryReference } from "./ExecutionOutcome.js";

const identifier = z
  .string()
  .min(1)
  .max(200)
  .refine((s) => s.trim().length > 0 && !/\p{Cc}/u.test(s));

/** Persistence format for a read-only lookup. Unknown fields are rejected before storage. */
export const ExecutionRecoveryReferenceSchema = z
  .strictObject({
    version: z.literal("agent-safe.recovery/1"),
    decisionId: identifier,
    dossierId: identifier,
    grantId: identifier,
    intentHash: z.string().regex(/^sha256:[0-9a-f]{64}$/),
    expiresAt: z.iso.datetime({ offset: true }).max(64),
    idempotencyKey: identifier.max(180),
  })
  .readonly();

/** Restore the seven fields in wire order and bind them to the original captured request. */
export function parseRecoveryReference(
  value: unknown,
  captured: CapturedIntent,
): ExecutionRecoveryReference {
  let input = value;
  if (typeof value === "string") {
    if (value.length > 16_384) throw new Error("RECOVERY_REFERENCE_INVALID");
    try {
      input = JSON.parse(value) as unknown;
    } catch {
      throw new Error("RECOVERY_REFERENCE_INVALID");
    }
  }
  const parsed = ExecutionRecoveryReferenceSchema.safeParse(input);
  if (!parsed.success) throw new Error("RECOVERY_REFERENCE_INVALID");
  if (
    parsed.data.intentHash !== captured.intentHash ||
    parsed.data.idempotencyKey !== captured.intent.idempotencyKey
  ) {
    throw new Error("RECOVERY_BINDING_MISMATCH");
  }
  return parsed.data;
}

/** Serialize only a validated, bound recovery reference, in schema field order. */
export function serializeRecoveryReference(
  value: ExecutionRecoveryReference,
  captured: CapturedIntent,
): string {
  return JSON.stringify(parseRecoveryReference(value, captured));
}
