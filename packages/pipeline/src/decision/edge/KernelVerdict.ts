/** The wire verdicts: the only words a decision ever carries. */
export type WireVerdict = "ALLOW" | "ESCALATE" | "BLOCK";

/**
 * The policy kernel's words mapped onto the wire. `decide` already answers
 * the wire's own words; the native profile's `PROCEED` and `HOLD` are mapped
 * here too, so a kernel word never reaches a decision unmapped:
 *
 * - `PROCEED` is `ALLOW`;
 * - `HOLD` is a reason inside `ESCALATE`, never a verdict of its own;
 * - `ALLOW`, `ESCALATE` and `BLOCK` are themselves.
 *
 * Anything else maps to nothing, and the host treats the answer as one it
 * cannot read.
 */
const TABLE: Readonly<Record<string, WireVerdict>> = Object.freeze({
  ALLOW: "ALLOW",
  PROCEED: "ALLOW",
  ESCALATE: "ESCALATE",
  HOLD: "ESCALATE",
  BLOCK: "BLOCK",
});

export class KernelVerdict {
  /** The wire verdict for a kernel word, or null for a word that is not one. */
  public static toWire(word: unknown): WireVerdict | null {
    if (typeof word !== "string" || !Object.hasOwn(TABLE, word)) return null;
    return TABLE[word] ?? null;
  }
}
