import { describe, expect, it } from "vitest";
import { KernelVerdict } from "../../../src/decision/edge/KernelVerdict.js";

describe("KernelVerdict", () => {
  it("maps the kernel's words onto the wire triad", () => {
    expect(KernelVerdict.toWire("PROCEED")).toBe("ALLOW");
    expect(KernelVerdict.toWire("HOLD")).toBe("ESCALATE");
    expect(KernelVerdict.toWire("ESCALATE")).toBe("ESCALATE");
    expect(KernelVerdict.toWire("BLOCK")).toBe("BLOCK");
    expect(KernelVerdict.toWire("ALLOW")).toBe("ALLOW");
  });

  it("maps nothing else, so no new word reaches a decision", () => {
    for (const word of [
      "allow",
      "proceed",
      "DENY",
      "REVIEW",
      "",
      "toString",
      "__proto__",
      1,
      null,
    ]) {
      expect(KernelVerdict.toWire(word)).toBeNull();
    }
  });
});
