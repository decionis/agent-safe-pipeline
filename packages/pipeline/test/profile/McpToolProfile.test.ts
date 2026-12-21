import { existsSync, readdirSync, readFileSync } from "node:fs";
import { beforeAll, describe, expect, it } from "vitest";
import {
  McpProfileError,
  McpToolProfile,
  mcpProfileJsonSchema,
} from "../../src/profile/McpToolProfile.js";

/** The specification, found by walking up from this file to the repository root. */
function specification(): URL {
  let directory = new URL("./", import.meta.url);
  for (let depth = 0; depth < 8; depth += 1) {
    const candidate = new URL("spec/profiles/mcp/v1/", directory);
    if (existsSync(candidate)) return candidate;
    directory = new URL("../", directory);
  }
  throw new Error("spec/profiles/mcp/v1 not found above the test");
}

const SPEC = specification();
const json = <T>(url: URL): T => JSON.parse(readFileSync(url, "utf8")) as T;
const vectors = readdirSync(new URL("vectors/", SPEC))
  .filter((name) => name.endsWith(".json"))
  .sort()
  .map(
    (name) =>
      [name, json<{ definition: unknown; error?: string }>(new URL(`vectors/${name}`, SPEC))] as [
        string,
        { definition: unknown; error?: string },
      ],
  );

function refusal(work: () => unknown): string {
  try {
    work();
  } catch (error) {
    return error instanceof McpProfileError ? error.code : `unexpected ${String(error)}`;
  }
  return "no refusal";
}

describe("agent-safe.profile.mcp/1 definitions", () => {
  it.each(vectors)("%s parses or is refused as its vector says", (_name, vector) => {
    if (vector.error !== undefined) {
      expect(refusal(() => McpToolProfile.parse(vector.definition))).toBe(vector.error);
    } else {
      expect(McpToolProfile.parse(vector.definition).tools().length).toBeGreaterThan(0);
    }
  });

  // Parsed before the tests rather than while they are collected, so a parser that throws fails them.
  let profile: McpToolProfile;
  beforeAll(() => {
    profile = McpToolProfile.parse(
      json<{ definition: unknown }>(new URL("vectors/binds-from-profile.json", SPEC)).definition,
    );
  });

  it("names its tools, and nothing for a tool it does not declare", () => {
    expect(profile.id).toBe("erp/mcp/v1");
    expect(profile.tools()).toEqual(["update_credit_limit", "refresh_exchange_rates"]);
    expect(profile.tool("delete_customer")).toBeNull();
    expect(refusal(() => profile.argumentsSchema("delete_customer"))).toBe("MCP_PROFILE_INVALID");
  });

  it("accepts the declared arguments of their types, and refuses any other", () => {
    const schema = profile.argumentsSchema("update_credit_limit");
    expect(schema).toBe(profile.argumentsSchema("update_credit_limit"));
    expect(schema.safeParse({ customerNumber: "C-1", creditLimit: 10 }).success).toBe(true);
    expect(schema.safeParse({ customerNumber: "C-1" }).success).toBe(false);
    expect(schema.safeParse({ customerNumber: "C-1", creditLimit: Infinity }).success).toBe(false);
    expect(schema.safeParse({ customerNumber: 1, creditLimit: 10 }).success).toBe(false);
    expect(schema.safeParse({ customerNumber: "C-1", creditLimit: 10, extra: true }).success).toBe(
      false,
    );
    const rates = profile.argumentsSchema("refresh_exchange_rates");
    expect(rates.safeParse({ currencies: ["EUR", { code: "USD" }] }).success).toBe(true);
    expect(rates.safeParse({ currencies: "EUR" }).success).toBe(false);
  });

  it("checks a call's subject against the session's", () => {
    const tool = profile.tool("update_credit_limit")!;
    const rates = profile.tool("refresh_exchange_rates")!;
    expect(McpToolProfile.checkSubject(tool, { customerNumber: "C-1" }, "C-1")).toBe("MATCH");
    expect(McpToolProfile.checkSubject(tool, { customerNumber: "C-2" }, "C-1")).toBe(
      "SUBJECT_MISMATCH",
    );
    expect(McpToolProfile.checkSubject(tool, { customerNumber: true }, "C-1")).toBe(
      "SUBJECT_ABSENT",
    );
    expect(McpToolProfile.checkSubject(tool, { customerNumber: 7 }, "7")).toBe("MATCH");
    expect(McpToolProfile.checkSubject(tool, {}, "C-1")).toBe("SUBJECT_ABSENT");
    expect(McpToolProfile.checkSubject(rates, {}, "C-1")).toBe("MATCH");
    expect(McpToolProfile.subjectOf(rates, {})).toBeUndefined();
  });

  it("refuses an argument of every other type that bounds its length, and a long target", () => {
    const definition = (argument: Record<string, unknown>, target = "erp:x") => ({
      profile: "agent-safe.profile.mcp/1",
      id: "erp/mcp/v1",
      title: "Synthetic ERP MCP server",
      system: "erp.example",
      tools: [
        {
          tool: "t",
          action: "t.run",
          operation: "t.run",
          summary: "Run t.",
          target,
          consequential: [],
          arguments: { value: argument },
        },
      ],
    });
    for (const type of ["integer", "boolean", "array", "object"]) {
      expect(refusal(() => McpToolProfile.parse(definition({ type, maxLength: 3 })))).toBe(
        "MCP_PROFILE_INVALID",
      );
    }
    const many = Array.from({ length: 17 }, () => "{value}").join(":");
    expect(
      refusal(() => McpToolProfile.parse(definition({ type: "string", required: true }, many))),
    ).toBe("MCP_PROFILE_INVALID");
    expect(
      refusal(() => McpToolProfile.parse(definition({ type: "string", required: true }, "a}b"))),
    ).toBe("MCP_PROFILE_INVALID");
    expect(
      refusal(() => McpToolProfile.parse(definition({ type: "string", required: true }, "{}"))),
    ).toBe("MCP_PROFILE_INVALID");
  });
});

describe("spec/profiles/mcp/v1/schema.json", () => {
  it("is generated from the validator this package runs", () => {
    expect(json(new URL("schema.json", SPEC))).toEqual(mcpProfileJsonSchema());
  });
});

describe("a refusal names every problem, by tool, with an example", () => {
  const tool = (overrides: Record<string, unknown> = {}): Record<string, unknown> => ({
    tool: "refund_payment",
    action: "payment.refund",
    operation: "payments.refund",
    summary: "Refund a payment.",
    target: "billing:payment:{paymentId}",
    consequential: ["paymentId"],
    arguments: { paymentId: { type: "string", required: true } },
    ...overrides,
  });
  const definition = (tools: unknown, overrides: Record<string, unknown> = {}) => ({
    profile: "agent-safe.profile.mcp/1",
    id: "billing/mcp/v1",
    title: "Synthetic billing MCP server",
    system: "billing.example",
    tools,
    ...overrides,
  });
  function refused(value: unknown): McpProfileError {
    try {
      McpToolProfile.parse(value);
    } catch (error) {
      if (error instanceof McpProfileError) return error;
      throw error;
    }
    throw new Error("parsed");
  }

  it("names a tool by its name, says an empty field is empty, and reports past the third problem", () => {
    const error = refused(
      definition(
        [
          tool({ action: "", target: "" }),
          tool({ tool: "get_payment", action: "Payment.Get", consequential: [""] }),
        ],
        { system: "", title: "" },
      ),
    );
    expect(error.code).toBe("MCP_PROFILE_INVALID");
    expect(error.name).toBe("McpProfileError");
    expect(error.errors).toStrictEqual([
      { tool: null, field: "title", problem: "is empty", example: "Billing MCP server" },
      { tool: null, field: "system", problem: "is empty", example: "billing" },
      { tool: "refund_payment", field: "action", problem: "is empty", example: "payment.refund" },
      {
        tool: "refund_payment",
        field: "target",
        problem: "is empty",
        example: "billing:payment:{paymentId}",
      },
      {
        tool: "get_payment",
        field: "action",
        problem: expect.stringMatching(/^Invalid string: must match pattern/),
        example: "payment.refund",
      },
      {
        tool: "get_payment",
        field: "consequential.0",
        problem: "is empty",
        example: ["paymentId", "amountMinor"],
      },
    ]);
    expect(error.detail).toMatch(
      /^title: is empty; system: is empty; refund_payment\.action: is empty; refund_payment\.target: is empty; get_payment\.action: Invalid string/,
    );
  });

  it("names a tool by its place when it has no name, and the profile's own fields by none", () => {
    expect(
      refused(definition([tool({ tool: "" }), tool({ tool: undefined })])).errors,
    ).toStrictEqual([
      { tool: "tools[0]", field: "tool", problem: "is empty", example: "refund_payment" },
      {
        tool: "tools[1]",
        field: "tool",
        problem: "Invalid input: expected string, received undefined",
        example: "refund_payment",
      },
    ]);
    expect(refused(definition([null])).errors).toStrictEqual([
      { tool: "tools[0]", field: "(root)", problem: expect.any(String) },
    ]);
    expect(refused(definition([])).errors).toStrictEqual([
      { tool: null, field: "tools", problem: expect.stringMatching(/^Too small/) },
    ]);
    expect(refused("profile").errors).toStrictEqual([
      { tool: null, field: "(root)", problem: expect.any(String) },
    ]);
    expect(refused(definition([tool()], { profile: "other" })).errors).toStrictEqual([
      expect.objectContaining({ field: "profile", example: "agent-safe.profile.mcp/1" }),
    ]);
    expect(refused(definition([tool()], { id: "Billing" })).errors).toStrictEqual([
      expect.objectContaining({ field: "id", example: "billing/mcp/v1" }),
    ]);
    expect(refused(definition([tool()], { environment: "" })).errors).toStrictEqual([
      expect.objectContaining({ field: "environment", example: "production" }),
    ]);
  });

  it("names the keys it does not know, and gives an argument's field an argument's example", () => {
    const error = refused(
      definition([
        tool({
          extra: true,
          other: true,
          operation: "",
          summary: "",
          subject: "1x",
          arguments: {
            paymentId: { type: "text", required: "yes", maxLength: 0 },
            constructor: 5,
          },
        }),
      ]),
    );
    expect(error.errors).toStrictEqual([
      {
        tool: "refund_payment",
        field: "operation",
        problem: "is empty",
        example: "payments.refund",
      },
      {
        tool: "refund_payment",
        field: "summary",
        problem: "is empty",
        example: "Refund part or all of a payment.",
      },
      {
        tool: "refund_payment",
        field: "subject",
        problem: expect.any(String),
        example: "customerId",
      },
      {
        tool: "refund_payment",
        field: "arguments.paymentId.type",
        problem: expect.any(String),
        example: "string",
      },
      {
        tool: "refund_payment",
        field: "arguments.paymentId.required",
        problem: expect.any(String),
        example: true,
      },
      {
        tool: "refund_payment",
        field: "arguments.paymentId.maxLength",
        problem: expect.any(String),
        example: 64,
      },
      { tool: "refund_payment", field: "arguments.constructor", problem: expect.any(String) },
      {
        tool: "refund_payment",
        field: "(root)",
        problem: 'Unrecognized keys: "extra", "other" (extra, other)',
      },
    ]);
  });

  it("reports every rule a schema cannot state, in every tool", () => {
    const many = Object.fromEntries(
      Array.from({ length: 65 }, (_, index) => [`a${String(index)}`, { type: "string" }]),
    );
    const error = refused(
      definition([
        tool({
          target: "billing:{amountMinor}:{note}:{paymentId}",
          subject: "note",
          consequential: ["paymentId", "paymentId", "absent"],
          arguments: {
            paymentId: { type: "string", required: true },
            amountMinor: { type: "integer", maxLength: 3 },
            note: { type: "object", required: true },
          },
        }),
        tool({ target: "billing:{paymentId" }),
        tool({
          tool: "get_payment",
          arguments: { ...many, paymentId: { type: "string", required: true } },
        }),
      ]),
    );
    expect(error.errors).toStrictEqual([
      {
        tool: "refund_payment",
        field: "arguments.amountMinor.maxLength",
        problem: "bounds the length of an argument that is not a string",
        example: 64,
      },
      {
        tool: "refund_payment",
        field: "target",
        problem: "fills {amountMinor}, which is not a required scalar argument",
        example: "billing:payment:{paymentId}",
      },
      {
        tool: "refund_payment",
        field: "target",
        problem: "fills {note}, which is not a required scalar argument",
        example: "billing:payment:{paymentId}",
      },
      {
        tool: "refund_payment",
        field: "subject",
        problem: "names note, which is not a required string or number argument",
        example: "customerId",
      },
      {
        tool: "refund_payment",
        field: "consequential",
        problem: "names an argument twice",
        example: ["paymentId", "amountMinor"],
      },
      {
        tool: "refund_payment",
        field: "consequential",
        problem: "names absent, which the tool does not accept",
        example: ["paymentId", "amountMinor"],
      },
      {
        tool: "refund_payment",
        field: "tool",
        problem: "names a tool named before it",
        example: "refund_payment",
      },
      {
        tool: "refund_payment",
        field: "action",
        problem: "repeats another tool's action; each tool needs its own",
        example: "payment.refund",
      },
      {
        tool: "refund_payment",
        field: "target",
        problem: "has an unbalanced or empty {placeholder}",
        example: "billing:payment:{paymentId}",
      },
      {
        tool: "get_payment",
        field: "action",
        problem: "repeats another tool's action; each tool needs its own",
        example: "payment.refund",
      },
      {
        tool: "get_payment",
        field: "arguments",
        problem: "declares more than 64 arguments",
      },
    ]);
  });

  it("takes a tool with as many arguments as the limit", () => {
    const most = Object.fromEntries(
      Array.from({ length: 63 }, (_, index) => [`a${String(index)}`, { type: "string" }]),
    );
    const arguments_ = { ...most, paymentId: { type: "string", required: true } };
    expect(McpToolProfile.parse(definition([tool({ arguments: arguments_ })])).tools()).toEqual([
      "refund_payment",
    ]);
  });

  it("keeps a refusal made with a detail alone", () => {
    expect(new McpProfileError("MCP_PROFILE_INVALID", "no tool t").errors).toStrictEqual([]);
  });
});
