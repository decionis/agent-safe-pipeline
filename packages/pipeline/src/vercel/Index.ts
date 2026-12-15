/**
 * `governTool` for the Vercel AI SDK. Import from
 * `@decionis/agent-safe-pipeline/vercel`.
 *
 * Wraps the definition you already pass to the SDK's `tool`, so
 * `tool({...})` becomes `tool(governTool({...}, governance))`. The SDK is not
 * imported: this declares only the shape it reads, the definition's
 * `inputSchema` and `execute`, and the call options' `toolCallId` and
 * `experimental_context`.
 */
import { bindTool, type ToolGovernance } from "../tool/ToolGovernor.js";
import type { GovernedToolResult } from "../tool/ToolOutcome.js";
import type { StandardSchemaOutput, StandardSchemaV1 } from "../tool/StandardSchema.js";

/** What the AI SDK hands a tool's `execute` beside its input. */
export interface VercelToolCallOptions {
  readonly toolCallId: string;
  /** The run context your code passed to `generateText` or `streamText`. */
  readonly experimental_context?: unknown;
}

export interface VercelToolDefinition<TSchema extends StandardSchemaV1, TResult> {
  readonly description?: string;
  readonly inputSchema: TSchema;
  readonly execute: (
    input: StandardSchemaOutput<TSchema>,
    options: VercelToolCallOptions,
  ) => TResult | PromiseLike<TResult>;
}

/** The definition as given, with an `execute` that is decided before it runs. */
export type GovernedVercelTool<TDefinition, TSchema extends StandardSchemaV1, TResult> = Omit<
  TDefinition,
  "execute"
> & {
  readonly execute: (
    input: StandardSchemaOutput<TSchema>,
    options: VercelToolCallOptions,
  ) => Promise<TResult | GovernedToolResult>;
};

/**
 * Governs one Vercel AI SDK tool. The AI SDK validates the input with
 * `inputSchema` before `execute` runs; the same schema is applied again here,
 * through Standard Schema, to what the SDK handed over, and those validated
 * arguments are the ones hashed and, on `ALLOW`, the ones `execute` receives.
 */
export function governTool<
  TSchema extends StandardSchemaV1,
  TResult,
  TContext = unknown,
  TDefinition extends VercelToolDefinition<TSchema, TResult> = VercelToolDefinition<
    TSchema,
    TResult
  >,
>(
  definition: TDefinition & VercelToolDefinition<TSchema, TResult>,
  governance: ToolGovernance<StandardSchemaOutput<TSchema>, TContext>,
): GovernedVercelTool<TDefinition, TSchema, TResult> {
  const bound = bindTool(governance, definition.inputSchema, "vercel");
  const execute = definition.execute;
  return {
    ...definition,
    execute: async (input, options) =>
      (await bound.invoke({
        raw: { readable: true, value: input },
        given: input,
        call: {
          callId: options.toolCallId,
          context: options.experimental_context as TContext,
        },
        execute: (validated) => execute(validated as StandardSchemaOutput<TSchema>, options),
      })) as TResult | GovernedToolResult,
  };
}

export type { GovernedToolOutcome, GovernedToolResult } from "../tool/ToolOutcome.js";
