/**
 * `governTool` for the OpenAI Agents SDK. Import from
 * `@decionis/agent-safe-pipeline/openai`.
 *
 * Wraps the definition you already pass to the SDK's `tool`, so
 * `tool({...})` becomes `tool(governTool({...}, governance))`. The SDK is not
 * imported: this declares only the shape it reads, the definition's
 * `parameters` and `execute`, the run context's `context`, and the tool
 * call's `callId` and `arguments`.
 */
import { bindTool, type RawToolArguments, type ToolGovernance } from "../tool/ToolGovernor.js";
import type { GovernedToolResult } from "../tool/ToolOutcome.js";
import type { StandardSchemaOutput, StandardSchemaV1 } from "../tool/StandardSchema.js";

/** The run context the Agents SDK hands a tool: `context` is what your code passed to `run`. */
export interface OpenAiRunContext {
  readonly context?: unknown;
}

/** The function call item the model produced: its id, and its arguments as the model wrote them. */
export interface OpenAiToolCallDetails {
  readonly toolCall?: {
    readonly callId?: string;
    readonly arguments?: string;
  };
}

export interface OpenAiToolDefinition<TSchema extends StandardSchemaV1, TResult> {
  readonly name: string;
  readonly description: string;
  readonly parameters: TSchema;
  readonly execute: (
    input: StandardSchemaOutput<TSchema>,
    runContext?: OpenAiRunContext,
    details?: OpenAiToolCallDetails,
  ) => TResult | PromiseLike<TResult>;
}

/** The definition as given, with an `execute` that is decided before it runs. */
export type GovernedOpenAiTool<TDefinition, TSchema extends StandardSchemaV1, TResult> = Omit<
  TDefinition,
  "execute"
> & {
  readonly execute: (
    input: StandardSchemaOutput<TSchema>,
    runContext?: OpenAiRunContext,
    details?: OpenAiToolCallDetails,
  ) => Promise<TResult | GovernedToolResult>;
};

/**
 * The arguments as the model wrote them, when the SDK passed the tool call
 * on: the text is parsed here and validated again, so an argument the schema
 * would have dropped is seen and refused. Without the tool call, the input
 * the SDK handed over is what there is.
 */
function rawArguments(
  input: unknown,
  details: OpenAiToolCallDetails | undefined,
): RawToolArguments {
  const text = details?.toolCall?.arguments;
  if (typeof text !== "string") return { readable: true, value: input };
  try {
    return { readable: true, value: JSON.parse(text) as unknown };
  } catch {
    return { readable: false };
  }
}

/** Governs one OpenAI Agents SDK function tool. */
export function governTool<
  TSchema extends StandardSchemaV1,
  TResult,
  TContext = unknown,
  TDefinition extends OpenAiToolDefinition<TSchema, TResult> = OpenAiToolDefinition<
    TSchema,
    TResult
  >,
>(
  definition: TDefinition & OpenAiToolDefinition<TSchema, TResult>,
  governance: ToolGovernance<StandardSchemaOutput<TSchema>, TContext>,
): GovernedOpenAiTool<TDefinition, TSchema, TResult> {
  const bound = bindTool(governance, definition.parameters, "openai");
  const execute = definition.execute;
  return {
    ...definition,
    execute: async (input, runContext, details) =>
      (await bound.invoke({
        raw: rawArguments(input, details),
        given: input,
        call: {
          callId: details?.toolCall?.callId,
          context: runContext?.context as TContext,
        },
        execute: (validated) =>
          execute(validated as StandardSchemaOutput<TSchema>, runContext, details),
      })) as TResult | GovernedToolResult,
  };
}

export type { GovernedToolOutcome, GovernedToolResult } from "../tool/ToolOutcome.js";
