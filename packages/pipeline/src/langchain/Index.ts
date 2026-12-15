/**
 * `governTool` for LangChain. Import from
 * `@decionis/agent-safe-pipeline/langchain`.
 *
 * LangChain's `tool` takes the function first and the schema beside it, so
 * the wrapper is handed the function and the schema both:
 * `tool(governTool(fn, { ...governance, schema }), { name, description, schema })`.
 * LangChain is not imported: this declares only the shape it reads, the
 * config's `toolCall` and `configurable`.
 */
import { bindTool, type ToolGovernance } from "../tool/ToolGovernor.js";
import type { GovernedToolResult } from "../tool/ToolOutcome.js";
import type { StandardSchemaOutput, StandardSchemaV1 } from "../tool/StandardSchema.js";

/** What LangChain hands a tool's function beside its input. */
export interface LangChainToolConfig {
  /** The tool call the model made, when the tool was invoked with one. */
  readonly toolCall?: {
    readonly id?: string;
    readonly args?: unknown;
  };
  /** The run context your code passed in the run's config. */
  readonly configurable?: unknown;
}

export type LangChainToolFunction<TInput, TResult> = (
  input: TInput,
  config?: LangChainToolConfig,
) => TResult | PromiseLike<TResult>;

/** For LangChain, the governance also carries the schema, because the function does not. */
export type LangChainToolGovernance<TSchema extends StandardSchemaV1, TContext> = ToolGovernance<
  StandardSchemaOutput<TSchema>,
  TContext
> & { readonly schema: TSchema };

/**
 * Governs one LangChain tool function. When LangChain invokes the tool with
 * the model's tool call, the call's own `args` are validated again here, so
 * an argument the schema would have dropped is seen and refused.
 */
export function governTool<TSchema extends StandardSchemaV1, TResult, TContext = unknown>(
  func: LangChainToolFunction<StandardSchemaOutput<TSchema>, TResult>,
  governance: LangChainToolGovernance<TSchema, TContext>,
): (
  input: StandardSchemaOutput<TSchema>,
  config?: LangChainToolConfig,
) => Promise<TResult | GovernedToolResult> {
  const bound = bindTool(governance, governance.schema, "langchain");
  return async (input, config) =>
    (await bound.invoke({
      raw: { readable: true, value: config?.toolCall?.args ?? input },
      given: input,
      call: { callId: config?.toolCall?.id, context: config?.configurable as TContext },
      execute: (validated) => func(validated as StandardSchemaOutput<TSchema>, config),
    })) as TResult | GovernedToolResult;
}

export type { GovernedToolOutcome, GovernedToolResult } from "../tool/ToolOutcome.js";
