/**
 * The Standard Schema interface (`~standard`, version 1), declared here by
 * shape rather than imported. Zod 4, Valibot and ArkType implement it, so a
 * tool's own argument schema is read without depending on any of them or on
 * the spec's package: the shape is the contract.
 */
export interface StandardSchemaV1<Input = unknown, Output = Input> {
  readonly "~standard": {
    readonly version: 1;
    readonly vendor: string;
    readonly validate: (
      value: unknown,
    ) => StandardSchemaResult<Output> | Promise<StandardSchemaResult<Output>>;
    readonly types?: { readonly input: Input; readonly output: Output } | undefined;
  };
}

export type StandardSchemaResult<Output> =
  | { readonly value: Output; readonly issues?: undefined }
  | { readonly issues: ReadonlyArray<{ readonly message: string }> };

/** The validated output type a schema produces. */
export type StandardSchemaOutput<TSchema> =
  TSchema extends StandardSchemaV1<unknown, infer Output> ? Output : never;

/** Whether a value carries the Standard Schema interface this package reads. */
export function isStandardSchema(value: unknown): value is StandardSchemaV1 {
  if (typeof value !== "object" && typeof value !== "function") return false;
  if (value === null) return false;
  const standard = (value as { readonly "~standard"?: unknown })["~standard"];
  return (
    typeof standard === "object" &&
    standard !== null &&
    (standard as { readonly version?: unknown }).version === 1 &&
    typeof (standard as { readonly validate?: unknown }).validate === "function"
  );
}
