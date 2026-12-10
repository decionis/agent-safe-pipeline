import type { EdgeEnvelope } from "./EdgeModule.js";

/**
 * What the edge host asks of the engine that decides: load a signed bundle,
 * decide one captured action on it, release it. Two engines implement it:
 *
 * - {@link KernelEdgeEngine}, the decisions through `@decionis/policy-kernel`
 *   (the runtime's default);
 * - {@link EdgeModule}, AgentSafe's own host of a Decionis edge module file
 *   (deprecated in the runtime, selectable by name for one more release).
 *
 * Every call answers an {@link EdgeEnvelope}: a result, or the refusal code
 * the engine gave and nothing else of it. A call that faults throws
 * `EdgeModuleError("EDGE_MODULE_FAULTED")` and leaves the engine faulted: it
 * answers nothing after that.
 */
export interface EdgeEngine {
  /** The module ABI the engine speaks; a bundle source asks Decionis for a bundle it reads. */
  readonly abiVersion: number;
  /** True once a call faulted. */
  readonly isFaulted: boolean;
  /** `load_bundle({signed_bundle, org_id, now})`: the loaded bundle and its handle. */
  loadBundle(input: {
    readonly signed_bundle: string;
    readonly org_id: string;
    readonly now: string;
  }): EdgeEnvelope;
  /** `decide(handle, {binding, mode, now})`. */
  decide(handle: number, input: unknown): EdgeEnvelope;
  /** True when the handle was loaded and is now released. */
  unloadBundle(handle: number): boolean;
}
