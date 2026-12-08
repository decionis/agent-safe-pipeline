import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import {
  KernelEdgeEngine,
  type KernelJwks,
  type PolicyKernelLike,
} from "@decionis/agent-safe-pipeline";

/** The kernel release this engine is pinned to. Its keys are the keys a bundle must be signed with. */
export const POLICY_KERNEL_VERSION = "0.2.0";

/** What this file reads of `@decionis/policy-kernel`. */
interface KernelPackage {
  readonly KERNEL_WASM_PATH: string;
  readonly PINNED_JWKS_PATH: string;
  readonly PolicyKernel: new (bytes: Uint8Array, pinned: KernelJwks) => PolicyKernelLike;
}

/** Why the kernel engine could not be built; never a message from the package. */
export class PolicyKernelUnavailable extends Error {
  public constructor(public readonly code: "EDGE_KERNEL_MISSING" | "EDGE_KERNEL_VERSION") {
    super(code);
    this.name = "PolicyKernelUnavailable";
  }
}

/**
 * The `kernel` edge engine: `@decionis/policy-kernel` (an optional dependency,
 * pinned to {@link POLICY_KERNEL_VERSION}) behind `KernelEdgeEngine`.
 *
 * Key trust. A bundle loads only when its `kid` is an Ed25519 key of the JWKS
 * the kernel package pins (`keys/policy-bundle-jwks.json`) and the module
 * compiled into the package verifies its signature: the production keys of
 * that kernel release, and no other. Nothing is fetched. A key Decionis
 * withdraws stops being trusted only with a kernel release that drops it, so
 * the version is pinned exactly, never a range.
 *
 * The package is loaded only when the engine is selected, with a specifier a
 * bundler leaves alone: a deployment on the default engine never loads it, and
 * the single executable, which does not carry it, refuses the `kernel` engine
 * at start rather than deciding some other way.
 */
export class PolicyKernelEngine {
  public static load(
    require: (specifier: string) => unknown = PolicyKernelEngine.require(),
  ): KernelEdgeEngine {
    let kernel: KernelPackage;
    let version: unknown;
    try {
      const name = "@decionis/policy-kernel";
      kernel = require(name) as KernelPackage;
      version = (require(`${name}/package.json`) as { readonly version?: unknown }).version;
    } catch {
      throw new PolicyKernelUnavailable("EDGE_KERNEL_MISSING");
    }
    if (version !== POLICY_KERNEL_VERSION) throw new PolicyKernelUnavailable("EDGE_KERNEL_VERSION");
    let bytes: Uint8Array;
    let pinned: KernelJwks;
    try {
      bytes = readFileSync(kernel.KERNEL_WASM_PATH);
      pinned = JSON.parse(readFileSync(kernel.PINNED_JWKS_PATH, "utf8")) as KernelJwks;
    } catch {
      throw new PolicyKernelUnavailable("EDGE_KERNEL_MISSING");
    }
    return new KernelEdgeEngine({
      create: () => new kernel.PolicyKernel(bytes, pinned),
      jwks: pinned,
    });
  }

  private static require(): (specifier: string) => unknown {
    return createRequire(import.meta.url);
  }
}
