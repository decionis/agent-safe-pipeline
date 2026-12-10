import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import {
  KernelEdgeEngine,
  type KernelJwks,
  type PolicyKernelLike,
} from "@decionis/agent-safe-pipeline";

/** The kernel release this engine is pinned to. Its keys are the keys a bundle must be signed with. */
export const POLICY_KERNEL_VERSION = "0.3.2";

/** Defined `true` at bundle time by the single-executable build; absent everywhere else. */
declare const __AGENTSAFE_EXECUTABLE__: boolean | undefined;

/** What this file reads of `@decionis/policy-kernel`. */
interface KernelPackage {
  readonly KERNEL_WASM_PATH: string;
  readonly PINNED_JWKS_PATH: string;
  readonly PolicyKernel: {
    new (
      bytes: Uint8Array,
      pinned: KernelJwks,
      options?: { readonly trustAnchors?: KernelJwks },
    ): PolicyKernelLike;
    /** What a module declares beyond its ABI; absent before 0.3.0. */
    readonly capabilities?: (bytes: Uint8Array) => Readonly<Record<string, unknown>>;
  };
}

/** Why the kernel engine could not be built; never a message from the package. */
export class PolicyKernelUnavailable extends Error {
  public constructor(
    public readonly code:
      | "EDGE_KERNEL_MISSING"
      /** The package is missing because this is the single executable, which does not carry it. */
      | "EDGE_KERNEL_NOT_IN_EXECUTABLE"
      | "EDGE_KERNEL_VERSION"
      /** Trust anchors were given, and the kernel module does not declare `trust_anchors`. */
      | "EDGE_KERNEL_TRUST_ANCHORS_UNSUPPORTED"
      /** The kernel refused the trust anchors when it was made. */
      | "EDGE_KERNEL_TRUST_ANCHORS_REFUSED",
  ) {
    super(code);
    this.name = "PolicyKernelUnavailable";
  }

  /** Whether the trust anchors, rather than the kernel itself, are what was refused. */
  public get trustAnchors(): boolean {
    return (
      this.code === "EDGE_KERNEL_TRUST_ANCHORS_UNSUPPORTED" ||
      this.code === "EDGE_KERNEL_TRUST_ANCHORS_REFUSED"
    );
  }
}

/**
 * The `kernel` edge engine, the default: `@decionis/policy-kernel` (a
 * dependency, pinned to {@link POLICY_KERNEL_VERSION}) behind `KernelEdgeEngine`.
 *
 * Key trust. By default a bundle loads only when its `kid` is an Ed25519 key
 * of the JWKS the kernel package pins (`keys/policy-bundle-jwks.json`) and the
 * module compiled into the package verifies its signature: the production
 * keys of that kernel release, and no other. Nothing is fetched. A key
 * Decionis withdraws stops being trusted only with a kernel release that
 * drops it, so the version is pinned exactly, never a range.
 *
 * An operator may give trust anchors instead (`*_EDGE_BUNDLE_JWKS_PATH`): a
 * JWKS that REPLACES the pinned keys, for the module's signature check and
 * the loader's key match alike. They are never merged with the pinned keys.
 * A kernel module of ABI 12 that does not declare the `trust_anchors`
 * capability would ignore them and verify against its pinned keys, so the
 * anchors are refused with such a module rather than passed to it.
 *
 * The package is loaded only when an edge deployment starts on this engine,
 * with a specifier a bundler leaves alone: a hosted deployment, or one that
 * uses the deprecated `agentsafe` engine, never loads it. Where it is
 * missing the process refuses to start rather than deciding with the other
 * engine or hosted; in the single executable, which does not carry it, the
 * refusal says so (`EDGE_KERNEL_NOT_IN_EXECUTABLE`).
 */
export class PolicyKernelEngine {
  public static load(
    require: (specifier: string) => unknown = PolicyKernelEngine.require(),
    trustAnchors: KernelJwks | null = null,
    executable: boolean = PolicyKernelEngine.inExecutable(),
  ): KernelEdgeEngine {
    let kernel: KernelPackage;
    let version: unknown;
    try {
      const name = "@decionis/policy-kernel";
      kernel = require(name) as KernelPackage;
      version = (require(`${name}/package.json`) as { readonly version?: unknown }).version;
    } catch {
      throw new PolicyKernelUnavailable(
        executable ? "EDGE_KERNEL_NOT_IN_EXECUTABLE" : "EDGE_KERNEL_MISSING",
      );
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
    if (trustAnchors === null) {
      return new KernelEdgeEngine({
        create: () => new kernel.PolicyKernel(bytes, pinned),
        jwks: pinned,
      });
    }
    let declared: unknown;
    try {
      declared = kernel.PolicyKernel.capabilities?.(bytes)?.["trust_anchors"];
    } catch {
      throw new PolicyKernelUnavailable("EDGE_KERNEL_TRUST_ANCHORS_UNSUPPORTED");
    }
    if (declared !== true) {
      throw new PolicyKernelUnavailable("EDGE_KERNEL_TRUST_ANCHORS_UNSUPPORTED");
    }
    const create = (): PolicyKernelLike => new kernel.PolicyKernel(bytes, pinned, { trustAnchors });
    // The kernel checks the anchors when it is made: a set it refuses is a
    // refusal to start, named as the anchors, not a fault at the first load.
    let first: PolicyKernelLike | null;
    try {
      first = create();
    } catch (error) {
      const code = (error as { readonly code?: unknown } | null)?.code;
      if (code === "trust_anchors_unsupported") {
        throw new PolicyKernelUnavailable("EDGE_KERNEL_TRUST_ANCHORS_UNSUPPORTED");
      }
      if (code === "invalid_input") {
        throw new PolicyKernelUnavailable("EDGE_KERNEL_TRUST_ANCHORS_REFUSED");
      }
      throw error;
    }
    return new KernelEdgeEngine({
      create: () => {
        const kernelMade = first ?? create();
        first = null;
        return kernelMade;
      },
      // The loader's key match is against the anchors too: a pinned kid is not in them.
      jwks: trustAnchors,
    });
  }

  /**
   * Whether this is the single executable (either layout): its build defines
   * `__AGENTSAFE_EXECUTABLE__`, which is absent everywhere else.
   */
  public static inExecutable(): boolean {
    return typeof __AGENTSAFE_EXECUTABLE__ === "boolean" && __AGENTSAFE_EXECUTABLE__;
  }

  private static require(): (specifier: string) => unknown {
    return createRequire(import.meta.url);
  }
}
