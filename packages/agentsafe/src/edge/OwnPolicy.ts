import {
  EdgeBundleManager,
  EdgeDecisionAuthority,
  FileBundleSource,
  LocalAuthorizationVerifier,
  LocalGrants,
  type AuthorizationVerifier,
  type DecisionAuthority,
  type DecisionEvaluationMode,
  type EdgeDecisionRecord,
  type EdgeEngine,
  type KernelJwks,
  type LocalFinalizationRecord,
} from "@decionis/agent-safe-pipeline";
import { BundleTrustAnchors, BundleTrustAnchorsInvalid } from "./BundleTrustAnchors.js";
import { memoryReplay } from "./EdgeReplay.js";
import { NoHostedAuthority } from "./NoHostedAuthority.js";
import { PolicyKernelEngine, PolicyKernelUnavailable } from "./PolicyKernelEngine.js";

/** Why your own policy could not start: the setting and the reason, never key material. */
export class OwnPolicyRefused extends Error {
  public constructor(
    public readonly setting: string,
    public readonly reason: string,
    /** What to do instead, when there is something to say. */
    public readonly detail: string | null = null,
  ) {
    super(`${setting} (${reason})`);
    this.name = "OwnPolicyRefused";
  }
}

export interface OwnPolicyOptions {
  /** The signed bundle (`policy sign`), an absolute path. */
  readonly bundleFile: string;
  /** The JWKS its key is trusted through, an absolute path. */
  readonly jwksFile: string;
  readonly mode: DecisionEvaluationMode;
  /** The organisation every intent names: the bundle's audience. */
  readonly orgId: string;
  /** Each decision, and each local attempt's outcome, on the caller's evidence chain. */
  readonly record: (record: EdgeDecisionRecord | LocalFinalizationRecord) => void;
  /** Builds the kernel with the trust anchors; `@decionis/policy-kernel` unless a test hands in its own. */
  readonly loadKernel?: (trustAnchors: KernelJwks) => EdgeEngine;
  readonly clock?: () => number;
}

/** A running authority on your own policy: what decides, what consumes its grants, and how to stop. */
export interface OwnPolicyAuthority {
  readonly authority: DecisionAuthority;
  readonly verifier: AuthorizationVerifier;
  readonly kids: readonly string[];
  stop(): void;
}

/**
 * Your own policy, for `agentsafe mcp`: the policy kernel deciding on a bundle
 * you signed, trusted through your JWKS and nothing else; single use held in
 * this process; an `ESCALATE` in enforcement answered as the verdict with no
 * authorization, so nothing runs it. Nothing is sent to Decionis. A bundle that cannot be used is
 * a refusal to start, naming why.
 */
export async function startOwnPolicy(options: OwnPolicyOptions): Promise<OwnPolicyAuthority> {
  const clock = options.clock ?? Date.now;
  let anchors: BundleTrustAnchors;
  try {
    anchors = BundleTrustAnchors.read(options.jwksFile);
  } catch (error) {
    throw new OwnPolicyRefused(
      "--trust-jwks",
      error instanceof BundleTrustAnchorsInvalid ? error.reason : "unreadable",
    );
  }
  let module: EdgeEngine;
  try {
    module = (
      options.loadKernel ?? ((jwks: KernelJwks) => PolicyKernelEngine.load(undefined, jwks))
    )(anchors.jwks);
  } catch (error) {
    // Anchors the kernel refuses are the JWKS's to name; a kernel that cannot
    // be loaded at all is your policy's, since only the kernel decides it.
    if (error instanceof PolicyKernelUnavailable && error.trustAnchors) {
      throw new OwnPolicyRefused("--trust-jwks", error.code);
    }
    const code = error instanceof PolicyKernelUnavailable ? error.code : "EDGE_KERNEL_UNAVAILABLE";
    throw new OwnPolicyRefused(
      "--policy-bundle",
      code,
      code === "EDGE_KERNEL_NOT_IN_EXECUTABLE"
        ? "the single executable does not carry @decionis/policy-kernel, which decides your own policy; run the npm package (npx @decionis/agentsafe) or the container image"
        : null,
    );
  }
  let failure: string | null = null;
  const bundles = new EdgeBundleManager({
    module,
    source: new FileBundleSource(options.bundleFile),
    orgId: options.orgId,
    clock,
    onEvent: (event) => {
      if (event.event === "EDGE_BUNDLE_REFRESH_FAILED") failure = event.code;
    },
  });
  await bundles.start();
  if (bundles.current(clock()) === null) {
    bundles.stop();
    throw new OwnPolicyRefused("--policy-bundle", failure ?? "EDGE_BUNDLE_UNAVAILABLE");
  }
  const grants = new LocalGrants(clock);
  const replay = memoryReplay().store;
  const authority = new EdgeDecisionAuthority({
    module,
    bundles,
    hosted: new NoHostedAuthority(options.mode),
    grants,
    replay,
    mode: options.mode,
    onUnavailable: "block",
    escalation: "local",
    clock,
    record: options.record,
  });
  const verifier = new LocalAuthorizationVerifier({
    grants,
    replay,
    clock,
    record: options.record,
  });
  return { authority, verifier, kids: anchors.kids, stop: () => bundles.stop() };
}
