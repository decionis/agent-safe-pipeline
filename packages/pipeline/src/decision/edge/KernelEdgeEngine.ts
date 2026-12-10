import type { EdgeEngine } from "./EdgeEngine.js";
import { EDGE_MODULE_ABI, EdgeModuleError, type EdgeEnvelope } from "./EdgeModule.js";
import { KernelVerdict } from "./KernelVerdict.js";

/** The edge ABI `@decionis/policy-kernel` 0.2 and 0.3 drive, and the only one this engine accepts. */
export const KERNEL_ENGINE_ABI = 12;

/** The public keys a kernel load is checked against (`{ keys: [...] }`). */
export interface KernelJwks {
  readonly keys: ReadonlyArray<Readonly<Record<string, unknown>>>;
}

/**
 * What this engine uses of `PolicyKernel` from `@decionis/policy-kernel`.
 * Typed here rather than imported, so the library carries no dependency on
 * the kernel: a host that selects this engine supplies it.
 */
export interface PolicyKernelLike {
  abiVersion(): number;
  load(bundle: string, jwks: KernelJwks, options: { orgId: string; now: string }): unknown;
  decide(binding: unknown, mode: unknown, nowIso: unknown): unknown;
  unload(): void;
}

export interface KernelEdgeEngineOptions {
  /**
   * A new kernel. One kernel holds one bundle, so the engine makes one per
   * loaded bundle: the next bundle verifies in its own kernel while the
   * current one keeps deciding.
   */
  readonly create: () => PolicyKernelLike;
  /**
   * The JWKS each load is checked against. A bundle's `kid` must be an
   * Ed25519 key in it and, when the kernel pins that kid (or holds it as a
   * trust anchor), the same key.
   */
  readonly jwks: KernelJwks;
}

/**
 * The edge engine on `@decionis/policy-kernel`: the Decionis policy core's
 * edge build (ABI 12) and the kernel's own loader, behind the same envelope
 * {@link EdgeModule} answers. `EdgeBundleManager` and `EdgeDecisionAuthority`
 * run on it unchanged, so every rule they apply (the bundle window, the
 * replay check, the fail-closed refusals, the records) holds whichever
 * engine decides.
 *
 * - A kernel refusal (`PolicyKernelError`) is the refusal envelope with the
 *   kernel's code; its message, which may quote the input, is dropped.
 * - Anything else a kernel throws faults the engine, as a trap faults
 *   `EdgeModule`: every later call refuses.
 * - A verdict word the kernel answers is mapped onto the wire by
 *   {@link KernelVerdict} before the host reads it.
 */
export class KernelEdgeEngine implements EdgeEngine {
  private readonly kernels = new Map<number, PolicyKernelLike>();
  private next = 0;
  private faulted = false;
  private spare: PolicyKernelLike | null;
  private readonly abi: number;

  public constructor(private readonly options: KernelEdgeEngineOptions) {
    let kernel: PolicyKernelLike;
    let version: unknown;
    try {
      kernel = options.create();
      version = kernel.abiVersion();
    } catch (error) {
      throw new EdgeModuleError(
        KernelEdgeEngine.refusal(error) === "kernel_abi_unsupported"
          ? "EDGE_MODULE_ABI_UNSUPPORTED"
          : "EDGE_MODULE_INVALID",
      );
    }
    if (
      version !== KERNEL_ENGINE_ABI ||
      version < EDGE_MODULE_ABI.minimum ||
      version > EDGE_MODULE_ABI.maximum
    ) {
      throw new EdgeModuleError("EDGE_MODULE_ABI_UNSUPPORTED");
    }
    this.abi = version;
    // The kernel made to check the ABI loads the first bundle.
    this.spare = kernel;
  }

  public get abiVersion(): number {
    return this.abi;
  }

  public get isFaulted(): boolean {
    return this.faulted;
  }

  /** The kids of the JWKS each load is checked against, for a host to log; never key material. */
  public get trustedKids(): readonly string[] {
    return this.options.jwks.keys.flatMap((key) =>
      typeof key["kid"] === "string" ? [key["kid"]] : [],
    );
  }

  public loadBundle(input: {
    readonly signed_bundle: string;
    readonly org_id: string;
    readonly now: string;
  }): EdgeEnvelope {
    this.ensureUsable();
    const kernel = this.spare ?? this.attempt(() => this.options.create());
    this.spare = null;
    let loaded: unknown;
    try {
      loaded = kernel.load(input.signed_bundle, this.options.jwks, {
        orgId: input.org_id,
        now: input.now,
      });
    } catch (error) {
      const refusal = this.refused(error);
      // The kernel's loader looks the kid up before its module reads the
      // token, so a token Core refuses as malformed (no kid, say) would come
      // back as an unknown key. Core checks the token first: so does this.
      // Still needed with @decionis/policy-kernel 0.3.1, whose loader keeps
      // that order; harmless once a kernel checks the token first, and still
      // needed for any kernel that does not.
      return !refusal.ok &&
        refusal.code === "bundle_key_unknown" &&
        KernelEdgeEngine.malformed(input.signed_bundle)
        ? { ok: false, code: "bundle_malformed" }
        : refusal;
    }
    this.next += 1;
    const handle = this.next;
    this.kernels.set(handle, kernel);
    // The kernel's own handle is internal to it; the host addresses the kernel by this one.
    return {
      ok: true,
      result:
        loaded !== null && typeof loaded === "object" ? { ...loaded, handle } : { handle, loaded },
    };
  }

  public decide(handle: number, input: unknown): EdgeEnvelope {
    this.ensureUsable();
    const kernel = this.kernels.get(handle);
    if (kernel === undefined) return { ok: false, code: "bundle_handle_unknown" };
    const fields = (input !== null && typeof input === "object" ? input : {}) as {
      readonly binding?: unknown;
      readonly mode?: unknown;
      readonly now?: unknown;
    };
    let result: unknown;
    try {
      result = kernel.decide(fields.binding, fields.mode, fields.now);
    } catch (error) {
      return this.refused(error);
    }
    return { ok: true, result: KernelEdgeEngine.onTheWire(result) };
  }

  public unloadBundle(handle: number): boolean {
    if (this.faulted) return false;
    const kernel = this.kernels.get(handle);
    if (kernel === undefined) return false;
    this.kernels.delete(handle);
    try {
      kernel.unload();
    } catch {
      this.faulted = true;
      return false;
    }
    return true;
  }

  private ensureUsable(): void {
    if (this.faulted) throw new EdgeModuleError("EDGE_MODULE_FAULTED");
  }

  private attempt<T>(call: () => T): T {
    try {
      return call();
    } catch {
      this.faulted = true;
      throw new EdgeModuleError("EDGE_MODULE_FAULTED");
    }
  }

  /** A kernel refusal as an envelope; anything else faults the engine. */
  private refused(error: unknown): EdgeEnvelope {
    const code = KernelEdgeEngine.refusal(error);
    if (code !== null) return { ok: false, code };
    this.faulted = true;
    throw new EdgeModuleError("EDGE_MODULE_FAULTED");
  }

  /** The code of a `PolicyKernelError`, or null for any other throw. */
  private static refusal(error: unknown): string | null {
    if (!(error instanceof Error) || error.name !== "PolicyKernelError") return null;
    const code = (error as { readonly code?: unknown }).code;
    return typeof code === "string" && code.length > 0 ? code : null;
  }

  /**
   * Whether `token` fails what Core's `load_bundle` checks before it looks
   * at the key (`crates/policy-core/src/edge/jws.rs`): three non-empty parts,
   * a header in strict, unpadded base64url that is a JSON object with `alg`
   * `EdDSA`, the bundle `typ`, no `crit` and a non-empty string `kid`. The
   * payload and the signature are read only after the key. Asked only of a
   * token the kernel already refused, so it changes a refusal's code and
   * nothing else.
   */
  private static malformed(token: string): boolean {
    const parts = token.split(".");
    if (parts.length !== 3 || parts.some((part) => part.length === 0)) return true;
    const encoded = parts[0] ?? "";
    // Canonical: only the base64url alphabet, and the encoding of what it decodes to.
    if (
      !/^[\w-]+$/.test(encoded) ||
      Buffer.from(encoded, "base64url").toString("base64url") !== encoded
    ) {
      return true;
    }
    let header: unknown;
    try {
      header = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(Buffer.from(encoded, "base64url")),
      );
    } catch {
      return true;
    }
    if (header === null || typeof header !== "object" || Array.isArray(header)) return true;
    const fields = header as Readonly<Record<string, unknown>>;
    return (
      fields["alg"] !== "EdDSA" ||
      fields["typ"] !== "decionis-policy-bundle+jwt" ||
      Object.hasOwn(fields, "crit") ||
      typeof fields["kid"] !== "string" ||
      fields["kid"].length === 0
    );
  }

  /** The kernel's answer with its verdict word mapped onto the wire; unchanged when already there. */
  private static onTheWire(result: unknown): unknown {
    if (result === null || typeof result !== "object" || !("verdict" in result)) return result;
    const word = (result as { readonly verdict: unknown }).verdict;
    const wire = KernelVerdict.toWire(word);
    return wire === null || wire === word ? result : { ...result, verdict: wire };
  }
}
