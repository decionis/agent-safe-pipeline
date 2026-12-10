import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { EdgeModule, EdgeModuleError, KernelEdgeEngine } from "@decionis/agent-safe-pipeline";
import {
  PolicyKernelTesting,
  TEST_JWKS_PATH,
  TEST_KID,
  TESTING_WASM_PATH,
} from "@decionis/policy-kernel/testing";
import { describe, expect, it, vi } from "vitest";
import { HashChain } from "../../src/audit/HashChain.js";
import { EVIDENCE_STREAM } from "../../src/audit/HashChainedAuditSink.js";
import { ExecutorConfigLoader } from "../../src/config/ExecutorConfig.js";
import {
  POLICY_KERNEL_VERSION,
  PolicyKernelEngine,
  PolicyKernelUnavailable,
} from "../../src/edge/PolicyKernelEngine.js";
import { EdgeRuntime, type EdgeRuntimeOptions } from "../../src/service/EdgeRuntime.js";
import { collectedEvents, offlineEnvironment, openSecrets } from "../support/Environment.js";

const real = createRequire(import.meta.url);
const KERNEL_DIR = dirname(real.resolve("@decionis/policy-kernel/package.json"));

const ORG = "org-synthetic";
const PRODUCTION_KID = "decionis-policy-bundle-prod-2026-10-03";
const operator = PolicyKernelTesting.signer("operator-policy-bundle-1", "operator key 1");
const anchors = { keys: [operator.jwk] };
const RULES = [
  {
    rule_id: "approve-all",
    name: "APPROVE-ALL",
    decision_domain: "*",
    when: { field: "action.parameters.amount", operator: "LTE", value: 100 },
    then: { action: "AUTO_APPROVE" },
    enabled: true,
  },
];

/** A rules bundle for {@link ORG}, signed with test key 1 (the testing module's pinned key) or `signer`. */
function signed(signer?: typeof operator): string {
  const now = Math.floor(Date.now() / 1_000);
  return PolicyKernelTesting.signRulesBundle({
    orgId: ORG,
    rules: RULES,
    iat: now - 60,
    exp: now + 3_600,
    ...(signer === undefined ? {} : { signer }),
  });
}

function load(engine: KernelEdgeEngine, bundle: string) {
  return engine.loadBundle({ signed_bundle: bundle, org_id: ORG, now: new Date().toISOString() });
}

/** The package with another module and pinned set in place of its own. */
function withModule(wasmPath: string, pinnedPath: string) {
  return (specifier: string): unknown => {
    const loaded = real(specifier) as Record<string, unknown>;
    return specifier.endsWith("/package.json")
      ? loaded
      : { ...loaded, KERNEL_WASM_PATH: wasmPath, PINNED_JWKS_PATH: pinnedPath };
  };
}

/** The testing module, which pins test key 1 the way the published module pins the production key. */
const testingModule = withModule(TESTING_WASM_PATH, TEST_JWKS_PATH);

/**
 * The published module without its `decionis.capabilities` section: what an
 * ABI 12 module from before trust anchors looks like, which would ignore them.
 */
function undeclaredModule(): string {
  const bytes = readFileSync(join(KERNEL_DIR, "dist/policy_kernel.wasm"));
  const out = [bytes.subarray(0, 8)];
  let offset = 8;
  const leb = (): number => {
    let result = 0;
    let shift = 0;
    for (;;) {
      const byte = bytes[offset++] ?? 0;
      result |= (byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) return result >>> 0;
      shift += 7;
    }
  };
  while (offset < bytes.length) {
    const start = offset;
    const id = bytes[offset++];
    const size = leb();
    const body = offset;
    let drop = false;
    if (id === 0) {
      const length = leb();
      drop = bytes.subarray(offset, offset + length).toString("utf8") === "decionis.capabilities";
    }
    offset = body + size;
    if (!drop) out.push(bytes.subarray(start, offset));
  }
  const path = join(mkdtempSync(join(tmpdir(), "kernel-undeclared-")), "policy_kernel.wasm");
  writeFileSync(path, Buffer.concat(out));
  return path;
}

describe("PolicyKernelEngine", () => {
  it("is the pinned @decionis/policy-kernel release, at ABI 12", () => {
    const engine = PolicyKernelEngine.load();
    expect(engine).toBeInstanceOf(KernelEdgeEngine);
    expect(engine.abiVersion).toBe(12);
    expect(POLICY_KERNEL_VERSION).toBe(
      (real("@decionis/policy-kernel/package.json") as { version: string }).version,
    );
    // Without anchors, the pinned production keys and nothing else.
    expect(engine.trustedKids).toEqual([PRODUCTION_KID]);
    expect(load(engine, signed(operator))).toEqual({ ok: false, code: "bundle_key_unknown" });
  });

  it("with trust anchors, verifies a bundle signed by the operator's key on the published kernel", () => {
    const engine = PolicyKernelEngine.load(undefined, anchors);
    expect(engine.trustedKids).toEqual([operator.kid]);
    expect(load(engine, signed(operator))).toMatchObject({
      ok: true,
      result: { kid: operator.kid },
    });
    expect(load(engine, signed())).toEqual({ ok: false, code: "bundle_key_unknown" });
  });

  it("replaces the pinned keys rather than adding to them: a pinned kid is refused once replaced", () => {
    // The testing module pins test key 1 as the published module pins the production key.
    const pinned = PolicyKernelEngine.load(testingModule);
    expect(pinned.trustedKids).toContain(TEST_KID);
    expect(load(pinned, signed())).toMatchObject({ ok: true, result: { kid: TEST_KID } });
    expect(load(pinned, signed(operator))).toEqual({ ok: false, code: "bundle_key_unknown" });

    const replaced = PolicyKernelEngine.load(testingModule, anchors);
    expect(load(replaced, signed())).toEqual({ ok: false, code: "bundle_key_unknown" });
    expect(load(replaced, signed(operator))).toMatchObject({ ok: true });

    // An operator who wants both lists both.
    const both = PolicyKernelEngine.load(testingModule, {
      keys: [...PolicyKernelTesting.jwks().keys, operator.jwk],
    });
    expect(load(both, signed())).toMatchObject({ ok: true });
    expect(load(both, signed(operator))).toMatchObject({ ok: true });
  });

  it("refuses trust anchors on a kernel that does not declare them, which would ignore them", () => {
    const undeclared = withModule(
      undeclaredModule(),
      join(KERNEL_DIR, "keys/policy-bundle-jwks.json"),
    );
    // Still a working engine on its pinned keys.
    expect(PolicyKernelEngine.load(undeclared).trustedKids).toEqual([PRODUCTION_KID]);
    expect(() => PolicyKernelEngine.load(undeclared, anchors)).toThrow(
      new PolicyKernelUnavailable("EDGE_KERNEL_TRUST_ANCHORS_UNSUPPORTED"),
    );
    // A loader that cannot say what its module declares (0.2.0's) is refused too.
    const withoutStatic = (specifier: string): unknown => {
      const loaded = real(specifier) as Record<string, unknown>;
      if (specifier.endsWith("/package.json")) return loaded;
      const Kernel = class extends (loaded["PolicyKernel"] as new (
        ...args: unknown[]
      ) => object) {};
      Object.defineProperty(Kernel, "capabilities", { value: undefined });
      return { ...loaded, PolicyKernel: Kernel };
    };
    expect(() => PolicyKernelEngine.load(withoutStatic, anchors)).toThrow(
      new PolicyKernelUnavailable("EDGE_KERNEL_TRUST_ANCHORS_UNSUPPORTED"),
    );
  });

  it("refuses trust anchors the kernel itself refuses, never falling back to the pinned keys", () => {
    for (const set of [{ keys: [] }, { keys: [operator.jwk, operator.jwk] }]) {
      expect(() => PolicyKernelEngine.load(undefined, set)).toThrow(
        new PolicyKernelUnavailable("EDGE_KERNEL_TRUST_ANCHORS_REFUSED"),
      );
    }
  });

  it("refuses a missing package and any other release", () => {
    const missing = (): never => {
      throw new Error("Cannot find module");
    };
    expect(() => PolicyKernelEngine.load(missing)).toThrow(
      new PolicyKernelUnavailable("EDGE_KERNEL_MISSING"),
    );
    const other = (specifier: string): unknown =>
      specifier.endsWith("/package.json") ? { version: "0.2.0" } : real(specifier);
    expect(() => PolicyKernelEngine.load(other)).toThrow(
      new PolicyKernelUnavailable("EDGE_KERNEL_VERSION"),
    );
    const unreadable = (specifier: string): unknown =>
      specifier.endsWith("/package.json")
        ? { version: POLICY_KERNEL_VERSION }
        : { KERNEL_WASM_PATH: "/nonexistent/policy_kernel.wasm", PINNED_JWKS_PATH: "/nonexistent" };
    expect(() => PolicyKernelEngine.load(unreadable)).toThrow(
      new PolicyKernelUnavailable("EDGE_KERNEL_MISSING"),
    );
  });
});

describe("EdgeRuntime on the kernel engine", () => {
  /** `env` over an edge deployment on the kernel; a variable given as undefined is left unset. */
  function runtime(
    env: Record<string, string | undefined>,
    options: Partial<EdgeRuntimeOptions> = {},
    lines: string[] = [],
  ) {
    const directory = mkdtempSync(join(tmpdir(), "edge-runtime-kernel-"));
    const bundle = join(directory, "bundle.jws");
    writeFileSync(bundle, "placed.by.operator");
    const full = Object.fromEntries(
      Object.entries({
        ...offlineEnvironment(),
        EXECUTOR_DECISION_AUTHORITY: "edge",
        EXECUTOR_EDGE_ENGINE: "kernel",
        EXECUTOR_EDGE_ORG_ID: "org-synthetic",
        EXECUTOR_EDGE_SINGLE_REPLICA: "true",
        EXECUTOR_EDGE_BUNDLE_SOURCE: "file",
        EXECUTOR_EDGE_BUNDLE_FILE: bundle,
        ...env,
      }).filter((entry): entry is [string, string] => entry[1] !== undefined),
    );
    const config = ExecutorConfigLoader.load(full);
    const events = collectedEvents(lines);
    return EdgeRuntime.create({
      config,
      secrets: openSecrets(full, config, events),
      apiKey: () => "synthetic-api-key",
      fetch: (async () => new Response("", { status: 404 })) as typeof fetch,
      events,
      chain: new HashChain(EVIDENCE_STREAM),
      write: () => undefined,
      loadModule: () => {
        throw new Error("the module host is not the selected engine");
      },
      ...options,
    });
  }

  it("decides on the kernel, never on a module file", () => {
    const kernel = new KernelEdgeEngine({
      create: () => PolicyKernelTesting.create(),
      jwks: PolicyKernelTesting.jwks(),
    });
    const edge = runtime({}, { loadKernel: () => kernel });
    expect(edge?.module).toBe(kernel);
    edge?.stop();
    const published = runtime({});
    expect(published?.module).toBeInstanceOf(KernelEdgeEngine);
    expect(published?.module.abiVersion).toBe(12);
    published?.stop();
  });

  it("refuses to start, naming the engine setting, when the kernel cannot be built", () => {
    expect(() =>
      runtime(
        {},
        {
          loadKernel: () => {
            throw new PolicyKernelUnavailable("EDGE_KERNEL_MISSING");
          },
        },
      ),
    ).toThrow("CONFIG_INVALID: EXECUTOR_EDGE_ENGINE (EDGE_KERNEL_MISSING)");
    expect(() =>
      runtime(
        {},
        {
          loadKernel: () => {
            throw new EdgeModuleError("EDGE_MODULE_ABI_UNSUPPORTED");
          },
        },
      ),
    ).toThrow("CONFIG_INVALID: EXECUTOR_EDGE_ENGINE (EDGE_MODULE_ABI_UNSUPPORTED)");
    expect(() =>
      runtime(
        {},
        {
          loadKernel: () => {
            throw new TypeError("unexpected");
          },
        },
      ),
    ).toThrow("CONFIG_INVALID: EXECUTOR_EDGE_ENGINE (EDGE_MODULE_INVALID)");
  });

  /** The lines of one event the runtime logged at start. */
  function events(lines: string[], event: string): Record<string, unknown>[] {
    return lines
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .filter((line) => line["event"] === event);
  }

  it("decides on the kernel when the deployment names no engine, with no deprecation line", () => {
    const lines: string[] = [];
    const edge = runtime({ EXECUTOR_EDGE_ENGINE: undefined }, {}, lines);
    expect(edge?.module).toBeInstanceOf(KernelEdgeEngine);
    edge?.stop();
    expect(events(lines, "EDGE_KERNEL_TRUST")).toHaveLength(1);
    expect(events(lines, "EDGE_ENGINE_DEPRECATED")).toEqual([]);
  });

  it("refuses to start on the default engine when the kernel cannot be loaded: never the module host", () => {
    const loadModule = vi.fn(() => EdgeModule.fromFile(TESTING_WASM_PATH));
    for (const code of ["EDGE_KERNEL_MISSING", "EDGE_KERNEL_VERSION"] as const) {
      expect(() =>
        runtime(
          { EXECUTOR_EDGE_ENGINE: undefined },
          {
            loadModule,
            loadKernel: () => {
              throw new PolicyKernelUnavailable(code);
            },
          },
        ),
      ).toThrow(`CONFIG_INVALID: EXECUTOR_EDGE_ENGINE (${code})`);
    }
    // The published loader, with the package unresolvable.
    expect(() =>
      runtime(
        { EXECUTOR_EDGE_ENGINE: undefined },
        {
          loadModule,
          loadKernel: (trustAnchors) =>
            PolicyKernelEngine.load(() => {
              throw new Error("Cannot find module '@decionis/policy-kernel'");
            }, trustAnchors),
        },
      ),
    ).toThrow("CONFIG_INVALID: EXECUTOR_EDGE_ENGINE (EDGE_KERNEL_MISSING)");
    expect(loadModule).not.toHaveBeenCalled();
  });

  it("keeps the agentsafe engine when the deployment names it, and logs its deprecation once", () => {
    const lines: string[] = [];
    const loadKernel = vi.fn(() => {
      throw new PolicyKernelUnavailable("EDGE_KERNEL_MISSING");
    });
    const edge = runtime(
      { EXECUTOR_EDGE_ENGINE: "agentsafe", EXECUTOR_EDGE_WASM_PATH: "/opt/edge/core.wasm" },
      { loadModule: () => EdgeModule.fromFile(TESTING_WASM_PATH), loadKernel },
      lines,
    );
    expect(edge?.module).toBeInstanceOf(EdgeModule);
    edge?.stop();
    expect(loadKernel).not.toHaveBeenCalled();
    expect(events(lines, "EDGE_ENGINE_DEPRECATED")).toEqual([
      expect.objectContaining({
        event: "EDGE_ENGINE_DEPRECATED",
        engine: "agentsafe",
        setting: "EXECUTOR_EDGE_ENGINE",
        inferred: false,
        replacement: "kernel",
      }),
    ]);
    expect(events(lines, "EDGE_KERNEL_TRUST")).toEqual([]);
  });

  it("infers the agentsafe engine from a module file with no engine named, and says so", () => {
    const lines: string[] = [];
    const loadKernel = vi.fn(() => {
      throw new PolicyKernelUnavailable("EDGE_KERNEL_MISSING");
    });
    const edge = runtime(
      { EXECUTOR_EDGE_ENGINE: undefined, EXECUTOR_EDGE_WASM_PATH: "/opt/edge/core.wasm" },
      { loadModule: () => EdgeModule.fromFile(TESTING_WASM_PATH), loadKernel },
      lines,
    );
    expect(edge?.module).toBeInstanceOf(EdgeModule);
    edge?.stop();
    expect(loadKernel).not.toHaveBeenCalled();
    expect(events(lines, "EDGE_ENGINE_DEPRECATED")).toEqual([
      expect.objectContaining({
        event: "EDGE_ENGINE_DEPRECATED",
        engine: "agentsafe",
        setting: "EXECUTOR_EDGE_WASM_PATH",
        inferred: true,
        replacement: "kernel",
      }),
    ]);
    // The kernel, named, beside a module file is a contradiction.
    expect(() =>
      runtime({ EXECUTOR_EDGE_ENGINE: "kernel", EXECUTOR_EDGE_WASM_PATH: "/opt/edge/core.wasm" }),
    ).toThrow("CONFIG_INVALID: EXECUTOR_EDGE_WASM_PATH (only with EXECUTOR_EDGE_ENGINE=agentsafe)");
  });

  it("in the single executable, which does not carry the kernel, says what to do instead", () => {
    const missing = () => {
      throw new Error("Cannot find module '@decionis/policy-kernel'");
    };
    expect(() => PolicyKernelEngine.load(missing, null, true)).toThrow(
      new PolicyKernelUnavailable("EDGE_KERNEL_NOT_IN_EXECUTABLE"),
    );
    expect(() => PolicyKernelEngine.load(missing, null, false)).toThrow(
      new PolicyKernelUnavailable("EDGE_KERNEL_MISSING"),
    );
    // Outside the executable's bundle, the build's marker is absent.
    expect(PolicyKernelEngine.inExecutable()).toBe(false);
    expect(() =>
      runtime(
        { EXECUTOR_EDGE_ENGINE: undefined },
        { loadKernel: (trustAnchors) => PolicyKernelEngine.load(missing, trustAnchors, true) },
      ),
    ).toThrow(
      "CONFIG_INVALID: EXECUTOR_EDGE_ENGINE (EDGE_KERNEL_NOT_IN_EXECUTABLE: the single executable does not carry @decionis/policy-kernel; set EXECUTOR_EDGE_ENGINE=agentsafe with EXECUTOR_EDGE_WASM_PATH, or run the npm package or the container image)",
    );
  });

  /** The trust line the runtime logs at start. */
  function trustLines(lines: string[]): Record<string, unknown>[] {
    return lines
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .filter((line) => line["event"] === "EDGE_KERNEL_TRUST");
  }

  function anchorFile(contents: unknown): string {
    const path = join(mkdtempSync(join(tmpdir(), "edge-runtime-anchors-")), "bundle-jwks.json");
    writeFileSync(path, typeof contents === "string" ? contents : JSON.stringify(contents));
    return path;
  }

  it("logs the pinned keys once at start, with the kernel release: kids only", () => {
    const lines: string[] = [];
    const edge = runtime({}, {}, lines);
    edge?.stop();
    expect(trustLines(lines)).toEqual([
      expect.objectContaining({
        event: "EDGE_KERNEL_TRUST",
        source: "pinned",
        kernel_version: POLICY_KERNEL_VERSION,
        kids: [PRODUCTION_KID],
      }),
    ]);
    expect(trustLines(lines)[0]).not.toHaveProperty("path");
  });

  it("trusts an operator's JWKS file in place of the pinned keys, and logs its path and kids", () => {
    const path = anchorFile(anchors);
    const given: unknown[] = [];
    const lines: string[] = [];
    const edge = runtime(
      { EXECUTOR_EDGE_BUNDLE_JWKS_PATH: path },
      {
        loadKernel: (trustAnchors) => {
          given.push(trustAnchors);
          return PolicyKernelEngine.load(undefined, trustAnchors);
        },
      },
      lines,
    );
    expect(given).toEqual([anchors]);
    expect(edge?.module).toBeInstanceOf(KernelEdgeEngine);
    expect(load(edge?.module as KernelEdgeEngine, signed(operator))).toMatchObject({ ok: true });
    edge?.stop();
    expect(trustLines(lines)).toEqual([
      expect.objectContaining({
        event: "EDGE_KERNEL_TRUST",
        source: "trust_anchors",
        kernel_version: POLICY_KERNEL_VERSION,
        path,
        kids: [operator.kid],
      }),
    ]);
    // Never key material.
    expect(lines.join("\n")).not.toContain(String(operator.jwk["x"]));
    // The published loader, unaided, takes the same file.
    const published = runtime({ EXECUTOR_EDGE_BUNDLE_JWKS_PATH: path });
    expect(load(published?.module as KernelEdgeEngine, signed(operator))).toMatchObject({
      ok: true,
    });
    published?.stop();
  });

  it("refuses to start on a missing or unusable JWKS file, never trusting the pinned keys instead", () => {
    const refusal = (path: string): string =>
      `CONFIG_INVALID: EXECUTOR_EDGE_BUNDLE_JWKS_PATH (${path})`;
    expect(() =>
      runtime({ EXECUTOR_EDGE_BUNDLE_JWKS_PATH: "/nonexistent/bundle-jwks.json" }),
    ).toThrow(refusal("no such file"));
    for (const [contents, reason] of [
      ["{ broken", "not JSON"],
      [{ keys: [] }, "no keys"],
      [{ keys: [operator.jwk, operator.jwk] }, "key 2 (operator-policy-bundle-1): duplicate kid"],
      [
        { keys: [{ ...operator.jwk, kty: "RSA" }] },
        "key 1 (operator-policy-bundle-1): only OKP/Ed25519 keys are accepted",
      ],
    ] as const) {
      const lines: string[] = [];
      let built = false;
      expect(() =>
        runtime(
          { EXECUTOR_EDGE_BUNDLE_JWKS_PATH: anchorFile(contents) },
          {
            loadKernel: () => {
              built = true;
              throw new Error("the kernel is not built on a refused file");
            },
          },
          lines,
        ),
      ).toThrow(refusal(reason));
      expect(built).toBe(false);
      expect(trustLines(lines)).toEqual([]);
    }
  });

  it("names the JWKS variable when the kernel cannot take, or refuses, the anchors", () => {
    const path = anchorFile(anchors);
    for (const code of [
      "EDGE_KERNEL_TRUST_ANCHORS_UNSUPPORTED",
      "EDGE_KERNEL_TRUST_ANCHORS_REFUSED",
    ] as const) {
      expect(() =>
        runtime(
          { EXECUTOR_EDGE_BUNDLE_JWKS_PATH: path },
          {
            loadKernel: () => {
              throw new PolicyKernelUnavailable(code);
            },
          },
        ),
      ).toThrow(`CONFIG_INVALID: EXECUTOR_EDGE_BUNDLE_JWKS_PATH (${code})`);
    }
    // A kernel module without the capability, through the published loader.
    const undeclared = withModule(
      undeclaredModule(),
      join(KERNEL_DIR, "keys/policy-bundle-jwks.json"),
    );
    expect(() =>
      runtime(
        { EXECUTOR_EDGE_BUNDLE_JWKS_PATH: path },
        { loadKernel: (trustAnchors) => PolicyKernelEngine.load(undeclared, trustAnchors) },
      ),
    ).toThrow(
      "CONFIG_INVALID: EXECUTOR_EDGE_BUNDLE_JWKS_PATH (EDGE_KERNEL_TRUST_ANCHORS_UNSUPPORTED)",
    );
  });
});
