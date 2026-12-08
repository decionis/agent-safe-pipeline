import { mkdtempSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EdgeModuleError, KernelEdgeEngine } from "@decionis/agent-safe-pipeline";
import { PolicyKernelTesting } from "@decionis/policy-kernel/testing";
import { describe, expect, it } from "vitest";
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

describe("PolicyKernelEngine", () => {
  it("is the pinned @decionis/policy-kernel release, at ABI 12", () => {
    const engine = PolicyKernelEngine.load();
    expect(engine).toBeInstanceOf(KernelEdgeEngine);
    expect(engine.abiVersion).toBe(12);
    expect(POLICY_KERNEL_VERSION).toBe(
      (real("@decionis/policy-kernel/package.json") as { version: string }).version,
    );
  });

  it("refuses a missing package and any other release", () => {
    const missing = (): never => {
      throw new Error("Cannot find module");
    };
    expect(() => PolicyKernelEngine.load(missing)).toThrow(
      new PolicyKernelUnavailable("EDGE_KERNEL_MISSING"),
    );
    const other = (specifier: string): unknown =>
      specifier.endsWith("/package.json") ? { version: "0.3.0" } : real(specifier);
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
  function runtime(env: Record<string, string>, options: Partial<EdgeRuntimeOptions> = {}) {
    const directory = mkdtempSync(join(tmpdir(), "edge-runtime-kernel-"));
    const bundle = join(directory, "bundle.jws");
    writeFileSync(bundle, "placed.by.operator");
    const full: Record<string, string> = {
      ...offlineEnvironment(),
      EXECUTOR_DECISION_AUTHORITY: "edge",
      EXECUTOR_EDGE_ENGINE: "kernel",
      EXECUTOR_EDGE_ORG_ID: "org-synthetic",
      EXECUTOR_EDGE_SINGLE_REPLICA: "true",
      EXECUTOR_EDGE_BUNDLE_SOURCE: "file",
      EXECUTOR_EDGE_BUNDLE_FILE: bundle,
      ...env,
    };
    const config = ExecutorConfigLoader.load(full);
    const events = collectedEvents([]);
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
});
