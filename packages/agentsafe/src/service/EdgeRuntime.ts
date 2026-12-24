import { randomUUID } from "node:crypto";
import { join } from "node:path";
import {
  EdgeBundleManager,
  EdgeModule,
  EdgeModuleError,
  FileBundleSource,
  KernelEdgeEngine,
  LocalGrants,
  UrlBundleSource,
  type EdgeBundleSource,
  type EdgeDecisionRecord,
  type EdgeEngine,
  type JsonValue,
  type KernelJwks,
  type LocalFinalizationRecord,
  type ReplayStore,
} from "@decionis/agent-safe-pipeline";
import type { HashChain } from "../audit/HashChain.js";
import type { LineWriter } from "../audit/LineAuditSink.js";
import type { EdgeConfig, EdgeVariablePrefix } from "../config/EdgeConfigLoader.js";
import { BundleTrustAnchors, BundleTrustAnchorsInvalid } from "../edge/BundleTrustAnchors.js";
import type { OwnPolicySettings } from "../gateway/GatewayConfig.js";
import { EdgeLicence } from "../edge/EdgeLicence.js";
import {
  POLICY_KERNEL_VERSION,
  PolicyKernelEngine,
  PolicyKernelUnavailable,
} from "../edge/PolicyKernelEngine.js";
import { memoryReplay, postgresReplay, type EdgeReplay, type LoadPg } from "../edge/EdgeReplay.js";
import { FileEntitlementSource, UrlEntitlementSource } from "../edge/Entitlement.js";
import {
  buildNativeRecord,
  nativeRecordKey,
  NativeRecordError,
  type NativeRecordKey,
} from "../edge/NativeRecord.js";
import { NativeRecordFederator } from "../edge/NativeRecordFederator.js";
import { NativeRecordOutbox, OutboxError } from "../edge/NativeRecordOutbox.js";
import {
  FileUsageDelivery,
  UrlUsageDelivery,
  UsageMeter,
  type UsageDelivery,
} from "../edge/UsageMeter.js";
import { usageSigningKey, type UsageSigningKey } from "../edge/UsageReport.js";
import type { FetchLike } from "../handlers/HandlerRegistration.js";
import { RequestContext } from "../http/RequestContext.js";
import type { SecurityEvents } from "../incident/SecurityEvents.js";
import type { SecretStore } from "../secrets/SecretStore.js";

/**
 * What the runtime reads of its host's configuration: the executor's and the
 * gateway's both carry it. The prefix names the variables a refusal and the
 * secret store use (`EXECUTOR_EDGE_*` or `AGENTSAFE_EDGE_*`).
 */
export interface EdgeRuntimeConfig {
  readonly edge: EdgeConfig | null;
  readonly authority: { readonly baseUrl: string; readonly allowInsecureLoopback: boolean };
  readonly evidence: { readonly journalDir: string | null; readonly checkpointLines: number };
}

export interface EdgeRuntimeOptions {
  readonly config: EdgeRuntimeConfig;
  /** The variables the settings came from; `EXECUTOR_EDGE` when absent. */
  readonly prefix?: EdgeVariablePrefix;
  /** The setting that names the journal directory; `EXECUTOR_JOURNAL_DIR` when absent. */
  readonly journalSetting?: string;
  /** Where the replay store's connection string and the usage-report and record keys are read from. */
  readonly secrets: SecretStore;
  /** The organisation's Decionis key, read at the moment of each bundle fetch. */
  readonly apiKey: () => string;
  /** The guarded fetch: a bundle comes from the authority's origin, and nowhere else. */
  readonly fetch: FetchLike;
  readonly events: SecurityEvents;
  /** The executor's evidence chain, and the writer its audit lines go through. */
  readonly chain: HashChain;
  readonly write: LineWriter;
  /** Loads the module; the configured file unless a test hands in its own. */
  readonly loadModule?: (path: string) => EdgeModule;
  /**
   * Builds the `kernel` engine, with the operator's trust anchors in place of
   * the pinned keys when given; `@decionis/policy-kernel` unless a test hands
   * in its own.
   */
  readonly loadKernel?: (trustAnchors: KernelJwks | null) => EdgeEngine;
  /** Loads `pg` for the Postgres replay store; the installed package unless a test hands in its own. */
  readonly loadPg?: LoadPg;
  readonly clock?: () => number;
  /**
   * Your own policy: a bundle you signed, trusted through your own keys, with
   * no Decionis licence involved. No usage is counted or reported and no
   * entitlement is read, so no licence warning is ever raised. A refusal
   * names the setting you gave (`--policy-bundle`, `--trust-jwks`, the
   * file's key or the variable).
   */
  readonly ownPolicy?: OwnPolicySettings;
}

const prefix = (options: EdgeRuntimeOptions): EdgeVariablePrefix =>
  options.prefix ?? "EXECUTOR_EDGE";

/** How often usage reports are attempted, the entitlement re-read and lapsed claims removed. */
const TICK_MS = 3_600_000;

/**
 * The long-lived half of the edge authority: the module, the bundle it holds,
 * the local grants, the replay store, the usage meter and the licence check.
 * It outlives a rebuild of the authority clients, so a rotated Presence
 * credential neither reloads the module nor forgets which intents have run.
 */
export class EdgeRuntime {
  /** The engine that decides: AgentSafe's own module host, or the policy kernel. */
  public readonly module: EdgeEngine;
  public readonly bundles: EdgeBundleManager;
  public readonly grants: LocalGrants;
  public readonly replay: ReplayStore;
  public readonly usage: UsageMeter;
  public readonly licence: EdgeLicence;
  public readonly onUnavailable: "hosted" | "block";
  public readonly clock: () => number;
  private readonly shared: EdgeReplay;
  private timer: ReturnType<typeof setInterval> | null = null;
  /** Why the last bundle load failed, for your own policy's refusal to start. */
  private bundleFailure: string | null = null;
  /** Native-record federation, when the configuration asks for it. */
  private readonly records: {
    readonly outbox: NativeRecordOutbox;
    readonly federator: NativeRecordFederator;
    readonly key: () => NativeRecordKey;
    readonly tenant: string;
    readonly company: string;
    readonly intervalMs: number;
    timer: ReturnType<typeof setInterval> | null;
  } | null;

  private constructor(
    private readonly options: EdgeRuntimeOptions,
    module: EdgeEngine,
    source: EdgeBundleSource,
    key: (() => UsageSigningKey) | null,
    recordKey: (() => NativeRecordKey) | null,
  ) {
    const { config, events } = options;
    const edge = config.edge;
    if (edge === null) throw new Error("EDGE_NOT_CONFIGURED");
    this.module = module;
    this.clock = options.clock ?? Date.now;
    this.onUnavailable = edge.onUnavailable;
    this.grants = new LocalGrants(this.clock);
    this.shared =
      edge.replay.store === "memory"
        ? memoryReplay()
        : postgresReplay({
            databaseUrl: () =>
              options.secrets
                .get(`${prefix(options)}_REPLAY_DATABASE_URL`)
                .use((value) => value.toString("utf8").trim()),
            namespace: edge.orgId,
            table: edge.replay.table,
            clock: this.clock,
            ...(options.loadPg === undefined ? {} : { load: options.loadPg }),
          });
    this.replay = this.shared.store;
    this.bundles = new EdgeBundleManager({
      module,
      source,
      orgId: edge.orgId,
      refreshSeconds: edge.refreshSeconds,
      clock: this.clock,
      onEvent: (event) => {
        if (event.event === "EDGE_BUNDLE_REFRESH_FAILED") this.bundleFailure = event.code;
        events.emit(event);
      },
    });
    const url = edge.bundle.source === "url";
    const delivery: UsageDelivery | null = url
      ? new UrlUsageDelivery({
          baseUrl: config.authority.baseUrl,
          apiKey: options.apiKey,
          fetch: options.fetch,
        })
      : edge.usage.reportDir === null
        ? null
        : new FileUsageDelivery(edge.usage.reportDir);
    this.usage = new UsageMeter({
      orgId: edge.orgId,
      chain: options.chain,
      installationId: edge.usage.installationId,
      stateDir:
        config.evidence.journalDir === null ? null : join(config.evidence.journalDir, "edge"),
      checkpointLines: config.evidence.checkpointLines,
      events,
      key,
      delivery,
      clock: this.clock,
    });
    this.licence = new EdgeLicence({
      source: url
        ? new UrlEntitlementSource({
            baseUrl: config.authority.baseUrl,
            apiKey: options.apiKey,
            fetch: options.fetch,
          })
        : new FileEntitlementSource(edge.entitlement.file, edge.entitlement.jwksFile),
      meter: this.usage,
      orgId: edge.orgId,
      events,
      clock: this.clock,
    });
    this.records = null;
    if (edge.records.mode === "federate" && recordKey !== null) {
      // The configuration required a journal for this; the queue lives beside the tally.
      const directory = join(config.evidence.journalDir ?? "", "edge");
      let outbox: NativeRecordOutbox;
      try {
        outbox = new NativeRecordOutbox(
          directory,
          edge.records.installationId,
          edge.records.company,
        );
      } catch (error) {
        const code = error instanceof OutboxError ? error.code : "EDGE_RECORDS_OUTBOX_UNREADABLE";
        throw new Error(
          `CONFIG_INVALID: ${options.journalSetting ?? "EXECUTOR_JOURNAL_DIR"} (${code})`,
        );
      }
      this.records = {
        outbox,
        federator: new NativeRecordFederator({
          baseUrl: config.authority.baseUrl,
          installationId: edge.records.installationId,
          apiKey: options.apiKey,
          fetch: options.fetch,
          outbox,
          events,
          clock: this.clock,
        }),
        key: recordKey,
        tenant: edge.records.tenant,
        company: edge.records.company,
        intervalMs: edge.records.intervalSeconds * 1_000,
        timer: null,
      };
      // The kid registered with the installation in Decionis.
      events.emit({
        event: "EDGE_RECORDS_KEY_LOADED",
        kid: recordKey().kid,
        installation_id: edge.records.installationId,
      });
    }
    if (key !== null) {
      // The kid an operator registers as a `usage_report` provider key.
      events.emit({
        event: "EDGE_USAGE_KEY_LOADED",
        kid: key().kid,
        installation_id: this.usage.installationId,
      });
    }
  }

  /**
   * The runtime the configuration asks for, or null for a hosted deployment.
   * A module that cannot be read, is not WebAssembly, or is outside ABI 3 to 12, and a
   * usage-report key that is not an Ed25519 private key, are refusals to
   * start that name the variable and the reason, never a deployment that
   * quietly decides hosted instead.
   */
  public static create(options: EdgeRuntimeOptions): EdgeRuntime | null {
    const edge = options.config.edge;
    if (edge === null) return null;
    const anchors = edge.engine === "kernel" ? EdgeRuntime.trustAnchors(options, edge) : null;
    const module = EdgeRuntime.engine(options, edge.engine, edge.wasmPath, anchors);
    let key: (() => UsageSigningKey) | null = null;
    if (edge.usage.signing) {
      // Read at each use, so a rotated key file is followed; checked once here.
      key = (): UsageSigningKey =>
        usageSigningKey(
          options.secrets
            .get(`${prefix(options)}_USAGE_SIGNING_KEY`)
            .use((value) => value.toString("utf8")),
          edge.usage.keyId,
        );
      try {
        key();
      } catch {
        throw new Error(
          `CONFIG_INVALID: ${prefix(options)}_USAGE_SIGNING_KEY (not an Ed25519 key)`,
        );
      }
    }
    let recordKey: (() => NativeRecordKey) | null = null;
    if (edge.records.mode === "federate") {
      const keyId = edge.records.keyId;
      // Read at each use, so a rotated key file is followed; checked once here.
      recordKey = (): NativeRecordKey =>
        nativeRecordKey(
          options.secrets
            .get(`${prefix(options)}_RECORDS_SIGNING_KEY`)
            .use((value) => value.toString("utf8")),
          keyId,
        );
      try {
        recordKey();
      } catch {
        throw new Error(
          `CONFIG_INVALID: ${prefix(options)}_RECORDS_SIGNING_KEY (not an Ed25519 key)`,
        );
      }
    }
    const source: EdgeBundleSource =
      edge.bundle.source === "file"
        ? new FileBundleSource(edge.bundle.file)
        : new UrlBundleSource({
            baseUrl: options.config.authority.baseUrl,
            apiKey: options.apiKey,
            allowInsecureLoopback: options.config.authority.allowInsecureLoopback,
            fetch: options.fetch as typeof fetch,
            // Decionis refuses a bundle this module cannot read rather than signing it.
            abi: module.abiVersion,
          });
    const runtime = new EdgeRuntime(options, module, source, key, recordKey);
    if (edge.engine === "agentsafe") {
      // Once, at start: the engine `kernel` replaces, and what chose it.
      options.events.emit({
        event: "EDGE_ENGINE_DEPRECATED",
        engine: "agentsafe",
        setting: `${prefix(options)}_${edge.engineInferred ? "WASM_PATH" : "ENGINE"}`,
        inferred: edge.engineInferred,
        replacement: "kernel",
      });
    }
    if (edge.engine === "kernel") {
      // Once, at start: which keys a bundle must be signed with. Kids only.
      options.events.emit(
        anchors === null
          ? {
              event: "EDGE_KERNEL_TRUST",
              source: "pinned",
              kernel_version: POLICY_KERNEL_VERSION,
              kids: module instanceof KernelEdgeEngine ? [...module.trustedKids] : [],
            }
          : {
              event: "EDGE_KERNEL_TRUST",
              source: "trust_anchors",
              kernel_version: POLICY_KERNEL_VERSION,
              path: anchors.path,
              kids: [...anchors.kids],
            },
      );
    }
    return runtime;
  }

  /**
   * The operator's trust anchors for the `kernel` engine, read once, at
   * start, or null for the kernel's pinned keys. A file that cannot be read
   * or is not a usable set refuses the start, naming the variable and the
   * reason: never the pinned keys instead.
   */
  private static trustAnchors(
    options: EdgeRuntimeOptions,
    edge: EdgeConfig,
  ): BundleTrustAnchors | null {
    if (edge.bundleJwksPath === null) return null;
    try {
      return BundleTrustAnchors.read(edge.bundleJwksPath);
    } catch (error) {
      const reason = error instanceof BundleTrustAnchorsInvalid ? error.reason : "unreadable";
      const setting = options.ownPolicy?.jwks ?? `${prefix(options)}_BUNDLE_JWKS_PATH`;
      throw new Error(`CONFIG_INVALID: ${setting} (${reason})`);
    }
  }

  /**
   * The engine the configuration names (`kernel` when it names none), or a
   * refusal to start naming the variable that selects it and why: never a
   * deployment that quietly decides with the other engine or hosted instead.
   * A kernel that cannot be loaded is `CONFIG_INVALID: *_EDGE_ENGINE (code)`,
   * whether the engine was named or is the default.
   */
  private static engine(
    options: EdgeRuntimeOptions,
    engine: "agentsafe" | "kernel",
    wasmPath: string,
    anchors: BundleTrustAnchors | null,
  ): EdgeEngine {
    if (engine === "kernel") {
      try {
        return (
          options.loadKernel ?? ((trustAnchors) => PolicyKernelEngine.load(undefined, trustAnchors))
        )(anchors?.jwks ?? null);
      } catch (error) {
        // Anchors the kernel cannot take, or refuses, are the anchors' setting to
        // name; with your own policy, the setting you gave, and the kernel's
        // absence is your policy's to name, since only the kernel decides it.
        const own = options.ownPolicy;
        const anchorsRefused = error instanceof PolicyKernelUnavailable && error.trustAnchors;
        const setting = anchorsRefused
          ? (own?.jwks ?? `${prefix(options)}_BUNDLE_JWKS_PATH`)
          : (own?.bundle ?? `${prefix(options)}_ENGINE`);
        const code =
          error instanceof PolicyKernelUnavailable || error instanceof EdgeModuleError
            ? error.code
            : "EDGE_MODULE_INVALID";
        // The single executable does not carry the kernel: say what to do instead.
        const detail =
          code !== "EDGE_KERNEL_NOT_IN_EXECUTABLE"
            ? code
            : own !== undefined
              ? `${code}: the single executable does not carry @decionis/policy-kernel, which decides your own policy; run the npm package (npx @decionis/agentsafe) or the container image`
              : `${code}: the single executable does not carry @decionis/policy-kernel; set ${prefix(options)}_ENGINE=agentsafe with ${prefix(options)}_WASM_PATH, or run the npm package or the container image`;
        throw new Error(`CONFIG_INVALID: ${setting} (${detail})`);
      }
    }
    try {
      return (options.loadModule ?? EdgeModule.fromFile)(wasmPath);
    } catch (error) {
      const code = error instanceof EdgeModuleError ? error.code : "EDGE_MODULE_INVALID";
      throw new Error(`CONFIG_INVALID: ${prefix(options)}_WASM_PATH (${code})`);
    }
  }

  /**
   * Links one local decision, or a local attempt's outcome, on the evidence
   * chain. A decision is counted as its line is written, with the sequence
   * and hash that line carries, so the count is the chain's own.
   *
   * With federation on, a decision is also a signed native record, made
   * before its line (a record that cannot be made leaves no line) and queued
   * on disk after it. Either failing throws, and the authority then refuses
   * the decision: one that cannot be recorded is not made.
   */
  public record(record: EdgeDecisionRecord | LocalFinalizationRecord): void {
    // The record holds identifiers, codes and digests only; copied as JSON so
    // the chain links exactly what the line will say.
    const fields = JSON.parse(JSON.stringify(record)) as Record<string, JsonValue>;
    const at = new Date(this.clock()).toISOString();
    const chain = this.options.chain;
    const native = record.event === "EDGE_DECISION" ? this.nativeRecord(record, at) : null;
    chain.link(
      { at, ...fields, caller_principal: RequestContext.current()?.principal ?? null },
      (line) => {
        this.options.write(line);
        if (record.event !== "EDGE_DECISION") return;
        if (this.options.ownPolicy !== undefined) return;
        this.usage.observe({
          at,
          mode: record.mode,
          verdict: record.verdict,
          delegated: record.delegated,
          jti: record.jti,
          seq: chain.head.seq,
          hash: chain.head.hash,
        });
      },
    );
    if (native === null || this.records === null) return;
    try {
      this.records.outbox.append(native.record, native.digest);
    } catch (error) {
      this.options.events.emit({
        event: "EDGE_RECORD_UNAVAILABLE",
        code: "EDGE_RECORD_NOT_QUEUED",
      });
      throw error;
    }
  }

  /** The decision's signed native record, chained on the queue's head; null without federation. */
  private nativeRecord(
    decision: Extract<EdgeDecisionRecord, { readonly event: "EDGE_DECISION" }>,
    at: string,
  ): ReturnType<typeof buildNativeRecord> | null {
    const records = this.records;
    if (records === null) return null;
    try {
      return buildNativeRecord({
        decision,
        decidedAt: at,
        tenant: records.tenant,
        company: records.company,
        prev: records.outbox.head,
        key: records.key(),
        recordId: randomUUID(),
      });
    } catch (error) {
      const code = error instanceof NativeRecordError ? error.code : "EDGE_RECORD_KEY_UNAVAILABLE";
      this.options.events.emit({ event: "EDGE_RECORD_UNAVAILABLE", code });
      throw error;
    }
  }

  /** One federation round: never throws, and touches no decision. */
  public async federate(): Promise<void> {
    await this.records?.federator.drain();
  }

  /**
   * The replay store first: a shared store that cannot be reached is a
   * refusal to start, since nothing could be run once. Then the first
   * bundle fetch, the first usage report and licence check, and the hourly
   * schedule for both and for removing lapsed claims.
   */
  public async start(): Promise<void> {
    try {
      await this.shared.ready();
    } catch (error) {
      const code =
        error instanceof Error && error.message === "REPLAY_DRIVER_MISSING"
          ? "REPLAY_DRIVER_MISSING"
          : "REPLAY_STORE_UNAVAILABLE";
      throw new Error(`CONFIG_INVALID: ${prefix(this.options)}_REPLAY_DATABASE_URL (${code})`);
    }
    await this.bundles.start();
    // Your own policy has no one to ask: a bundle that cannot be used is a
    // refusal to start, naming why, never a gateway that refuses everything.
    const own = this.options.ownPolicy;
    if (own !== undefined && this.bundles.current(this.clock()) === null) {
      this.bundles.stop();
      throw new Error(
        `CONFIG_INVALID: ${own.bundle} (${this.bundleFailure ?? "EDGE_BUNDLE_UNAVAILABLE"})`,
      );
    }
    await this.tick();
    this.timer = setInterval(() => void this.tick(), TICK_MS);
    this.timer.unref();
    const records = this.records;
    if (records !== null) {
      // Not awaited: a slow Decionis never holds the start.
      void this.federate();
      records.timer = setInterval(() => void this.federate(), records.intervalMs);
      records.timer.unref();
    }
  }

  /** One round of housekeeping. Never throws, and touches no decision. */
  public async tick(): Promise<void> {
    if (this.options.ownPolicy === undefined) {
      await this.usage.report();
      await this.licence.check();
    }
    await this.shared.cleanup().catch(() => {
      this.options.events.emit({ event: "EDGE_REPLAY_CLEANUP_FAILED" });
    });
  }

  public stop(): void {
    if (this.timer !== null) clearInterval(this.timer);
    this.timer = null;
    if (this.records !== null) {
      if (this.records.timer !== null) clearInterval(this.records.timer);
      this.records.timer = null;
      this.records.outbox.close();
    }
    this.bundles.stop();
    this.usage.stop();
    void this.shared.close().catch(() => undefined);
  }
}
