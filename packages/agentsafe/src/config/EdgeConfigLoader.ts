import { z } from "zod";

/** Edge decisions federated to Decionis as native records, or not at all. */
export type EdgeRecordsConfig =
  | { readonly mode: "off" }
  | {
      readonly mode: "federate";
      /** The native installation the records are registered under: one chain per company. */
      readonly installationId: string;
      readonly tenant: string;
      readonly company: string;
      /** The record key's kid; derived from the key when null. */
      readonly keyId: string | null;
      readonly intervalSeconds: number;
    };

/**
 * What decides at the edge. `kernel` (the default): `@decionis/policy-kernel`,
 * which brings its own module (ABI 12) and its own pinned keys, or the
 * operator's JWKS named by `*_BUNDLE_JWKS_PATH` in their place. `agentsafe`
 * (deprecated, only when named): AgentSafe's own host of the module file
 * named by `*_WASM_PATH`, kept for one release as a fallback: named, or
 * inferred from a module file given with no engine.
 */
export type EdgeEngineName = "agentsafe" | "kernel";

/** The engine a deployment that names none decides with. */
export const DEFAULT_EDGE_ENGINE: EdgeEngineName = "kernel";

/** The edge evaluator's settings; present exactly when the authority decides at the edge. */
export interface EdgeConfig {
  /**
   * What decides: `@decionis/policy-kernel` (the default) or, named by the
   * deployment, AgentSafe's own host (deprecated).
   */
  readonly engine: EdgeEngineName;
  /**
   * True when no engine was named and `agentsafe` was inferred from the
   * module file (`*_WASM_PATH`), as a deployment set up for the old default.
   */
  readonly engineInferred: boolean;
  /**
   * The module file (ABI 3 to 12) for the `agentsafe` engine; the process
   * refuses to start without a valid one. Empty for the `kernel` engine.
   */
  readonly wasmPath: string;
  /**
   * `kernel` engine only: an operator's JWKS file whose keys REPLACE the keys
   * the kernel pins, never merged with them. Read once, at start; a file that
   * cannot be read or is not a usable set refuses the start. Null: the
   * pinned keys.
   */
  readonly bundleJwksPath: string | null;
  /** The Decionis organisation the bundles are issued to (their audience). */
  readonly orgId: string;
  /** `url`: fetched from Decionis with the API key. `file`: placed by an operator, re-read on change. */
  readonly bundle: { readonly source: "url" } | { readonly source: "file"; readonly file: string };
  readonly refreshSeconds: number;
  /** No usable bundle, or a module fault: ask Decionis (`hosted`), or refuse (`block`). */
  readonly onUnavailable: "hosted" | "block";
  /**
   * Where single use is held. `memory` holds within this process and is
   * accepted only when the deployment says it runs one replica; `postgres`
   * is shared by every replica (connection string from the secret store).
   */
  readonly replay:
    | { readonly store: "memory"; readonly singleReplica: true }
    | { readonly store: "postgres"; readonly table: string };
  /** Monthly usage reports. Without a signing key nothing is reported, and the licence check warns. */
  readonly usage: {
    /** The installation (one evidence chain); generated and kept with the tally when null. */
    readonly installationId: string | null;
    readonly signing: boolean;
    readonly keyId: string | null;
    /** `file` source only: where a signed report is written for an operator to upload. */
    readonly reportDir: string | null;
  };
  /**
   * Each decision as a Decionis native record (`decionis.native-record/1`),
   * signed with the installation's Ed25519 key, queued in the journal and
   * sent to Decionis, which seals each into a Decision Dossier. Off unless
   * the deployment asks for it by name.
   */
  readonly records: EdgeRecordsConfig;
  /** `file` source only: the entitlement an operator placed, and the pinned Decionis JWKS. */
  readonly entitlement: {
    readonly file: string | null;
    readonly jwksFile: string | null;
  };
}

/**
 * The variable prefix an edge deployment is configured under: the executor's
 * `EXECUTOR_EDGE_*`, or the gateway's `AGENTSAFE_EDGE_*`. The rules are the
 * same; only the names differ, so a refusal names the variable the operator set.
 */
export type EdgeVariablePrefix = "EXECUTOR_EDGE" | "AGENTSAFE_EDGE";

/** Every setting of native-record federation but the switch itself. */
const RECORDS_SUFFIXES = [
  "RECORDS_TENANT",
  "RECORDS_COMPANY",
  "RECORDS_SIGNING_KEY",
  "RECORDS_SIGNING_KEY_FILE",
  "RECORDS_KEY_ID",
  "RECORDS_INTERVAL_SECONDS",
] as const;

const SUFFIXES = [
  "ENGINE",
  "WASM_PATH",
  "BUNDLE_JWKS_PATH",
  "ORG_ID",
  "BUNDLE_SOURCE",
  "BUNDLE_FILE",
  "REFRESH_SECONDS",
  "ON_UNAVAILABLE",
  "REPLAY_STORE",
  "SINGLE_REPLICA",
  "REPLAY_DATABASE_URL",
  "REPLAY_DATABASE_URL_FILE",
  "REPLAY_TABLE",
  "INSTALLATION_ID",
  "USAGE_SIGNING_KEY",
  "USAGE_SIGNING_KEY_FILE",
  "USAGE_KEY_ID",
  "USAGE_REPORT_DIR",
  "RECORDS",
  ...RECORDS_SUFFIXES,
  "ENTITLEMENT_FILE",
  "JWKS_FILE",
] as const;

const identifier = z.string().trim().min(1).max(200);
const absolutePath = z.string().trim().min(1).max(500).regex(/^\//);
/** A tenant or company as Decionis records it: no surrounding space, no control character. */
const nativeLabel = z
  .string()
  .min(1)
  .max(200)
  .refine(
    (value) =>
      value === value.trim() &&
      [...value].every((character) => {
        const unit = character.charCodeAt(0);
        return unit > 0x1f && unit !== 0x7f;
      }),
  );

/** Each variable's shape; the secrets are located here and read elsewhere, so they have none. */
const SHAPES = {
  ENGINE: z.enum(["agentsafe", "kernel"]),
  WASM_PATH: absolutePath,
  BUNDLE_JWKS_PATH: absolutePath,
  ORG_ID: identifier,
  BUNDLE_SOURCE: z.enum(["url", "file"]),
  BUNDLE_FILE: absolutePath,
  REFRESH_SECONDS: z.coerce.number().int().min(60).max(86_400),
  ON_UNAVAILABLE: z.enum(["hosted", "block"]),
  REPLAY_STORE: z.enum(["memory", "postgres"]),
  SINGLE_REPLICA: z.enum(["true", "false"]),
  REPLAY_TABLE: z.string().regex(/^[a-z_][a-z0-9_]{0,62}(?:\.[a-z_][a-z0-9_]{0,62})?$/),
  INSTALLATION_ID: z.string().regex(/^[\w.:-]{1,200}$/),
  USAGE_KEY_ID: identifier,
  USAGE_REPORT_DIR: absolutePath,
  RECORDS: z.enum(["off", "federate"]),
  RECORDS_TENANT: nativeLabel,
  RECORDS_COMPANY: nativeLabel,
  RECORDS_KEY_ID: z.string().regex(/^[A-Z0-9][\w.:-]{0,127}$/i),
  RECORDS_INTERVAL_SECONDS: z.coerce.number().int().min(10).max(3_600),
  ENTITLEMENT_FILE: absolutePath,
  JWKS_FILE: absolutePath,
} as const;

type Shapes = typeof SHAPES;
type Values = { [K in keyof Shapes]?: z.infer<Shapes[K]> };

export interface EdgeConfigSource {
  readonly prefix: EdgeVariablePrefix;
  readonly env: Readonly<Record<string, string | undefined>>;
  /** Whether the deployment asked, by name, for the edge authority. */
  readonly enabled: boolean;
  /** The setting that asks for it, and what it says, named when edge variables are given without it. */
  readonly selector: string;
  readonly selected: string;
  /** The organisation when none is named; required when null. */
  readonly defaultOrgId?: string | null;
  /** The durable directory native records are queued in, which federation requires. */
  readonly journal: { readonly setting: string; readonly given: boolean };
  /** Throws the caller's refusal to start, naming the setting and never a value. */
  readonly fail: (setting: string, detail: string | null) => never;
}

/**
 * Reads the edge evaluator's settings, for the executor and the gateway
 * alike. Edge settings without the edge authority are a contradiction and
 * are refused rather than ignored; with it the module and the organisation
 * are required. The bundle comes from Decionis unless a file is named, and
 * single use is held in memory only when the deployment says it runs one
 * replica.
 */
export class EdgeConfigLoader {
  /** Every variable an edge deployment reads under `prefix`, secrets and their files included. */
  public static keys(prefix: EdgeVariablePrefix): readonly string[] {
    return SUFFIXES.map((suffix) => `${prefix}_${suffix}`);
  }

  public static load(source: EdgeConfigSource): EdgeConfig | null {
    const { prefix, env, fail } = source;
    const name = (suffix: (typeof SUFFIXES)[number]): string => `${prefix}_${suffix}`;
    const given = (suffix: (typeof SUFFIXES)[number]): boolean => env[name(suffix)] !== undefined;
    if (!source.enabled) {
      const present = EdgeConfigLoader.keys(prefix).filter((key) => env[key] !== undefined);
      if (present.length > 0)
        fail(source.selector, `${source.selected} with ${present.join(", ")}`);
      return null;
    }
    const values = EdgeConfigLoader.values(prefix, env, fail);
    const orgId = values.ORG_ID ?? source.defaultOrgId ?? undefined;
    // A deployment that names a module file and no engine was set up for the
    // old default: it keeps the agentsafe engine, inferred from the file and
    // logged as deprecated, never moved to the kernel, whose keys differ.
    const engineInferred = values.ENGINE === undefined && values.WASM_PATH !== undefined;
    const engine = values.ENGINE ?? (engineInferred ? "agentsafe" : DEFAULT_EDGE_ENGINE);
    // The kernel brings its own module; a module file beside it, named, is a contradiction.
    if (engine === "kernel" && values.WASM_PATH !== undefined) {
      fail(name("WASM_PATH"), `only with ${name("ENGINE")}=agentsafe`);
    }
    // Trust anchors replace the kernel's pinned keys; the agentsafe engine's
    // module checks its own, so the file there would be ignored: refused.
    if (engine === "agentsafe" && values.BUNDLE_JWKS_PATH !== undefined) {
      fail(name("BUNDLE_JWKS_PATH"), `only with ${name("ENGINE")}=kernel`);
    }
    const missing = [
      ...(engine === "agentsafe" && values.WASM_PATH === undefined ? [name("WASM_PATH")] : []),
      ...(orgId === undefined ? [name("ORG_ID")] : []),
    ];
    if (missing.length > 0) fail(missing.join(", "), null);
    const bundleSource = values.BUNDLE_SOURCE ?? "url";
    const file = values.BUNDLE_FILE;
    if (bundleSource === "file" && file === undefined) {
      fail(name("BUNDLE_FILE"), "required with the file source");
    }
    if (bundleSource === "url" && file !== undefined) {
      fail(name("BUNDLE_FILE"), "only with the file source");
    }
    // Single use across replicas needs a store they share; one in memory is
    // accepted only when the deployment says, by name, that it runs one.
    const store = values.REPLAY_STORE ?? "memory";
    if (store === "memory" && values.SINGLE_REPLICA !== "true") {
      fail(
        name("REPLAY_STORE"),
        `memory holds single use in one process: set ${name("SINGLE_REPLICA")}=true, or use postgres for several replicas`,
      );
    }
    if (store === "memory" && given("REPLAY_TABLE")) {
      fail(name("REPLAY_TABLE"), "only with the postgres store");
    }
    const signing = given("USAGE_SIGNING_KEY") || given("USAGE_SIGNING_KEY_FILE");
    if (!signing && given("USAGE_KEY_ID")) {
      fail(name("USAGE_KEY_ID"), "without a usage signing key");
    }
    const reportDir = values.USAGE_REPORT_DIR ?? null;
    if (bundleSource === "url" && reportDir !== null) {
      fail(name("USAGE_REPORT_DIR"), "only with the file source");
    }
    if (bundleSource === "file" && signing && reportDir === null) {
      fail(name("USAGE_REPORT_DIR"), "required to report usage with the file source");
    }
    const fileOnly = (["ENTITLEMENT_FILE", "JWKS_FILE"] as const).filter(given).map(name);
    if (bundleSource === "url" && fileOnly.length > 0) {
      fail(fileOnly.join(", "), "only with the file source");
    }
    if ((values.ENTITLEMENT_FILE === undefined) !== (values.JWKS_FILE === undefined)) {
      fail(`${name("ENTITLEMENT_FILE")}, ${name("JWKS_FILE")}`, "given together or not at all");
    }
    const records = EdgeConfigLoader.records(source, values, bundleSource);
    return {
      engine,
      engineInferred,
      wasmPath: values.WASM_PATH ?? "",
      bundleJwksPath: values.BUNDLE_JWKS_PATH ?? null,
      orgId: orgId ?? "",
      bundle: file === undefined ? { source: "url" } : { source: "file", file },
      refreshSeconds: values.REFRESH_SECONDS ?? 3_600,
      onUnavailable: values.ON_UNAVAILABLE ?? "hosted",
      replay:
        store === "memory"
          ? { store, singleReplica: true }
          : { store, table: values.REPLAY_TABLE ?? "agentsafe_edge_replay" },
      usage: {
        installationId: values.INSTALLATION_ID ?? null,
        signing,
        keyId: values.USAGE_KEY_ID ?? null,
        reportDir,
      },
      records,
      entitlement: {
        file: values.ENTITLEMENT_FILE ?? null,
        jwksFile: values.JWKS_FILE ?? null,
      },
    };
  }

  /**
   * Native-record federation. Off by default, and its settings without it
   * are refused rather than ignored. On, everything a record needs is
   * required: an installation id Decionis accepts, the tenant and company
   * the installation is registered with, a signing key (Decionis refuses an
   * unsigned edge record), a journal to queue in, and Decionis to send to.
   */
  private static records(
    source: EdgeConfigSource,
    values: Values,
    bundleSource: "url" | "file",
  ): EdgeRecordsConfig {
    const { prefix, env, fail } = source;
    const name = (suffix: (typeof SUFFIXES)[number]): string => `${prefix}_${suffix}`;
    if ((values.RECORDS ?? "off") === "off") {
      const given = RECORDS_SUFFIXES.map(name).filter((key) => env[key] !== undefined);
      if (given.length > 0) fail(given.join(", "), `only with ${name("RECORDS")}=federate`);
      return { mode: "off" };
    }
    if (bundleSource === "file") {
      fail(name("RECORDS"), "federate sends to Decionis: the url source only");
    }
    const missing = [
      ...(values.INSTALLATION_ID === undefined ? [name("INSTALLATION_ID")] : []),
      ...(values.RECORDS_TENANT === undefined ? [name("RECORDS_TENANT")] : []),
      ...(values.RECORDS_COMPANY === undefined ? [name("RECORDS_COMPANY")] : []),
      ...(env[name("RECORDS_SIGNING_KEY")] === undefined &&
      env[name("RECORDS_SIGNING_KEY_FILE")] === undefined
        ? [name("RECORDS_SIGNING_KEY")]
        : []),
      ...(source.journal.given ? [] : [source.journal.setting]),
    ];
    if (missing.length > 0) {
      fail(missing.join(", "), `required with ${name("RECORDS")}=federate`);
    }
    const installationId = values.INSTALLATION_ID ?? "";
    if (!/^[A-Z0-9][\w.-]{0,99}$/i.test(installationId)) {
      fail(
        name("INSTALLATION_ID"),
        "a native installation id: letters, digits, '.', '_' and '-', at most 100",
      );
    }
    return {
      mode: "federate",
      installationId,
      tenant: values.RECORDS_TENANT ?? "",
      company: values.RECORDS_COMPANY ?? "",
      keyId: values.RECORDS_KEY_ID ?? null,
      intervalSeconds: values.RECORDS_INTERVAL_SECONDS ?? 60,
    };
  }

  /** The variables that have a shape, parsed; every malformed one is named in one refusal. */
  private static values(
    prefix: EdgeVariablePrefix,
    env: Readonly<Record<string, string | undefined>>,
    fail: EdgeConfigSource["fail"],
  ): Values {
    const values: Record<string, unknown> = {};
    const invalid: string[] = [];
    for (const [suffix, schema] of Object.entries(SHAPES)) {
      const raw = env[`${prefix}_${suffix}`];
      if (raw === undefined) continue;
      const parsed = (schema as z.ZodTypeAny).safeParse(raw);
      if (parsed.success) values[suffix] = parsed.data;
      else invalid.push(`${prefix}_${suffix}`);
    }
    if (invalid.length > 0) fail(invalid.sort().join(", "), null);
    return values as Values;
  }
}
