import { createHash } from "node:crypto";
import { isAbsolute } from "node:path";
import { parse as parseYaml } from "yaml";
import { z } from "zod";
import { CanonicalIntentHasher, type JsonValue } from "@decionis/agent-safe-pipeline";

export const TENANT_REGISTRY_VERSION = 1;
/** The most tenants one host serves; a registry over it is refused, not truncated. */
export const MAX_TENANTS = 1_000;

/** A DNS label: what a tenant id becomes as the leftmost part of its hostname. */
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** A lower-case hostname of at least two labels. */
const DOMAIN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** Labels a tenant may not take: they name the operator's own hosts. */
const RESERVED_LABELS: ReadonlySet<string> = new Set(["www", "api", "status", "admin", "console"]);

/** A path the operator mounts a file at. */
const MountedFile = z
  .string()
  .min(1)
  .max(500)
  .refine((path) => isAbsolute(path), "an absolute path");

/** A path on the tenant's upstream origin: no query, no fragment. */
const UPSTREAM_PATH = /^\/[\w.~!$&'()*+,;=:@%/-]{0,199}$/;

/**
 * The tenant's MCP server, served to its agents at `{id}.{domain}/mcp` (ADR
 * 0013): on its upstream's origin, which its proof already covers, so no
 * other server can be named; the tool profile a mounted file, pinned by its
 * digest.
 */
const McpSchema = z.strictObject({
  /** The server's streamable-HTTP endpoint, as a path on the upstream's origin. */
  path: z.string().regex(UPSTREAM_PATH, "a path on the upstream's origin"),
  /** The mounted `agent-safe.profile.mcp/1` file of the governed tools. */
  profile: MountedFile,
  /** Its SHA-256: a profile edit reaches the gateway as a change to this entry. */
  profileSha256: z.string().regex(/^[0-9a-f]{64}$/, "64 lower-case hex digits"),
  /** Tools forwarded without a decision. */
  read: z.array(z.string().min(1).max(128)).max(500).optional(),
  /** In shadow, the caller's header passed on to the server. */
  forwardHeader: z.string().min(1).max(64).optional(),
  /** In enforcement, what the gateway presents to the server in place of the agent. */
  upstreamCredential: z
    .strictObject({ header: z.string().min(1).max(64), file: MountedFile })
    .optional(),
  /** Browser origins allowed to call `/mcp`. */
  allowedOrigins: z.array(z.string().min(1).max(200)).max(50).optional(),
});

const RateLimitSchema = z.strictObject({
  requestsPerSecond: z.number().positive().max(10_000),
  burst: z.number().int().min(1).max(100_000),
});

const TenantSchema = z
  .strictObject({
    /** The tenant's label; it is served at `{id}.{domain}`. */
    id: z
      .string()
      .regex(LABEL, "a lower-case DNS label")
      .refine((id) => !RESERVED_LABELS.has(id), "a label the operator keeps for itself"),
    upstream: z.string().url(),
    tenantKeyDigests: z.array(z.string()).min(1).max(2),
    workspace: z.strictObject({
      /** The Decionis workspace the tenant's evaluations run in. */
      tenantId: z.string().uuid(),
      /** The mounted file holding the workspace key; the key itself is never in the registry. */
      apiKeyFile: z
        .string()
        .min(1)
        .max(500)
        .refine((path) => isAbsolute(path), "an absolute path"),
    }),
    /** This tenant's rate, per process; the registry's `rateLimit` otherwise. */
    rateLimit: RateLimitSchema.optional(),
    /** How long this tenant's upstream may take to answer, in ms; the host's own setting otherwise. */
    upstreamTimeoutMs: z.number().int().positive().max(120_000).optional(),
    /** The tenant's `interception` section, as `agentsafe.yaml` has it; validated by the gateway's loader. */
    interception: z.record(z.string(), z.unknown()).optional(),
    /**
     * Shadow unless the tenant has opted in to enforcement. An enforcing
     * tenant is served only by a host started for it alone (`agentsafe host
     * --tenant`), never by a host shared with other tenants.
     */
    mode: z.enum(["shadow", "enforcement"]).optional(),
    /**
     * What an enforcing tenant's gateway presents to its upstream in place of
     * the agent: the header, and the mounted file holding its value. The value
     * itself is never in the registry.
     */
    upstreamCredential: z
      .strictObject({ header: z.string().min(1).max(64), file: MountedFile })
      .optional(),
    /**
     * The mounted file holding the token the tenant's gateway sends its
     * upstream as `AgentSafe-Gateway-Token`, so the tenant's API can tell the
     * request came through it; in shadow or enforcement. The token itself is
     * never in the registry.
     */
    gatewayToken: z.strictObject({ file: MountedFile }).optional(),
    /** The tenant's `presence` section, as `agentsafe.yaml` has it; enforcement only. */
    presence: z.record(z.string(), z.unknown()).optional(),
    /**
     * The tenant's `holds` section, as `agentsafe.yaml` has it: the directory
     * every one of its pods mounts and the mounted key its holds are sealed
     * with; enforcement only. Validated by the gateway's loader.
     */
    holds: z.record(z.string(), z.unknown()).optional(),
    /**
     * The tenant's `guardrail` section, as `agentsafe.yaml` has it: the
     * content guardrail its gateway asks before the authority, in the
     * tenant's own cloud account, through the role its `webIdentity` names;
     * enforcement only, because only a pod of its own carries an identity
     * the tenant's role can trust for that tenant alone. Validated by the
     * gateway's loader.
     */
    guardrail: z.record(z.string(), z.unknown()).optional(),
    /** The tenant's MCP server, served at `/mcp`. */
    mcp: McpSchema.optional(),
  })
  .superRefine((tenant, context) => {
    const enforces = tenant.mode === "enforcement";
    if (enforces && tenant.mcp?.forwardHeader !== undefined) {
      context.addIssue({
        code: "custom",
        path: ["mcp", "forwardHeader"],
        message:
          "for a tenant in shadow only: an enforcing gateway holds the MCP server's credential",
      });
    }
    if (!enforces && tenant.mcp?.upstreamCredential !== undefined) {
      context.addIssue({
        code: "custom",
        path: ["mcp", "upstreamCredential"],
        message: "for an enforcing tenant only",
      });
    }
    if (enforces && tenant.upstreamCredential === undefined) {
      context.addIssue({
        code: "custom",
        path: ["upstreamCredential"],
        message: "an enforcing tenant's gateway holds the upstream credential",
      });
    }
    for (const field of ["upstreamCredential", "presence", "holds", "guardrail"] as const) {
      if (!enforces && tenant[field] !== undefined) {
        context.addIssue({
          code: "custom",
          path: [field],
          message: "for an enforcing tenant only",
        });
      }
    }
  });

export const TenantRegistrySchema = z.strictObject({
  version: z.literal(TENANT_REGISTRY_VERSION),
  /** The domain every tenant is a host under, e.g. `decionisedge.com`. */
  domain: z.string().regex(DOMAIN, "a lower-case hostname"),
  /** Where each tenant's evidence is kept, one directory per tenant; none when absent. */
  evidenceDir: z
    .string()
    .min(1)
    .max(500)
    .refine((path) => isAbsolute(path), "an absolute path")
    .optional(),
  /** The rate every tenant without its own is admitted at; the hosted default when absent. */
  rateLimit: RateLimitSchema.optional(),
  tenants: z.array(TenantSchema).max(MAX_TENANTS),
});

export type TenantEntry = z.infer<typeof TenantSchema>;
export type TenantRegistry = z.infer<typeof TenantRegistrySchema>;

/** A registry that cannot be served: the code, and where it went wrong, never a value from the file. */
export class TenantRegistryError extends Error {
  public constructor(
    public readonly code: "REGISTRY_UNREADABLE" | "REGISTRY_INVALID" | "REGISTRY_DUPLICATE_TENANT",
    public readonly where: string | null = null,
  ) {
    super(where === null ? code : `${code}: ${where}`);
    this.name = "TenantRegistryError";
  }
}

/**
 * The tenant registry the operator mounts, parsed and checked whole: YAML or
 * JSON, `version: 1`, one domain, and each tenant with its label, upstream,
 * key digests and workspace. What each tenant's gateway makes of its entry
 * (a public https upstream, well-formed digests, a valid interception
 * section) is checked again by the gateway's own loader when it is built.
 */
export function parseTenantRegistry(text: string): TenantRegistry {
  let raw: unknown;
  try {
    raw = parseYaml(text);
  } catch {
    throw new TenantRegistryError("REGISTRY_UNREADABLE");
  }
  const parsed = TenantRegistrySchema.safeParse(raw);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new TenantRegistryError(
      "REGISTRY_INVALID",
      issue === undefined ? null : issue.path.join(".") || "(root)",
    );
  }
  const seen = new Set<string>();
  for (const tenant of parsed.data.tenants) {
    if (seen.has(tenant.id)) throw new TenantRegistryError("REGISTRY_DUPLICATE_TENANT", tenant.id);
    seen.add(tenant.id);
  }
  return parsed.data;
}

/** Whether a tenant has opted in to enforcement, which only a host of its own may serve. */
export function tenantEnforces(tenant: TenantEntry): boolean {
  return tenant.mode === "enforcement";
}

/** The hostname a tenant is served at. */
export function tenantHostname(registry: TenantRegistry, tenant: TenantEntry): string {
  return `${tenant.id}.${registry.domain}`;
}

/**
 * A digest of everything that shapes a tenant's gateway: its entry and the
 * registry-wide settings it inherits. A reload rebuilds a tenant's gateway
 * only when this changes, so an edit to one tenant never interrupts another.
 * The tenant's key digests are not in it: a gateway takes new ones in place,
 * so a rotation or a revocation rebuilds nothing.
 */
export function tenantFingerprint(registry: TenantRegistry, tenant: TenantEntry): string {
  const shape = Object.fromEntries(
    Object.entries(tenant).filter(([field]) => field !== "tenantKeyDigests"),
  );
  const canonical = CanonicalIntentHasher.stringify({
    domain: registry.domain,
    evidenceDir: registry.evidenceDir ?? null,
    rateLimit: registry.rateLimit ?? null,
    tenant: shape as unknown as JsonValue,
  });
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

/** The registry's text, as read, as a digest: the revision a host reports it loaded. */
export function registryRevision(text: string): string {
  return `sha256:${createHash("sha256").update(text, "utf8").digest("hex")}`;
}
