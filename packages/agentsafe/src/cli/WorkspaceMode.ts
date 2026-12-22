import { z } from "zod";
import { ExecutorConfigLoader } from "../config/ExecutorConfig.js";
import { DEFAULT_AUTHORITY_ENDPOINT, type GatewayMode } from "../gateway/GatewayConfig.js";
import { readBoundedResponse } from "../gateway/Upstream.js";
import { SecurityEvents } from "../incident/SecurityEvents.js";
import { CompositeSecretStore } from "../secrets/CompositeSecretStore.js";
import type { CliProcess } from "./CliProcess.js";
import { readCredentials } from "./Credentials.js";

export interface WorkspaceMode {
  readonly tenantId: string;
  readonly endpoint: string;
  readonly mode: GatewayMode;
}

const responseSchema = z.object({
  org_id: z.string().uuid(),
  mode: z.enum(["SHADOW", "ENFORCEMENT"]),
});

function origin(value: string): string {
  const url = new URL(ExecutorConfigLoader.serviceUrl(value, "DECIONIS_API_URL", false));
  if (url.pathname !== "/") throw new Error("WORKSPACE_ENDPOINT_INVALID");
  return url.origin;
}

/** A one-time authenticated read at init. Startup never needs the settings service. */
export async function readWorkspaceMode(io: CliProcess): Promise<WorkspaceMode> {
  const env = io.env;
  const login =
    env["DECIONIS_API_KEY"] === undefined && env["DECIONIS_API_KEY_FILE"] === undefined
      ? readCredentials(io)
      : null;
  const endpoint = origin(env["DECIONIS_API_URL"] ?? login?.endpoint ?? DEFAULT_AUTHORITY_ENDPOINT);
  if (login && endpoint !== origin(login.endpoint ?? DEFAULT_AUTHORITY_ENDPOINT))
    throw new Error("WORKSPACE_LOGIN_ORIGIN_MISMATCH");

  const production = env["NODE_ENV"] === "production";
  const store = CompositeSecretStore.fromEnvironment(
    login ? { ...env, DECIONIS_API_KEY: login.apiKey } : env,
    ["DECIONIS_API_KEY"],
    {
      production,
      enforcePermissions: production,
      watch: false,
      events: new SecurityEvents((line) => io.stderr(line + "\n")),
    },
  );
  try {
    const response = await store.get("DECIONIS_API_KEY").use((key) =>
      io.fetch(endpoint + "/v1/authority/workspace-mode", {
        method: "GET",
        headers: { authorization: "Bearer " + key.toString("utf8"), accept: "application/json" },
        redirect: "error",
        signal: AbortSignal.timeout(4_000),
      }),
    );
    if (response.status !== 200) {
      await response.body?.cancel();
      throw new Error("WORKSPACE_MODE_UNAVAILABLE");
    }
    const body = await readBoundedResponse(response, 4096);
    const result = responseSchema.parse(
      JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body)),
    );
    const expectedTenant = env["DECIONIS_TENANT_ID"] ?? login?.tenantId;
    if (
      (expectedTenant && expectedTenant.toLowerCase() !== result.org_id.toLowerCase()) ||
      (login?.provisional && result.mode !== "SHADOW")
    )
      throw new Error("WORKSPACE_MODE_MISMATCH");
    return { endpoint, tenantId: result.org_id, mode: result.mode };
  } finally {
    store.close();
  }
}
