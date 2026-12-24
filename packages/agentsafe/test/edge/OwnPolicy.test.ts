import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { OwnPolicyRefused, startOwnPolicy } from "../../src/edge/OwnPolicy.js";
import {
  newPolicyKeyPem,
  policyJwks,
  policySigningKey,
  readPolicyFile,
  signPolicy,
  starterPolicy,
} from "../../src/edge/PolicyBundle.js";
import { PolicyKernelUnavailable } from "../../src/edge/PolicyKernelEngine.js";
import { LOCAL_TENANT_ID } from "../../src/gateway/GatewayConfig.js";

/**
 * `startOwnPolicy`, the authority `agentsafe mcp --policy-bundle` decides
 * with: what it refuses to start on, by setting and reason, and the keys it
 * trusts once it starts.
 */
const directory = mkdtempSync(join(tmpdir(), "own-policy-start-"));
const key = policySigningKey(newPolicyKeyPem());
const jwksFile = join(directory, "policy.jwks.json");
writeFileSync(jwksFile, JSON.stringify(policyJwks(key)));
const bundleFile = join(directory, "policy.jws");
writeFileSync(
  bundleFile,
  signPolicy({
    policy: readPolicyFile(starterPolicy()),
    key,
    orgId: LOCAL_TENANT_ID,
    issuedAt: Date.now() / 1_000 - 60,
    days: 1,
  }).token,
);

const base = {
  bundleFile,
  jwksFile,
  mode: "ENFORCEMENT" as const,
  orgId: LOCAL_TENANT_ID,
  record: () => undefined,
};

async function refusal(
  options: Partial<Parameters<typeof startOwnPolicy>[0]>,
): Promise<OwnPolicyRefused> {
  try {
    (await startOwnPolicy({ ...base, ...options })).stop();
  } catch (error) {
    if (error instanceof OwnPolicyRefused) return error;
    throw error;
  }
  throw new Error("expected a refusal");
}

describe("startOwnPolicy", () => {
  it("starts on the published kernel, trusting the operator's key only", async () => {
    const own = await startOwnPolicy(base);
    expect(own.kids).toEqual([key.kid]);
    expect(own.authority.evaluationMode).toBe("ENFORCEMENT");
    own.stop();
  });

  it("names the JWKS when the kernel refuses it, and the policy when there is no kernel", async () => {
    const unsupported = await refusal({
      loadKernel: () => {
        throw new PolicyKernelUnavailable("EDGE_KERNEL_TRUST_ANCHORS_UNSUPPORTED");
      },
    });
    expect(unsupported).toMatchObject({
      setting: "--trust-jwks",
      reason: "EDGE_KERNEL_TRUST_ANCHORS_UNSUPPORTED",
      name: "OwnPolicyRefused",
    });
    const fault = await refusal({
      loadKernel: () => {
        throw new Error("synthetic fault");
      },
    });
    expect(fault).toMatchObject({
      setting: "--policy-bundle",
      reason: "EDGE_KERNEL_UNAVAILABLE",
      detail: null,
    });
    const executable = await refusal({
      loadKernel: () => {
        throw new PolicyKernelUnavailable("EDGE_KERNEL_NOT_IN_EXECUTABLE");
      },
    });
    expect(executable).toMatchObject({
      setting: "--policy-bundle",
      reason: "EDGE_KERNEL_NOT_IN_EXECUTABLE",
      detail: expect.stringContaining(
        "run the npm package (npx @decionis/agentsafe) or the container image",
      ),
    });
    expect(executable.detail).not.toContain("ENGINE=agentsafe");
  });

  it("names the JWKS when it is missing or holds no key", async () => {
    expect(await refusal({ jwksFile: join(directory, "absent.json") })).toMatchObject({
      setting: "--trust-jwks",
      reason: "no such file",
    });
    const empty = join(directory, "empty.json");
    writeFileSync(empty, '{"keys":[]}');
    expect(await refusal({ jwksFile: empty })).toMatchObject({
      setting: "--trust-jwks",
      reason: "no keys",
    });
  });

  it("names the bundle when it cannot be used", async () => {
    expect(await refusal({ orgId: "00000000-0000-4000-8000-000000000011" })).toMatchObject({
      setting: "--policy-bundle",
      reason: "BUNDLE_AUDIENCE_MISMATCH",
    });
    expect(await refusal({ bundleFile: join(directory, "absent.jws") })).toMatchObject({
      setting: "--policy-bundle",
    });
  });
});
