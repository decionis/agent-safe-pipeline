import { describe, expect, it } from "vitest";
import {
  executionLabel,
  renderHuman,
  renderJson,
  stateLabel,
  type InterceptionReport,
} from "../../src/gateway/GatewayReport.js";

const ESC = String.fromCharCode(27);

const base: InterceptionReport = {
  event: "INTERCEPTED",
  at: "2026-01-01T00:00:00.000Z",
  method: "POST",
  path: "/payments",
  action: "payment.create",
  state: "ESCALATE",
  verdict: "ESCALATE",
  reason_codes: ["PROTOCOL_OUTCOME_ESCALATE", "POLICY_MATCHED", "POLICY_ACTION_ESCALATE"],
  execution: "HELD",
  mode: "ENFORCEMENT",
  authority: "local/demo",
  intent_id: "i",
  intent_hash: "sha256:0",
  decision_id: "d",
  dossier_id: "dss_01",
  upstream_status: null,
  finalization: null,
  latency_ms: 18,
  authority_ms: 12,
};

describe("the boundary the gateway says it is", () => {
  const identified = {
    event: "BOUNDARY_IDENTIFIED",
    at: "2026-01-01T00:00:00.000Z",
    boundary_id: "prod-payments-eu",
    boundary_source: "configured",
    deployment_type: "docker",
    environment: "production",
    protocol_version: "agent-safe.intent/1",
    conformance_version: "agent-safe-intent-v1",
  } as const;

  it("names the boundary and how it got its name", () => {
    expect(renderHuman(identified, { color: false })).toBe(
      ["Boundary     prod-payments-eu (configured)", "Runtime      docker, production", ""].join(
        "\n",
      ),
    );
    expect(JSON.parse(renderJson(identified))).toEqual(identified);
  });

  it("says the runtime alone when no environment was configured", () => {
    expect(
      renderHuman(
        { ...identified, environment: null, boundary_source: "derived" },
        { color: false },
      ),
    ).toBe(["Boundary     prod-payments-eu (derived)", "Runtime      docker", ""].join("\n"));
  });

  it("carries no address, host or container", () => {
    const line = renderJson(identified);
    for (const key of ["gateway", "upstream", "host", "container", "pod", "node"]) {
      expect(line).not.toContain(key);
    }
  });
});

describe("the gateway's reports", () => {
  it("renders an interception as the brief shows it", () => {
    const text = renderHuman(base, { color: false });
    expect(text).toBe(
      [
        "ESCALATE",
        "",
        "POST /payments",
        "",
        "Action       payment.create",
        "Decision     ESCALATE",
        "Reason       PROTOCOL_OUTCOME_ESCALATE",
        "Execution    HELD",
        "Dossier      dss_01",
        "Latency      18ms",
        "",
      ].join("\n"),
    );
  });

  it("renders every state distinctly, colored when asked, and never confuses an outage with a block", () => {
    const states = [
      "ALLOW",
      "BLOCK",
      "ESCALATE",
      "SHADOW",
      "AUTHORITY_UNAVAILABLE",
      "EXECUTION_FAILED",
      "EXECUTION_INDETERMINATE",
      "ERROR",
    ] as const;
    const headings = new Set(
      states.map((state) => renderHuman({ ...base, state }, { color: false }).split("\n")[0]),
    );
    expect(headings.size).toBe(states.length);
    const colored = renderHuman({ ...base, state: "BLOCK" }, { color: true });
    expect(colored).toContain(`${ESC}[31m`);
    expect(
      renderHuman(
        {
          ...base,
          state: "AUTHORITY_UNAVAILABLE",
          verdict: null,
          reason_codes: ["AUTHORITY_UNAVAILABLE"],
          execution: "NOT_FORWARDED",
        },
        { color: false },
      ),
    ).toContain("Decision     none (authority unreachable)");
    expect(
      renderHuman(
        {
          ...base,
          state: "ERROR",
          verdict: null,
          reason_codes: [],
          execution: "NOT_FORWARDED",
          dossier_id: null,
        },
        { color: false },
      ),
    ).toContain("Reason       none");
    expect(stateLabel("EXECUTION_INDETERMINATE")).toBe("EXECUTION INDETERMINATE");
    for (const execution of [
      "FORWARDED",
      "NOT_FORWARDED",
      "HELD",
      "PASSTHROUGH",
      "FORWARDED_UNGOVERNED",
      "FAILED",
      "INDETERMINATE",
    ] as const) {
      expect(executionLabel(execution).length).toBeGreaterThan(0);
    }
  });

  it("renders a shadow observation as what would have happened, and that the request went through", () => {
    const text = renderHuman(
      {
        ...base,
        state: "SHADOW",
        verdict: "BLOCK",
        reason_codes: ["PROTOCOL_OUTCOME_REJECT", "POLICY_MATCHED", "POLICY_ACTION_AUTO_REJECT"],
        execution: "PASSTHROUGH",
        upstream_status: 201,
        mode: "SHADOW",
      },
      { color: false },
    );
    expect(text).toContain("SHADOW");
    expect(text).toContain("Would decide      BLOCK");
    expect(text).toContain("Actual execution  PASSTHROUGH (201)");
    expect(
      renderHuman(
        { ...base, state: "SHADOW", verdict: null, execution: "PASSTHROUGH" },
        { color: false },
      ),
    ).toContain("none (authority unavailable)");
  });

  it("renders the forwarded status and the finalization when there is one", () => {
    const text = renderHuman(
      {
        ...base,
        state: "ALLOW",
        verdict: "ALLOW",
        execution: "FORWARDED",
        upstream_status: 201,
        finalization: "RECORDED",
      },
      { color: false },
    );
    expect(text).toContain("Execution    FORWARDED (201)");
    expect(text).toContain("Finalized    RECORDED");
  });

  it("shows a write's effect, except when its operation declares none", () => {
    const allowed: InterceptionReport = {
      ...base,
      state: "ALLOW",
      verdict: "ALLOW",
      reason_codes: ["PROTOCOL_OUTCOME_APPROVE", "POLICY_MATCHED", "POLICY_ACTION_AUTO_APPROVE"],
      execution: "FORWARDED",
      upstream_status: 201,
    };
    const effect = (confirmation: "CONFIRMED" | "UNKNOWN" | "PENDING", reasons: string[]) =>
      renderHuman(
        { ...allowed, effect: { confirmation, reason_codes: reasons } },
        { color: false },
      );
    // Nothing declared is nothing to confirm: no line on a terminal, the field kept in JSON.
    const undeclared = effect("PENDING", ["EFFECT_UNDECLARED"]);
    expect(undeclared).not.toContain("Effect");
    expect(undeclared).toContain("Dossier      dss_01\nLatency      18ms\n");
    expect(
      JSON.parse(
        renderJson({
          ...allowed,
          effect: { confirmation: "PENDING", reason_codes: ["EFFECT_UNDECLARED"] },
        }),
      ),
    ).toMatchObject({ effect: { confirmation: "PENDING", reason_codes: ["EFFECT_UNDECLARED"] } });
    expect(effect("PENDING", ["EFFECT_NOT_READ"])).toContain(
      "Dossier      dss_01\nEffect       PENDING (EFFECT_NOT_READ)\n",
    );
    expect(effect("CONFIRMED", [])).toContain("Effect       CONFIRMED\n");
    expect(effect("UNKNOWN", ["EFFECT_MISMATCH", "EFFECT_UNDECLARED"])).toContain(
      "Effect       UNKNOWN (EFFECT_MISMATCH)\n",
    );
    expect(renderHuman(allowed, { color: false })).not.toContain("Effect");
  });

  it("says enforcement is the demo policy's when the demo authority decides", () => {
    const enabled = {
      event: "ACTIVATION" as const,
      milestone: "enforcement_enabled",
      at: "2026-01-01T00:00:00.000Z",
    };
    expect(renderHuman(enabled, { color: false, demoAuthority: true })).toBe(
      "✓ enforcement enabled (demo policy)\n",
    );
    expect(renderHuman(enabled, { color: false, demoAuthority: false })).toBe(
      "✓ enforcement enabled\n",
    );
    expect(renderHuman(enabled, { color: false })).toBe("✓ enforcement enabled\n");
    expect(
      renderHuman(
        { ...enabled, milestone: "shadow_enabled" },
        { color: false, demoAuthority: true },
      ),
    ).toBe("✓ shadow enabled\n");
    // The JSON line is the milestone as it was.
    expect(JSON.parse(renderJson(enabled))).toEqual(enabled);
  });

  it("renders the banner, notes and the stop line", () => {
    const banner = renderHuman(
      {
        event: "GATEWAY_STARTED",
        at: base.at,
        gateway: "http://127.0.0.1:8080",
        upstream: "http://localhost:3000",
        mode: "SHADOW",
        authority: "local/demo",
        failure_policy: "FAIL_CLOSED",
        routes: 0,
        evidence: "terminal",
        version: "1.0.0",
      },
      { color: false },
    );
    expect(banner).toContain("Gateway      http://127.0.0.1:8080");
    expect(banner).toContain("Mode         SHADOW");
    expect(banner).toContain("Status       READY");
    expect(banner).toContain("Waiting for consequential actions...");
    expect(banner).toContain("none named; every unsafe method is governed");
    const open = renderHuman(
      {
        event: "GATEWAY_STARTED",
        at: base.at,
        gateway: "g",
        upstream: "u",
        mode: "ENFORCEMENT",
        authority: "a",
        failure_policy: "FAIL_OPEN",
        routes: 3,
        evidence: "e",
        version: "1",
      },
      { color: true },
    );
    expect(open).toContain("fail-open (explicit)");
    expect(open).toContain("Routes       3");
    expect(
      renderHuman({ event: "GATEWAY_STOPPED", at: base.at, signal: "SIGINT" }, { color: false }),
    ).toBe("Stopped on SIGINT.\n");
    expect(
      renderHuman(
        { event: "NOTE", at: base.at, level: "info", code: "X", message: "hello" },
        { color: false },
      ),
    ).toBe("NOTE hello\n");
    expect(
      renderHuman(
        { event: "NOTE", at: base.at, level: "warn", code: "X", message: "careful" },
        { color: false },
      ),
    ).toBe("WARNING careful\n");
    expect(
      renderHuman(
        { event: "NOTE", at: base.at, level: "error", code: "X", message: "bad" },
        { color: true },
      ),
    ).toContain("ERROR");
  });

  it("renders JSON as the same fields on one line", () => {
    expect(JSON.parse(renderJson(base))).toEqual(base);
    expect(renderJson(base)).not.toContain("\n");
  });
});

describe("a payment's cumulative limits in the report", () => {
  it("names what the ledger said and how the reservations ended", () => {
    const text = renderHuman(
      {
        ...base,
        state: "ALLOW",
        verdict: "ALLOW",
        execution: "FORWARDED",
        upstream_status: 201,
        exposure: {
          status: "WITHIN_LIMIT",
          reason_codes: [],
          limits: ["vendor-daily"],
          unstated: [],
          settlement: "SETTLED",
        },
      },
      { color: false },
    );
    expect(text).toContain("Exposure     WITHIN_LIMIT, SETTLED");
  });

  it("shows a limit's refusal under its own state, never as a BLOCK", () => {
    const text = renderHuman(
      {
        ...base,
        state: "EXPOSURE_EXCEEDED",
        verdict: "ALLOW",
        execution: "NOT_FORWARDED",
        exposure: {
          status: "EXCEEDED",
          reason_codes: ["EXPOSURE_LIMIT_EXCEEDED", "EXPOSURE_ON_EXCEED_ESCALATE"],
          limits: ["vendor-daily"],
          unstated: [],
          settlement: "NONE",
        },
      },
      { color: true },
    );
    expect(text).toContain("EXPOSURE EXCEEDED");
    expect(text).toContain("EXCEEDED (EXPOSURE_LIMIT_EXCEEDED)");
    expect(text).not.toContain("BLOCK");
    expect(stateLabel("EXPOSURE_UNAVAILABLE")).toBe("EXPOSURE UNAVAILABLE");
  });
});
