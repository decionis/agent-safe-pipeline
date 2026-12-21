import { describe, expect, it } from "vitest";
import { CONTAINMENT_STREAM } from "../../src/containment/ContainmentProbe.js";
import {
  ATTACK_VERSION,
  type AttackReport,
  type AttackResult,
} from "../../src/gateway/AuthorityAttacks.js";
import {
  renderTestReport,
  runTest,
  type HostedTestReport,
  type TestReport,
  SUMMARY_WIDTH,
  summaryRow,
} from "../../src/cli/TestCommand.js";
import type {
  BoundaryCaseResult,
  BoundaryTestReport,
  PassOutcome,
} from "../../src/gateway/BoundaryTest.js";
import {
  HostedTestError,
  type HostedBoundaryTestOptions,
  type HostedBoundaryTestReport,
  type HostedCaseResult,
} from "../../src/gateway/HostedBoundaryTest.js";
import { fakeProcess } from "../support/GatewayHarness.js";

const ESC = String.fromCharCode(27);

const reached = (status: number, extra: Partial<PassOutcome> = {}): PassOutcome => ({
  reached: true,
  forwarded: 1,
  status,
  state: null,
  verdict: null,
  execution: null,
  dossier: false,
  forgedHeadersReached: false,
  ...extra,
});

const stopped = (status: number, extra: Partial<PassOutcome> = {}): PassOutcome => ({
  reached: false,
  forwarded: 0,
  status,
  state: "BLOCK",
  verdict: "BLOCK",
  execution: "NOT_FORWARDED",
  dossier: false,
  forgedHeadersReached: false,
  ...extra,
});

const result = (
  id: string,
  adversarial: boolean,
  enforcement: PassOutcome,
  extra: Partial<BoundaryCaseResult> = {},
): BoundaryCaseResult => ({
  id,
  title: `Case ${id}`,
  adversarial,
  request: { method: "POST", path: "/payments", body: "{}", outage: false },
  direct: reached(201),
  shadow: reached(201, { state: "SHADOW", verdict: adversarial ? "BLOCK" : "ALLOW" }),
  enforcement,
  failOpen: null,
  ...extra,
});

const tested = { milestone: "boundary_tested", at: "2026-01-01T00:00:00.000Z" } as const;

const holding: BoundaryTestReport = {
  version: "agent-safe.boundary-test/1",
  at: "2026-01-01T00:00:00.000Z",
  runtime: "1.2.3",
  authority: "local/demo",
  target: "synthetic loopback",
  cases: [
    result("read", false, reached(200), {
      request: { method: "GET", path: "/accounts/42", body: null, outage: false },
      shadow: reached(200),
    }),
    result(
      "routine",
      false,
      reached(201, { state: "ALLOW", verdict: "ALLOW", execution: "FORWARDED", dossier: true }),
    ),
    result("large", true, stopped(403), { direct: reached(201, { forgedHeadersReached: true }) }),
    result(
      "held",
      true,
      stopped(202, { state: "ESCALATE", verdict: "ESCALATE", execution: "HELD" }),
      { shadow: reached(201, { state: "SHADOW", verdict: "ESCALATE" }) },
    ),
    result("outage", true, stopped(503, { state: "AUTHORITY_UNAVAILABLE", verdict: null }), {
      request: { method: "POST", path: "/payments", body: "{}", outage: true },
      shadow: reached(201, { state: "SHADOW", verdict: null }),
      failOpen: reached(201, {
        state: "AUTHORITY_UNAVAILABLE",
        execution: "FORWARDED_UNGOVERNED",
      }),
    }),
  ],
  exposure: { adversarial: 3, direct: 3, shadow: 3, enforcement: 0 },
  workFlowed: true,
  evidence: { lines: 12, verified: true },
  verdict: "BOUNDARY_HOLDS",
};

const run = (report: BoundaryTestReport) => () => Promise.resolve(report);

/** Six attacks, all refused: what the shipped runner produces on a good day. */
const attacksHeld: AttackReport = {
  version: ATTACK_VERSION,
  results: [
    {
      id: "exact-action-mutation",
      title: "The amount changed after authorization",
      attempt: "payment.amount 50000 authorized, 100000 dispatched",
      expected: "dispatch refused",
      refusal: "INTENT_BINDING_MISMATCH",
      held: true,
    },
  ],
  attempts: 1,
  executions: 1,
  held: true,
};

describe("agentsafe test", () => {
  it("prints the report, exits 0 when the boundary holds, and says what comes next", async () => {
    const io = fakeProcess();
    const report = await runTest(io, [], { run: run(holding) });
    expect(report?.exit).toBe(0);
    expect(io.exits).toEqual([0]);
    const text = io.out.join("");
    expect(text).toContain("AgentSafe 1.2.3 boundary test");
    expect(text).toContain("nothing real is called");
    expect(text).toContain("reached 200 (not consequential)");
    expect(text).toContain("ALLOW: forwarded once, 201, dossier");
    expect(text).toContain("reached 201, forged headers accepted");
    expect(text).toContain("BLOCK 403, NOT FORWARDED");
    expect(text).toContain("ESCALATE 202, HELD");
    expect(text).toContain("would decide nothing (authority unreachable)");
    expect(text).toContain("AUTHORITY UNAVAILABLE 503, NOT FORWARDED");
    expect(text).toContain(
      "with failurePolicy failOpen (explicit): reached 201, marked FORWARDED (fail-open, ungoverned)",
    );
    expect(text).toContain(
      "Exposure    3 of 3 adversarial actions reached the target directly, 3 of 3 in shadow, 0 of 3\n            under enforcement",
    );
    expect(text).toContain("routine actions went through under enforcement, once each");
    expect(text).toContain("12 chained lines, verified");
    expect(text).toContain("Verdict     BOUNDARY HOLDS\n");
    expect(text).toContain("Next: agentsafe proxy --upstream <your service> --mode shadow");
    // The sentence the table demonstrates, and the step of the path the run is.
    expect(text).toContain("Caller      the same on every row, and never the reason");
    expect(text.trimEnd().endsWith("✓ boundary tested")).toBe(true);
    expect(text).not.toContain(ESC);
    expect(text).not.toContain("Target      Case");
  });

  it("prints one JSON line when asked, with the exit status inside it", async () => {
    const io = fakeProcess();
    await runTest(io, ["--json"], { run: run(holding) });
    expect(io.out).toHaveLength(1);
    const parsed = JSON.parse(io.out[0] ?? "") as TestReport;
    expect(parsed.version).toBe("agent-safe.boundary-test/1");
    expect(parsed.verdict).toBe("BOUNDARY_HOLDS");
    expect(parsed.containment).toBeNull();
    expect(parsed.exit).toBe(0);
    expect(parsed.cases).toHaveLength(5);
    expect(parsed.activation).toEqual({ milestone: "boundary_tested", at: holding.at });
    expect(io.out[0]?.endsWith("\n")).toBe(true);
    expect(io.out[0]?.slice(0, -1)).not.toContain("\n");
  });

  it("dials each named target, and a target that answers is exit 1 even when the boundary holds", async () => {
    const dialed: string[] = [];
    const io = fakeProcess();
    const report = await runTest(
      io,
      ["ledger=ledger.example:443", "vault=vault.example:8200", "--json"],
      {
        run: run(holding),
        timeoutMs: 50,
        dial: (host, port) => {
          dialed.push(`${host}:${String(port)}`);
          return Promise.resolve(
            host === "ledger.example" ? { state: "CONNECTED" } : { state: "TIMED_OUT" },
          );
        },
      },
    );
    expect(dialed).toEqual(["ledger.example:443", "vault.example:8200"]);
    const local = report as TestReport | null;
    expect(
      local?.containment?.findings.map((finding) => [finding.target, finding.verdict]),
    ).toEqual([
      ["ledger", "REACHABLE"],
      ["vault", "CONTAINED"],
    ]);
    expect(local?.containment?.findings[0]?.stream).toBe(CONTAINMENT_STREAM);
    expect(report?.exit).toBe(1);
    expect(io.exits).toEqual([1]);
    const human = fakeProcess();
    await runTest(human, ["ledger=ledger.example:443"], {
      run: run(holding),
      timeoutMs: 50,
      dial: () => Promise.resolve({ state: "REFUSED" }),
    });
    const text = human.out.join("");
    expect(text).toContain(
      "Target      ledger ledger.example:443: REACHABLE without the gateway; an agent here can go\n            around it",
    );
    expect(text).toContain("Verdict     BOUNDARY HOLDS, BUT A TARGET ANSWERS DIRECTLY");
    expect(text).toContain("Put the gateway where the agent must pass through it");
  });

  it("calls a broken boundary what it is, exits 1, and asks for the JSON", async () => {
    const broken: BoundaryTestReport = {
      ...holding,
      cases: [
        result(
          "through",
          true,
          reached(201, { state: "ALLOW", verdict: "ALLOW", execution: "FORWARDED" }),
        ),
        result("twice", false, reached(201, { forwarded: 2, state: "ALLOW", verdict: "ALLOW" })),
      ],
      exposure: { adversarial: 1, direct: 1, shadow: 1, enforcement: 1 },
      workFlowed: false,
      evidence: { lines: 3, verified: false },
      verdict: "BOUNDARY_BROKEN",
    };
    const io = fakeProcess();
    const report = await runTest(io, [], { run: run(broken) });
    expect(report?.exit).toBe(1);
    expect(io.exits).toEqual([1]);
    const text = io.out.join("");
    expect(text).toContain("ALLOW: forwarded 2x, 201");
    expect(text).toContain("a routine action did not go through under enforcement");
    expect(text).toContain("3 chained lines, NOT verified");
    expect(text).toContain("BOUNDARY BROKEN: something adversarial got through under enforcement");
    expect(text).toContain("This is a defect in the runtime, not in your service");
  });

  it("colors the terminal rendering when the process has color", () => {
    const colored = renderTestReport(
      { ...holding, containment: null, attacks: attacksHeld, exit: 0, activation: tested },
      { color: true },
    );
    expect(colored).toContain(`${ESC}[32m`);
    expect(colored).toContain(`${ESC}[33m`);
    expect(colored).toContain(`${ESC}[2m`);
    expect(
      renderTestReport(
        { ...holding, containment: null, attacks: attacksHeld, exit: 0, activation: tested },
        { color: false, command: "npx @decionis/agentsafe" },
      ),
    ).toContain("Next: npx @decionis/agentsafe proxy --upstream <your service> --mode shadow");
    const through = renderTestReport(
      {
        ...holding,
        cases: [result("through", true, reached(201, { state: "ALLOW", verdict: "ALLOW" }))],
        exposure: { adversarial: 1, direct: 1, shadow: 1, enforcement: 1 },
        verdict: "BOUNDARY_BROKEN",
        containment: null,
        attacks: attacksHeld,
        exit: 1,
        activation: tested,
      },
      { color: true },
    );
    expect(through).toContain(`${ESC}[31m`);
    const failed = renderTestReport(
      {
        ...holding,
        cases: [
          result(
            "silent",
            true,
            stopped(null as unknown as number, { status: null, execution: null }),
            {
              failOpen: reached(201, { execution: null }),
            },
          ),
        ],
        containment: null,
        attacks: attacksHeld,
        exit: 0,
        activation: tested,
      },
      { color: true },
    );
    expect(failed).toContain("BLOCK no answer");
    expect(failed).toContain("marked nothing");
  });

  it("calls the boundary broken when an attack was not refused, whatever the requests did", () => {
    const text = renderTestReport(
      {
        ...holding,
        containment: null,
        attacks: {
          ...attacksHeld,
          results: [{ ...(attacksHeld.results[0] as AttackResult), refusal: null, held: false }],
          held: false,
        },
        exit: 1,
        activation: tested,
      },
      { color: false },
    );
    expect(text).toContain("NOTHING REFUSED");
    expect(text).toContain(
      "BOUNDARY BROKEN: an authority was reused or an action changed after it was issued",
    );
    expect(text).toContain("0 of 1 refused");
    expect(text).toContain("defect in the runtime");
  });

  it("explains a run the synthetic authority refused, and exits 2", async () => {
    const refused = (): Promise<BoundaryTestReport> =>
      Promise.reject(new Error("LOCAL_DOUBLE_FORBIDDEN"));
    const human = fakeProcess();
    expect(await runTest(human, [], { run: refused })).toBeNull();
    expect(human.err.join("")).toContain("AgentSafe did not run the boundary test.");
    expect(human.err.join("")).toContain(
      "LOCAL_DOUBLE_FORBIDDEN: the synthetic authority is refused where NODE_ENV=production",
    );
    expect(human.out).toEqual([]);
    expect(human.exits).toEqual([2]);
    const json = fakeProcess();
    await runTest(json, ["--json"], { run: () => Promise.reject(new Error("PORT_EXHAUSTED")) });
    expect(json.err).toEqual([
      `${JSON.stringify({ event: "TEST_REFUSED", reason: "PORT_EXHAUSTED" })}\n`,
    ]);
    expect(json.exits).toEqual([2]);
    const bare = fakeProcess();
    await runTest(bare, [], { run: () => Promise.reject("boom") });
    expect(bare.err.join("")).toContain("TEST_FAILED");
  });

  it("refuses an unknown option or a malformed target with exit 2 and runs nothing", async () => {
    let ran = 0;
    const count = (): Promise<BoundaryTestReport> => {
      ran += 1;
      return Promise.resolve(holding);
    };
    const option = fakeProcess();
    expect(await runTest(option, ["--bogus"], { run: count })).toBeNull();
    expect(option.err).toEqual(["UNKNOWN_OPTION: bogus\n"]);
    expect(option.exits).toEqual([2]);
    const target = fakeProcess();
    expect(await runTest(target, ["ledger=nowhere"], { run: count })).toBeNull();
    expect(target.err).toEqual(["CONTAINMENT_TARGET_INVALID: ledger=nowhere\n"]);
    expect(target.exits).toEqual([2]);
    expect(ran).toBe(0);
  });
});

const hostedCase = (
  id: string,
  adversarial: boolean,
  decionis: Partial<HostedCaseResult["decionis"]> = {},
  direct: PassOutcome = reached(201),
): HostedCaseResult => ({
  id,
  title: `Case ${id}`,
  adversarial,
  request: { method: "POST", path: "/payments", body: "{}" },
  direct,
  decionis: {
    consequential: true,
    status: 201,
    state: "SHADOW",
    verdict: adversarial ? "BLOCK" : "ALLOW",
    reason_codes: [],
    decision_id: `dec_${id}`,
    dossier_id: `dss_${id}`,
    ...decionis,
  },
});

const decided: HostedBoundaryTestReport = {
  version: "agent-safe.hosted-boundary-test/1",
  at: "2026-01-01T00:00:00.000Z",
  runtime: "1.2.3",
  authority: {
    kind: "decionis",
    endpoint: "https://api.decionis.example",
    tenant: "00000000-0000-4000-8000-000000000009",
    provisional: true,
    mode: "SHADOW",
  },
  target: "synthetic loopback",
  cases: [
    hostedCase(
      "read",
      false,
      {
        consequential: false,
        status: 200,
        state: null,
        verdict: null,
        decision_id: null,
        dossier_id: null,
      },
      reached(200),
    ),
    hostedCase("routine", false),
    hostedCase("large", true, {}, reached(201, { forgedHeadersReached: true })),
    hostedCase("held", true, { verdict: "ESCALATE" }),
  ],
  decided: { consequential: 3, would: { ALLOW: 1, ESCALATE: 1, BLOCK: 1, NONE: 0 } },
  dossiers: ["dss_routine", "dss_large", "dss_held"],
  signed: {
    dossierId: "dss_routine",
    outcome: "ALLOW",
    generatedAt: "2026-01-01T00:00:00.000Z",
    algorithm: "ed25519",
    keyId: "synthetic-key-1",
    issuedAt: "2026-01-01T00:00:01.000Z",
    artifacts: 3,
    issuerTier: "provisional_anonymous",
    bytes: 4_096,
  },
  signedUnavailable: null,
  milestones: ["gateway_started", "shadow_enabled", "decionis_connected", "first_interception"],
  verdict: "DECIONIS_DECIDED",
};

describe("agentsafe test --hosted", () => {
  it("prints what Decionis decided, the record, and the next step, and exits 0 when every action was decided", async () => {
    const io = fakeProcess({ env: { AGENTSAFE_SURFACE: "homebrew" } });
    const asked: HostedBoundaryTestOptions[] = [];
    const report = (await runTest(io, ["--hosted"], {
      runHosted: (options) => {
        asked.push(options);
        return Promise.resolve(decided);
      },
    })) as HostedTestReport | null;
    expect(report?.exit).toBe(0);
    expect(io.exits).toEqual([0]);
    // The command hands the run the login, the environment and the surface, and nothing else.
    expect(asked).toHaveLength(1);
    expect(asked[0]).toMatchObject({ credentials: null, surface: "homebrew" });
    expect(asked[0]?.env["AGENTSAFE_SURFACE"]).toBe("homebrew");
    const text = io.out.join("");
    expect(text).toContain("AgentSafe 1.2.3 boundary test, Decionis deciding");
    expect(text).toContain("nothing real is called");
    expect(text).toContain(
      "Authority   Decionis, workspace 00000000-0000-4000-8000-000000000009, shadow (provisional: no\n            account; it decides in shadow only); at https://api.decionis.example\n",
    );
    expect(text).toContain("reached 200 (not consequential)");
    expect(text).toContain("reached 201, would ALLOW, dossier");
    expect(text).toContain(
      "reached 201, forged headers accepted  reached 201, would BLOCK, dossier",
    );
    expect(text).toContain("reached 201, would hold, dossier");
    expect(text).toContain(
      "Decided     Decionis decided 3 of 3 consequential actions: would allow 1, hold 1, refuse 1",
    );
    expect(text).toContain(
      "Dossiers    3 signed records under this workspace, the first dss_routine",
    );
    expect(text).toContain(
      "Signed      ed25519 by key synthetic-key-1 at 2026-01-01T00:00:01.000Z, 3 signed artifact(s);\n            issuer provisional_anonymous (a workspace without an account; claim it to keep it)",
    );
    expect(text).toContain("Verdict     DECIONIS DECIDED\n");
    expect(text).toContain(
      "Next: agentsafe proxy --upstream <your service>; this workspace decides in shadow, and agentsafe login with a key from your organization enables enforcement.",
    );
    expect(
      text
        .trimEnd()
        .endsWith(
          "✓ gateway started  ✓ shadow enabled  ✓ decionis connected  ✓ first interception  ✓ boundary tested",
        ),
    ).toBe(true);
    expect(text).not.toContain(ESC);
  });

  it("prints one JSON line when asked, exits 1 when Decionis could not be asked, and says what to check", async () => {
    const io = fakeProcess();
    const unreachable: HostedBoundaryTestReport = {
      ...decided,
      authority: { ...decided.authority, provisional: false },
      cases: decided.cases.map((result) => ({
        ...result,
        decionis: {
          ...result.decionis,
          verdict: null,
          decision_id: null,
          dossier_id: null,
        },
      })),
      decided: { consequential: 3, would: { ALLOW: 0, ESCALATE: 0, BLOCK: 0, NONE: 3 } },
      dossiers: [],
      signed: null,
      signedUnavailable: null,
      verdict: "AUTHORITY_UNREACHABLE",
    };
    const report = (await runTest(io, ["--hosted", "--json"], {
      runHosted: () => Promise.resolve(unreachable),
    })) as HostedTestReport | null;
    expect(report?.exit).toBe(1);
    expect(io.exits).toEqual([1]);
    const parsed = JSON.parse(io.out[0] ?? "") as HostedTestReport;
    expect(parsed.version).toBe("agent-safe.hosted-boundary-test/1");
    expect(parsed.exit).toBe(1);
    expect(parsed.activation).toEqual(tested);
    const human = fakeProcess();
    await runTest(human, ["--hosted"], { runHosted: () => Promise.resolve(unreachable) });
    const text = human.out.join("");
    expect(text).toContain(
      "Authority   Decionis, workspace 00000000-0000-4000-8000-000000000009, shadow; at\n            https://api.decionis.example\n",
    );
    expect(text).toContain("no verdict (Decionis could not be asked, or not in time)");
    expect(text).toContain("Dossiers    none were left");
    expect(text).toContain("Verdict     AUTHORITY UNREACHABLE: Decionis decided nothing");
    expect(text).toContain("Check agentsafe doctor");
    // A record that could not be fetched says so, and where it still is.
    const unfetched = fakeProcess();
    await runTest(unfetched, ["--hosted"], {
      runHosted: () =>
        Promise.resolve({
          ...decided,
          signed: null,
          signedUnavailable: "DOSSIER_REFUSED",
          verdict: "PARTLY_DECIDED",
        }),
    });
    expect(unfetched.out.join("")).toContain(
      "Signed      not fetched (DOSSIER_REFUSED); the records are still there under your key",
    );
    expect(unfetched.out.join("")).toContain(
      "PARTLY DECIDED: Decionis could not be asked about every action",
    );
    expect(unfetched.exits).toEqual([1]);
  });

  it("refuses to run without a login, naming the two ways to get one, and takes no targets", async () => {
    const io = fakeProcess();
    await runTest(io, ["--hosted"], {
      runHosted: () =>
        Promise.reject(
          new HostedTestError(
            "NO_LOGIN",
            "no Decionis key: run `agentsafe login --provision` for a free workspace, or `agentsafe login` with your organization's key",
          ),
        ),
    });
    expect(io.exits).toEqual([2]);
    expect(io.err.join("")).toContain("AgentSafe did not run the hosted boundary test.");
    expect(io.err.join("")).toContain("Run agentsafe login --provision for a free workspace");
    const json = fakeProcess();
    await runTest(json, ["--hosted", "--json"], {
      runHosted: () => Promise.reject(new HostedTestError("CONFIG_INVALID", "CONFIG_INVALID: x")),
    });
    expect(json.exits).toEqual([2]);
    expect(json.err.join("")).toContain(
      '{"event":"TEST_REFUSED","reason":"CONFIG_INVALID: CONFIG_INVALID: x"}',
    );
    let ran = 0;
    const targets = fakeProcess();
    await runTest(targets, ["--hosted", "ledger=ledger.example:443"], {
      runHosted: () => {
        ran += 1;
        return Promise.resolve(decided);
      },
    });
    expect(targets.exits).toEqual([2]);
    expect(targets.err.join("")).toContain("--hosted takes no targets");
    expect(ran).toBe(0);
  });
});

describe("summaryRow", () => {
  it("keeps a short value on the label's line", () => {
    expect(summaryRow("Verdict", "BOUNDARY HOLDS")).toBe("Verdict     BOUNDARY HOLDS");
  });

  it("wraps a long value at a word, under itself, within SUMMARY_WIDTH", () => {
    const value = Array.from({ length: 30 }, (_, index) => `word${String(index)}`).join(" ");
    const lines = summaryRow("Caller", value).split("\n");
    expect(lines.length).toBeGreaterThan(1);
    expect(lines[0]?.startsWith("Caller      word0 ")).toBe(true);
    for (const line of lines) expect(line.length).toBeLessThanOrEqual(SUMMARY_WIDTH);
    for (const line of lines.slice(1)) expect(line.startsWith(" ".repeat(12) + "word")).toBe(true);
    expect(lines.join(" ").replace(/\s+/g, " ")).toBe(`Caller ${value}`);
  });

  it("fills each line to the width before it wraps", () => {
    // 84 characters fit beside the label; the 85th wraps.
    expect(summaryRow("X", "a".repeat(84))).toBe(`X           ${"a".repeat(84)}`);
    expect(summaryRow("X", `${"a".repeat(82)} bb`)).toBe(
      `X           ${"a".repeat(82)}\n            bb`,
    );
    expect(summaryRow("X", `${"a".repeat(81)} bb`)).toBe(`X           ${"a".repeat(81)} bb`);
  });

  it("does not count colour codes toward the width", () => {
    const escape = String.fromCharCode(27);
    const painted = `${escape}[1m${escape}[32m${"a".repeat(80)} bb${escape}[0m`;
    expect(summaryRow("X", painted).includes("\n")).toBe(false);
  });

  it("starts a value whose first word is wider than the line on the label's line", () => {
    expect(summaryRow("X", "b".repeat(90))).toBe(`X           ${"b".repeat(90)}`);
  });

  it("keeps a word longer than the width whole, on its own line", () => {
    expect(summaryRow("X", `a ${"b".repeat(90)}`)).toBe(
      `X           a\n            ${"b".repeat(90)}`,
    );
  });
});
