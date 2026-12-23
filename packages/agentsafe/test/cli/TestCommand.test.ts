import { describe, expect, it } from "vitest";
import { CONTAINMENT_STREAM } from "../../src/containment/ContainmentProbe.js";
import {
  ATTACK_VERSION,
  type AttackReport,
  type AttackResult,
} from "../../src/gateway/AuthorityAttacks.js";
import {
  renderHostedTestReport,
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

/** Two attacks, titles of different lengths, both refused. */
const twoAttacks: AttackReport = {
  version: ATTACK_VERSION,
  results: [
    attacksHeld.results[0] as AttackResult,
    {
      id: "replay",
      title: "A grant presented twice",
      attempt: "one grant claimed twice",
      expected: "second claim refused",
      refusal: "AUTHORIZATION_INVALID",
      held: true,
    },
  ],
  attempts: 2,
  executions: 1,
  held: true,
};

/** The whole local report, piped: 80 columns, each case stacked. */
const LOCAL_AT_80 = [
  "AgentSafe 1.2.3 boundary test",
  "",
  "Target      synthetic loopback service; nothing real is called",
  "Authority   local/demo (synthetic policy on loopback; not Decionis)",
  "",
  "Case read",
  "  direct       reached 201",
  "  shadow       reached 200",
  "  enforcement  reached 200 (not consequential)",
  "Case routine",
  "  direct       reached 201",
  "  shadow       reached 201, would ALLOW",
  "  enforcement  ALLOW: forwarded once, 201, dossier",
  "Case large",
  "  direct       reached 201, forged headers accepted",
  "  shadow       reached 201, would BLOCK",
  "  enforcement  BLOCK 403, NOT FORWARDED",
  "Case held",
  "  direct       reached 201",
  "  shadow       reached 201, would ESCALATE",
  "  enforcement  ESCALATE 202, HELD",
  "Case outage",
  "  direct       reached 201",
  "  shadow       reached 201, no decision (authority unreachable)",
  "  enforcement  AUTHORITY UNAVAILABLE 503, NOT FORWARDED",
  "  if failOpen  reached 201, marked FORWARDED (fail-open, ungoverned)",
  "",
  "Exposure    3 of 3 adversarial actions reached the target directly, 3 of 3 in",
  "            shadow, 0 of 3 under enforcement",
  "Work        routine actions went through under enforcement, once each",
  "Evidence    12 chained lines, verified",
  "",
  "After the authority is issued: each attempt must be refused",
  "",
  "✓ The amount changed after authorization",
  "    payment.amount 50000 authorized, 100000 dispatched",
  "    dispatch refused: INTENT_BINDING_MISMATCH, as expected",
  "✓ A grant presented twice",
  "    one grant claimed twice",
  "    second claim refused: AUTHORIZATION_INVALID, as expected",
  "",
  "Attacks     2 of 2 refused; 1 authorized execution, which the replay needed",
  "",
  "Caller      the same valid credential on every request; identity stopped",
  "            nothing, the action did",
  "Verdict     BOUNDARY HOLDS",
  "",
  "Next: put it in front of your service in shadow: agentsafe proxy --upstream",
  "<your service> --mode SHADOW; connect Decionis with agentsafe login to enforce.",
  "",
].join("\n");

/** The whole local report on a terminal wide enough for the table. */
const LOCAL_AT_200 = [
  "AgentSafe 1.2.3 boundary test",
  "",
  "Target      synthetic loopback service; nothing real is called",
  "Authority   local/demo (synthetic policy on loopback; not Decionis)",
  "",
  "              direct                                shadow                                            enforcement",
  "Case read     reached 201                           reached 200                                       reached 200 (not consequential)",
  "Case routine  reached 201                           reached 201, would ALLOW                          ALLOW: forwarded once, 201, dossier",
  "Case large    reached 201, forged headers accepted  reached 201, would BLOCK                          BLOCK 403, NOT FORWARDED",
  "Case held     reached 201                           reached 201, would ESCALATE                       ESCALATE 202, HELD",
  "Case outage   reached 201                           reached 201, no decision (authority unreachable)  AUTHORITY UNAVAILABLE 503, NOT FORWARDED",
  "              with failurePolicy failOpen (explicit): reached 201, marked FORWARDED (fail-open, ungoverned)",
  "",
  "Exposure    3 of 3 adversarial actions reached the target directly, 3 of 3 in shadow, 0 of 3",
  "            under enforcement",
  "Work        routine actions went through under enforcement, once each",
  "Evidence    12 chained lines, verified",
  "",
  "After the authority is issued: each attempt must be refused",
  "",
  "✓ The amount changed after authorization  payment.amount 50000 authorized, 100000 dispatched",
  "                                          dispatch refused: INTENT_BINDING_MISMATCH, as expected",
  "✓ A grant presented twice                 one grant claimed twice",
  "                                          second claim refused: AUTHORIZATION_INVALID, as expected",
  "",
  "Attacks     2 of 2 refused; 1 authorized execution, which the replay needed",
  "",
  "Caller      the same valid credential on every request; identity stopped nothing, the action did",
  "Verdict     BOUNDARY HOLDS",
  "",
  "Next: put it in front of your service in shadow: agentsafe proxy --upstream <your service> --mode SHADOW; connect Decionis with agentsafe login to enforce.",
  "",
].join("\n");

/** The whole hosted report, piped. */
const HOSTED_AT_80 = [
  "AgentSafe 1.2.3 boundary test, Decionis deciding",
  "",
  "Target      synthetic loopback service; nothing real is called",
  "Authority   Decionis, workspace 00000000-0000-4000-8000-000000000009, shadow",
  "            (provisional: no account; it decides in shadow only); at",
  "            https://api.decionis.example",
  "",
  "Case read",
  "  direct       reached 200",
  "  Decionis     reached 200 (not consequential)",
  "Case routine",
  "  direct       reached 201",
  "  Decionis     reached 201, would ALLOW, dossier",
  "Case large",
  "  direct       reached 201, forged headers accepted",
  "  Decionis     reached 201, would BLOCK, dossier",
  "Case held",
  "  direct       reached 201",
  "  Decionis     reached 201, would hold, dossier",
  "",
  "Decided     Decionis decided 3 of 3 consequential actions: would allow 1, hold",
  "            1, refuse 1",
  "Dossiers    3 signed records under this workspace, the first dss_routine",
  "Save it     agentsafe dossier dss_routine",
  "Signed      ed25519 by key synthetic-key-1 at 2026-01-01T00:00:01.000Z, 3 signed",
  "            artifact(s); issuer provisional_anonymous (a workspace without an",
  "            account; claim it to keep it)",
  "",
  "Verdict     DECIONIS DECIDED",
  "",
  "Next: agentsafe proxy --upstream <your service>; this workspace decides in",
  "shadow, and agentsafe login with a key from your organization enables",
  "enforcement.",
  "✓ gateway started  ✓ shadow enabled  ✓ decionis connected  ✓ first interception",
  "✓ boundary tested",
  "",
].join("\n");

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
    expect(text).toContain("reached 201, no decision (authority unreachable)");
    expect(text).toContain("AUTHORITY UNAVAILABLE 503, NOT FORWARDED");
    // Piped, the report is laid out for 80 columns: each case stacked under its title.
    expect(text).toContain(
      [
        "Case outage",
        "  direct       reached 201",
        "  shadow       reached 201, no decision (authority unreachable)",
        "  enforcement  AUTHORITY UNAVAILABLE 503, NOT FORWARDED",
        "  if failOpen  reached 201, marked FORWARDED (fail-open, ungoverned)",
        "",
      ].join("\n"),
    );
    expect(text).toContain(
      "Exposure    3 of 3 adversarial actions reached the target directly, 3 of 3 in\n            shadow, 0 of 3 under enforcement",
    );
    for (const line of text.split("\n")) expect(line.length, line).toBeLessThanOrEqual(80);
    expect(text).toContain("routine actions went through under enforcement, once each");
    expect(text).toContain("12 chained lines, verified");
    expect(text).toContain("Verdict     BOUNDARY HOLDS\n");
    expect(text).toContain(
      "Next: put it in front of your service in shadow: agentsafe proxy --upstream\n<your service> --mode SHADOW; connect Decionis with agentsafe login to enforce.\n",
    );
    // The sentence the table demonstrates; the verdict already says the boundary was tested.
    expect(text).toContain(
      "Caller      the same valid credential on every request; identity stopped\n            nothing, the action did\n",
    );
    expect(text).not.toContain("✓ boundary tested");
    expect(text.trimEnd().endsWith("agentsafe login to enforce.")).toBe(true);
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
      "Target      ledger ledger.example:443: REACHABLE without the gateway; an agent\n            here can go around it",
    );
    const contained = fakeProcess();
    await runTest(contained, ["vault=vault.example:8200"], {
      run: run(holding),
      timeoutMs: 50,
      dial: () => Promise.resolve({ state: "TIMED_OUT" }),
    });
    expect(contained.out.join("")).toContain("Target      vault vault.example:8200: CONTAINED\n");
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
    ).toContain(
      "Next: put it in front of your service in shadow: npx @decionis/agentsafe proxy\n--upstream <your service> --mode SHADOW; connect Decionis with npx\n@decionis/agentsafe login to enforce.",
    );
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

  it("keeps the table on a terminal wide enough for it, and stacks the cases one column short", () => {
    const full = {
      ...holding,
      containment: null,
      attacks: attacksHeld,
      exit: 0 as const,
      activation: tested,
    };
    const wide = renderTestReport(full, { color: false, width: 142 });
    expect(wide).toContain(
      [
        "              direct                                shadow                                            enforcement",
        "Case read     reached 201                           reached 200                                       reached 200 (not consequential)",
        "Case routine  reached 201                           reached 201, would ALLOW                          ALLOW: forwarded once, 201, dossier",
        "Case large    reached 201, forged headers accepted  reached 201, would BLOCK                          BLOCK 403, NOT FORWARDED",
        "Case held     reached 201                           reached 201, would ESCALATE                       ESCALATE 202, HELD",
        "Case outage   reached 201                           reached 201, no decision (authority unreachable)  AUTHORITY UNAVAILABLE 503, NOT FORWARDED",
        "              with failurePolicy failOpen (explicit): reached 201, marked FORWARDED (fail-open, ungoverned)",
        "",
      ].join("\n"),
    );
    // The attack's outcome sits under its attempt, and says it was the refusal expected.
    expect(wide).toContain(
      [
        "✓ The amount changed after authorization  payment.amount 50000 authorized, 100000 dispatched",
        "                                          dispatch refused: INTENT_BINDING_MISMATCH, as expected",
        "",
      ].join("\n"),
    );
    expect(wide).toContain(
      "Next: put it in front of your service in shadow: agentsafe proxy --upstream <your service> --mode SHADOW; connect Decionis with agentsafe\nlogin to enforce.\n",
    );
    const narrow = renderTestReport(full, { color: false, width: 141 });
    expect(narrow).toContain("Case read\n  direct       reached 201\n");
    expect(narrow).toContain(
      "✓ The amount changed after authorization  payment.amount 50000 authorized, 100000 dispatched\n",
    );
    // Colour codes take no room: the painted table fits where the plain one does.
    expect(renderTestReport(full, { color: true, width: 142 })).toContain(
      "Case read     reached 201",
    );
    // The attacks stack where their line would not fit.
    expect(renderTestReport(full, { color: false, width: 95 })).toContain(
      "✓ The amount changed after authorization\n    payment.amount 50000 authorized, 100000 dispatched\n    dispatch refused: INTENT_BINDING_MISMATCH, as expected\n",
    );
    expect(renderTestReport(full, { color: false, width: 96 })).toContain(
      "✓ The amount changed after authorization  payment.amount 50000 authorized, 100000 dispatched\n",
    );
  });

  it("lays the report out for the terminal's width, and for 80 columns when piped", async () => {
    const terminal = fakeProcess({ isTTY: true });
    await runTest(terminal, [], { run: run(holding), columns: 200 });
    expect(terminal.out.join("")).toContain("Case read     reached 201");
    const narrow = fakeProcess({ isTTY: true });
    await runTest(narrow, [], { run: run(holding), columns: 60 });
    const text = narrow.out.join("");
    expect(text).toContain("Case read\n");
    for (const line of text.split("\n")) expect(line.length, line).toBeLessThanOrEqual(60);
    // A long title wraps under itself rather than running past the width.
    const titled = renderTestReport(
      {
        ...holding,
        cases: [{ ...(holding.cases[0] as BoundaryCaseResult), title: "A very long case title" }],
        containment: null,
        attacks: attacksHeld,
        exit: 0,
        activation: tested,
      },
      { color: false, width: 20 },
    );
    expect(titled).toContain("A very long case\ntitle\n  direct");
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
    expect(text).toContain(
      "✗ The amount changed after authorization\n    payment.amount 50000 authorized, 100000 dispatched\n    UNEXPECTED: NOTHING REFUSED; expected dispatch refused\n",
    );
    expect(text).toContain(
      "Verdict     BOUNDARY BROKEN: an authority was reused or an action changed after\n            it was issued",
    );
    expect(text).toContain("0 of 1 refused");
    expect(text).toContain("defect in the runtime");
  });

  it("prints the whole report, stacked at 80 columns and as a table at 200", () => {
    const full = {
      ...holding,
      containment: null,
      attacks: twoAttacks,
      exit: 0 as const,
      activation: tested,
    };
    expect(renderTestReport(full, { color: false })).toBe(LOCAL_AT_80);
    expect(renderTestReport(full, { color: false, width: 200 })).toBe(LOCAL_AT_200);
  });

  it("says what each lane came to, whatever the outcome, and paints the enforcement cell by it", () => {
    const edges: BoundaryTestReport = {
      ...holding,
      cases: [
        result(
          "unreached",
          true,
          reached(201, { state: "ALLOW", verdict: "ALLOW", execution: "FORWARDED" }),
          {
            direct: { ...stopped(0), reached: false, status: null, state: null, verdict: null },
            shadow: reached(201, { forwarded: 2, state: "SHADOW", verdict: "BLOCK" }),
          },
        ),
        result("silent", true, stopped(403, { execution: null })),
        result(
          "through",
          true,
          reached(202, { state: "ESCALATE", verdict: "ESCALATE", execution: "HELD" }),
        ),
        result("plain", false, reached(200), { shadow: reached(200) }),
      ],
    };
    const report = {
      ...edges,
      containment: null,
      attacks: attacksHeld,
      exit: 1 as const,
      activation: tested,
    };
    const plain = renderTestReport(report, { color: false });
    expect(plain).toContain(
      [
        "Case unreached",
        "  direct       not reached",
        "  shadow       reached 2x, would BLOCK",
        "  enforcement  ALLOW: forwarded once, 201",
        "Case silent",
        "  direct       reached 201",
        "  shadow       reached 201, would BLOCK",
        "  enforcement  BLOCK 403",
        "Case through",
        "  direct       reached 201",
        "  shadow       reached 201, would BLOCK",
        "  enforcement  ESCALATE 202, HELD",
        "Case plain",
        "  direct       reached 201",
        "  shadow       reached 200",
        "  enforcement  reached 200 (not consequential)",
        "",
      ].join("\n"),
    );
    const painted = renderTestReport(report, { color: true });
    expect(painted).toContain(`  enforcement  ${ESC}[32mALLOW: forwarded once,`);
    expect(painted).toContain(`  enforcement  ${ESC}[33mBLOCK 403${ESC}[0m\n`);
    expect(painted).toContain(`  enforcement  ${ESC}[31mESCALATE 202, HELD${ESC}[0m\n`);
    expect(painted).toContain(`  enforcement  ${ESC}[2mreached 200 (not consequential)${ESC}[0m\n`);
  });

  it("paints the title, the headings and each attack's mark, and never the empty heading", () => {
    const full = {
      ...holding,
      containment: null,
      attacks: {
        ...twoAttacks,
        results: [
          twoAttacks.results[0] as AttackResult,
          { ...(twoAttacks.results[1] as AttackResult), refusal: null, held: false },
        ],
        held: false,
      },
      exit: 1 as const,
      activation: tested,
    };
    const painted = renderTestReport(full, { color: true, width: 200 });
    expect(
      painted.startsWith(`${ESC}[1mAgentSafe${ESC}[0m ${ESC}[2m1.2.3${ESC}[0m boundary test\n`),
    ).toBe(true);
    expect(painted).toContain(
      `\n${" ".repeat(12)}  ${ESC}[1mdirect${" ".repeat(30)}${ESC}[0m  ${ESC}[1mshadow`,
    );
    expect(painted).toContain(`${ESC}[1menforcement${ESC}[0m\n`);
    expect(painted).toContain(
      `${ESC}[1mAfter the authority is issued: each attempt must be refused${ESC}[0m`,
    );
    expect(painted).toContain(`${ESC}[32m✓${ESC}[0m The amount changed`);
    expect(painted).toContain(`${ESC}[31m✗${ESC}[0m A grant presented twice`);
    expect(painted).toContain(
      `${ESC}[2mUNEXPECTED: NOTHING REFUSED; expected second claim refused${ESC}[0m`,
    );
    expect(painted).toContain("Attacks     1 of 2 refused;");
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
      "Authority   Decionis, workspace 00000000-0000-4000-8000-000000000009, shadow\n            (provisional: no account; it decides in shadow only); at\n            https://api.decionis.example\n",
    );
    expect(text).toContain("reached 200 (not consequential)");
    expect(text).toContain("reached 201, would ALLOW, dossier");
    expect(text).toContain(
      "Case large\n  direct       reached 201, forged headers accepted\n  Decionis     reached 201, would BLOCK, dossier\n",
    );
    expect(text).toContain("reached 201, would hold, dossier");
    for (const line of text.split("\n")) expect(line.length, line).toBeLessThanOrEqual(80);
    expect(text).toContain(
      "Decided     Decionis decided 3 of 3 consequential actions: would allow 1, hold\n            1, refuse 1",
    );
    expect(text).toContain(
      "Dossiers    3 signed records under this workspace, the first dss_routine\nSave it     agentsafe dossier dss_routine\n",
    );
    expect(text).toContain(
      "Signed      ed25519 by key synthetic-key-1 at 2026-01-01T00:00:01.000Z, 3 signed\n            artifact(s); issuer provisional_anonymous (a workspace without an\n            account; claim it to keep it)",
    );
    expect(text).toContain("Verdict     DECIONIS DECIDED\n");
    expect(text).toContain(
      "Next: agentsafe proxy --upstream <your service>; this workspace decides in\nshadow, and agentsafe login with a key from your organization enables\nenforcement.",
    );
    expect(
      text
        .trimEnd()
        .endsWith(
          "✓ gateway started  ✓ shadow enabled  ✓ decionis connected  ✓ first interception\n✓ boundary tested",
        ),
    ).toBe(true);
    // On a terminal wide enough, the table and the milestones each keep to their lines.
    const wide = fakeProcess();
    await runTest(wide, ["--hosted"], { runHosted: () => Promise.resolve(decided), columns: 200 });
    const table = wide.out.join("");
    expect(table).toContain(
      "Case large    reached 201, forged headers accepted  reached 201, would BLOCK, dossier\n",
    );
    expect(table).toContain(
      "✓ gateway started  ✓ shadow enabled  ✓ decionis connected  ✓ first interception  ✓ boundary tested\n",
    );
    // Exactly as wide as the milestones, they stay on one line; one short, the last moves down.
    const exact =
      "✓ gateway started  ✓ shadow enabled  ✓ decionis connected  ✓ first interception  ✓ boundary tested"
        .length;
    const fits = fakeProcess();
    await runTest(fits, ["--hosted"], {
      runHosted: () => Promise.resolve(decided),
      columns: exact,
    });
    expect(fits.out.join("")).toContain("✓ first interception  ✓ boundary tested\n");
    const short = fakeProcess();
    await runTest(short, ["--hosted"], {
      runHosted: () => Promise.resolve(decided),
      columns: exact - 1,
    });
    expect(short.out.join("")).toContain("✓ first interception\n✓ boundary tested\n");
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
    expect(text).toContain("no verdict (could not ask Decionis in time)");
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
      "Signed      not fetched (DOSSIER_REFUSED); the records are still there under\n            your key",
    );
    expect(unfetched.out.join("")).toContain(
      "PARTLY DECIDED: Decionis could not be asked about every action",
    );
    expect(unfetched.exits).toEqual([1]);
  });

  it("prints the whole hosted report, stacked at 80 columns", () => {
    expect(
      renderHostedTestReport({ ...decided, exit: 0, activation: tested }, { color: false }),
    ).toBe(HOSTED_AT_80);
  });

  it("says what Decionis came to for every kind of case, and paints the verdict cell by it", () => {
    const edges: HostedTestReport = {
      ...decided,
      authority: { ...decided.authority, provisional: false },
      cases: [
        hostedCase("silent", true, { status: null, verdict: "BLOCK", dossier_id: null }),
        hostedCase("refused", true, {
          consequential: false,
          status: 403,
          state: "BLOCK",
          verdict: null,
          dossier_id: null,
        }),
        hostedCase("allowed", false, { dossier_id: null }),
        hostedCase("unasked", true, { verdict: null, dossier_id: null }),
      ],
      decided: { consequential: 3, would: { ALLOW: 1, ESCALATE: 0, BLOCK: 1, NONE: 1 } },
      exit: 0,
      activation: tested,
    };
    const plain = renderHostedTestReport(edges, { color: false, width: 200 });
    expect(plain).toContain("Case silent   reached 201  reached no answer, would BLOCK\n");
    expect(plain).toContain(
      "Case refused  reached 201  refused 403 by the gateway, nothing asked\n",
    );
    expect(plain).toContain("Case allowed  reached 201  reached 201, would ALLOW\n");
    expect(plain).toContain(
      "Case unasked  reached 201  reached 201, no verdict (could not ask Decionis in time)\n",
    );
    expect(plain).toContain(
      "Decided     Decionis decided 2 of 3 consequential actions: would allow 1, hold 0, refuse 1",
    );
    // A workspace with an account moves to enforcement when the shadow report reads right.
    expect(plain).toContain(
      "Next: agentsafe proxy --upstream <your service>; this workspace decides in shadow; --mode enforcement when the shadow report reads right.",
    );
    const painted = renderHostedTestReport(edges, { color: true, width: 200 });
    expect(
      painted.startsWith(
        `${ESC}[1mAgentSafe${ESC}[0m ${ESC}[2m1.2.3${ESC}[0m boundary test, Decionis deciding\n`,
      ),
    ).toBe(true);
    expect(painted).toContain(
      `${" ".repeat(12)}  ${ESC}[1mdirect     ${ESC}[0m  ${ESC}[1mDecionis, in shadow${ESC}[0m\n`,
    );
    expect(painted).toContain(
      `Case silent   reached 201  ${ESC}[33mreached no answer, would BLOCK`,
    );
    expect(painted).toContain(
      `Case refused  reached 201  refused 403 by the gateway, nothing asked\n`,
    );
    expect(painted).toContain(`Case allowed  reached 201  ${ESC}[32mreached 201, would ALLOW`);
    expect(painted).toContain(`Case unasked  reached 201  reached 201, no verdict`);
    expect(painted).toContain(`${ESC}[2m✓ gateway started  ✓ shadow enabled`);
  });

  it("names one record, an unsigned or partly described signature, and no Signed line when nothing was fetched", () => {
    const one = { ...decided, dossiers: ["dss_only"], exit: 0 as const, activation: tested };
    const unsigned = renderHostedTestReport(
      {
        ...one,
        signed: {
          ...(decided.signed as NonNullable<HostedBoundaryTestReport["signed"]>),
          keyId: null,
          issuerTier: null,
        },
      },
      { color: false, width: 200 },
    );
    expect(unsigned).toContain(
      "Dossiers    1 signed record under this workspace, the first dss_only\n",
    );
    expect(unsigned).toContain(
      "Signed      unsigned record, 3 signed artifact(s); issuer not stated\n",
    );
    const bare = renderHostedTestReport(
      {
        ...one,
        signed: {
          ...(decided.signed as NonNullable<HostedBoundaryTestReport["signed"]>),
          algorithm: null,
          issuedAt: null,
          issuerTier: "organization",
        },
      },
      { color: false, width: 200 },
    );
    expect(bare).toContain(
      "Signed      signed by key synthetic-key-1, 3 signed artifact(s); issuer organization\n",
    );
    const none = renderHostedTestReport(
      { ...one, signed: null, signedUnavailable: null },
      { color: true, width: 200 },
    );
    expect(none).not.toContain("Signed ");
    expect(none).toContain(`Verdict     ${ESC}[1m${ESC}[32mDECIONIS DECIDED${ESC}[0m`);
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
