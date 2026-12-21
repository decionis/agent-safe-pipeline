import { describe, expect, it, vi } from "vitest";
import { DecionisGate } from "../../src/decision/DecionisGate.js";
import { IntentCapture } from "../../src/intent/IntentCapture.js";
import type { CapturedIntent } from "../../src/intent/ExecutionIntent.js";

function captured() {
  return new IntentCapture().capture(
    { action: "deploy", target: "github:repo:main", parameters: { environment: "production" } },
    {
      tenantId: "00000000-0000-4000-8000-000000000002",
      actor: { id: "synthetic-deploy-agent", type: "AI_AGENT" },
      downstreamTarget: { system: "github", operation: "deploy" },
      idempotencyKey: "deploy-1",
      context: {},
    },
  );
}

/** A complete `ExecutionAuthorityDecision` body as the Decionis contract documents it. */
function decisionBody(intent: CapturedIntent, overrides: Record<string, unknown> = {}) {
  return {
    decision_id: "decision-1",
    chain_id: "chain-1",
    status: "ALLOW",
    should_execute: true,
    reason_codes: ["POLICY_ALLOW"],
    action_hash: intent.intentHash,
    policy_version: "policy-2026.09",
    mode: "ENFORCEMENT",
    execution_token: "token",
    execution_token_expires_at: intent.intent.expiresAt,
    dossier_id: "dossier-1",
    dossier_sha256: `sha256:${"a".repeat(64)}`,
    dossier_url: "/v1/protocol/dossiers/dossier-1",
    approval_request_id: null,
    ledger_entry_id: "ledger-1",
    ...overrides,
  };
}

function gateWith(fetchMock: typeof fetch, mode?: "ENFORCEMENT" | "SHADOW") {
  return new DecionisGate({
    baseUrl: "http://127.0.0.1:3001",
    apiKey: "test-key",
    allowInsecureLoopback: true,
    fetch: fetchMock,
    ...(mode === undefined ? {} : { mode }),
  });
}

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status });
}

describe("DecionisGate", () => {
  it("reads the verification page from the envelope the contract may attach, and nothing else from it", async () => {
    const intent = captured();
    const page = "https://decionis.example/verify/dossier-1?sig=synthetic&exp=1";
    const envelope = {
      verification_page_url: page,
      verification_url:
        "https://authority.decionis.example/v1/public/decision-dossiers/dossier-1/verify?sig=synthetic",
      link_expires_at: "2026-09-19T00:00:00.000Z",
      signature_scheme: "hmac-v2-org-scoped",
      asymmetric_proof: { public_jwks_url: "https://authority.decionis.example/jwks" },
    };
    const enforcement = await gateWith(
      vi.fn<typeof fetch>(async () => json(decisionBody(intent, { verification: envelope }))),
    ).evaluate(intent);
    expect(enforcement.verdict).toBe("ALLOW");
    expect(enforcement.verificationUrl).toBe(page);
    const shadow = await gateWith(
      vi.fn<typeof fetch>(async () =>
        json(
          decisionBody(intent, {
            mode: "SHADOW",
            execution_token: null,
            execution_token_expires_at: null,
            should_execute: false,
            verification: envelope,
          }),
        ),
      ),
      "SHADOW",
    ).evaluate(intent);
    expect(shadow.verificationUrl).toBe(page);
    // Absent or null, the decision carries no page; a page that is not a URL fails closed.
    const without = await gateWith(
      vi.fn<typeof fetch>(async () => json(decisionBody(intent, { verification: null }))),
    ).evaluate(intent);
    expect(without.verificationUrl).toBeUndefined();
    const malformed = await gateWith(
      vi.fn<typeof fetch>(async () =>
        json(decisionBody(intent, { verification: { verification_page_url: "not a url" } })),
      ),
    ).evaluate(intent);
    expect(malformed.verdict).toBe("BLOCK");
    expect(malformed.failClosed).toBe(true);
  });

  it("carries the deciding release's action-manifest digest as the authority named it, in either mode", async () => {
    const intent = captured();
    const digest = `sha256:${"c".repeat(64)}`;
    const enforcement = await gateWith(
      vi.fn<typeof fetch>(async () =>
        json(decisionBody(intent, { action_manifest_digest: digest })),
      ),
    ).evaluate(intent);
    expect(enforcement.verdict).toBe("ALLOW");
    expect(enforcement.actionManifestDigest).toBe(digest);
    const shadow = await gateWith(
      vi.fn<typeof fetch>(async () =>
        json(
          decisionBody(intent, {
            mode: "SHADOW",
            status: "BLOCK",
            should_execute: false,
            execution_token: null,
            execution_token_expires_at: null,
            action_manifest_digest: null,
          }),
        ),
      ),
      "SHADOW",
    ).evaluate(intent);
    expect(shadow.verdict).toBe("BLOCK");
    expect(shadow.actionManifestDigest).toBeNull();
    // An authority that says nothing leaves nothing; a digest of another shape fails closed.
    const silent = await gateWith(
      vi.fn<typeof fetch>(async () => json(decisionBody(intent))),
    ).evaluate(intent);
    expect("actionManifestDigest" in silent).toBe(false);
    const malformed = await gateWith(
      vi.fn<typeof fetch>(async () =>
        json(decisionBody(intent, { action_manifest_digest: "sha256:ABC" })),
      ),
    ).evaluate(intent);
    expect(malformed.failClosed).toBe(true);
    expect(malformed.reasonCodes).toEqual(["AUTHORITY_UNAVAILABLE"]);
  });

  it("reads the credential at each request, so a rotation needs no new gate", async () => {
    const intent = captured();
    const seen: string[] = [];
    let current = "first-key";
    const fetchMock = vi.fn<typeof fetch>(async (_url, request) => {
      seen.push(String((request?.headers as Record<string, string>)["authorization"]));
      return json(decisionBody(intent));
    });
    const gate = new DecionisGate({
      baseUrl: "http://127.0.0.1:3001",
      apiKey: () => current,
      allowInsecureLoopback: true,
      fetch: fetchMock,
    });
    await gate.evaluate(intent);
    current = "second-key";
    await gate.evaluate(intent);
    expect(seen).toEqual(["Bearer first-key", "Bearer second-key"]);
    // A credential that does not rotate stays a value, and is read the same
    // way: the gate holds a reader either way and no string of its own.
    const constant: string[] = [];
    await gateWith(
      vi.fn<typeof fetch>(async (_url, request) => {
        constant.push(String((request?.headers as Record<string, string>)["authorization"]));
        return json(decisionBody(intent));
      }),
    ).evaluate(intent);
    expect(constant).toEqual(["Bearer test-key"]);
  });

  it("sends the contract binding and maps a bound authority response to ALLOW", async () => {
    const intent = captured();
    const fetchMock = vi.fn<typeof fetch>(async () => json(decisionBody(intent)));
    const gate = gateWith(fetchMock);

    const decision = await gate.evaluate(intent);

    expect(decision).toMatchObject({
      verdict: "ALLOW",
      intentHash: intent.intentHash,
      decisionId: "decision-1",
      dossierId: "dossier-1",
      reasonCodes: ["POLICY_ALLOW"],
    });
    expect(decision.evidence).toBeUndefined();
    expect(Object.isFrozen(decision)).toBe(true);
    expect(Object.isFrozen(decision.reasonCodes)).toBe(true);
    expect(Object.isFrozen(decision.authorization)).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const [url, request] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("http://127.0.0.1:3001/v1/authority/grants");
    const headers = request.headers as Record<string, string>;
    // The contract requires Idempotency-Key to equal the signed intent_id.
    expect(headers["idempotency-key"]).toBe(intent.intent.intentId);
    expect(headers.authorization).toBe("Bearer test-key");
    const body = JSON.parse(request.body as string) as Record<string, unknown>;
    // Exactly the ExecutionAuthorityRequest properties; the contract forbids extras.
    expect(Object.keys(body).sort()).toEqual([
      "action",
      "actor",
      "captured_at",
      "context",
      "downstream_target",
      "expires_at",
      "intent_hash",
      "intent_id",
      "mode",
      "protocol_version",
      "tenant_id",
    ]);
    expect(body).toMatchObject({
      protocol_version: "agent-safe.intent/1",
      intent_id: intent.intent.intentId,
      intent_hash: intent.intentHash,
      mode: "ENFORCEMENT",
      context: { idempotency_key: "deploy-1" },
      action: { type: "deploy", resource: "github:repo:main" },
    });
  });

  it("sends the expected-effect digest as a top-level binding property on enforce-and-bind", async () => {
    const expectedEffectDigest = `sha256:${"c".repeat(64)}`;
    const intent = new IntentCapture().capture(
      { action: "deploy", target: "github:repo:main", parameters: { environment: "production" } },
      {
        tenantId: "00000000-0000-4000-8000-000000000002",
        actor: { id: "synthetic-deploy-agent", type: "AI_AGENT" },
        downstreamTarget: { system: "github", operation: "deploy" },
        idempotencyKey: "deploy-1",
        context: {},
        expectedEffectDigest,
      },
    );
    const fetchMock = vi.fn<typeof fetch>(async () => json(decisionBody(intent)));

    const decision = await gateWith(fetchMock).evaluate(intent);

    expect(decision.verdict).toBe("ALLOW");
    const request = fetchMock.mock.calls[0]?.[1] as RequestInit;
    const body = JSON.parse(request.body as string) as Record<string, unknown>;
    // The commitment travels as a top-level binding property, so it is inside intent_hash.
    expect(Object.keys(body).sort()).toEqual([
      "action",
      "actor",
      "captured_at",
      "context",
      "downstream_target",
      "expected_effect_digest",
      "expires_at",
      "intent_hash",
      "intent_id",
      "mode",
      "protocol_version",
      "tenant_id",
    ]);
    expect(body.expected_effect_digest).toBe(expectedEffectDigest);
    expect(body.intent_hash).toBe(intent.intentHash);
  });

  it("attaches the evidence it evaluated with to the decision", async () => {
    const intent = captured();
    const fetchMock = vi.fn<typeof fetch>(async () => json(decisionBody(intent)));
    const evidence = {
      humanApproval: {
        provider: "presence" as const,
        requestId: "synthetic-presence-request",
        receiptDossierId: "synthetic-presence-receipt",
      },
    };

    const decision = await gateWith(fetchMock).evaluate(intent, evidence);

    expect(decision.evidence).toEqual(evidence);
    expect(Object.isFrozen(decision.evidence)).toBe(true);
    expect(Object.isFrozen(decision.evidence?.humanApproval)).toBe(true);
    const request = fetchMock.mock.calls[0]?.[1] as RequestInit;
    expect(JSON.parse(request.body as string)).toMatchObject({ evidence });
  });

  it("sends SHADOW mode and never returns authorization from a shadow evaluation", async () => {
    const intent = captured();
    const bodies = [
      decisionBody(intent, { mode: "SHADOW", execution_token: "token-that-must-be-discarded" }),
      decisionBody(intent, {
        decision_id: "decision-2",
        mode: "SHADOW",
        should_execute: false,
        execution_token: null,
        execution_token_expires_at: null,
        dossier_id: "dossier-2",
      }),
      decisionBody(intent, {
        decision_id: "decision-3",
        status: "ESCALATE",
        mode: "SHADOW",
        should_execute: false,
        reason_codes: ["HUMAN_REQUIRED"],
        execution_token: null,
        execution_token_expires_at: null,
        dossier_id: "dossier-3",
        approval_request_id: "approval-3",
      }),
      decisionBody(intent, {
        decision_id: "decision-4",
        status: "ERROR",
        mode: null,
        should_execute: false,
        reason_codes: ["DEPENDENCY_FAILED"],
        execution_token: null,
        execution_token_expires_at: null,
        dossier_id: null,
        dossier_url: null,
        ledger_entry_id: null,
      }),
    ];
    const expected = [
      { verdict: "ALLOW", failClosed: false, dossierId: "dossier-1" },
      { verdict: "ALLOW", failClosed: false, dossierId: "dossier-2" },
      { verdict: "ESCALATE", failClosed: false, dossierId: "dossier-3" },
      { verdict: "BLOCK", failClosed: true, dossierId: null },
    ];

    for (const [index, body] of bodies.entries()) {
      const fetchMock = vi.fn<typeof fetch>(async () => json(body));
      const gate = gateWith(fetchMock, "SHADOW");
      expect(gate.evaluationMode).toBe("SHADOW");

      const decision = await gate.evaluate(intent);

      expect(decision).toMatchObject({ ...expected[index], authorization: null });
      expect(Object.isFrozen(decision)).toBe(true);
      const request = fetchMock.mock.calls[0]?.[1] as RequestInit;
      expect(JSON.parse(request.body as string)).toMatchObject({ mode: "SHADOW" });
      expect(JSON.stringify(decision)).not.toContain("token-that-must-be-discarded");
    }

    const enforcementFetch = vi.fn<typeof fetch>(async () => new Response("", { status: 503 }));
    const enforcement = gateWith(enforcementFetch);
    expect(enforcement.evaluationMode).toBe("ENFORCEMENT");
    await enforcement.evaluate(intent);
    const enforcementRequest = enforcementFetch.mock.calls[0]?.[1] as RequestInit;
    expect(JSON.parse(enforcementRequest.body as string)).toMatchObject({ mode: "ENFORCEMENT" });
    expect(
      () =>
        new DecionisGate({
          baseUrl: "http://127.0.0.1:3001",
          apiKey: "test-key",
          allowInsecureLoopback: true,
          mode: "PARALLEL" as unknown as "SHADOW",
        }),
    ).toThrow("DECIONIS_GATE_MODE_INVALID");
  });

  it("fails closed on a hash, mode, or grant condition that the contract does not satisfy", async () => {
    const intent = captured();
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ action_hash: `sha256:${"0".repeat(64)}` }, "AUTHORITY_BINDING_MISMATCH"],
      [{ mode: "SHADOW" }, "AUTHORITY_MODE_MISMATCH"],
      [{ mode: "PARALLEL" }, "AUTHORITY_MODE_MISMATCH"],
      [{ mode: null }, "AUTHORITY_GRANT_MISSING"],
      [{ execution_token: null, execution_token_expires_at: null }, "AUTHORITY_GRANT_MISSING"],
      [{ should_execute: false }, "AUTHORITY_GRANT_MISSING"],
      [{ dossier_id: null }, "AUTHORITY_GRANT_MISSING"],
      [{ execution_token_expires_at: "2020-01-01T00:00:00.000Z" }, "AUTHORITY_GRANT_MISSING"],
    ];

    for (const [overrides, reasonCode] of cases) {
      const gate = gateWith(async () => json(decisionBody(intent, overrides)));
      const decision = await gate.evaluate(intent);
      expect(decision, reasonCode).toMatchObject({
        verdict: "BLOCK",
        failClosed: true,
        authorization: null,
        reasonCodes: [reasonCode],
      });
      expect(Object.isFrozen(decision)).toBe(true);
      expect(Object.isFrozen(decision.reasonCodes)).toBe(true);
    }

    const unavailable = gateWith(async () => {
      throw new Error("offline");
    });
    expect(await unavailable.evaluate(intent)).toMatchObject({
      verdict: "BLOCK",
      failClosed: true,
      reasonCodes: ["AUTHORITY_UNAVAILABLE"],
    });
  });

  it("surfaces an ERROR decision body from a 409 or 503 as evidence-bearing fail-closed", async () => {
    const intent = captured();
    const conflict = decisionBody(intent, {
      status: "ERROR",
      should_execute: false,
      reason_codes: ["AUTHORITY_IDEMPOTENCY_CONFLICT"],
      execution_token: null,
      execution_token_expires_at: null,
      mode: null,
    });

    const conflicted = await gateWith(async () => json(conflict, 409)).evaluate(intent);
    expect(conflicted).toMatchObject({
      verdict: "BLOCK",
      failClosed: true,
      decisionId: "decision-1",
      dossierId: "dossier-1",
      reasonCodes: ["AUTHORITY_IDEMPOTENCY_CONFLICT"],
      authorization: null,
    });

    const emptyReasons = await gateWith(async () =>
      json({ ...conflict, reason_codes: [] }, 503),
    ).evaluate(intent);
    expect(emptyReasons.reasonCodes).toEqual(["AUTHORITY_REQUEST_FAILED"]);

    // A non-ERROR body on an error status must never become executable.
    const allowOn409 = await gateWith(async () => json(decisionBody(intent), 409)).evaluate(intent);
    expect(allowOn409).toMatchObject({
      verdict: "BLOCK",
      failClosed: true,
      authorization: null,
      reasonCodes: ["AUTHORITY_REQUEST_FAILED"],
    });

    const plainText = await gateWith(
      async () => new Response("upstream failure", { status: 503 }),
    ).evaluate(intent);
    expect(plainText.reasonCodes).toEqual(["AUTHORITY_REQUEST_FAILED"]);
  });

  it("bounds response streaming and rejects malformed or schema-invalid responses", async () => {
    const intent = captured();
    let cancelled = false;
    const oversizedBody = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(new Uint8Array(60 * 1024));
      },
      cancel() {
        cancelled = true;
      },
    });
    const responses = [
      new Response("{not-json", { status: 200 }),
      json(decisionBody(intent, { unexpected_execution_mode: "bypass" })),
      json(decisionBody(intent, { reason_codes: ["bad code"] })),
      json({ decision_id: "decision-1", status: "ALLOW" }),
      new Response(oversizedBody, { status: 200 }),
    ];

    for (const response of responses) {
      const gate = gateWith(async () => response);
      expect(await gate.evaluate(intent)).toMatchObject({ verdict: "BLOCK", failClosed: true });
    }
    expect(cancelled).toBe(true);
  });

  it("rejects insecure non-loopback and credential-bearing authority URLs", () => {
    expect(() => new DecionisGate({ baseUrl: "http://example.com", apiKey: "key" })).toThrow(
      "DECIONIS_URL_MUST_USE_HTTPS",
    );
    expect(
      () => new DecionisGate({ baseUrl: "https://user:secret@example.com", apiKey: "key" }),
    ).toThrow("DECIONIS_URL_MUST_NOT_CONTAIN_CREDENTIALS");
    expect(
      () => new DecionisGate({ baseUrl: "https://example.com?api_key=secret", apiKey: "key" }),
    ).toThrow("DECIONIS_URL_MUST_NOT_CONTAIN_QUERY_OR_FRAGMENT");
  });
});

describe("DecionisGate human-approval evidence", () => {
  const JWS = `eyJhbGciOiJFZERTQSJ9.${"e".repeat(40)}.${"s".repeat(86)}`;

  const sentBody = (fetchMock: ReturnType<typeof vi.fn<typeof fetch>>) =>
    JSON.parse(String(fetchMock.mock.calls[0]?.[1]?.body)) as Record<string, unknown>;

  it("sends a presence attestation exactly as the contract shapes it, and keeps it on the decision", async () => {
    const intent = captured();
    const fetchMock = vi.fn<typeof fetch>(async () => json(decisionBody(intent)));
    const evidence = { humanApproval: { provider: "attestation" as const, attestation: JWS } };
    const decision = await gateWith(fetchMock).evaluate(intent, evidence);
    expect(decision.verdict).toBe("ALLOW");
    expect(sentBody(fetchMock)["evidence"]).toEqual(evidence);
    expect(decision.evidence).toEqual(evidence);
    expect(Object.isFrozen(decision.evidence?.humanApproval)).toBe(true);
  });

  it("sends Presence evidence and an empty evidence object as parsed copies", async () => {
    const intent = captured();
    const presence = {
      humanApproval: {
        provider: "presence" as const,
        requestId: "synthetic-request-1",
        receiptDossierId: "synthetic-receipt-1",
      },
    };
    const first = vi.fn<typeof fetch>(async () => json(decisionBody(intent)));
    await gateWith(first).evaluate(intent, presence);
    expect(sentBody(first)["evidence"]).toEqual(presence);
    const second = vi.fn<typeof fetch>(async () => json(decisionBody(intent)));
    await gateWith(second).evaluate(intent, {});
    expect(sentBody(second)["evidence"]).toEqual({});
    const third = vi.fn<typeof fetch>(async () => json(decisionBody(intent)));
    await gateWith(third).evaluate(intent);
    expect(sentBody(third)).not.toHaveProperty("evidence");
  });

  it.each([
    ["an attestation that is not a compact JWS", { provider: "attestation", attestation: "a.b" }],
    [
      "an attestation longer than the contract allows",
      { provider: "attestation", attestation: `a.b.${"c".repeat(20_000)}` },
    ],
    [
      "an attestation with a field the contract does not name",
      { provider: "attestation", attestation: JWS, kid: "k" },
    ],
    ["an unknown provider", { provider: "koard", attestation: JWS }],
    ["Presence evidence missing its receipt", { provider: "presence", requestId: "r" }],
  ])("fails closed before asking the authority for %s", async (_name, humanApproval) => {
    const intent = captured();
    const fetchMock = vi.fn<typeof fetch>(async () => json(decisionBody(intent)));
    const decision = await gateWith(fetchMock).evaluate(intent, { humanApproval } as never);
    expect(decision).toMatchObject({
      verdict: "BLOCK",
      failClosed: true,
      reasonCodes: ["HUMAN_APPROVAL_EVIDENCE_INVALID"],
      authorization: null,
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("accepts an attestation at exactly the contract's length bound", async () => {
    const intent = captured();
    const attestation = `a.b.${"c".repeat(20_000 - 4)}`;
    const fetchMock = vi.fn<typeof fetch>(async () => json(decisionBody(intent)));
    await gateWith(fetchMock).evaluate(intent, {
      humanApproval: { provider: "attestation", attestation },
    });
    expect(sentBody(fetchMock)["evidence"]).toEqual({
      humanApproval: { provider: "attestation", attestation },
    });
  });
});

describe("where an ESCALATE goes", () => {
  const routing = {
    requirement_id: null,
    expires_at: "2026-10-12T12:05:00.000Z",
    selector: { kind: "ROLE", role_id: "CARDHOLDER" },
    verification: { provider: "koard", methods: ["CARD_TAP"], level: "STANDARD" },
  };
  const held = (intent: CapturedIntent, overrides: Record<string, unknown> = {}) =>
    decisionBody(intent, {
      status: "ESCALATE",
      should_execute: false,
      execution_token: null,
      execution_token_expires_at: null,
      approval_request_id: "reqauth_cards_0001",
      escalation_requirement: routing,
      ...overrides,
    });

  it("reads the routing the authority attached to a hold, in enforcement and in shadow", async () => {
    const intent = captured();
    const expected = {
      requirementId: null,
      expiresAt: "2026-10-12T12:05:00.000Z",
      selector: { kind: "ROLE", roleId: "CARDHOLDER" },
      verification: { provider: "koard", methods: ["CARD_TAP"], level: "STANDARD" },
    };
    const enforcement = await gateWith(
      vi.fn<typeof fetch>(async () => json(held(intent))),
    ).evaluate(intent);
    expect(enforcement.verdict).toBe("ESCALATE");
    expect(enforcement.escalationRequirement).toEqual(expected);
    const shadow = await gateWith(
      vi.fn<typeof fetch>(async () => json(held(intent, { mode: "SHADOW" }))),
      "SHADOW",
    ).evaluate(intent);
    expect(shadow.escalationRequirement).toEqual(expected);
    const presence = await gateWith(
      vi.fn<typeof fetch>(async () =>
        json(
          held(intent, {
            escalation_requirement: {
              ...routing,
              requirement_id: "reqauth_wire_0001",
              selector: { kind: "PRINCIPAL" },
              verification: null,
            },
          }),
        ),
      ),
    ).evaluate(intent);
    expect(presence.escalationRequirement).toEqual({
      requirementId: "reqauth_wire_0001",
      expiresAt: "2026-10-12T12:05:00.000Z",
      selector: { kind: "PRINCIPAL" },
      verification: null,
    });
  });

  it("carries no routing on anything but a hold, and none when the authority sent none", async () => {
    const intent = captured();
    const allowed = await gateWith(
      vi.fn<typeof fetch>(async () =>
        json(decisionBody(intent, { escalation_requirement: routing })),
      ),
    ).evaluate(intent);
    expect(allowed.verdict).toBe("ALLOW");
    expect(allowed).not.toHaveProperty("escalationRequirement");
    const silent = await gateWith(
      vi.fn<typeof fetch>(async () => json(held(intent, { escalation_requirement: null }))),
    ).evaluate(intent);
    expect(silent.verdict).toBe("ESCALATE");
    expect(silent).not.toHaveProperty("escalationRequirement");
    const absent = await gateWith(
      vi.fn<typeof fetch>(async () => {
        const body: Record<string, unknown> = held(intent);
        delete body["escalation_requirement"];
        return json(body);
      }),
    ).evaluate(intent);
    expect(absent).not.toHaveProperty("escalationRequirement");
  });

  it("fails closed on routing it cannot read, as on any field outside the contract", async () => {
    const intent = captured();
    for (const broken of [
      { ...routing, verification: { ...routing.verification, methods: "CARD_TAP" } },
      { ...routing, verification: { ...routing.verification, provider: "Koard" } },
      { ...routing, selector: { kind: "TEAM" } },
      { ...routing, extra: true },
      "koard",
    ]) {
      const decision = await gateWith(
        vi.fn<typeof fetch>(async () => json(held(intent, { escalation_requirement: broken }))),
      ).evaluate(intent);
      expect(decision, JSON.stringify(broken)).toMatchObject({
        verdict: "BLOCK",
        failClosed: true,
        reasonCodes: ["AUTHORITY_UNAVAILABLE"],
      });
    }
  });
});

describe("DecionisGate with a producer's signed signals", () => {
  const TOKEN = `eyJhbGciOiJFZERTQSIsInR5cCI6ImRlY2lvbmlzLXNpZ25lZC1zaWduYWwrand0Iiwia2lkIjoia29hcmQtc2lnbmFsLWtleS1hIn0.${"c".repeat(40)}.${"d".repeat(86)}`;

  it("sends the tokens as evidence and keeps them off the decision", async () => {
    const intent = captured();
    const bodies: Record<string, unknown>[] = [];
    const gate = gateWith(async (_, init) => {
      bodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return json(decisionBody(intent));
    });
    const decision = await gate.evaluate(intent, { signals: [{ token: TOKEN }] });
    expect(decision.verdict).toBe("ALLOW");
    expect(bodies[0]?.["evidence"]).toEqual({ signals: [{ token: TOKEN }] });
    expect(decision.evidence).toEqual({});
    expect(JSON.stringify(decision)).not.toContain(TOKEN);
  });

  it("sends a signal beside an approval and keeps only the approval reference", async () => {
    const intent = captured();
    const bodies: Record<string, unknown>[] = [];
    const gate = gateWith(async (_, init) => {
      bodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return json(decisionBody(intent));
    });
    const humanApproval = {
      provider: "presence" as const,
      requestId: "req-1",
      receiptDossierId: "receipt-1",
    };
    const decision = await gate.evaluate(intent, { humanApproval, signals: [{ token: TOKEN }] });
    expect(bodies[0]?.["evidence"]).toEqual({ humanApproval, signals: [{ token: TOKEN }] });
    expect(decision.evidence).toEqual({ humanApproval });
  });

  it("refuses malformed signals before any request, with their own reason", async () => {
    const intent = captured();
    const calls: number[] = [];
    const gate = gateWith(async () => {
      calls.push(1);
      return json(decisionBody(intent));
    });
    for (const signals of [
      [{ token: "not-a-jws" }],
      [],
      Array.from({ length: 9 }, () => ({ token: TOKEN })),
    ]) {
      const decision = await gate.evaluate(intent, { signals });
      expect(decision).toMatchObject({
        verdict: "BLOCK",
        failClosed: true,
        reasonCodes: ["SIGNED_SIGNAL_EVIDENCE_INVALID"],
      });
    }
    expect(calls).toHaveLength(0);
  });

  it("rides with a managed escalation, which forbids approval evidence only", async () => {
    const intent = captured();
    const bodies: Record<string, unknown>[] = [];
    const gate = gateWith(async (_, init) => {
      bodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return json(decisionBody(intent));
    });
    const escalation = {
      mode: "MANAGED" as const,
      approver: { principal_id: "synthetic-approver-1" },
      verification_requirements: { methods: ["WEBAUTHN" as const], level: "STANDARD" as const },
    };
    const withSignal = await gate.evaluate(intent, { signals: [{ token: TOKEN }] }, { escalation });
    expect(withSignal.reasonCodes).not.toContain("MANAGED_ESCALATION_EVIDENCE_FORBIDDEN");
    expect(bodies[0]?.["evidence"]).toEqual({ signals: [{ token: TOKEN }] });
    expect(bodies[0]?.["escalation"]).toMatchObject({ mode: "MANAGED" });
    const withApproval = await gate.evaluate(
      intent,
      {
        humanApproval: { provider: "presence", requestId: "req-1", receiptDossierId: "receipt-1" },
      },
      { escalation },
    );
    expect(withApproval.reasonCodes).toEqual(["MANAGED_ESCALATION_EVIDENCE_FORBIDDEN"]);
  });

  it("turns the authority's refusal of a signal into a fail-closed decision naming the code", async () => {
    const intent = captured();
    const gate = gateWith(async () => json({ error: "SIGNED_SIGNAL_KEY_UNKNOWN" }, 409));
    const decision = await gate.evaluate(intent, { signals: [{ token: TOKEN }] });
    expect(decision).toMatchObject({
      verdict: "BLOCK",
      failClosed: true,
      authorization: null,
      reasonCodes: ["SIGNED_SIGNAL_KEY_UNKNOWN"],
    });
    const generic = gateWith(async () => json({ error: "nope", detail: 1 }, 409));
    expect((await generic.evaluate(intent)).reasonCodes).toEqual(["AUTHORITY_REQUEST_FAILED"]);
  });
});

describe("policy-evidence/1 transport", () => {
  const snapshot = {
    version: 1,
    policy_id: "policy-1",
    revision_id: "revision-18",
    policy_version: "policy-2026.09",
    policy_digest: "sha256:" + "b".repeat(64),
    evaluation_id: "decision-1",
    material_input_digest: "sha256:" + "a".repeat(64),
    evidence_reference: "dossier-1",
  };
  const intent = captured();
  const evaluate = async (value: unknown, strict = true) => {
    const gate = new DecionisGate({
      baseUrl: "https://authority.example",
      apiKey: "synthetic",
      ...(strict ? { policyEvidenceVersion: 1 as const } : {}),
      fetch: async (_url, init) => {
        expect(new Headers(init?.headers).get("x-decionis-policy-evidence")).toBe(
          strict ? "1" : null,
        );
        return json(
          decisionBody(intent, value === undefined ? {} : { evaluation_evidence: value }),
        );
      },
    });
    return gate.evaluate(intent);
  };
  it("copies and freezes the negotiated authority snapshot", async () => {
    const result = await evaluate(snapshot);
    expect(result.verdict).toBe("ALLOW");
    expect(result.evaluation).toEqual({
      evaluationId: "decision-1",
      evidenceReference: "dossier-1",
      materialInputDigest: snapshot.material_input_digest,
      policy: {
        policyId: "policy-1",
        revisionId: "revision-18",
        version: snapshot.policy_version,
        digest: snapshot.policy_digest,
      },
    });
    expect(Object.isFrozen(result.evaluation)).toBe(true);
    expect(Object.isFrozen(result.evaluation?.policy)).toBe(true);
    expect(() => Object.assign(result.evaluation!.policy, { revisionId: "replacement" })).toThrow();
  });
  it("keeps the legacy shape available but never downgrades a negotiated grant", async () => {
    expect((await evaluate(undefined, false)).authorization).not.toBeNull();
    const invalid = [
      undefined,
      null,
      { ...snapshot, version: 2 },
      { ...snapshot, revision_id: "latest" },
      { ...snapshot, revision_id: "Current" },
      { ...snapshot, policy_id: "x".repeat(201) },
      { ...snapshot, policy_id: " padded " },
      { ...snapshot, revision_id: "bad" + String.fromCharCode(1) },
      { ...snapshot, policy_digest: "no-digest" },
      { ...snapshot, material_input_digest: "sha256:0" },
      { ...snapshot, evaluation_id: "another" },
      { ...snapshot, evidence_reference: "another" },
      { ...snapshot, policy_version: "different" },
      { ...snapshot, unexpected: true },
      ...Object.keys(snapshot).map((key) =>
        Object.fromEntries(Object.entries(snapshot).filter(([k]) => k !== key)),
      ),
    ];
    for (const changed of invalid)
      expect(await evaluate(changed)).toMatchObject({
        verdict: "BLOCK",
        authorization: null,
        failClosed: true,
      });
  });
});
