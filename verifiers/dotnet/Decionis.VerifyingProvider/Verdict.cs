using System.Collections.Generic;

namespace Decionis.VerifyingProvider;

/// <summary>
/// The delegation a grant was claimed under, when a vendor's agent acted for
/// the customer, as step 7a read it: the action the grant names, the agent
/// that acted, and every link from the delegation it acted under up to the one
/// the customer granted.
/// </summary>
/// <param name="Action">The action type the grant names.</param>
/// <param name="DelegationId">The delegation acted under, the first of <paramref name="Chain"/>.</param>
/// <param name="Agent">The agent that acted, <c>agent:{id}</c>.</param>
/// <param name="AgentOrgId">The organisation that agent belongs to.</param>
/// <param name="Chain">Every delegation id, the one acted under first.</param>
public sealed record AttestedDelegation(
    string Action,
    string DelegationId,
    string Agent,
    string AgentOrgId,
    IReadOnlyList<string> Chain);

/// <summary>
/// The part of the attestation the provider reads; the authority's schema has
/// more. The dossier, the claim-token digest and the attestation's own id are
/// what a receipt (<see cref="EffectReceipt"/>, VP-3) is built from.
/// <see cref="ExpectedStateVersion"/> is the target's version the grant was
/// decided against, when the attestation names one: the precondition of the
/// write, compared as a strong <c>If-Match</c> is. <see cref="Delegation"/> is
/// present only when the grant was claimed under a delegation, which step 7a held.
/// </summary>
public sealed record ClaimAttestation(
    string Iss,
    string Sub,
    string DecisionId,
    string DossierId,
    string IntentHash,
    string ExecutionPayloadDigest,
    string ExecutionPayloadCanonicalizationProfile,
    string ClaimTokenDigest,
    string Jti,
    double Exp,
    string? ExpectedStateVersion = null,
    AttestedDelegation? Delegation = null);

/// <summary>
/// The outcome of the procedure for one request. <see cref="Attestation"/> is
/// set on an accepted dispatch, and null for a read a non-effecting provider
/// verified at VP-1 alone; a refusal carries the code the response body names.
/// The one refusal that carries the attestation too is
/// <see cref="TargetStateChanged"/>: the provider's own refusal of a genuine,
/// now spent, attestation, which a provider at VP-3 signs as a receipt built
/// from those claims.
/// </summary>
public sealed record Verdict(bool Accepted, string? ReasonCode, ClaimAttestation? Attestation)
{
    public const string SignatureInvalidOrIncomplete = "SIGNATURE_INVALID_OR_INCOMPLETE";
    public const string AttestationInvalid = "ATTESTATION_INVALID";
    public const string AttestationDoesNotDescribeThisRequest = "ATTESTATION_DOES_NOT_DESCRIBE_THIS_REQUEST";
    public const string DelegationNotAccepted = "DELEGATION_NOT_ACCEPTED";
    public const string DelegationInvalid = "DELEGATION_INVALID";
    public const string DelegationOutOfScope = "DELEGATION_OUT_OF_SCOPE";
    public const string GrantReplayed = "GRANT_REPLAYED";
    public const string TargetStateChanged = "TARGET_STATE_CHANGED";

    internal static Verdict Refuse(string reasonCode) => new(false, reasonCode, null);

    /// <summary>The refusal body the profile names; the status is the provider's, 409 in the references.</summary>
    public string RefusalBody() => $"{{\"status\":\"REJECTED\",\"reason_code\":\"{ReasonCode}\"}}";
}
