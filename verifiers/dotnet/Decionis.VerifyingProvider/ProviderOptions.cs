using System;
using System.Collections.Generic;

namespace Decionis.VerifyingProvider;

/// <summary>How this provider is configured.</summary>
/// <param name="Effects">Whether this endpoint effects anything; an effecting provider requires all eight components covered.</param>
/// <param name="ExecutorKeys">The keys the provider issued to the executor, unique by keyid.</param>
/// <param name="AuthorityJwks">The authority's execution-grant JWKS, as its well-known path serves it.</param>
/// <param name="AuthorityIssuer">The iss the provider trusts: https://decionis.com for Decionis.</param>
/// <param name="ClockWindow">How far created may lie from now, each way.</param>
/// <param name="Replay">The replay store.</param>
/// <param name="Now">The provider's clock.</param>
/// <param name="AcceptsDelegations">
/// Whether this provider effects what a vendor's agent was delegated to do for
/// the customer (the default), or only what the customer's own agents do. Step 7a.
/// </param>
/// <param name="Environment">
/// The environment this provider runs in, as delegations name one
/// (<c>production</c>, <c>staging</c>), when it states one: a link that lists
/// environments must list it. Step 7a.
/// </param>
public sealed record ProviderOptions(
    bool Effects,
    IReadOnlyList<ExecutorKey> ExecutorKeys,
    Jwks AuthorityJwks,
    string AuthorityIssuer,
    TimeSpan ClockWindow,
    IReplayStore Replay,
    Func<DateTimeOffset> Now,
    bool AcceptsDelegations = true,
    string? Environment = null);

/// <summary>
/// What the provider received. Header names are lower case; a covered header
/// received more than once is a refusal and must not be collapsed into this
/// map. <see cref="Body"/> is null when the request carried none.
/// </summary>
public sealed record ProviderRequest(string Method, string Path, byte[]? Body, IReadOnlyDictionary<string, string> Headers);

/// <summary>
/// The target a request would change, as the provider reads it under the lock
/// its effect takes. Its version now (an ETag with its quotes, a resource
/// version), or null when it no longer exists, is for step 9. A provider that
/// cannot read the version before effecting either passes no target to
/// <see cref="VerifyingProvider.Verify"/> or names the resource alone with
/// <see cref="OfResource"/>, and applies the attestation's
/// <see cref="ClaimAttestation.ExpectedStateVersion"/> as its write's own
/// precondition. <see cref="Resource"/> is the resource the request would
/// change, as the provider names it, for step 7a: checked against every
/// link's <c>locations</c>. Without it the step leaves the resource to the
/// authority, which checked it when the grant was decided.
/// </summary>
public sealed record ProviderTarget
{
    /// <summary>A target whose version the provider read: null when it no longer exists.</summary>
    public ProviderTarget(string? version)
    {
        Version = version;
        HasVersion = true;
    }

    private ProviderTarget(string resource, bool hasVersion)
    {
        Resource = resource;
        HasVersion = hasVersion;
    }

    /// <summary>A target the provider names by its resource alone, its version left to the write.</summary>
    public static ProviderTarget OfResource(string resource) => new(resource, false);

    /// <summary>The version read, null for a target that no longer exists; meaningful only when <see cref="HasVersion"/>.</summary>
    public string? Version { get; }

    /// <summary>Whether the provider read the target's version; step 9 compares only a version read.</summary>
    public bool HasVersion { get; }

    /// <summary>The resource the request would change, for step 7a; null when the provider names none.</summary>
    public string? Resource { get; init; }
}
