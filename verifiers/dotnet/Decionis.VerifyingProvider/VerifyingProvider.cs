using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Decionis.VerifyingProvider;

/// <summary>
/// An independent .NET implementation of the Verifying Provider Profile
/// (docs/authority/verifying-provider.md in the agent-safe-pipeline repository),
/// VP-1 and VP-2, written against the profile's text and held to its vectors.
/// It shares no code with the executor; that is the point of a second
/// implementation.
/// </summary>
public sealed class VerifyingProvider
{
    public const string AttestationType = "decionis-claim-attestation+jwt";
    public const string JcsProfile = "RFC8785/JCS";

    /// <summary>The RFC 9396 <c>authorization_details</c> type of one link of a delegation chain.</summary>
    public const string DelegationDetailsType = "https://decionis.com/authorization/execution-delegation";

    /// <summary>The most links a chain has: the delegation the customer granted and three below it.</summary>
    public const int DelegationMaxLinks = 4;
    private const string Label = "agentsafe";

    internal static readonly string[] BaseComponents =
    {
        "@method", "@path", "content-digest", "idempotency-key", "x-agent-safe-intent-hash",
    };

    internal static readonly string[] KnownComponents =
    {
        "@method", "@path", "content-digest", "idempotency-key", "x-agent-safe-intent-hash",
        "x-agent-safe-grant-id", "x-agent-safe-decision-id", "x-agent-safe-claim-attestation",
    };

    private readonly ProviderOptions options;

    public VerifyingProvider(ProviderOptions options)
    {
        this.options = options;
    }

    /// <summary>The RFC 9530 value the executor sends for a body, the empty body included.</summary>
    public static string ContentDigest(byte[]? body)
    {
        return "sha-256=:" + Convert.ToBase64String(SHA256.HashData(body ?? Array.Empty<byte>())) + ":";
    }

    /// <summary>
    /// The whole procedure for one received request. <paramref name="target"/>
    /// is the provider's own read of what the request would change: its
    /// resource, for step 7a, and its version, for step 9; without a version
    /// the step is the provider's, at its write, with the accepted claims'
    /// <see cref="ClaimAttestation.ExpectedStateVersion"/>.
    /// </summary>
    public Verdict Verify(ProviderRequest request, ProviderTarget? target = null)
    {
        var nowSeconds = options.Now().ToUnixTimeSeconds();
        if (!SignatureHolds(request, nowSeconds))
        {
            return Verdict.Refuse(Verdict.SignatureInvalidOrIncomplete);
        }
        if (!options.Effects)
        {
            return new Verdict(true, null, null);
        }
        ClaimAttestation attestation;
        JsonElement claims;
        try
        {
            attestation = AttestationOf(request.Headers.TryGetValue("x-agent-safe-claim-attestation", out var compact) ? compact : null, out claims);
        }
        catch (Exception e) when (e is FormatException or JsonException or ArgumentException or InvalidOperationException)
        {
            return Verdict.Refuse(Verdict.AttestationInvalid);
        }
        try
        {
            Described(attestation, request, nowSeconds);
        }
        catch (Exception e) when (e is ArgumentException or CanonicalDigest.NotIJsonException or InvalidOperationException or FormatException)
        {
            return Verdict.Refuse(Verdict.AttestationDoesNotDescribeThisRequest);
        }
        // Step 7a, before the presentation is recorded: a delegation this provider
        // will not effect leaves the grant unspent here.
        var refusal = DelegationRefusal(claims, target, out var delegation);
        if (refusal is not null)
        {
            return Verdict.Refuse(refusal);
        }
        if (delegation is not null)
        {
            attestation = attestation with { Delegation = delegation };
        }
        // The record is kept to the end of the second `exp` falls in, never shorter than `exp`.
        var expiresAt = DateTimeOffset.FromUnixTimeSeconds((long)Math.Ceiling(attestation.Exp));
        if (!options.Replay.Record(attestation.Sub, expiresAt))
        {
            return Verdict.Refuse(Verdict.GrantReplayed);
        }
        // Step 9, after the presentation is recorded: the attestation is genuine
        // and now spent, and what refuses is the provider's own state, compared
        // byte for byte as a strong If-Match compares. A target that no longer
        // exists is at no version.
        if (attestation.ExpectedStateVersion is { } expected
            && target is { HasVersion: true }
            && !string.Equals(target.Version, expected, StringComparison.Ordinal))
        {
            return new Verdict(false, Verdict.TargetStateChanged, attestation);
        }
        return new Verdict(true, null, attestation);
    }

    // Steps 0 to 5.
    private bool SignatureHolds(ProviderRequest request, long nowSeconds)
    {
        var headers = request.Headers;
        if (!headers.TryGetValue("signature-input", out var input) || !input.StartsWith(Label + "=", StringComparison.Ordinal))
        {
            return false;
        }
        var parameters = input[(Label.Length + 1)..];
        if (!headers.TryGetValue("signature", out var signatureHeader)
            || !signatureHeader.StartsWith(Label + "=:", StringComparison.Ordinal)
            || !signatureHeader.EndsWith(':'))
        {
            return false;
        }
        var encoded = signatureHeader[(Label.Length + 2)..^1];
        if (!headers.TryGetValue("content-digest", out var digest) || digest != ContentDigest(request.Body))
        {
            return false;
        }
        var covered = CoveredComponents(parameters);
        if (covered is null)
        {
            return false;
        }
        foreach (var component in options.Effects ? KnownComponents : BaseComponents)
        {
            if (!covered.Contains(component))
            {
                return false;
            }
        }
        var createdText = Parameter(parameters, ";created=");
        if (createdText is null || !long.TryParse(createdText, NumberStyles.None, CultureInfo.InvariantCulture, out var created))
        {
            return false;
        }
        var window = (long)options.ClockWindow.TotalSeconds;
        if (created < nowSeconds - window || created > nowSeconds + window)
        {
            return false;
        }
        var keyId = QuotedParameter(parameters, ";keyid=\"");
        var algorithm = QuotedParameter(parameters, ";alg=\"");
        ExecutorKey? key = null;
        foreach (var candidate in options.ExecutorKeys)
        {
            if (candidate.KeyId == keyId && candidate.Algorithm == algorithm)
            {
                key = candidate;
                break;
            }
        }
        if (key is null)
        {
            return false;
        }
        var baseBytes = SignatureBase(request, covered, parameters);
        if (baseBytes is null)
        {
            return false;
        }
        byte[] signature;
        try
        {
            signature = Convert.FromBase64String(encoded);
        }
        catch (FormatException)
        {
            return false;
        }
        switch (key.Algorithm)
        {
            case "ed25519":
                var verifier = new Ed25519Signer();
                verifier.Init(false, key.PublicKey);
                verifier.BlockUpdate(baseBytes, 0, baseBytes.Length);
                return signature.Length == 64 && verifier.VerifySignature(signature);
            case "hmac-sha256":
                var expected = HMACSHA256.HashData(key.Secret!, baseBytes);
                return CryptographicOperations.FixedTimeEquals(expected, signature);
            default:
                return false;
        }
    }

    /// <summary>The covered components a signature-input names, or null when the list is not one, names an unknown one, or one twice.</summary>
    internal static List<string>? CoveredComponents(string parameters)
    {
        if (!parameters.StartsWith('('))
        {
            return null;
        }
        var end = parameters.IndexOf(')', StringComparison.Ordinal);
        if (end < 0)
        {
            return null;
        }
        var inner = parameters[1..end];
        var names = new List<string>();
        if (inner.Length == 0)
        {
            return names;
        }
        foreach (var quoted in inner.Split(' '))
        {
            if (quoted.Length < 3 || quoted[0] != '"' || quoted[^1] != '"')
            {
                return null;
            }
            var name = quoted[1..^1];
            if (Array.IndexOf(KnownComponents, name) < 0 || names.Contains(name))
            {
                return null;
            }
            names.Add(name);
        }
        return names;
    }

    /// <summary>The base, exactly as both sides build it.</summary>
    internal static byte[]? SignatureBase(ProviderRequest request, List<string> covered, string parameters)
    {
        var lines = new List<string>();
        foreach (var component in covered)
        {
            string value;
            switch (component)
            {
                case "@method":
                    value = request.Method.ToUpperInvariant();
                    break;
                case "@path":
                    value = request.Path;
                    break;
                case "content-digest":
                    value = ContentDigest(request.Body);
                    break;
                default:
                    if (!request.Headers.TryGetValue(component, out var header))
                    {
                        return null;
                    }
                    value = header;
                    break;
            }
            lines.Add($"\"{component}\": {value}");
        }
        lines.Add($"\"@signature-params\": {parameters}");
        return Encoding.UTF8.GetBytes(string.Join("\n", lines));
    }

    private static string? Parameter(string parameters, string name)
    {
        var start = parameters.IndexOf(name, StringComparison.Ordinal);
        if (start < 0)
        {
            return null;
        }
        var rest = parameters[(start + name.Length)..];
        var end = rest.IndexOf(';', StringComparison.Ordinal);
        return end < 0 ? rest : rest[..end];
    }

    private static string? QuotedParameter(string parameters, string name)
    {
        var start = parameters.IndexOf(name, StringComparison.Ordinal);
        if (start < 0)
        {
            return null;
        }
        var rest = parameters[(start + name.Length)..];
        var end = rest.IndexOf('"', StringComparison.Ordinal);
        return end < 0 ? null : rest[..end];
    }

    // Step 6: the attestation by form, key, signature, issuer and the shape of
    // its claims; the claims when it is the authority's, and all of them, for
    // step 7a.
    private ClaimAttestation AttestationOf(string? compact, out JsonElement all)
    {
        var parts = (compact ?? "").Split('.');
        if (parts.Length != 3)
        {
            throw new ArgumentException("form");
        }
        using var header = JsonDocument.Parse(Base64Url.Decode(parts[0]));
        if (Text(header.RootElement, "alg") != "EdDSA" || Text(header.RootElement, "typ") != AttestationType)
        {
            throw new ArgumentException("header");
        }
        var key = options.AuthorityJwks.Find(Text(header.RootElement, "kid") ?? "") ?? throw new ArgumentException("kid");
        var signed = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
        var verifier = new Ed25519Signer();
        verifier.Init(false, key);
        verifier.BlockUpdate(signed, 0, signed.Length);
        var signature = Base64Url.Decode(parts[2]);
        if (signature.Length != 64 || !verifier.VerifySignature(signature))
        {
            throw new ArgumentException("signature");
        }
        using var document = JsonDocument.Parse(Base64Url.Decode(parts[1]));
        var claims = document.RootElement;
        if (claims.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException("claims");
        }
        // The claims a provider compares, and the ones a receipt is built from,
        // must be there in the right type: an attestation without them is not one.
        if (!claims.TryGetProperty("binding", out var binding) || binding.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException("binding");
        }
        if (!claims.TryGetProperty("exp", out var exp) || exp.ValueKind != JsonValueKind.Number)
        {
            throw new ArgumentException("exp");
        }
        var attestation = new ClaimAttestation(
            Required(claims, "iss"),
            Required(claims, "sub"),
            Required(claims, "decision_id"),
            Required(claims, "dossier_id"),
            Required(binding, "intent_hash"),
            Required(binding, "execution_payload_digest"),
            Required(binding, "execution_payload_canonicalization_profile"),
            Required(claims, "claim_token_digest"),
            Required(claims, "jti"),
            exp.GetDouble(),
            binding.TryGetProperty("expected_state_version", out _) ? Required(binding, "expected_state_version") : null);
        if (attestation.Iss != options.AuthorityIssuer)
        {
            throw new ArgumentException("issuer");
        }
        all = claims.Clone();
        return attestation;
    }

    // Step 7: whether the attestation describes this request.
    private static void Described(ClaimAttestation attestation, ProviderRequest request, long nowSeconds)
    {
        if (request.Body is null)
        {
            throw new ArgumentException("no body");
        }
        var digest = CanonicalDigest.Of(request.Body);
        var headers = request.Headers;
        if (!(headers.TryGetValue("x-agent-safe-grant-id", out var grant) && grant == attestation.Sub)
            || !(headers.TryGetValue("x-agent-safe-decision-id", out var decision) && decision == attestation.DecisionId)
            || !(headers.TryGetValue("x-agent-safe-intent-hash", out var intent) && intent == attestation.IntentHash)
            || attestation.ExecutionPayloadCanonicalizationProfile != JcsProfile
            || attestation.ExecutionPayloadDigest != digest
            || !(attestation.Exp > nowSeconds))
        {
            throw new ArgumentException("describes another request");
        }
    }

    // Step 7a: the delegation, when the attestation carries one. The authority
    // re-checked the whole chain when it attested the claim (every link active,
    // inside its validity and hours, none wider than the one above), so a chain
    // revoked before the claim has no attestation; what is left is the
    // provider's: that it effects delegated work at all, that the chain is one
    // the authority issues, and that the action, this resource and this
    // environment are inside every link. The refusal code, or null when it
    // holds or there is no chain.
    private string? DelegationRefusal(JsonElement claims, ProviderTarget? target, out AttestedDelegation? delegation)
    {
        delegation = null;
        if (!claims.TryGetProperty("act", out _)
            && !claims.TryGetProperty("authorization_details", out _)
            && !claims.TryGetProperty("action", out _)
            && !claims.TryGetProperty("dlg_id", out _))
        {
            return null;
        }
        if (!options.AcceptsDelegations)
        {
            return Verdict.DelegationNotAccepted;
        }
        var links = ChainOf(claims, out delegation);
        if (links is null)
        {
            return Verdict.DelegationInvalid;
        }
        var resource = target?.Resource;
        var environment = options.Environment;
        foreach (var link in links)
        {
            if (!ActionWithin(link.Actions, delegation!.Action)
                || (resource is not null && !ResourceWithin(link.Locations, resource))
                || (environment is not null && !EnvironmentWithin(link.Environments, environment)))
            {
                delegation = null;
                return Verdict.DelegationOutOfScope;
            }
        }
        return null;
    }

    private sealed record ChainLink(string Id, List<string> Actions, List<string> Locations, List<string> Environments);

    // Step 7a's form: the chain the attestation carries, read back into its
    // links and the agent that acted, or null when it is not one the authority
    // issues. `act` nests one level per link, the agent acting under the
    // narrowest first; `authorization_details` lists the same links in the same
    // order, each naming the one above it as its `parent`, the last naming none.
    // `dlg_id`, when present, is the identifier of the first link.
    private static List<ChainLink>? ChainOf(JsonElement claims, out AttestedDelegation? delegation)
    {
        delegation = null;
        var action = NonEmpty(claims, "action");
        if (action is null
            || !claims.TryGetProperty("authorization_details", out var details)
            || details.ValueKind != JsonValueKind.Array
            || details.GetArrayLength() > DelegationMaxLinks)
        {
            return null;
        }
        var entries = new List<JsonElement>();
        foreach (var entry in details.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.Object)
            {
                return null;
            }
            entries.Add(entry);
        }
        var links = new List<ChainLink>();
        JsonElement? actor = claims.TryGetProperty("act", out var act) ? act : null;
        string? agent = null;
        string? agentOrgId = null;
        for (var index = 0; index < entries.Count; index++)
        {
            if (actor is not { ValueKind: JsonValueKind.Object } current)
            {
                return null;
            }
            var entry = entries[index];
            var sub = NonEmpty(current, "sub");
            var orgId = NonEmpty(current, "org_id");
            var identifier = NonEmpty(entry, "identifier");
            var actions = TextsOf(entry, "actions", true);
            var locations = TextsOf(entry, "locations", false);
            var environments = TextsOf(entry, "environments", false);
            var parentNamed = entry.TryGetProperty("parent", out var parent);
            var parentHolds = index + 1 == entries.Count
                ? !parentNamed
                : parentNamed && parent.ValueKind == JsonValueKind.String
                    && Text(entries[index + 1], "identifier") is { } above
                    && parent.GetString() == above;
            if (sub is null
                || !sub.StartsWith("agent:", StringComparison.Ordinal)
                || orgId is null
                || Text(entry, "type") != DelegationDetailsType
                || identifier is null
                || Text(current, "delegation_id") != identifier
                || actions is null
                || locations is null
                || environments is null
                || !parentHolds)
            {
                return null;
            }
            agent ??= sub;
            agentOrgId ??= orgId;
            links.Add(new ChainLink(identifier, actions, locations, environments));
            actor = current.TryGetProperty("act", out var up) ? up : null;
        }
        // One actor for each link, and no more; and at least one link.
        if (actor is not null || agent is null || agentOrgId is null)
        {
            return null;
        }
        // `dlg_id`, when present, names the link acted under: the first.
        if (claims.TryGetProperty("dlg_id", out var dlgId)
            && (dlgId.ValueKind != JsonValueKind.String || dlgId.GetString() != links[0].Id))
        {
            return null;
        }
        delegation = new AttestedDelegation(action, links[0].Id, agent, agentOrgId, links.ConvertAll(link => link.Id).AsReadOnly());
        return links;
    }

    // A list of non-empty strings; an absent one, where it may be absent, as
    // none; null for anything else, and for an empty list where one is required.
    private static List<string>? TextsOf(JsonElement element, string name, bool required)
    {
        if (!element.TryGetProperty(name, out var value))
        {
            return required ? null : new List<string>();
        }
        if (value.ValueKind != JsonValueKind.Array)
        {
            return null;
        }
        var texts = new List<string>();
        foreach (var item in value.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || item.GetString() is not { Length: > 0 } text)
            {
                return null;
            }
            texts.Add(text);
        }
        return required && texts.Count == 0 ? null : texts;
    }

    // Exact, or under a `prefix.*`; case-insensitive, as the authority matches a decision type.
    private static bool ActionWithin(List<string> actions, string action)
    {
        var wanted = action.ToLowerInvariant();
        return actions.Exists(entry =>
        {
            var pattern = entry.ToLowerInvariant();
            return pattern.EndsWith(".*", StringComparison.Ordinal)
                ? wanted.StartsWith(pattern[..^1], StringComparison.Ordinal)
                : string.Equals(wanted, pattern, StringComparison.Ordinal);
        });
    }

    // Exact, or under one ending in `*`, with case; a link that names none allows any.
    private static bool ResourceWithin(List<string> locations, string resource)
    {
        return locations.Count == 0
            || locations.Exists(entry => entry.EndsWith('*')
                ? resource.StartsWith(entry[..^1], StringComparison.Ordinal)
                : string.Equals(resource, entry, StringComparison.Ordinal));
    }

    // Case-insensitive; a link that names no environment allows any.
    private static bool EnvironmentWithin(List<string> environments, string environment)
    {
        var wanted = environment.ToLowerInvariant();
        return environments.Count == 0
            || environments.Exists(entry => string.Equals(entry.ToLowerInvariant(), wanted, StringComparison.Ordinal));
    }

    private static string? NonEmpty(JsonElement element, string name)
    {
        return Text(element, name) is { Length: > 0 } text ? text : null;
    }

    private static string Required(JsonElement element, string name)
    {
        return Text(element, name) ?? throw new ArgumentException(name);
    }

    private static string? Text(JsonElement element, string name)
    {
        return element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }
}
