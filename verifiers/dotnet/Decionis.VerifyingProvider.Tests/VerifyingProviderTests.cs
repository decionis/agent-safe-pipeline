using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using Decionis.VerifyingProvider;
using Xunit;

namespace Decionis.VerifyingProvider.Tests;

public class VerifyingProviderTests
{
    public static IEnumerable<object[]> VectorFiles()
    {
        foreach (var file in Vector.Files())
        {
            yield return new object[] { file };
        }
    }

    [Fact]
    public void FindsTheVectors()
    {
        Assert.True(System.Linq.Enumerable.Count(Vector.Files()) >= 20);
    }

    [Theory]
    [MemberData(nameof(VectorFiles))]
    public void EveryVectorReachesTheOutcomesItNames(string file)
    {
        var vector = Vector.Load(file);
        Assert.Equal("agent-safe.verifying-provider/1", vector.Profile);
        Assert.Equal("0.1", vector.Version);
        var provider = new VerifyingProvider(vector.Options());
        for (var index = 0; index < vector.Requests.Count; index++)
        {
            var request = vector.Requests[index];
            var verdict = provider.Verify(request.Received(), request.Target);
            var where = $"{vector.Name} request {index}";
            if (request.Outcome == "ACCEPT")
            {
                Assert.True(verdict.Accepted, $"{where}: {verdict.ReasonCode}");
                Assert.Null(verdict.ReasonCode);
                if (vector.Effects)
                {
                    Assert.NotNull(verdict.Attestation);
                    Assert.Equal(request.ExpectedStateVersion, verdict.Attestation.ExpectedStateVersion);
                }
            }
            else if (request.ReasonCode == Verdict.TargetStateChanged)
            {
                Assert.False(verdict.Accepted, where);
                Assert.Equal(Verdict.TargetStateChanged, verdict.ReasonCode);
                Assert.NotNull(verdict.Attestation);
                Assert.Equal(request.ExpectedStateVersion, verdict.Attestation.ExpectedStateVersion);
            }
            else
            {
                Assert.False(verdict.Accepted, where);
                Assert.Equal(request.ReasonCode, verdict.ReasonCode);
                Assert.Null(verdict.Attestation);
            }
        }
    }

    private static (VerifyingProvider Provider, ProviderRequest Request) First(string name)
    {
        var vector = Vector.Load(System.IO.Path.Combine(Vector.Directory(), name + ".json"));
        return (new VerifyingProvider(vector.Options()), vector.Requests[0].Received());
    }

    [Fact]
    public void StepNineAcceptsTheVersionTheGrantWasDecidedOnOrNoReadOfTheTarget()
    {
        var (provider, request) = First("state-version-unchanged-accepts");
        var read = provider.Verify(request, new ProviderTarget("\"17\""));
        Assert.True(read.Accepted, read.ReasonCode);
        Assert.Equal("\"17\"", read.Attestation!.ExpectedStateVersion);
        var (fresh, _) = First("state-version-unchanged-accepts");
        var unread = fresh.Verify(request);
        Assert.True(unread.Accepted, unread.ReasonCode);
        Assert.Equal(read.Attestation, unread.Attestation);
    }

    [Theory]
    [InlineData("\"18\"")]
    [InlineData("W/\"17\"")]
    [InlineData("17")]
    [InlineData(null)]
    public void StepNineRefusesAnyOtherVersionAfterRecordingThePresentation(string? version)
    {
        var (unread, request) = First("state-version-unchanged-accepts");
        var claimed = unread.Verify(request).Attestation;
        var (provider, _) = First("state-version-unchanged-accepts");
        var refused = provider.Verify(request, new ProviderTarget(version));
        Assert.Equal(new Verdict(false, Verdict.TargetStateChanged, claimed), refused);
        Assert.Equal("{\"status\":\"REJECTED\",\"reason_code\":\"TARGET_STATE_CHANGED\"}", refused.RefusalBody());
        Assert.Equal(new Verdict(false, Verdict.GrantReplayed, null), provider.Verify(request, new ProviderTarget("\"17\"")));
    }

    [Theory]
    [InlineData("\"8\"")]
    [InlineData(null)]
    public void StepNineIgnoresTheTargetWhenTheAttestationNamesNoVersion(string? version)
    {
        var (provider, request) = First("state-version-not-named-ignores-target");
        var verdict = provider.Verify(request, new ProviderTarget(version));
        Assert.True(verdict.Accepted, verdict.ReasonCode);
        Assert.Null(verdict.Attestation!.ExpectedStateVersion);
    }

    private static (VerifyingProvider Provider, ProviderRequest Request) First(string name, Func<ProviderOptions, ProviderOptions> configure)
    {
        var vector = Vector.Load(System.IO.Path.Combine(Vector.Directory(), name + ".json"));
        return (new VerifyingProvider(configure(vector.Options())), vector.Requests[0].Received());
    }

    [Fact]
    public void StepSevenAHandsBackTheChainItHeld()
    {
        var (provider, request) = First("delegation-sub-delegated-accepts");
        var verdict = provider.Verify(request, ProviderTarget.OfResource("wires/synthetic-vendor-7781"));
        Assert.True(verdict.Accepted, verdict.ReasonCode);
        var delegation = verdict.Attestation!.Delegation!;
        Assert.Equal("payments.wire.send", delegation.Action);
        Assert.Equal("agent:subcontractor-agent", delegation.Agent);
        Assert.Equal("00000000-0000-4000-8000-000000000010", delegation.AgentOrgId);
        Assert.Equal("44444444-4444-4444-8444-000000000002", delegation.DelegationId);
        Assert.Equal(new[] { "44444444-4444-4444-8444-000000000002", "44444444-4444-4444-8444-000000000001" }, delegation.Chain);
        var (own, ownRequest) = First("dispatch-attested-accepts");
        Assert.Null(own.Verify(ownRequest).Attestation!.Delegation);
    }

    [Fact]
    public void StepSevenARefusesEveryDelegationAtAProviderThatAcceptsNoneBeforeReadingItsForm()
    {
        var (provider, request) = First("delegation-chain-without-actor", options => options with { AcceptsDelegations = false });
        Assert.Equal(new Verdict(false, Verdict.DelegationNotAccepted, null), provider.Verify(request));
        var (accepting, same) = First("delegation-chain-without-actor");
        Assert.Equal(new Verdict(false, Verdict.DelegationInvalid, null), accepting.Verify(same));
    }

    [Theory]
    [InlineData("wires/synthetic-vendor-7781", true)]
    [InlineData("wires/synthetic-vendor-", true)]
    [InlineData("wires/synthetic-vendor", false)]
    [InlineData("WIRES/synthetic-vendor-7781", false)]
    [InlineData("wires/another-beneficiary", false)]
    public void StepSevenAComparesTheResourceWithCaseAndAStarAsAPrefix(string resource, bool within)
    {
        var (provider, request) = First("delegation-attested-accepts");
        var verdict = provider.Verify(request, ProviderTarget.OfResource(resource));
        Assert.Equal(within, verdict.Accepted);
        Assert.Equal(within ? null : Verdict.DelegationOutOfScope, verdict.ReasonCode);
    }

    [Theory]
    [InlineData("production", true)]
    [InlineData("PRODUCTION", true)]
    [InlineData("prod", false)]
    [InlineData("staging", false)]
    [InlineData(null, true)]
    public void StepSevenAComparesTheEnvironmentWithoutCase(string? environment, bool within)
    {
        var (provider, request) = First("delegation-attested-accepts", options => options with { Environment = environment });
        var verdict = provider.Verify(request);
        Assert.Equal(within, verdict.Accepted);
        Assert.Equal(within ? null : Verdict.DelegationOutOfScope, verdict.ReasonCode);
    }

    [Fact]
    public void StepSevenALeavesTheGrantUnspentAndTheVersionUnread()
    {
        var (provider, request) = First("delegation-attested-accepts");
        // Out of scope, and a version read beside it: step 7a comes first, so the
        // refusal is the delegation's and nothing is recorded.
        var outside = new ProviderTarget("\"anything\"") { Resource = "wires/another-beneficiary" };
        Assert.Equal(new Verdict(false, Verdict.DelegationOutOfScope, null), provider.Verify(request, outside));
        Assert.True(provider.Verify(request, ProviderTarget.OfResource("wires/synthetic-vendor-7781")).Accepted);
        Assert.Equal(new Verdict(false, Verdict.GrantReplayed, null), provider.Verify(request));
    }

    [Fact]
    public void StepNineComparesNoVersionForATargetNamedByItsResourceAlone()
    {
        var (provider, request) = First("state-version-unchanged-accepts");
        var verdict = provider.Verify(request, ProviderTarget.OfResource("wires/anything"));
        Assert.True(verdict.Accepted, verdict.ReasonCode);
        Assert.Equal("\"17\"", verdict.Attestation!.ExpectedStateVersion);
        Assert.Null(verdict.Attestation.Delegation);
    }

    [Theory]
    [InlineData("{\"a\":1,\"a\":2}")]
    [InlineData("{\"x\":{\"a\":1,\"b\":2,\"a\":3}}")]
    [InlineData("{\"x\":[1,{\"a\":1,\"a\":2}]}")]
    [InlineData("{\"\\u0061\":1,\"a\":2}")]
    [InlineData("{\"a\":\"\\udc00\"}")]
    [InlineData("{\"a\":\"\\ud83d\"}")]
    [InlineData("{\"a\":\"\\ud83d\\ud83d\"}")]
    [InlineData("{\"a\":\"\\ud83dx\"}")]
    [InlineData("{\"a\":1} {\"b\":2}")]
    [InlineData("not json")]
    [InlineData("")]
    [InlineData("5")]
    [InlineData("\"a\"")]
    [InlineData("[1]")]
    public void CanonicalDigestRefusesWhatOtherParsersReadDifferently(string body)
    {
        Assert.Throws<CanonicalDigest.NotIJsonException>(() => CanonicalDigest.Of(Encoding.UTF8.GetBytes(body)));
    }

    [Fact]
    public void CanonicalDigestRefusesBytesThatAreNotUtf8()
    {
        Assert.Throws<CanonicalDigest.NotIJsonException>(() => CanonicalDigest.Of(new byte[] { 0xff }));
    }

    [Theory]
    [InlineData("{\"a\":1,\"b\":{\"a\":2},\"c\":[{\"a\":3},{\"a\":4}],\"d\":[],\"e\":{}}")]
    [InlineData("{\"a\":\"\\ud83d\\ude80\",\"b\":\"\\\\ud83d\",\"c\":\"\\\\\\\\uDC00\"}")]
    [InlineData("{\"a\":\"\\\"\",\"a2\":\"\\\\\"}")]
    [InlineData(" {\"a\":1}")]
    public void CanonicalDigestAcceptsIJsonObjects(string body)
    {
        Assert.StartsWith("sha256:", CanonicalDigest.Of(Encoding.UTF8.GetBytes(body)), StringComparison.Ordinal);
    }

    [Fact]
    public void CanonicalDigestIsOverTheCanonicalForm()
    {
        var spaced = CanonicalDigest.Of(Encoding.UTF8.GetBytes("{\n  \"b\": 1,\n  \"a\": [1.50, 1e21, -0]\n}"));
        var compact = CanonicalDigest.Of(Encoding.UTF8.GetBytes("{\"a\":[1.5,1e+21,0],\"b\":1}"));
        Assert.Equal(compact, spaced);
    }

    [Fact]
    public void CanonicalFormFollowsRfc8785()
    {
        string Canonical(string text)
        {
            using var document = JsonDocument.Parse(text);
            return CanonicalDigest.CanonicalJson(document.RootElement);
        }
        Assert.Equal(
            "{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27],\"string\":\"\u20ac$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}",
            Canonical("{\"numbers\":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],\"string\":\"\\u20ac$\\u000F\\u000aA'\\u0042\\u0022\\u005c\\\\\\\"\\/\",\"literals\":[null,true,false]}"));
        Assert.Equal(
            "{\"\\n\":\"Newline\",\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\u007f\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\ud83d\ude02\":\"Smiley\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}",
            Canonical("{\"\\u20ac\":\"Euro Sign\",\"\\r\":\"Carriage Return\",\"\\u000a\":\"Newline\",\"1\":\"One\",\"\\u0080\":\"Control\\u007f\",\"\\ud83d\\ude02\":\"Smiley\",\"\\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}"));
        Assert.Equal("{\"Z\":0,\"za\":0,\"z\u00e9\":0,\"\u00c9clair\":0}", Canonical("{\"Z\":0,\"za\":0,\"z\\u00e9\":0,\"\\u00c9clair\":0}"));
        Assert.Equal("[0,1e+21,1e-7,0.1,100,1e+100,123456789012345680000,-1.5,100000000000000000000,0.000001]", Canonical("[-0,1e21,1e-7,0.1,100,1e100,123456789012345680000,-1.5,1e20,1e-6]"));
    }

    [Theory]
    [InlineData(0d, "0")]
    [InlineData(1d, "1")]
    [InlineData(1.5, "1.5")]
    [InlineData(-1.5, "-1.5")]
    [InlineData(1e21, "1e+21")]
    [InlineData(1e20, "100000000000000000000")]
    [InlineData(1e-6, "0.000001")]
    [InlineData(1e-7, "1e-7")]
    [InlineData(123456789012345680000d, "123456789012345680000")]
    [InlineData(5e-324, "5e-324")]
    [InlineData(1.7976931348623157e308, "1.7976931348623157e+308")]
    [InlineData(0.1, "0.1")]
    [InlineData(333333333.33333329, "333333333.3333333")]
    public void NumbersPrintAsEcmaScriptPrintsThem(double value, string expected)
    {
        Assert.Equal(expected, Es6Number.Format(value));
    }

    [Fact]
    public void MemoryReplayStoreForgetsAGrantOnceItsAttestationExpired()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_789_819_200);
        var store = new MemoryReplayStore(() => now);
        Assert.True(store.Record("g", now.AddSeconds(1)));
        Assert.False(store.Record("g", now.AddSeconds(1)));
        now = now.AddMilliseconds(999);
        Assert.False(store.Record("g", now.AddSeconds(5)));
        now = now.AddMilliseconds(1);
        Assert.True(store.Record("g", now.AddSeconds(5)));
    }
}
