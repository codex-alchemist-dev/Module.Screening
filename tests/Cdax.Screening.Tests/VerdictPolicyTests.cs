using Cdax.Screening.Abstractions;
using Cdax.Screening.Policy;

namespace Cdax.Screening.Tests;

public sealed class VerdictPolicyTests
{
    private static ProviderResult R(string family, ProviderOutcome outcome, string id = "p") =>
        new(id + "-" + family, family, outcome);

    [Fact]
    public void NoResultsIsDenyNoProvider()
    {
        PolicyDecision d = VerdictPolicy.Decide([]);

        Assert.Equal(new PolicyDecision(ScreenDecision.Deny, ReasonCodes.NoProvider), d);
    }

    [Fact]
    public void AnyProviderErrorDeniesEvenWhenAnotherSaysClean()
    {
        PolicyDecision d = VerdictPolicy.Decide([R("a", ProviderOutcome.Clean), R("b", ProviderOutcome.Error)]);

        Assert.Equal(new PolicyDecision(ScreenDecision.Deny, ReasonCodes.ProviderFailed), d);
    }

    [Fact]
    public void AllFamiliesCleanPasses()
    {
        PolicyDecision d = VerdictPolicy.Decide([R("a", ProviderOutcome.Clean), R("b", ProviderOutcome.Clean)]);

        Assert.Equal(ScreenDecision.Pass, d.Decision);
        Assert.Equal(ReasonCodes.Clean, d.ReasonCode);
    }

    [Fact]
    public void CleanAndMaliciousSplitIsReview()
    {
        PolicyDecision d = VerdictPolicy.Decide([R("a", ProviderOutcome.Clean), R("b", ProviderOutcome.Malicious)]);

        Assert.Equal(new PolicyDecision(ScreenDecision.Review, ReasonCodes.ProvidersDisagree), d);
    }

    [Fact]
    public void SuspiciousIsNeverPass()
    {
        PolicyDecision d = VerdictPolicy.Decide([R("a", ProviderOutcome.Clean), R("b", ProviderOutcome.Suspicious)]);

        Assert.Equal(ScreenDecision.Review, d.Decision);
    }

    [Fact]
    public void EveryFamilyMaliciousDenies()
    {
        PolicyDecision d = VerdictPolicy.Decide([R("a", ProviderOutcome.Malicious), R("b", ProviderOutcome.Malicious)]);

        Assert.Equal(new PolicyDecision(ScreenDecision.Deny, ReasonCodes.MaliciousConfirmed), d);
    }

    [Fact]
    public void TwoProvidersOfOneFamilyCountAsOneVoteAtTheWorstOutcome()
    {
        // One family says clean and malicious: one vote, taken at malicious. Alone it is a confirmed deny.
        PolicyDecision d = VerdictPolicy.Decide(
            [R("shared", ProviderOutcome.Clean, "x"), R("shared", ProviderOutcome.Malicious, "y")]);

        Assert.Equal(ReasonCodes.MaliciousConfirmed, d.ReasonCode);
        Assert.Equal(ScreenDecision.Deny, d.Decision);
    }

    [Fact]
    public void AnyMaliciousDeniesUnderTheTighteningPolicy()
    {
        PolicyDecision d = VerdictPolicy.Decide(
            [R("a", ProviderOutcome.Clean), R("b", ProviderOutcome.Malicious)],
            VerdictPolicyKind.AnyMaliciousDenies);

        Assert.Equal(new PolicyDecision(ScreenDecision.Deny, ReasonCodes.MaliciousConfirmed), d);
    }

    [Fact]
    public void OverTheSmallestEngineLimitIsRefusedNotPartlyScanned()
    {
        Assert.True(VerdictPolicy.ExceedsEngineLimit(101, [100, 200]));
        Assert.False(VerdictPolicy.ExceedsEngineLimit(100, [100, 200]));
        Assert.False(VerdictPolicy.ExceedsEngineLimit(1_000_000, []));
    }

    [Fact]
    public void WorstOrdersDenyOverReviewOverPass()
    {
        Assert.Equal(ScreenDecision.Deny, VerdictPolicy.Worst([ScreenDecision.Pass, ScreenDecision.Deny, ScreenDecision.Review]));
        Assert.Equal(ScreenDecision.Review, VerdictPolicy.Worst([ScreenDecision.Pass, ScreenDecision.Review]));
        Assert.Equal(ScreenDecision.Pass, VerdictPolicy.Worst([]));
    }

    [Fact]
    public void ScreenDecisionHasExactlyThreeMembers()
    {
        // Doc 73 section 6.1: no "unknown" or "skipped" value is allowed.
        Assert.Equal(3, Enum.GetValues<ScreenDecision>().Length);
    }
}
