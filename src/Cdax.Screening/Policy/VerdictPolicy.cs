using Cdax.Screening.Abstractions;

namespace Cdax.Screening.Policy;

/// <summary>The decision and reason code from combining provider results.</summary>
public readonly record struct PolicyDecision(ScreenDecision Decision, string ReasonCode);

/// <summary>
/// Combines provider results into one decision (doc 73 section 6.6). Providers only report; this decides.
/// Pure: the caller supplies the results and the sizes.
/// </summary>
public static class VerdictPolicy
{
    /// <summary>Version written to verdicts when this rule set changes.</summary>
    public const string Version = "consensus-1";

    /// <summary>
    /// Combines results. Rules, in order: no results is Deny; any Error is Deny; with
    /// <see cref="VerdictPolicyKind.AnyMaliciousDenies"/> any Malicious is Deny; every family Malicious is Deny;
    /// every family Clean is Pass; anything else is Review.
    /// Several results from one family count as one vote, taken at its most severe outcome.
    /// </summary>
    public static PolicyDecision Decide(IReadOnlyList<ProviderResult> results, VerdictPolicyKind kind = VerdictPolicyKind.Consensus)
    {
        ArgumentNullException.ThrowIfNull(results);

        if (results.Count == 0)
        {
            return new PolicyDecision(ScreenDecision.Deny, ReasonCodes.NoProvider);
        }

        if (results.Any(r => r.Outcome == ProviderOutcome.Error))
        {
            return new PolicyDecision(ScreenDecision.Deny, ReasonCodes.ProviderFailed);
        }

        if (kind == VerdictPolicyKind.AnyMaliciousDenies && results.Any(r => r.Outcome == ProviderOutcome.Malicious))
        {
            return new PolicyDecision(ScreenDecision.Deny, ReasonCodes.MaliciousConfirmed);
        }

        List<ProviderOutcome> familyVotes = FamilyVotes(results);

        if (familyVotes.All(v => v == ProviderOutcome.Malicious))
        {
            return new PolicyDecision(ScreenDecision.Deny, ReasonCodes.MaliciousConfirmed);
        }

        if (familyVotes.All(v => v == ProviderOutcome.Clean))
        {
            return new PolicyDecision(ScreenDecision.Pass, ReasonCodes.Clean);
        }

        return new PolicyDecision(ScreenDecision.Review, ReasonCodes.ProvidersDisagree);
    }

    /// <summary>
    /// Deny when the file is larger than the smallest engine limit among the required providers
    /// (doc 73 section 6.6, over-size). A partial scan is never allowed.
    /// </summary>
    public static bool ExceedsEngineLimit(long sizeBytes, IEnumerable<long> requiredEngineMaxBytes)
    {
        ArgumentNullException.ThrowIfNull(requiredEngineMaxBytes);

        var limits = requiredEngineMaxBytes.ToList();
        return limits.Count > 0 && sizeBytes > limits.Min();
    }

    /// <summary>Returns the most severe of several decisions: Deny over Review over Pass.</summary>
    public static ScreenDecision Worst(IEnumerable<ScreenDecision> decisions)
    {
        ArgumentNullException.ThrowIfNull(decisions);

        ScreenDecision worst = ScreenDecision.Pass;
        foreach (ScreenDecision decision in decisions)
        {
            if (Severity(decision) > Severity(worst))
            {
                worst = decision;
            }
        }

        return worst;
    }

    private static int Severity(ScreenDecision decision) => decision switch
    {
        ScreenDecision.Pass => 0,
        ScreenDecision.Review => 1,
        ScreenDecision.Deny => 2,
        _ => throw new ArgumentOutOfRangeException(nameof(decision)),
    };

    private static List<ProviderOutcome> FamilyVotes(IReadOnlyList<ProviderResult> results)
    {
        return results
            .GroupBy(r => r.EngineFamily, StringComparer.Ordinal)
            .Select(group => group.Select(r => r.Outcome).OrderByDescending(Rank).First())
            .ToList();
    }

    private static int Rank(ProviderOutcome outcome) => outcome switch
    {
        ProviderOutcome.Clean => 0,
        ProviderOutcome.Suspicious => 1,
        ProviderOutcome.Malicious => 2,
        ProviderOutcome.Error => 3,
        _ => throw new ArgumentOutOfRangeException(nameof(outcome)),
    };
}
