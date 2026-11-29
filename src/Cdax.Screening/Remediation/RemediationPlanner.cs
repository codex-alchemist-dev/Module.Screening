using Cdax.Screening.Abstractions;

namespace Cdax.Screening.Remediation;

/// <summary>The result of planning a remediation for a container with bad members.</summary>
/// <param name="Stripped">True when a derived archive without the bad members may be built.</param>
/// <param name="Removed">The members to leave out of the derived archive. Empty when not stripped.</param>
/// <param name="ReasonCode">A value from <see cref="ReasonCodes"/>.</param>
public sealed record RemediationPlan(bool Stripped, IReadOnlyList<string> Removed, string ReasonCode);

/// <summary>
/// Decides whether a container with bad members can be reduced to a clean derived archive (doc 73 section 6.9).
/// Pure: building the archive bytes is the host's job and is not part of this library.
/// </summary>
public static class RemediationPlanner
{
    /// <summary>
    /// Plans a remediation. Rejects unless the mode is <see cref="RemediationMode.Strip"/>, every bad member is a
    /// known entry, and at least one clean entry remains.
    /// </summary>
    /// <param name="entries">Every entry in the archive level being remediated.</param>
    /// <param name="badMembers">Names of the entries that failed screening.</param>
    /// <param name="mode">The surface's remediation mode.</param>
    public static RemediationPlan Plan(IReadOnlyList<ArchiveEntry> entries, IReadOnlyCollection<string> badMembers, RemediationMode mode)
    {
        ArgumentNullException.ThrowIfNull(entries);
        ArgumentNullException.ThrowIfNull(badMembers);

        if (mode == RemediationMode.Reject)
        {
            return new RemediationPlan(false, [], ReasonCodes.RemediationRejected);
        }

        var names = entries.Select(e => e.Name).ToHashSet(StringComparer.Ordinal);
        if (badMembers.Count == 0 || badMembers.Any(b => !names.Contains(b)))
        {
            return new RemediationPlan(false, [], ReasonCodes.RemediationRejected);
        }

        var bad = badMembers.ToHashSet(StringComparer.Ordinal);
        if (bad.Count >= names.Count)
        {
            return new RemediationPlan(false, [], ReasonCodes.RemediationRejected);
        }

        return new RemediationPlan(true, bad.OrderBy(b => b, StringComparer.Ordinal).ToList(), ReasonCodes.Remediated);
    }
}
