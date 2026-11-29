using Cdax.Screening.Abstractions;
using Cdax.Screening.Remediation;

namespace Cdax.Screening.Tests;

public sealed class RemediationPlannerTests
{
    private static readonly IReadOnlyList<ArchiveEntry> _entries =
    [
        new ArchiveEntry("a.txt", 1, 2),
        new ArchiveEntry("b.exe", 1, 2),
        new ArchiveEntry("c.txt", 1, 2),
    ];

    [Fact]
    public void RejectModeNeverStrips()
    {
        RemediationPlan plan = RemediationPlanner.Plan(_entries, ["b.exe"], RemediationMode.Reject);

        Assert.False(plan.Stripped);
        Assert.Empty(plan.Removed);
        Assert.Equal(ReasonCodes.RemediationRejected, plan.ReasonCode);
    }

    [Fact]
    public void StripModeRemovesOnlyTheBadMembers()
    {
        RemediationPlan plan = RemediationPlanner.Plan(_entries, ["b.exe"], RemediationMode.Strip);

        Assert.True(plan.Stripped);
        Assert.Equal(["b.exe"], plan.Removed);
        Assert.Equal(ReasonCodes.Remediated, plan.ReasonCode);
    }

    [Fact]
    public void UnknownBadMemberRejects()
    {
        RemediationPlan plan = RemediationPlanner.Plan(_entries, ["missing.dll"], RemediationMode.Strip);

        Assert.False(plan.Stripped);
    }

    [Fact]
    public void NoBadMembersRejects()
    {
        RemediationPlan plan = RemediationPlanner.Plan(_entries, [], RemediationMode.Strip);

        Assert.False(plan.Stripped);
    }

    [Fact]
    public void RemovingEveryMemberRejects()
    {
        RemediationPlan plan = RemediationPlanner.Plan(_entries, ["a.txt", "b.exe", "c.txt"], RemediationMode.Strip);

        Assert.False(plan.Stripped);
    }

    [Fact]
    public void RemovedNamesAreReturnedInOrdinalOrder()
    {
        RemediationPlan plan = RemediationPlanner.Plan(_entries, ["c.txt", "b.exe"], RemediationMode.Strip);

        Assert.Equal(["b.exe", "c.txt"], plan.Removed);
    }
}
