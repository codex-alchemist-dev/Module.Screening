using Cdax.Screening.Abstractions;
using Cdax.Screening.Archives;

namespace Cdax.Screening.Tests;

public sealed class ArchivePreflightTests
{
    private static ArchiveEntry File(string name, long size = 100, long compressed = 50) =>
        new(name, compressed, size);

    [Fact]
    public void CleanArchivePassesPreflight()
    {
        var entries = new[] { File("a.txt"), File("dir/b.txt") };

        ArchiveFinding finding = ArchivePreflight.Run(entries, ArchiveLimits.Default);

        Assert.Equal(ScreenDecision.Pass, finding.Decision);
        Assert.Equal(ReasonCodes.PreflightClean, finding.ReasonCode);
        Assert.Empty(finding.Hazards);
        Assert.Equal(2, finding.EntryCount);
        Assert.Equal(200, finding.DeclaredBytes);
    }

    [Fact]
    public void TooManyEntriesIsABomb()
    {
        var entries = Enumerable.Range(0, 3).Select(i => File($"f{i}")).ToList();

        ArchiveFinding finding = ArchivePreflight.Run(entries, new ArchiveLimits(MaxEntries: 2));

        Assert.Equal(ScreenDecision.Deny, finding.Decision);
        Assert.Equal(ReasonCodes.ArchiveBomb, finding.ReasonCode);
    }

    [Fact]
    public void EntryRatioOverTheCapIsABomb()
    {
        var entries = new[] { new ArchiveEntry("big.bin", 1, 1000) };

        ArchiveFinding finding = ArchivePreflight.Run(entries, ArchiveLimits.Default);

        Assert.Equal(ReasonCodes.ArchiveBomb, finding.ReasonCode);
    }

    [Fact]
    public void AggregateDeclaredTotalOverTheCapIsABomb()
    {
        var entries = new[] { File("a", size: 600), File("b", size: 600) };

        ArchiveFinding finding = ArchivePreflight.Run(entries, new ArchiveLimits(MaxTotalBytes: 1000));

        Assert.Equal(ReasonCodes.ArchiveBomb, finding.ReasonCode);
    }

    [Theory]
    [InlineData("/etc/passwd", "ABSOLUTE_PATH")]
    [InlineData("\\\\server\\share\\x", "ABSOLUTE_PATH")]
    [InlineData("C:/Windows/x.dll", "DRIVE_LETTER")]
    [InlineData("a/../../x", "PARENT_SEGMENT")]
    [InlineData("CON.txt", "RESERVED_WINDOWS_NAME")]
    [InlineData("name.", "TRAILING_DOT_OR_SPACE")]
    [InlineData("bad\u0007name", "CONTROL_CHARACTER")]
    public void PathHazardsAreReported(string name, string hazard)
    {
        ArchiveFinding finding = ArchivePreflight.Run([File(name)], ArchiveLimits.Default);

        Assert.Equal(ScreenDecision.Deny, finding.Decision);
        Assert.Equal(ReasonCodes.ArchiveHazard, finding.ReasonCode);
        Assert.Contains(hazard, finding.Hazards);
    }

    [Fact]
    public void SymlinkAndHardLinkAndDeviceEntriesAreHazards()
    {
        var entries = new[]
        {
            new ArchiveEntry("link", 0, 0, IsSymlink: true),
            new ArchiveEntry("hard", 0, 0, IsHardLink: true),
            new ArchiveEntry("dev", 0, 0, IsDevice: true),
        };

        ArchiveFinding finding = ArchivePreflight.Run(entries, ArchiveLimits.Default);

        Assert.Equal(ReasonCodes.ArchiveHazard, finding.ReasonCode);
        Assert.Contains("SYMLINK", finding.Hazards);
        Assert.Contains("HARD_LINK", finding.Hazards);
        Assert.Contains("DEVICE_FILE", finding.Hazards);
    }

    [Fact]
    public void DuplicateAndCaseCollidingNamesAreHazards()
    {
        ArchiveFinding duplicate = ArchivePreflight.Run([File("a.txt"), File("a.txt")], ArchiveLimits.Default);
        ArchiveFinding collision = ArchivePreflight.Run([File("Readme.md"), File("README.md")], ArchiveLimits.Default);

        Assert.Contains("DUPLICATE_NAME", duplicate.Hazards);
        Assert.DoesNotContain("CASE_COLLISION", duplicate.Hazards);
        Assert.Contains("CASE_COLLISION", collision.Hazards);
        Assert.DoesNotContain("DUPLICATE_NAME", collision.Hazards);
    }

    [Fact]
    public void EncryptedMemberIsReviewNeverPass()
    {
        var entries = new[] { new ArchiveEntry("secret.bin", 50, 100, IsEncrypted: true) };

        ArchiveFinding finding = ArchivePreflight.Run(entries, ArchiveLimits.Default);

        Assert.Equal(ScreenDecision.Review, finding.Decision);
        Assert.Equal(ReasonCodes.EncryptedMember, finding.ReasonCode);
    }

    [Fact]
    public void NestingBeyondTheConfiguredDepthIsAHazard()
    {
        ArchiveFinding finding = ArchivePreflight.Run([File("a")], ArchiveLimits.Default, depth: 1);

        Assert.Equal(ReasonCodes.ArchiveHazard, finding.ReasonCode);
        Assert.Contains("NESTING_TOO_DEEP", finding.Hazards);
    }

    [Fact]
    public void NestingIsAllowedUpToTheConfiguredDepthAndNeverPastTheCeiling()
    {
        var allowed = new ArchiveLimits(MaxNestingDepth: 2);

        Assert.Equal(ScreenDecision.Pass, ArchivePreflight.Run([File("a")], allowed, depth: 2).Decision);
        Assert.Equal(ScreenDecision.Deny, ArchivePreflight.Run([File("a")], new ArchiveLimits(MaxNestingDepth: 9), depth: 5).Decision);
    }

    [Fact]
    public void BudgetThrowsWhenActualBytesPassTheDeclaredSize()
    {
        var budget = new ActualSizeBudget(ArchiveLimits.Default, archiveCompressedTotal: 1000);
        budget.BeginEntry(declaredUncompressed: 10, compressed: 100);

        budget.Charge(10);
        ArchiveBudgetExceededException error = Assert.Throws<ArchiveBudgetExceededException>(() => budget.Charge(1));

        Assert.Equal(ReasonCodes.ArchiveBomb, error.ReasonCode);
    }

    [Fact]
    public void BudgetIsCumulativeAcrossEntries()
    {
        var budget = new ActualSizeBudget(new ArchiveLimits(MaxTotalBytes: 15), archiveCompressedTotal: 1000);

        budget.BeginEntry(10, 100);
        budget.Charge(10);
        budget.BeginEntry(10, 100);

        Assert.Throws<ArchiveBudgetExceededException>(() => budget.Charge(10));
    }
}
