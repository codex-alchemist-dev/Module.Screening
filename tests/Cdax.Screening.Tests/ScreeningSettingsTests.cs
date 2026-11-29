using Cdax.Screening.Abstractions;

namespace Cdax.Screening.Tests;

public sealed class ScreeningSettingsTests
{
    [Fact]
    public void DefaultsMatchTheProposedDocValues()
    {
        var settings = new ScreeningSettings();

        Assert.Equal(256L << 20, settings.MaxEntryBytes);
        Assert.Equal(260, settings.MaxPathLength);
    }

    [Fact]
    public void SettingsFlowIntoArchiveLimits()
    {
        ArchiveLimits limits = new ScreeningSettings { MaxEntryBytes = 1024, MaxPathLength = 80 }.ToArchiveLimits();

        Assert.Equal(1024, limits.MaxEntryBytes);
        Assert.Equal(80, limits.MaxPathLength);
        Assert.Equal(ArchiveLimits.Default.MaxEntries, limits.MaxEntries);
    }

    [Theory]
    [InlineData(0, 260)]
    [InlineData(-1, 260)]
    [InlineData(256, 0)]
    public void NonPositiveCapsAreRejected(long entryBytes, int pathLength)
    {
        var settings = new ScreeningSettings { MaxEntryBytes = entryBytes, MaxPathLength = pathLength };

        Assert.Throws<ArgumentOutOfRangeException>(() => settings.Validate());
    }
}
