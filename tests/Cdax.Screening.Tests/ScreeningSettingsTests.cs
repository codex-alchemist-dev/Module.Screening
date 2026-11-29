using Cdax.Screening.Abstractions;

namespace Cdax.Screening.Tests;

public sealed class ScreeningSettingsTests
{
    [Fact]
    public void DefaultsMatchTheProposedDocValues()
    {
        var settings = new ScreeningSettings();

        Assert.Equal(256L << 20, settings.MaxFileBytes);
        Assert.Equal(256L << 20, settings.MaxEntryBytes);
        Assert.Equal(260, settings.MaxPathLength);
        Assert.Equal(2000, settings.ArchiveMaxEntries);
        Assert.Equal(1L << 30, settings.ArchiveMaxTotalBytes);
        Assert.Equal(100, settings.ArchiveMaxRatio);
        Assert.Equal(300, settings.ArchiveMaxEntryRatio);
        Assert.Equal(0, settings.ArchiveMaxNestingDepth);
        Assert.Equal(TimeSpan.FromSeconds(30), settings.ProviderTimeout);
        Assert.Equal(TimeSpan.FromHours(72), settings.MaxDefinitionAge);
        Assert.Equal(VerdictPolicyKind.Consensus, settings.VerdictPolicy);
        Assert.Equal(RemediationMode.Reject, settings.RemediationMode);
    }

    [Fact]
    public void DefaultsValidate()
    {
        new ScreeningSettings().Validate();
    }

    [Fact]
    public void SettingsFlowIntoArchiveLimits()
    {
        ArchiveLimits limits = new ScreeningSettings { MaxEntryBytes = 1024, MaxPathLength = 80, ArchiveMaxNestingDepth = 2 }.ToArchiveLimits();

        Assert.Equal(1024, limits.MaxEntryBytes);
        Assert.Equal(80, limits.MaxPathLength);
        Assert.Equal(2, limits.MaxNestingDepth);
        Assert.Equal(2000, limits.MaxEntries);
        Assert.Equal(100, limits.MaxAggregateRatio);
        Assert.Equal(300, limits.MaxEntryRatio);
    }

    [Theory]
    [InlineData("MaxEntryBytes", 0L)]
    [InlineData("MaxEntryBytes", -1L)]
    [InlineData("MaxFileBytes", 0L)]
    [InlineData("MaxFileBytes", 3_000_000_000L)]
    [InlineData("MaxPathLength", 0L)]
    [InlineData("ArchiveMaxEntries", 20_001L)]
    [InlineData("ArchiveMaxTotalBytes", 0L)]
    [InlineData("ArchiveMaxNestingDepth", 5L)]
    [InlineData("ArchiveMaxNestingDepth", -1L)]
    public void OutOfRangeValuesAreRejected(string property, long value)
    {
        var settings = new ScreeningSettings();
        ScreeningSettings broken = property switch
        {
            "MaxEntryBytes" => settings with { MaxEntryBytes = value },
            "MaxFileBytes" => settings with { MaxFileBytes = value },
            "MaxPathLength" => settings with { MaxPathLength = (int)value },
            "ArchiveMaxEntries" => settings with { ArchiveMaxEntries = (int)value },
            "ArchiveMaxTotalBytes" => settings with { ArchiveMaxTotalBytes = value },
            "ArchiveMaxNestingDepth" => settings with { ArchiveMaxNestingDepth = (int)value },
            _ => throw new InvalidOperationException(property),
        };

        Assert.Throws<ArgumentOutOfRangeException>(() => broken.Validate());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(301)]
    public void ProviderTimeoutOutsideItsRangeIsRejected(int seconds)
    {
        var settings = new ScreeningSettings { ProviderTimeout = TimeSpan.FromSeconds(seconds) };

        Assert.Throws<ArgumentOutOfRangeException>(() => settings.Validate());
    }

    [Fact]
    public void DefinitionAgeAboveTheCeilingIsRejected()
    {
        var settings = new ScreeningSettings { MaxDefinitionAge = TimeSpan.FromHours(169) };

        Assert.Throws<ArgumentOutOfRangeException>(() => settings.Validate());
    }

    [Fact]
    public void NestingDepthAtTheCeilingIsAccepted()
    {
        new ScreeningSettings { ArchiveMaxNestingDepth = ArchiveLimits.HardNestingCeiling }.Validate();
    }
}
