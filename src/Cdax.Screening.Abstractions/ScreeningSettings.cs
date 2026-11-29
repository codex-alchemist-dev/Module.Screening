namespace Cdax.Screening.Abstractions;

/// <summary>
/// Operator-configurable screening settings (doc 73 section 9.1). The host binds these from its own settings
/// source and this library has no configuration dependency. Defaults are the PROPOSED values from doc 73.
/// <see cref="Validate"/> rejects values outside their documented range; the ceilings are the documented hard limits.
/// </summary>
public sealed record ScreeningSettings
{
    /// <summary>Largest file the pipeline will screen, in bytes. Ceiling: <see cref="int.MaxValue"/>. Default 256 MiB.</summary>
    public long MaxFileBytes { get; init; } = 256L << 20;

    /// <summary>Per-entry maximum declared and actual uncompressed size, in bytes. Default 256 MiB (PROPOSED).</summary>
    public long MaxEntryBytes { get; init; } = 256L << 20;

    /// <summary>Maximum archive entry path length, in characters. Default 260 (PROPOSED).</summary>
    public int MaxPathLength { get; init; } = 260;

    /// <summary>Maximum entries in one archive level. Ceiling 20,000. Default 2,000 (PROPOSED).</summary>
    public int ArchiveMaxEntries { get; init; } = 2000;

    /// <summary>Maximum total uncompressed bytes across an archive tree. Ceiling 16 GiB. Default 1 GiB (PROPOSED).</summary>
    public long ArchiveMaxTotalBytes { get; init; } = 1L << 30;

    /// <summary>Maximum aggregate compression ratio. Default 100 (PROPOSED).</summary>
    public double ArchiveMaxRatio { get; init; } = 100;

    /// <summary>Maximum per-entry compression ratio. Default 300 (PROPOSED).</summary>
    public double ArchiveMaxEntryRatio { get; init; } = 300;

    /// <summary>
    /// How many archive levels below the top may be read. Zero means no nested archives. Ceiling 4.
    /// Doc 73 section 9.1 writes the default as "1 (no nested)"; section 6.4 says no nested archives by default.
    /// This library follows section 6.4 and treats zero as the default. Owner to confirm.
    /// </summary>
    public int ArchiveMaxNestingDepth { get; init; }

    /// <summary>Provider timeout per scan. Ceiling 300 seconds. Default 30 seconds.</summary>
    public TimeSpan ProviderTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>A provider whose definitions are older than this counts as unavailable. Ceiling 168 hours. Default 72 hours.</summary>
    public TimeSpan MaxDefinitionAge { get; init; } = TimeSpan.FromHours(72);

    /// <summary>Verdict policy for combining provider results. Default consensus.</summary>
    public VerdictPolicyKind VerdictPolicy { get; init; } = VerdictPolicyKind.Consensus;

    /// <summary>What to do with a container that has bad members. Default reject.</summary>
    public RemediationMode RemediationMode { get; init; } = RemediationMode.Reject;

    /// <summary>
    /// Checks every value against its documented range.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">A value is out of range.</exception>
    public void Validate()
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxFileBytes);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxFileBytes, (long)int.MaxValue);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxEntryBytes);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxPathLength);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(ArchiveMaxEntries);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(ArchiveMaxEntries, 20_000);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(ArchiveMaxTotalBytes);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(ArchiveMaxTotalBytes, 16L << 30);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(ArchiveMaxRatio);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(ArchiveMaxEntryRatio);
        ArgumentOutOfRangeException.ThrowIfNegative(ArchiveMaxNestingDepth);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(ArchiveMaxNestingDepth, ArchiveLimits.HardNestingCeiling);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(ProviderTimeout, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(ProviderTimeout, TimeSpan.FromSeconds(300));
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(MaxDefinitionAge, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxDefinitionAge, TimeSpan.FromHours(168));
    }

    /// <summary>Builds the archive limits these settings describe, after validating them.</summary>
    /// <returns>The archive limits these settings describe.</returns>
    public ArchiveLimits ToArchiveLimits()
    {
        Validate();
        return new ArchiveLimits(
            MaxEntries: ArchiveMaxEntries,
            MaxTotalBytes: ArchiveMaxTotalBytes,
            MaxEntryBytes: MaxEntryBytes,
            MaxAggregateRatio: ArchiveMaxRatio,
            MaxEntryRatio: ArchiveMaxEntryRatio,
            MaxPathLength: MaxPathLength,
            MaxNestingDepth: ArchiveMaxNestingDepth);
    }
}
