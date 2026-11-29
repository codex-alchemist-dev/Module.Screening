namespace Cdax.Screening.Abstractions;

/// <summary>
/// Operator-configurable caps (doc 73 configurability rule). The host binds these from its own settings
/// source; this library has no configuration dependency. Defaults are the PROPOSED values from doc 73.
/// Settings may tighten the caps; an operator sets a value, and a non-positive value is rejected.
/// </summary>
public sealed record ScreeningSettings
{
    /// <summary>Per-entry maximum declared and actual uncompressed size, in bytes. PROPOSED default 256 MiB.</summary>
    public long MaxEntryBytes { get; init; } = 256L << 20;

    /// <summary>Maximum archive entry path length, in characters. PROPOSED default 260.</summary>
    public int MaxPathLength { get; init; } = 260;

    /// <summary>Throws <see cref="ArgumentOutOfRangeException"/> when a cap is not positive.</summary>
    public void Validate()
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxEntryBytes);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxPathLength);
    }

    /// <summary>Builds archive limits from these settings, keeping the other doc 73 defaults.</summary>
    public ArchiveLimits ToArchiveLimits()
    {
        Validate();
        return ArchiveLimits.Default with { MaxEntryBytes = MaxEntryBytes, MaxPathLength = MaxPathLength };
    }
}
