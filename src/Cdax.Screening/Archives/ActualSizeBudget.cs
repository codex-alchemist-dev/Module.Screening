using Cdax.Screening.Abstractions;

namespace Cdax.Screening.Archives;

/// <summary>Raised when an archive produces more bytes than its declared sizes or limits allow.</summary>
public sealed class ArchiveBudgetExceededException : Exception
{
    /// <summary>Creates the exception.</summary>
    /// <param name="reasonCode">The reason code, always <see cref="ReasonCodes.ArchiveBomb"/>.</param>
    /// <param name="message">What was exceeded.</param>
    public ArchiveBudgetExceededException(string reasonCode, string message)
        : base(message)
    {
        ReasonCode = reasonCode;
    }

    /// <summary>Always <see cref="ReasonCodes.ArchiveBomb"/>.</summary>
    public string ReasonCode { get; }
}

/// <summary>
/// Counts real decompressed bytes during extraction (doc 73 section 6.4, actual-size enforcement).
/// A header that lies about its size is caught here, not trusted. The budget is cumulative over the archive tree.
/// </summary>
public sealed class ActualSizeBudget
{
    private readonly ArchiveLimits _limits;
    private readonly long _archiveCompressedTotal;
    private long _cumulativeActual;
    private long _entryDeclared;
    private long _entryCompressed;
    private long _entryActual;

    /// <summary>Creates a budget for one archive.</summary>
    /// <param name="limits">The caps to enforce.</param>
    /// <param name="archiveCompressedTotal">Total declared compressed bytes of the archive.</param>
    public ActualSizeBudget(ArchiveLimits limits, long archiveCompressedTotal)
    {
        _limits = limits ?? throw new ArgumentNullException(nameof(limits));
        _archiveCompressedTotal = Math.Max(0, archiveCompressedTotal);
    }

    /// <summary>Bytes produced so far across every entry.</summary>
    public long CumulativeActualBytes => _cumulativeActual;

    /// <summary>Starts a new entry with its declared sizes.</summary>
    public void BeginEntry(long declaredUncompressed, long compressed)
    {
        _entryDeclared = Math.Max(0, declaredUncompressed);
        _entryCompressed = Math.Max(0, compressed);
        _entryActual = 0;
    }

    /// <summary>Records bytes read from the decompressor and throws when any cap is passed.</summary>
    public void Charge(long bytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bytes);

        _entryActual += bytes;
        _cumulativeActual += bytes;

        if (_entryActual > _entryDeclared)
        {
            Fail("actual size exceeds declared size");
        }

        if (_entryActual > _limits.MaxEntryBytes)
        {
            Fail("entry exceeds per-entry byte cap");
        }

        if (_cumulativeActual > _limits.MaxTotalBytes)
        {
            Fail("archive exceeds cumulative byte budget");
        }

        if (ArchivePreflight.RatioExceeds(_entryActual, _entryCompressed, _limits.MaxEntryRatio))
        {
            Fail("entry exceeds per-entry ratio");
        }

        if (ArchivePreflight.RatioExceeds(_cumulativeActual, _archiveCompressedTotal, _limits.MaxAggregateRatio))
        {
            Fail("archive exceeds aggregate ratio");
        }
    }

    private static void Fail(string message) =>
        throw new ArchiveBudgetExceededException(ReasonCodes.ArchiveBomb, message);
}
