namespace Cdax.Screening.Abstractions;

/// <summary>
/// A scanning engine, implemented by a separate provider module (for example ClamAV or a cloud hash lookup).
/// Providers never throw across this seam: every failure is reported as <see cref="ProviderOutcome.Error"/>.
/// </summary>
public interface IScreeningProvider
{
    /// <summary>Stable identifier for this provider, for example "clamav-clamd".</summary>
    string ProviderId { get; }

    /// <summary>The engine family. Providers that share a signature database share a family.</summary>
    string EngineFamily { get; }

    /// <summary>The largest input this engine accepts, in bytes.</summary>
    long MaxBytes { get; }

    /// <summary>Reports whether the engine is usable and how current its definitions are.</summary>
    /// <param name="cancellationToken">Cancels the status check.</param>
    ValueTask<ProviderStatus> GetStatusAsync(CancellationToken cancellationToken);

    /// <summary>Scans the content. The stream is rewound before each call.</summary>
    /// <param name="content">Seekable content to scan.</param>
    /// <param name="cancellationToken">Cancels the scan. A cancelled scan is treated as an error.</param>
    ValueTask<ProviderResult> ScanAsync(Stream content, CancellationToken cancellationToken);
}

/// <summary>
/// Reads an archive format's metadata. Implementations live in format modules (zip, tar and gzip
/// in the main module; 7z and others in their own). Bounded member streams are a later contract.
/// </summary>
public interface IArchiveInspector
{
    /// <summary>The detected types this inspector reads, for example "application/zip".</summary>
    IReadOnlyCollection<string> Formats { get; }

    /// <summary>Reads the metadata of every entry in the archive. Does not extract anything.</summary>
    /// <param name="archive">Seekable archive bytes.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    ValueTask<IReadOnlyList<ArchiveEntry>> ReadEntriesAsync(Stream archive, CancellationToken cancellationToken);
}

/// <summary>
/// Adapter to the host's quarantine table (doc 73 section 6.8). The host owns release; this only records a hold.
/// </summary>
public interface IScreeningQuarantineSink
{
    /// <summary>Holds a file that was not passed.</summary>
    /// <param name="verdictId">The verdict that caused the hold.</param>
    /// <param name="decision">Review or Deny.</param>
    /// <param name="subjectKind">What is held, for example "blob".</param>
    /// <param name="subjectId">The identifier of the held subject, usually its hash.</param>
    /// <param name="reasonCode">The verdict's reason code.</param>
    /// <param name="createdBy">The screening principal.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <returns>The id of the hold record.</returns>
    ValueTask<Guid> HoldAsync(
        Guid verdictId,
        ScreenDecision decision,
        string subjectKind,
        string subjectId,
        string reasonCode,
        string createdBy,
        CancellationToken cancellationToken);
}

/// <summary>The screening entry point. Implementations return a verdict for every request; scan failures are verdicts, not exceptions.</summary>
public interface IContentScreener
{
    /// <summary>Screens one request.</summary>
    /// <param name="request">What to screen.</param>
    /// <param name="cancellationToken">Cancels the screen. Cancellation is the only exception that escapes.</param>
    ValueTask<ScreenVerdict> ScreenAsync(ScreenRequest request, CancellationToken cancellationToken);
}
