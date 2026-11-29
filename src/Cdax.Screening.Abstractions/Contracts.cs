namespace Cdax.Screening.Abstractions;

/// <summary>
/// An antivirus or other scanning engine, implemented by a separate provider module.
/// Providers never throw across this seam: every failure is reported as <see cref="ProviderOutcome.Error"/>.
/// </summary>
public interface IScreeningProvider
{
    string ProviderId { get; }

    string EngineFamily { get; }

    long MaxBytes { get; }

    ValueTask<ProviderStatus> GetStatusAsync(CancellationToken cancellationToken);

    ValueTask<ProviderResult> ScanAsync(Stream content, CancellationToken cancellationToken);
}

/// <summary>
/// Reads an archive format's metadata. Implementations live in format modules (zip, tar and gzip
/// in the main module; 7z and others in their own). Bounded member streams are a later contract.
/// </summary>
public interface IArchiveInspector
{
    IReadOnlyCollection<string> Formats { get; }

    ValueTask<IReadOnlyList<ArchiveEntry>> ReadEntriesAsync(Stream archive, CancellationToken cancellationToken);
}

/// <summary>Adapter to the host's quarantine table (doc 73 section 6.8). The host owns release.</summary>
public interface IScreeningQuarantineSink
{
    ValueTask<Guid> HoldAsync(
        Guid verdictId,
        ScreenDecision decision,
        string subjectKind,
        string subjectId,
        string reasonCode,
        string createdBy,
        CancellationToken cancellationToken);
}

/// <summary>The screening entry point. Implementations must not throw for scan failures; they return a verdict.</summary>
public interface IContentScreener
{
    ValueTask<ScreenVerdict> ScreenAsync(ScreenRequest request, CancellationToken cancellationToken);
}
