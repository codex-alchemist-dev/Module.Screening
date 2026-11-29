namespace Cdax.Screening.Abstractions;

/// <summary>
/// One thing to screen. The host supplies the source trust tag and the requester as opaque text;
/// this module records them and never reads, raises or lowers them.
/// </summary>
/// <param name="Content">Seekable content. The host spools non-seekable streams before calling.</param>
/// <param name="SurfaceId">The entry point that asked, for example "mail-attachment".</param>
/// <param name="SourceTrust">Opaque trust tag from the host (doc 15). Copied to the verdict, never changed.</param>
/// <param name="Requester">Canonical "kind:id" text of the acting principal.</param>
/// <param name="ClaimedFileName">Recorded, never trusted.</param>
/// <param name="ClaimedMimeType">Recorded, never trusted.</param>
/// <param name="BlobHash">Lower-case SHA-256 hex when the bytes are in a blob store.</param>
/// <param name="ParentVerdictId">Set for archive members and derived files.</param>
/// <param name="CorrelationId">Caller-side identifier for the job, message or session.</param>
public sealed record ScreenRequest(
    Stream Content,
    string SurfaceId,
    string SourceTrust,
    string Requester,
    string? ClaimedFileName = null,
    string? ClaimedMimeType = null,
    string? BlobHash = null,
    Guid? ParentVerdictId = null,
    string? CorrelationId = null);

/// <summary>What a provider reports about itself.</summary>
/// <param name="ProviderId">Stable id, for example "clamav-clamd".</param>
/// <param name="EngineFamily">Providers that share a signature database share a family.</param>
/// <param name="Available">False when the engine cannot be used right now.</param>
/// <param name="MaxBytes">Largest input the engine accepts.</param>
/// <param name="DefinitionsAt">When the signature definitions were last updated, if known.</param>
public sealed record ProviderStatus(
    string ProviderId,
    string EngineFamily,
    bool Available,
    long MaxBytes,
    string? EngineVersion = null,
    DateTimeOffset? DefinitionsAt = null);

/// <summary>One provider's raw outcome for one request. Stored per provider, never folded into one boolean.</summary>
public sealed record ProviderResult(
    string ProviderId,
    string EngineFamily,
    ProviderOutcome Outcome,
    string? SignatureName = null,
    string? EngineVersion = null,
    DateTimeOffset? DefinitionsAt = null,
    int DurationMs = 0);

/// <summary>Result of the metadata-only archive preflight. Nothing is extracted before this.</summary>
/// <param name="Decision">Pass only when no bomb or hazard was found and every member can be scanned.</param>
/// <param name="ReasonCode">A value from <see cref="ReasonCodes"/>.</param>
/// <param name="Hazards">Each structural finding, as a short stable code.</param>
/// <param name="EntryCount">Number of entries inspected.</param>
/// <param name="DeclaredBytes">Sum of declared uncompressed sizes.</param>
public sealed record ArchiveFinding(
    ScreenDecision Decision,
    string ReasonCode,
    IReadOnlyList<string> Hazards,
    int EntryCount,
    long DeclaredBytes);

/// <summary>Metadata for one archive member, as read from the central directory or header.</summary>
public sealed record ArchiveEntry(
    string Name,
    long CompressedSize,
    long UncompressedSize,
    bool IsDirectory = false,
    bool IsSymlink = false,
    bool IsHardLink = false,
    bool IsDevice = false,
    bool IsEncrypted = false);

/// <summary>
/// Declared-size and path limits. The defaults are PROPOSED values from doc 73 section 6.4,
/// except where the doc gives a number. Operators may tighten them, never loosen below these.
/// </summary>
public sealed record ArchiveLimits(
    int MaxEntries = 2000,
    long MaxTotalBytes = 1L << 30,
    long MaxEntryBytes = 256L << 20,
    double MaxAggregateRatio = 100,
    double MaxEntryRatio = 300,
    int MaxPathLength = 260,
    int MaxNestingDepth = 0)
{
    /// <summary>Hard ceiling on nested archive depth (doc 73 section 6.4).</summary>
    public const int HardNestingCeiling = 4;

    public static ArchiveLimits Default { get; } = new();
}

/// <summary>The full record of one screening run (doc 73 section 6.1).</summary>
public sealed record ScreenVerdict(
    Guid VerdictId,
    ScreenDecision Decision,
    string ReasonCode,
    string DetectedType,
    bool ClaimMismatch,
    IReadOnlyList<FileClass> Classes,
    ArchiveFinding? Archive,
    IReadOnlyList<ProviderResult> Providers,
    string PolicyVersion,
    string EngineSetHash,
    DateTimeOffset At,
    string ScreenedBy);
