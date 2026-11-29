namespace Cdax.Screening.Abstractions;

/// <summary>
/// One thing to screen. The host supplies the source trust tag and the requester as opaque text;
/// this library records them and never reads, raises or lowers them.
/// </summary>
/// <param name="Content">Seekable content. The host spools non-seekable streams before calling.</param>
/// <param name="SurfaceId">The entry point that asked, for example "mail-attachment".</param>
/// <param name="SourceTrust">Opaque trust tag from the host (doc 15). Copied to the verdict, never changed.</param>
/// <param name="Requester">Canonical "kind:id" text of the acting principal.</param>
/// <param name="ClaimedFileName">Recorded, never trusted.</param>
/// <param name="ClaimedMimeType">Recorded, never trusted. A mismatch is noted on the verdict.</param>
/// <param name="BlobHash">Lower-case SHA-256 hex when the bytes are in a blob store. Used as the quarantine subject.</param>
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
/// <param name="EngineVersion">The engine version, if known.</param>
/// <param name="DefinitionsAt">When the signature definitions were last updated, if known.</param>
public sealed record ProviderStatus(
    string ProviderId,
    string EngineFamily,
    bool Available,
    long MaxBytes,
    string? EngineVersion = null,
    DateTimeOffset? DefinitionsAt = null);

/// <summary>One provider's raw outcome for one request. Stored per provider, never folded into one boolean.</summary>
/// <param name="ProviderId">The provider that produced this result.</param>
/// <param name="EngineFamily">The provider's engine family.</param>
/// <param name="Outcome">What the engine said.</param>
/// <param name="SignatureName">The engine's detection name, for display only. Never fed to a model.</param>
/// <param name="EngineVersion">The engine version used.</param>
/// <param name="DefinitionsAt">When the definitions used were last updated.</param>
/// <param name="DurationMs">How long the scan took.</param>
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
/// <param name="Name">The member's path inside the archive, as stored.</param>
/// <param name="CompressedSize">Declared compressed size in bytes.</param>
/// <param name="UncompressedSize">Declared uncompressed size in bytes.</param>
/// <param name="IsDirectory">True for directory entries.</param>
/// <param name="IsSymlink">True for symbolic links.</param>
/// <param name="IsHardLink">True for hard links.</param>
/// <param name="IsDevice">True for device entries.</param>
/// <param name="IsEncrypted">True when the member is encrypted and so cannot be scanned.</param>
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
/// Declared-size and path limits for archive preflight. The defaults are PROPOSED values from doc 73 section 6.4,
/// except where the doc gives a number. Hosts set them through <see cref="ScreeningSettings"/>.
/// </summary>
/// <param name="MaxEntries">Most entries allowed in one archive level.</param>
/// <param name="MaxTotalBytes">Most declared uncompressed bytes across the archive.</param>
/// <param name="MaxEntryBytes">Most declared uncompressed bytes for one entry.</param>
/// <param name="MaxAggregateRatio">Most uncompressed bytes per compressed byte across the archive.</param>
/// <param name="MaxEntryRatio">Most uncompressed bytes per compressed byte for one entry.</param>
/// <param name="MaxPathLength">Longest allowed entry path, in characters.</param>
/// <param name="MaxNestingDepth">How many archive levels below the top may be read. Zero means none.</param>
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

    /// <summary>The default limits.</summary>
    public static ArchiveLimits Default { get; } = new();
}

/// <summary>The full record of one screening run (doc 73 section 6.1).</summary>
/// <param name="VerdictId">Unique id of this verdict.</param>
/// <param name="Decision">Pass, Review or Deny.</param>
/// <param name="ReasonCode">Why, from <see cref="ReasonCodes"/>.</param>
/// <param name="DetectedType">The real type from the bytes. Never the claim.</param>
/// <param name="ClaimMismatch">True when the claimed type disagrees with <paramref name="DetectedType"/>.</param>
/// <param name="Classes">The file classes the detected type belongs to.</param>
/// <param name="Archive">The archive preflight result, when the file is an archive.</param>
/// <param name="Providers">Each engine's raw outcome.</param>
/// <param name="PolicyVersion">The verdict policy rule set used.</param>
/// <param name="EngineSetHash">Hex SHA-256 over the engines and definitions used.</param>
/// <param name="At">When the verdict was made.</param>
/// <param name="ScreenedBy">The screening principal.</param>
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
