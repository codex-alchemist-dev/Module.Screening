namespace Cdax.Screening.Abstractions;

/// <summary>
/// The only three verdicts (doc 73 section 5). There is deliberately no "unknown" or "skipped":
/// a failure, timeout or missing provider is <see cref="Deny"/>.
/// </summary>
public enum ScreenDecision
{
    /// <summary>Nothing objected. The bytes may proceed under their existing taint.</summary>
    Pass,

    /// <summary>Not condemned, not releasable by the system. The owner decides.</summary>
    Review,

    /// <summary>Refused.</summary>
    Deny,
}

/// <summary>What one scanning engine reported for one request.</summary>
public enum ProviderOutcome
{
    /// <summary>The engine found nothing.</summary>
    Clean,

    /// <summary>The engine is not sure. Never a pass.</summary>
    Suspicious,

    /// <summary>The engine found malicious content.</summary>
    Malicious,

    /// <summary>The engine failed, timed out, was unavailable or was given an oversized input.</summary>
    Error,
}

/// <summary>Coarse classes of a detected file type, used to choose how a surface handles it.</summary>
public enum FileClass
{
    /// <summary>A native program or library.</summary>
    Executable,

    /// <summary>A standalone script.</summary>
    Script,

    /// <summary>A shortcut or link file.</summary>
    Shortcut,

    /// <summary>A disk image.</summary>
    DiskImage,

    /// <summary>An Office document that may carry macros.</summary>
    MacroOffice,

    /// <summary>An archive or other container.</summary>
    Container,
}

/// <summary>Verdict policy for combining provider results (doc 73 section 6.6).</summary>
public enum VerdictPolicyKind
{
    /// <summary>Default: families must agree on Clean (Pass) or Malicious (Deny); anything else is Review.</summary>
    Consensus,

    /// <summary>Tightening alternative: one Malicious result is Deny, and the owner cannot release it.</summary>
    AnyMaliciousDenies,
}

/// <summary>What the pipeline does with a container that has one or more bad members (doc 73 section 6.9).</summary>
public enum RemediationMode
{
    /// <summary>Default: the whole archive is held or refused.</summary>
    Reject,

    /// <summary>Build a derived archive without the bad members. The original is never modified.</summary>
    Strip,
}

/// <summary>Stable reason codes written to verdicts and audit entries (doc 73 sections 6.2 to 6.9).</summary>
public static class ReasonCodes
{
    /// <summary>The file is larger than <c>MaxFileBytes</c>.</summary>
    public const string TooLarge = "TOO_LARGE";

    /// <summary>The file is an archive and no installed inspector reads its format.</summary>
    public const string NoInspector = "NO_INSPECTOR";

    /// <summary>The archive declares or produces sizes or ratios over a cap.</summary>
    public const string ArchiveBomb = "ARCHIVE_BOMB";

    /// <summary>The archive has a path, link, name or nesting hazard.</summary>
    public const string ArchiveHazard = "ARCHIVE_HAZARD";

    /// <summary>An archive member is encrypted and so cannot be scanned.</summary>
    public const string EncryptedMember = "ENCRYPTED_MEMBER";

    /// <summary>A second, independent format was found inside the file.</summary>
    public const string Polyglot = "POLYGLOT";

    /// <summary>The claimed type disagrees with the detected type. Recorded only.</summary>
    public const string ClaimMismatch = "CLAIM_MISMATCH";

    /// <summary>No scanning engine is installed or usable.</summary>
    public const string NoProvider = "NO_PROVIDER";

    /// <summary>An engine failed, timed out, was unavailable or had stale definitions.</summary>
    public const string ProviderFailed = "PROVIDER_FAILED";

    /// <summary>Every family reported malicious.</summary>
    public const string MaliciousConfirmed = "MALICIOUS_CONFIRMED";

    /// <summary>The families disagree, or one reported suspicious.</summary>
    public const string ProvidersDisagree = "PROVIDERS_DISAGREE";

    /// <summary>The file is larger than the smallest engine limit in use.</summary>
    public const string TooLargeForEngine = "TOO_LARGE_FOR_ENGINE";

    /// <summary>Every engine family reported clean.</summary>
    public const string Clean = "CLEAN";

    /// <summary>The archive preflight found nothing to object to.</summary>
    public const string PreflightClean = "PREFLIGHT_CLEAN";

    /// <summary>The input stream cannot seek. The host must spool it first.</summary>
    public const string NotSeekable = "NOT_SEEKABLE";

    /// <summary>The archive reader threw while reading the entries.</summary>
    public const string ArchiveUnreadable = "ARCHIVE_UNREADABLE";

    /// <summary>The pipeline hit an unexpected internal failure. Denied.</summary>
    public const string InternalError = "INTERNAL_ERROR";

    /// <summary>A derived archive without the bad members was planned.</summary>
    public const string Remediated = "REMEDIATED";

    /// <summary>Remediation was not possible or not allowed, so the archive is refused.</summary>
    public const string RemediationRejected = "REMEDIATION_REJECTED";
}
