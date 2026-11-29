namespace Cdax.Screening.Abstractions;

/// <summary>
/// The only three verdicts (doc 73 section 5). There is deliberately no "unknown" or "skipped":
/// a failure, timeout or missing provider is <see cref="Deny"/>.
/// </summary>
public enum ScreenDecision
{
    Pass,
    Review,
    Deny,
}

/// <summary>What one antivirus provider reported for one request.</summary>
public enum ProviderOutcome
{
    Clean,
    Suspicious,
    Malicious,
    Error,
}

/// <summary>Coarse classes of a detected file type, used to choose how a surface handles it.</summary>
public enum FileClass
{
    Executable,
    Script,
    Shortcut,
    DiskImage,
    MacroOffice,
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

/// <summary>Stable reason codes written to verdicts and audit entries (doc 73 sections 6.2 to 6.8).</summary>
public static class ReasonCodes
{
    public const string TooLarge = "TOO_LARGE";
    public const string NoInspector = "NO_INSPECTOR";
    public const string ArchiveBomb = "ARCHIVE_BOMB";
    public const string ArchiveHazard = "ARCHIVE_HAZARD";
    public const string EncryptedMember = "ENCRYPTED_MEMBER";
    public const string Polyglot = "POLYGLOT";
    public const string ClaimMismatch = "CLAIM_MISMATCH";
    public const string NoProvider = "NO_PROVIDER";
    public const string ProviderFailed = "PROVIDER_FAILED";
    public const string MaliciousConfirmed = "MALICIOUS_CONFIRMED";
    public const string ProvidersDisagree = "PROVIDERS_DISAGREE";
    public const string TooLargeForEngine = "TOO_LARGE_FOR_ENGINE";
    public const string Clean = "CLEAN";
    public const string PreflightClean = "PREFLIGHT_CLEAN";
}
