using System.Diagnostics;
using System.Security.Cryptography;
using Cdax.Screening.Abstractions;
using Cdax.Screening.Archives;
using Cdax.Screening.Policy;
using Cdax.Screening.Polyglot;
using Cdax.Screening.Sniffing;

namespace Cdax.Screening.Pipeline;

/// <summary>
/// The screening pipeline (doc 73 section 6.2) over the contracts. Callers supply providers, archive inspectors
/// and an optional quarantine sink; this class never reaches out to any engine itself.
/// </summary>
/// <remarks>
/// Steps: size and seekability, hash, real-type sniff, claim check, polyglot signals, archive preflight, provider
/// scans under the consensus or tightening policy, then the verdict record and the quarantine hold.
/// Not yet done here: per-member pass two for archives (the inspector contract has no member streams),
/// parallel provider fan-out (providers run one after another on the same seekable stream), and the
/// verdict store, rescan and audit writes, which belong to the host.
/// Failures never escape: a scan or read failure becomes a <see cref="ScreenDecision.Deny"/> verdict.
/// </remarks>
public sealed class ContentScreener : IContentScreener
{
    /// <summary>Written to verdicts as the screening principal.</summary>
    public const string ScreenedByPrincipal = "cdax.screening";

    /// <summary>Subject kind passed to the quarantine sink for blob-backed requests.</summary>
    public const string BlobSubjectKind = "blob";

    private const int _sniffWindow = 4096;

    private readonly IReadOnlyList<IScreeningProvider> _providers;
    private readonly IReadOnlyList<IArchiveInspector> _inspectors;
    private readonly ScreeningSettings _settings;
    private readonly ArchiveLimits _archiveLimits;
    private readonly TimeProvider _time;
    private readonly IScreeningQuarantineSink? _quarantine;

    /// <summary>Creates a screener.</summary>
    /// <param name="providers">Installed scanning engines. Order matters only for same-family providers: the first available one is asked.</param>
    /// <param name="inspectors">Archive readers. A detected archive with no matching inspector is denied.</param>
    /// <param name="settings">Validated settings. Throws when a value is out of range.</param>
    /// <param name="timeProvider">Clock for verdict times and definition age. Defaults to <see cref="TimeProvider.System"/>.</param>
    /// <param name="quarantine">Where review and deny verdicts are held. Optional.</param>
    public ContentScreener(
        IEnumerable<IScreeningProvider> providers,
        IEnumerable<IArchiveInspector> inspectors,
        ScreeningSettings settings,
        TimeProvider? timeProvider = null,
        IScreeningQuarantineSink? quarantine = null)
    {
        ArgumentNullException.ThrowIfNull(providers);
        ArgumentNullException.ThrowIfNull(inspectors);
        ArgumentNullException.ThrowIfNull(settings);

        _providers = providers.ToList();
        _inspectors = inspectors.ToList();
        _settings = settings;
        _archiveLimits = settings.ToArchiveLimits();
        _time = timeProvider ?? TimeProvider.System;
        _quarantine = quarantine;
    }

    /// <inheritdoc/>
    public async ValueTask<ScreenVerdict> ScreenAsync(ScreenRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.Content);

        try
        {
            return await ScreenCoreAsync(request, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return BuildVerdict(request, ScreenDecision.Deny, ReasonCodes.InternalError, "application/octet-stream",
                claimMismatch: false, classes: [], archive: null, providers: [], engineSetHash: EmptyHash());
        }
    }

    private async ValueTask<ScreenVerdict> ScreenCoreAsync(ScreenRequest request, CancellationToken ct)
    {
        Stream content = request.Content;

        if (!content.CanSeek)
        {
            return Deny(request, ReasonCodes.NotSeekable);
        }

        long size = content.Length;
        if (size > _settings.MaxFileBytes)
        {
            return Deny(request, ReasonCodes.TooLarge);
        }

        byte[] bytes = new byte[size];
        content.Position = 0;
        await content.ReadExactlyAsync(bytes, ct);

        string hash = Convert.ToHexStringLower(SHA256.HashData(bytes));
        string detected = FileTypeSniffer.Sniff(bytes.AsSpan(0, (int)Math.Min(_sniffWindow, bytes.Length)));
        IReadOnlyList<FileClass> classes = FileTypeSniffer.ClassesFor(detected);
        bool claimMismatch = IsClaimMismatch(request.ClaimedMimeType, detected);

        ScreenDecision preDecision = ScreenDecision.Pass;
        string preReason = ReasonCodes.Clean;

        if (PolyglotDetector.Detect(bytes, detected).Count > 0)
        {
            preDecision = ScreenDecision.Review;
            preReason = ReasonCodes.Polyglot;
        }

        ArchiveFinding? archive = null;
        if (classes.Contains(FileClass.Container))
        {
            IArchiveInspector? inspector = _inspectors.FirstOrDefault(i => i.Formats.Any(f => string.Equals(f, detected, StringComparison.OrdinalIgnoreCase)));
            if (inspector is null)
            {
                return BuildVerdict(request, ScreenDecision.Deny, ReasonCodes.NoInspector, detected, claimMismatch, classes,
                    null, [], EmptyHash());
            }

            IReadOnlyList<ArchiveEntry> entries;
            try
            {
                content.Position = 0;
                entries = await inspector.ReadEntriesAsync(content, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return BuildVerdict(request, ScreenDecision.Deny, ReasonCodes.ArchiveUnreadable, detected, claimMismatch,
                    classes, null, [], EmptyHash());
            }

            archive = ArchivePreflight.Run(entries, _archiveLimits);
            if (archive.Decision == ScreenDecision.Deny)
            {
                return BuildVerdict(request, ScreenDecision.Deny, archive.ReasonCode, detected, claimMismatch, classes,
                    archive, [], EmptyHash());
            }

            if (archive.Decision == ScreenDecision.Review)
            {
                preDecision = ScreenDecision.Review;
                preReason = archive.ReasonCode;
            }
        }

        if (VerdictPolicy.ExceedsEngineLimit(size, _providers.Select(p => p.MaxBytes)))
        {
            return BuildVerdict(request, ScreenDecision.Deny, ReasonCodes.TooLargeForEngine, detected, claimMismatch,
                classes, archive, [], EmptyHash());
        }

        List<ProviderResult> results = await ScanProvidersAsync(content, ct);
        PolicyDecision policy = VerdictPolicy.Decide(results, _settings.VerdictPolicy);

        ScreenDecision decision = VerdictPolicy.Worst([preDecision, policy.Decision]);
        string reason = decision == policy.Decision && policy.Decision != ScreenDecision.Pass
            ? policy.ReasonCode
            : preDecision != ScreenDecision.Pass ? preReason : policy.ReasonCode;

        ScreenVerdict verdict = BuildVerdict(request, decision, reason, detected, claimMismatch, classes, archive,
            results, EngineSetHash(results));

        if (decision != ScreenDecision.Pass && _quarantine is not null)
        {
            string subjectId = request.BlobHash ?? hash;
            await _quarantine.HoldAsync(verdict.VerdictId, decision, BlobSubjectKind, subjectId, reason, request.Requester, ct);
        }

        return verdict;
    }

    private async Task<List<ProviderResult>> ScanProvidersAsync(Stream content, CancellationToken ct)
    {
        var results = new List<ProviderResult>();
        var askedFamilies = new HashSet<string>(StringComparer.Ordinal);
        DateTimeOffset now = _time.GetUtcNow();

        foreach (IScreeningProvider provider in _providers)
        {
            ProviderStatus status;
            try
            {
                status = await provider.GetStatusAsync(ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                results.Add(new ProviderResult(provider.ProviderId, provider.EngineFamily, ProviderOutcome.Error));
                continue;
            }

            bool stale = status.DefinitionsAt is { } at && now - at > _settings.MaxDefinitionAge;
            if (!status.Available || stale)
            {
                results.Add(new ProviderResult(provider.ProviderId, provider.EngineFamily, ProviderOutcome.Error,
                    EngineVersion: status.EngineVersion, DefinitionsAt: status.DefinitionsAt));
                continue;
            }

            if (!askedFamilies.Add(provider.EngineFamily))
            {
                continue;
            }

            results.Add(await ScanOneAsync(provider, status, content, ct));
        }

        return results;
    }

    private async Task<ProviderResult> ScanOneAsync(IScreeningProvider provider, ProviderStatus status, Stream content, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(_settings.ProviderTimeout);

        var clock = Stopwatch.StartNew();
        ProviderResult result;
        try
        {
            content.Position = 0;
            result = await provider.ScanAsync(content, timeout.Token);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            result = new ProviderResult(provider.ProviderId, provider.EngineFamily, ProviderOutcome.Error);
        }

        return result with
        {
            ProviderId = provider.ProviderId,
            EngineFamily = provider.EngineFamily,
            EngineVersion = result.EngineVersion ?? status.EngineVersion,
            DefinitionsAt = result.DefinitionsAt ?? status.DefinitionsAt,
            DurationMs = (int)Math.Min(int.MaxValue, clock.ElapsedMilliseconds),
        };
    }

    private ScreenVerdict Deny(ScreenRequest request, string reason) =>
        BuildVerdict(request, ScreenDecision.Deny, reason, "application/octet-stream", claimMismatch: false, classes: [],
            archive: null, providers: [], engineSetHash: EmptyHash());

    private ScreenVerdict BuildVerdict(
        ScreenRequest request,
        ScreenDecision decision,
        string reason,
        string detected,
        bool claimMismatch,
        IReadOnlyList<FileClass> classes,
        ArchiveFinding? archive,
        IReadOnlyList<ProviderResult> providers,
        string engineSetHash) =>
        new(
            VerdictId: Guid.CreateVersion7(),
            Decision: decision,
            ReasonCode: reason,
            DetectedType: detected,
            ClaimMismatch: claimMismatch,
            Classes: classes,
            Archive: archive,
            Providers: providers,
            PolicyVersion: VerdictPolicy.Version,
            EngineSetHash: engineSetHash,
            At: _time.GetUtcNow(),
            ScreenedBy: ScreenedByPrincipal);

    private static bool IsClaimMismatch(string? claimed, string detected)
    {
        if (string.IsNullOrWhiteSpace(claimed))
        {
            return false;
        }

        string normalized = claimed.Split(';')[0].Trim();
        return !string.Equals(normalized, detected, StringComparison.OrdinalIgnoreCase);
    }

    private static string EngineSetHash(IEnumerable<ProviderResult> results)
    {
        string text = string.Join('\n', results
            .OrderBy(r => r.ProviderId, StringComparer.Ordinal)
            .Select(r => $"{r.ProviderId}|{r.EngineFamily}|{r.EngineVersion}|{r.DefinitionsAt:O}"));
        return Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text)));
    }

    private static string EmptyHash() => EngineSetHash([]);
}
