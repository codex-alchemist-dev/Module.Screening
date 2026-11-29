using System.Text;
using Cdax.Screening.Abstractions;
using Cdax.Screening.Pipeline;
using Cdax.Screening.Policy;

namespace Cdax.Screening.Tests;

public sealed class ContentScreenerTests
{
    private static readonly byte[] _plainText = Encoding.UTF8.GetBytes("hello, this is a receipt note");
    private static readonly byte[] _zipHead = [0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

    private static ScreenRequest Request(byte[] bytes, string? claimed = null, string? blobHash = null) =>
        new(new MemoryStream(bytes), "member-upload", "external", "user:owner", ClaimedMimeType: claimed, BlobHash: blobHash);

    private static ScreeningSettings Settings(Func<ScreeningSettings, ScreeningSettings>? tune = null) =>
        tune is null ? new ScreeningSettings() : tune(new ScreeningSettings());

    private static ContentScreener Screener(
        IEnumerable<IScreeningProvider>? providers = null,
        IEnumerable<IArchiveInspector>? inspectors = null,
        ScreeningSettings? settings = null,
        IScreeningQuarantineSink? sink = null) =>
        new(providers ?? [], inspectors ?? [], settings ?? Settings(), quarantine: sink);

    [Fact]
    public async Task CleanTextWithOneCleanEnginePasses()
    {
        var engine = new FakeProvider("clam", "clamav", ProviderOutcome.Clean);

        ScreenVerdict verdict = await Screener([engine]).ScreenAsync(Request(_plainText), CancellationToken.None);

        Assert.Equal(ScreenDecision.Pass, verdict.Decision);
        Assert.Equal(ReasonCodes.Clean, verdict.ReasonCode);
        Assert.Equal("text/plain", verdict.DetectedType);
        Assert.Equal(ContentScreener.ScreenedByPrincipal, verdict.ScreenedBy);
        Assert.Equal(VerdictPolicy.Version, verdict.PolicyVersion);
        Assert.Equal(64, verdict.EngineSetHash.Length);
        Assert.Single(verdict.Providers);
        Assert.Equal(1, engine.ScanCalls);
    }

    [Fact]
    public async Task NonSeekableInputIsDeniedBeforeAnyEngineRuns()
    {
        var engine = new FakeProvider("clam", "clamav", ProviderOutcome.Clean);
        var request = new ScreenRequest(new NonSeekableStream(_plainText), "s", "external", "user:owner");

        ScreenVerdict verdict = await Screener([engine]).ScreenAsync(request, CancellationToken.None);

        Assert.Equal(ScreenDecision.Deny, verdict.Decision);
        Assert.Equal(ReasonCodes.NotSeekable, verdict.ReasonCode);
        Assert.Equal(0, engine.ScanCalls);
    }

    [Fact]
    public async Task FileOverTheSettingCapIsDeniedWithoutScanning()
    {
        var engine = new FakeProvider("clam", "clamav", ProviderOutcome.Clean);

        ScreenVerdict verdict = await Screener([engine], settings: Settings(s => s with { MaxFileBytes = 4 }))
            .ScreenAsync(Request(_plainText), CancellationToken.None);

        Assert.Equal(ReasonCodes.TooLarge, verdict.ReasonCode);
        Assert.Equal(ScreenDecision.Deny, verdict.Decision);
        Assert.Equal(0, engine.ScanCalls);
    }

    [Fact]
    public async Task FileOverAnEngineLimitIsRefusedNotPartlyScanned()
    {
        var engine = new FakeProvider("clam", "clamav", ProviderOutcome.Clean, maxBytes: 5);

        ScreenVerdict verdict = await Screener([engine]).ScreenAsync(Request(_plainText), CancellationToken.None);

        Assert.Equal(ReasonCodes.TooLargeForEngine, verdict.ReasonCode);
        Assert.Equal(0, engine.ScanCalls);
    }

    [Fact]
    public async Task MaliciousVerdictFromEveryFamilyDeniesAndIsHeld()
    {
        var sink = new FakeSink();
        var engine = new FakeProvider("clam", "clamav", ProviderOutcome.Malicious);

        ScreenVerdict verdict = await Screener([engine], sink: sink).ScreenAsync(Request(_plainText), CancellationToken.None);

        Assert.Equal(ScreenDecision.Deny, verdict.Decision);
        Assert.Equal(ReasonCodes.MaliciousConfirmed, verdict.ReasonCode);
        Assert.Single(sink.Holds);
        Assert.Equal(verdict.VerdictId, sink.Holds[0].VerdictId);
        Assert.Equal(ContentScreener.BlobSubjectKind, sink.Holds[0].SubjectKind);
    }

    [Fact]
    public async Task CleanPassIsNotHeld()
    {
        var sink = new FakeSink();

        await Screener([new FakeProvider("clam", "clamav", ProviderOutcome.Clean)], sink: sink)
            .ScreenAsync(Request(_plainText), CancellationToken.None);

        Assert.Empty(sink.Holds);
    }

    [Fact]
    public async Task EngineThatThrowsIsAProviderFailureAndDenies()
    {
        var engine = new FakeProvider("clam", "clamav", ProviderOutcome.Clean, throwOnScan: true);

        ScreenVerdict verdict = await Screener([engine]).ScreenAsync(Request(_plainText), CancellationToken.None);

        Assert.Equal(ScreenDecision.Deny, verdict.Decision);
        Assert.Equal(ReasonCodes.ProviderFailed, verdict.ReasonCode);
    }

    [Fact]
    public async Task EngineThatHangsTimesOutAndDenies()
    {
        var engine = new FakeProvider("clam", "clamav", ProviderOutcome.Clean, hangOnScan: true);
        ScreeningSettings settings = Settings(s => s with { ProviderTimeout = TimeSpan.FromMilliseconds(50) });

        ScreenVerdict verdict = await Screener([engine], settings: settings).ScreenAsync(Request(_plainText), CancellationToken.None);

        Assert.Equal(ScreenDecision.Deny, verdict.Decision);
        Assert.Equal(ReasonCodes.ProviderFailed, verdict.ReasonCode);
    }

    [Fact]
    public async Task UnavailableEngineDeniesEvenWhenItWouldHaveSaidClean()
    {
        var engine = new FakeProvider("clam", "clamav", ProviderOutcome.Clean, available: false);

        ScreenVerdict verdict = await Screener([engine]).ScreenAsync(Request(_plainText), CancellationToken.None);

        Assert.Equal(ReasonCodes.ProviderFailed, verdict.ReasonCode);
        Assert.Equal(0, engine.ScanCalls);
    }

    [Fact]
    public async Task EngineWithStaleDefinitionsCountsAsUnavailable()
    {
        var now = DateTimeOffset.UtcNow;
        var engine = new FakeProvider("clam", "clamav", ProviderOutcome.Clean, definitionsAt: now.AddDays(-30));

        ScreenVerdict verdict = await Screener([engine]).ScreenAsync(Request(_plainText), CancellationToken.None);

        Assert.Equal(ScreenDecision.Deny, verdict.Decision);
        Assert.Equal(0, engine.ScanCalls);
    }

    [Fact]
    public async Task OnlyTheFirstAvailableEngineOfAFamilyIsAsked()
    {
        var first = new FakeProvider("clamd", "clamav", ProviderOutcome.Clean);
        var second = new FakeProvider("clamscan", "clamav", ProviderOutcome.Malicious);

        ScreenVerdict verdict = await Screener([first, second]).ScreenAsync(Request(_plainText), CancellationToken.None);

        Assert.Equal(ScreenDecision.Pass, verdict.Decision);
        Assert.Equal(1, first.ScanCalls);
        Assert.Equal(0, second.ScanCalls);
    }

    [Fact]
    public async Task CleanAndMaliciousFromDifferentFamiliesIsReviewAndHeld()
    {
        var sink = new FakeSink();
        var a = new FakeProvider("clam", "clamav", ProviderOutcome.Clean);
        var b = new FakeProvider("vt", "virustotal", ProviderOutcome.Malicious);

        ScreenVerdict verdict = await Screener([a, b], sink: sink).ScreenAsync(Request(_plainText), CancellationToken.None);

        Assert.Equal(ScreenDecision.Review, verdict.Decision);
        Assert.Equal(ReasonCodes.ProvidersDisagree, verdict.ReasonCode);
        Assert.Single(sink.Holds);
        Assert.Equal(ScreenDecision.Review, sink.Holds[0].Decision);
        Assert.Equal(2, verdict.Providers.Count);
    }

    [Fact]
    public async Task NoEngineInstalledDenies()
    {
        ScreenVerdict verdict = await Screener().ScreenAsync(Request(_plainText), CancellationToken.None);

        Assert.Equal(ScreenDecision.Deny, verdict.Decision);
        Assert.Equal(ReasonCodes.NoProvider, verdict.ReasonCode);
    }

    [Fact]
    public async Task PolyglotSignalIsReviewEvenWhenEnginesAreClean()
    {
        byte[] png = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, .. new byte[40], 0x50, 0x4B, 0x05, 0x06, .. new byte[18]];
        var engine = new FakeProvider("clam", "clamav", ProviderOutcome.Clean);

        ScreenVerdict verdict = await Screener([engine]).ScreenAsync(Request(png), CancellationToken.None);

        Assert.Equal(ScreenDecision.Review, verdict.Decision);
        Assert.Equal(ReasonCodes.Polyglot, verdict.ReasonCode);
        Assert.Equal(1, engine.ScanCalls);
    }

    [Fact]
    public async Task ArchiveWithoutAnInspectorIsDenied()
    {
        var engine = new FakeProvider("clam", "clamav", ProviderOutcome.Clean);

        ScreenVerdict verdict = await Screener([engine]).ScreenAsync(Request(_zipHead), CancellationToken.None);

        Assert.Equal(ReasonCodes.NoInspector, verdict.ReasonCode);
        Assert.Equal(0, engine.ScanCalls);
    }

    [Fact]
    public async Task ArchiveBombIsDeniedBeforeAnyEngineRuns()
    {
        var engine = new FakeProvider("clam", "clamav", ProviderOutcome.Clean);
        var inspector = new FakeInspector(["application/zip"], [new ArchiveEntry("big.bin", 1, 10_000_000_000)]);

        ScreenVerdict verdict = await Screener([engine], [inspector]).ScreenAsync(Request(_zipHead), CancellationToken.None);

        Assert.Equal(ScreenDecision.Deny, verdict.Decision);
        Assert.Equal(ReasonCodes.ArchiveBomb, verdict.ReasonCode);
        Assert.NotNull(verdict.Archive);
        Assert.Equal(0, engine.ScanCalls);
    }

    [Fact]
    public async Task ArchiveHazardIsDenied()
    {
        var inspector = new FakeInspector(["application/zip"], [new ArchiveEntry("../evil.sh", 10, 10)]);

        ScreenVerdict verdict = await Screener([new FakeProvider("clam", "clamav", ProviderOutcome.Clean)], [inspector])
            .ScreenAsync(Request(_zipHead), CancellationToken.None);

        Assert.Equal(ReasonCodes.ArchiveHazard, verdict.ReasonCode);
    }

    [Fact]
    public async Task UnreadableArchiveIsDenied()
    {
        var inspector = new FakeInspector(["application/zip"], [], throwOnRead: true);

        ScreenVerdict verdict = await Screener([new FakeProvider("clam", "clamav", ProviderOutcome.Clean)], [inspector])
            .ScreenAsync(Request(_zipHead), CancellationToken.None);

        Assert.Equal(ScreenDecision.Deny, verdict.Decision);
        Assert.Equal(ReasonCodes.ArchiveUnreadable, verdict.ReasonCode);
    }

    [Fact]
    public async Task EncryptedMemberMakesACleanArchiveReview()
    {
        var inspector = new FakeInspector(["application/zip"], [new ArchiveEntry("secret.bin", 10, 20, IsEncrypted: true)]);

        ScreenVerdict verdict = await Screener([new FakeProvider("clam", "clamav", ProviderOutcome.Clean)], [inspector])
            .ScreenAsync(Request(_zipHead), CancellationToken.None);

        Assert.Equal(ScreenDecision.Review, verdict.Decision);
        Assert.Equal(ReasonCodes.EncryptedMember, verdict.ReasonCode);
    }

    [Fact]
    public async Task CleanArchiveWithAnInspectorCanPass()
    {
        var inspector = new FakeInspector(["application/zip"], [new ArchiveEntry("a.txt", 10, 20)]);

        ScreenVerdict verdict = await Screener([new FakeProvider("clam", "clamav", ProviderOutcome.Clean)], [inspector])
            .ScreenAsync(Request(_zipHead), CancellationToken.None);

        Assert.Equal(ScreenDecision.Pass, verdict.Decision);
        Assert.NotNull(verdict.Archive);
        Assert.Equal(ReasonCodes.PreflightClean, verdict.Archive!.ReasonCode);
    }

    [Fact]
    public async Task ClaimedTypeThatDisagreesIsRecordedNotTrusted()
    {
        ScreenVerdict verdict = await Screener([new FakeProvider("clam", "clamav", ProviderOutcome.Clean)])
            .ScreenAsync(Request(_plainText, claimed: "application/pdf"), CancellationToken.None);

        Assert.True(verdict.ClaimMismatch);
        Assert.Equal("text/plain", verdict.DetectedType);
        Assert.Equal(ScreenDecision.Pass, verdict.Decision);
    }

    [Fact]
    public async Task ClaimedTypeWithParametersMatchesWhenTheTypeMatches()
    {
        ScreenVerdict verdict = await Screener([new FakeProvider("clam", "clamav", ProviderOutcome.Clean)])
            .ScreenAsync(Request(_plainText, claimed: "Text/Plain; charset=utf-8"), CancellationToken.None);

        Assert.False(verdict.ClaimMismatch);
    }

    [Fact]
    public async Task BlobHashIsUsedAsTheQuarantineSubject()
    {
        var sink = new FakeSink();

        await Screener([new FakeProvider("clam", "clamav", ProviderOutcome.Malicious)], sink: sink)
            .ScreenAsync(Request(_plainText, blobHash: "abc123"), CancellationToken.None);

        Assert.Equal("abc123", sink.Holds[0].SubjectId);
    }

    [Fact]
    public async Task QuarantineFailureBecomesAnInternalErrorDeny()
    {
        var sink = new FakeSink(throwOnHold: true);

        ScreenVerdict verdict = await Screener([new FakeProvider("clam", "clamav", ProviderOutcome.Malicious)], sink: sink)
            .ScreenAsync(Request(_plainText), CancellationToken.None);

        Assert.Equal(ScreenDecision.Deny, verdict.Decision);
        Assert.Equal(ReasonCodes.InternalError, verdict.ReasonCode);
    }

    [Fact]
    public async Task CancellationIsNotSwallowed()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            Screener([new FakeProvider("clam", "clamav", ProviderOutcome.Clean)]).ScreenAsync(Request(_plainText), cts.Token).AsTask());
    }

    [Fact]
    public async Task EngineSetHashChangesWhenAnEngineVersionChanges()
    {
        var a = new FakeProvider("clam", "clamav", ProviderOutcome.Clean, definitionsAt: DateTimeOffset.UtcNow);
        var b = new FakeProvider("clam", "clamav", ProviderOutcome.Clean, definitionsAt: DateTimeOffset.UtcNow.AddHours(-1));

        ScreenVerdict first = await Screener([a]).ScreenAsync(Request(_plainText), CancellationToken.None);
        ScreenVerdict second = await Screener([b]).ScreenAsync(Request(_plainText), CancellationToken.None);

        Assert.NotEqual(first.EngineSetHash, second.EngineSetHash);
    }

    [Fact]
    public void ConstructorRejectsInvalidSettings()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new ContentScreener([], [], Settings(s => s with { ArchiveMaxNestingDepth = 5 }), null, null));
    }

    [Fact]
    public async Task NullRequestIsAProgrammingError()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(() => Screener().ScreenAsync(null!, CancellationToken.None).AsTask());
    }
}
