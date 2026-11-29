using Cdax.Screening.Abstractions;

namespace Cdax.Screening.Tests;

/// <summary>A scanning engine that returns a fixed outcome and counts how often it was asked.</summary>
internal sealed class FakeProvider(
    string providerId,
    string family,
    ProviderOutcome outcome,
    bool available = true,
    long maxBytes = long.MaxValue,
    DateTimeOffset? definitionsAt = null,
    bool throwOnScan = false,
    bool hangOnScan = false) : IScreeningProvider
{
    public int ScanCalls { get; private set; }

    public string ProviderId => providerId;

    public string EngineFamily => family;

    public long MaxBytes => maxBytes;

    public ValueTask<ProviderStatus> GetStatusAsync(CancellationToken cancellationToken) =>
        ValueTask.FromResult(new ProviderStatus(providerId, family, available, maxBytes, "1.0", definitionsAt));

    public async ValueTask<ProviderResult> ScanAsync(Stream content, CancellationToken cancellationToken)
    {
        ScanCalls++;
        if (hangOnScan)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
        }

        if (throwOnScan)
        {
            throw new InvalidOperationException("engine crashed");
        }

        return new ProviderResult(providerId, family, outcome);
    }
}

/// <summary>An archive reader that returns fixed entries, or throws.</summary>
internal sealed class FakeInspector(IReadOnlyList<string> formats, IReadOnlyList<ArchiveEntry> entries, bool throwOnRead = false) : IArchiveInspector
{
    public IReadOnlyCollection<string> Formats => formats;

    public ValueTask<IReadOnlyList<ArchiveEntry>> ReadEntriesAsync(Stream archive, CancellationToken cancellationToken)
    {
        if (throwOnRead)
        {
            throw new InvalidDataException("corrupt central directory");
        }

        return ValueTask.FromResult(entries);
    }
}

/// <summary>A quarantine sink that records holds, or fails.</summary>
internal sealed class FakeSink(bool throwOnHold = false) : IScreeningQuarantineSink
{
    public List<(Guid VerdictId, ScreenDecision Decision, string SubjectKind, string SubjectId, string ReasonCode)> Holds { get; } = [];

    public ValueTask<Guid> HoldAsync(
        Guid verdictId,
        ScreenDecision decision,
        string subjectKind,
        string subjectId,
        string reasonCode,
        string createdBy,
        CancellationToken cancellationToken)
    {
        if (throwOnHold)
        {
            throw new IOException("quarantine table unavailable");
        }

        Holds.Add((verdictId, decision, subjectKind, subjectId, reasonCode));
        return ValueTask.FromResult(Guid.NewGuid());
    }
}

/// <summary>A memory stream that reports itself as non-seekable, as a network body would.</summary>
internal sealed class NonSeekableStream(byte[] bytes) : MemoryStream(bytes)
{
    public override bool CanSeek => false;
}
