# Module.Screening

Screening of untrusted bytes: real-type detection, polyglot signals, archive preflight, actual-size budget, the verdict policy, and a screening pipeline over the contracts. Pure logic and contracts only. No third-party packages, no provider implementations, no host assumptions.

- **Source design:** Bazaar `docs/design/73-content-screening.md`, status **PROPOSED**. See [docs/IMPLEMENTS.md](docs/IMPLEMENTS.md) for what this repository covers and what it does not.
- **Licence:** AGPL-3.0-only. Copyright The Bazaar Authors.
- **Target frameworks:** net10.0 (LTS), net11.0, net12.0 (preview, advisory in CI until its SDK channel is published).

## Packages

| Package | Contents |
|---|---|
| `Cdax.Screening.Abstractions` | Verdicts, decisions, reason codes, request and result records, `ScreeningSettings`, and the contracts `IContentScreener`, `IScreeningProvider`, `IArchiveInspector` and `IScreeningQuarantineSink`. |
| `Cdax.Screening` | `ContentScreener` (the pipeline), `FileTypeSniffer`, `PolyglotDetector`, `ArchivePreflight`, `ActualSizeBudget`, `VerdictPolicy`, `RemediationPlanner`. |

## Rules this library keeps

- A verdict is `Pass`, `Review` or `Deny`. Nothing else exists. A failure, timeout, missing engine or unreadable archive is `Deny`.
- The detected type is the only trusted type. A claimed name or MIME type is recorded, and a mismatch is noted, never acted on.
- A trust tag and a requester are opaque text supplied by the host. This library records them and never raises or lowers them.
- Scan failures are verdicts, not exceptions. Only cancellation escapes.

## Usage

### Configure

```csharp
using Cdax.Screening.Abstractions;

// Defaults are the PROPOSED values from doc 73. Each value is checked against its documented range.
var settings = new ScreeningSettings
{
    MaxFileBytes = 64L << 20,
    ProviderTimeout = TimeSpan.FromSeconds(20),
    VerdictPolicy = VerdictPolicyKind.AnyMaliciousDenies,
    RemediationMode = RemediationMode.Strip,
};
settings.Validate();
```

### Screen a file

```csharp
using Cdax.Screening.Abstractions;
using Cdax.Screening.Pipeline;

IContentScreener screener = new ContentScreener(
    providers: [clamAvProvider],          // your IScreeningProvider implementations
    inspectors: [zipInspector],           // your IArchiveInspector implementations
    settings: settings,
    timeProvider: TimeProvider.System,
    quarantine: quarantineSink);          // optional: receives every Review and Deny

await using FileStream file = File.OpenRead(path);
var request = new ScreenRequest(
    Content: file,                        // must be seekable
    SurfaceId: "member-upload",
    SourceTrust: "external",
    Requester: "user:alice",
    ClaimedFileName: "receipt.pdf",
    ClaimedMimeType: "application/pdf");

ScreenVerdict verdict = await screener.ScreenAsync(request, cancellationToken);

switch (verdict.Decision)
{
    case ScreenDecision.Pass:
        // proceed under the request's existing taint
        break;
    case ScreenDecision.Review:
        // held for the owner; not releasable by the system
        break;
    case ScreenDecision.Deny:
        // refused; verdict.ReasonCode says why
        break;
}
```

### Read the detected type without a screener

```csharp
using Cdax.Screening.Sniffing;

byte[] head = await File.ReadAllBytesAsync(path, cancellationToken);
string type = FileTypeSniffer.Sniff(head.AsSpan(0, Math.Min(4096, head.Length)));
IReadOnlyList<FileClass> classes = FileTypeSniffer.ClassesFor(type);
```

### Combine provider results

```csharp
using Cdax.Screening.Abstractions;
using Cdax.Screening.Policy;

PolicyDecision decision = VerdictPolicy.Decide(providerResults, VerdictPolicyKind.Consensus);
// decision.Decision and decision.ReasonCode
```

### Preflight an archive's metadata

```csharp
using Cdax.Screening.Archives;

ArchiveFinding finding = ArchivePreflight.Run(entries, settings.ToArchiveLimits());
if (finding.Decision != ScreenDecision.Pass) { /* refuse, or hold */ }
```

### Plan a remediation

```csharp
using Cdax.Screening.Remediation;

RemediationPlan plan = RemediationPlanner.Plan(entries, badMemberNames, settings.RemediationMode);
if (plan.Stripped)
{
    // the host builds a derived archive without plan.Removed; the original is never modified
}
```

## Implementing the contracts

- **`IScreeningProvider`**: wrap one scanning engine. Return `ProviderOutcome.Error` for any failure. Providers that share a signature database must report the same `EngineFamily`.
- **`IArchiveInspector`**: read entry metadata for one archive format. Extract nothing.
- **`IScreeningQuarantineSink`**: record a hold. The host owns release. Screening never releases.

## Build and test

```
dotnet build Cdax.Screening.slnx -c Release
dotnet test tests/Cdax.Screening.Tests/Cdax.Screening.Tests.csproj -c Release
dotnet format Cdax.Screening.slnx --verify-no-changes
```

`CdaxTfm` selects the target framework (`net10.0`, `net11.0` or `net12.0`); the default builds all three. CI runs one target per job.
