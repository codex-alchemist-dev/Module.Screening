# Module.Screening

Screening of untrusted bytes: real-type sniffing, polyglot signals, archive preflight, actual-size budget and the verdict policy. Pure logic and contracts only. No third-party packages, no host assumptions.

Status: **implements a PROPOSED design** (Bazaar doc 73, content screening). Contracts and pure checks exist. Providers, the pipeline, storage, the quarantine adapter and release are not in this repository.

## Projects

| Project | Contents |
|---|---|
| `Module.Screening.Abstractions` | Verdict and decision types, reason codes, request and result records, `IScreeningProvider`, `IArchiveInspector`, `IScreeningQuarantineSink`, `IContentScreener`. |
| `Module.Screening` | `FileTypeSniffer` (magic bytes, text check, file classes), `PolyglotDetector`, `ArchivePreflight` (declared sizes, ratios, path and link hazards), `ActualSizeBudget` (counts real bytes during extraction), `VerdictPolicy` (consensus and the tightening alternative). |
| `tests/Module.Screening.Tests` | xUnit v3 tests on Microsoft.Testing.Platform. |

## Rules this repository keeps

- Decisions are `Pass`, `Review` or `Deny`. A failure is `Deny`.
- The detected type is the only trusted type. Claimed names and MIME types are recorded, never used.
- Trust tags and requesters are opaque text supplied by the host. This module never raises or lowers them.
- Library code is pure: no I/O beyond the streams passed in, no clock, no third-party packages.

## Build and test

```
dotnet build Module.Screening.slnx -c Release
dotnet test tests/Module.Screening.Tests/Module.Screening.Tests.csproj -c Release
dotnet format Module.Screening.slnx --verify-no-changes
```

Target: .NET 11 (`global.json` pins the 11.0.100 SDK). Licence: AGPL-3.0-only. Copyright The Bazaar Authors.
