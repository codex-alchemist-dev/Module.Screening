# What this repository implements

**Source design:** Bazaar `docs/design/73-content-screening.md`, status **PROPOSED**. Nothing here is DECIDED. Every value is a PROPOSED default from doc 73 unless it says otherwise, and the code must be re-checked when that doc changes status.

## Covered

| Doc 73 section | Where | Notes |
|---|---|---|
| 6.1 contracts | `Cdax.Screening.Abstractions` | `ScreenDecision` has exactly three members. `IContentScreener`, `IScreeningProvider`, `IArchiveInspector`, `IScreeningQuarantineSink`. |
| 6.2 pipeline | `Cdax.Screening/Pipeline/ContentScreener.cs` | Size, seekability, hash, sniff, claim check, polyglot, archive preflight, provider scans, policy, verdict, quarantine hold. Providers run one after another. |
| 6.3 sniffing and polyglot | `Cdax.Screening/Sniffing`, `Cdax.Screening/Polyglot` | Polyglot covers a ZIP end record in a non-ZIP, a validated PE or ELF after offset zero of an image or PDF, and a PDF after an image header. Raster signatures are not searched inside PDF or ZIP. |
| 6.4 archive preflight and actual size | `Cdax.Screening/Archives` | Metadata-only preflight. Actual-size budget counts real bytes during extraction. |
| 6.6 verdict policy | `Cdax.Screening/Policy/VerdictPolicy.cs` | Consensus and any-malicious-denies. Several results from one family count as one vote at the most severe outcome. Stale definitions count as unavailable. |
| 6.8 quarantine linkage | `ContentScreener` calls `IScreeningQuarantineSink` | Review and Deny only. The sink owns storage and release. |
| 6.9 remediation | `Cdax.Screening/Remediation/RemediationPlanner.cs` | Plans which members to strip. Building the derived archive is the host's job. |
| 9.1 settings | `ScreeningSettings` | Ranges and ceilings from doc 73, checked by `Validate`. |

## Not covered here

- **Providers** (ClamAV, VirusTotal, Windows Defender): separate modules.
- **Pass two for archives**: the inspector contract returns metadata only, so members are not extracted and scanned one by one. The whole archive is scanned as bytes by each engine.
- **Structural zip checks that need raw headers**: overlapping entries, descriptor mismatch, offsets outside the file.
- **Format readers**: zip, tar, gzip and 7z readers are separate inspector modules.
- **Verdict store, rescan and owner release**: host concerns. Release depends on Bazaar's approvals contracts, which this repository does not reference.
- **Derived archive bytes** for remediation.
- **Audit events** (doc 73 section 9.2): belong to the audit module.
- **Kodo probes** (section 12): belong to the health module.
- **OLE inside OOXML, SVG script blocks and ZIP-that-is-PDF** polyglot checks.

## Values not in doc 73

These are placeholders, exposed as settings with the defaults shown, and need owner confirmation:

- Per-entry size cap, 256 MiB, and path length cap, 260 characters (`MaxEntryBytes`, `MaxPathLength`).
- Archive nesting: doc 73 section 9.1 says the default is "1 (no nested)"; section 6.4 says no nested archives by default. This library follows section 6.4 and uses 0. Owner to confirm.
- The `MaxFileBytes` ceiling of `int.MaxValue` is a technical limit of the in-memory pipeline, not a doc value.

## Portability

No Bazaar, Postgres or Windows reference. Principals, source trust and approvals are opaque text or deferred to the host.
