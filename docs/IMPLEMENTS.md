# What this repository implements

**Source design:** Bazaar `docs/design/73-content-screening.md`, status **PROPOSED**.

Nothing in this repository is DECIDED. Every value below is a PROPOSED default from doc 73, and the code must be re-checked when that doc changes status.

## Implemented here

| Doc 73 section | Where | Notes |
|---|---|---|
| 6.1 contracts (decision, request, verdict, provider, archive inspector, quarantine sink) | `Cdax.Screening.Abstractions` | `ScreenDecision` has exactly three members. `IContentScreener` has no implementation yet. |
| 6.2 steps 3 and 5 (sniff, polyglot) | `Cdax.Screening/Sniffing`, `Cdax.Screening/Polyglot` | Polyglot covers ZIP end record in non-ZIP, validated PE and ELF after offset zero of image or PDF, and PDF after an image header. OLE in OOXML, SVG script blocks and ZIP-that-is-PDF are not implemented. |
| 6.2 step 6 and 6.4 (archive preflight, declared sizes, hazards) | `Cdax.Screening/Archives/ArchivePreflight.cs` | Metadata-only. Structural zip checks that need raw headers (overlapping entries, descriptor mismatch, offsets outside the file) are not here yet. |
| 6.4 actual-size enforcement | `Cdax.Screening/Archives/ActualSizeBudget.cs` | Counts bytes during extraction. Streams are supplied by the caller. |
| 6.6 verdict policy (consensus and any-malicious-denies, over-size) | `Cdax.Screening/Policy/VerdictPolicy.cs` | Several results from one family count as one vote at the most severe outcome. |

## PROPOSED values used (doc 73 gives them as Bazaar's own proposals)

- Archive limits: 2,000 entries, 1 GiB total, 100:1 aggregate, 300:1 per entry, path length 260, nesting default 0 with hard ceiling 4 (`ArchiveLimits`).
- **Not in doc 73, added here as a placeholder:** per-entry maximum of 256 MiB and path length of 260. Both are operator settings (`ScreeningSettings`) with these defaults, and need owner confirmation before use.

## Not implemented here (other modules or later waves)

- Providers (ClamAV, VirusTotal, Windows Defender), the pipeline, the verdict store, rescan, the quarantine adapter and owner release (6.5, 6.7, 6.8). Release depends on Bazaar's approvals contracts, which this repository does not reference.
- Archive format readers and the bounded member streams (`IArchiveInspector` returns metadata only).
- Remediation (6.9), Kodo probes (section 12) and the client pane.

## Portability

No Bazaar, Postgres or Windows reference. Principal, source trust and approvals are opaque text or deferred to the host, so the package stays usable outside Bazaar.
