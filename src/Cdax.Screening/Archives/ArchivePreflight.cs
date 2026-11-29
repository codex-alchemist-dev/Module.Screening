using Cdax.Screening.Abstractions;

namespace Cdax.Screening.Archives;

/// <summary>
/// Metadata-only archive preflight (doc 73 section 6.4). Runs before anything is extracted and decides
/// whether extraction may start. Pure: it takes the entry metadata an inspector has already read.
/// </summary>
public static class ArchivePreflight
{
    private static readonly string[] _reservedNames =
    [
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];

    /// <summary>Checks declared sizes, ratios, entry counts, nesting and path and link hazards.</summary>
    /// <param name="entries">Metadata of every entry in this archive level.</param>
    /// <param name="limits">Limits to enforce.</param>
    /// <param name="depth">0 for a top-level archive, 1 for an archive inside it, and so on.</param>
    public static ArchiveFinding Run(IReadOnlyList<ArchiveEntry> entries, ArchiveLimits limits, int depth = 0)
    {
        ArgumentNullException.ThrowIfNull(entries);
        ArgumentNullException.ThrowIfNull(limits);

        var hazards = new List<string>();
        long declaredTotal = 0;
        long compressedTotal = 0;
        bool bomb = false;

        if (depth > limits.MaxNestingDepth || depth > ArchiveLimits.HardNestingCeiling)
        {
            hazards.Add("NESTING_TOO_DEEP");
        }

        if (entries.Count > limits.MaxEntries)
        {
            bomb = true;
        }

        foreach (ArchiveEntry entry in entries)
        {
            declaredTotal = SaturatingAdd(declaredTotal, Math.Max(0, entry.UncompressedSize));
            compressedTotal = SaturatingAdd(compressedTotal, Math.Max(0, entry.CompressedSize));

            if (entry.UncompressedSize > limits.MaxEntryBytes
                || RatioExceeds(entry.UncompressedSize, entry.CompressedSize, limits.MaxEntryRatio))
            {
                bomb = true;
            }

            CheckName(entry, limits, hazards);

            if (entry.IsSymlink)
            {
                hazards.Add("SYMLINK");
            }

            if (entry.IsHardLink)
            {
                hazards.Add("HARD_LINK");
            }

            if (entry.IsDevice)
            {
                hazards.Add("DEVICE_FILE");
            }
        }

        if (declaredTotal > limits.MaxTotalBytes || RatioExceeds(declaredTotal, compressedTotal, limits.MaxAggregateRatio))
        {
            bomb = true;
        }

        CheckCaseFoldCollisions(entries, hazards);

        bool encrypted = entries.Any(e => e.IsEncrypted);
        List<string> distinctHazards = hazards.Distinct(StringComparer.Ordinal).ToList();

        (ScreenDecision decision, string reason) = (bomb, distinctHazards.Count > 0, encrypted) switch
        {
            (true, _, _) => (ScreenDecision.Deny, ReasonCodes.ArchiveBomb),
            (false, true, _) => (ScreenDecision.Deny, ReasonCodes.ArchiveHazard),
            (false, false, true) => (ScreenDecision.Review, ReasonCodes.EncryptedMember),
            _ => (ScreenDecision.Pass, ReasonCodes.PreflightClean),
        };

        return new ArchiveFinding(decision, reason, distinctHazards, entries.Count, declaredTotal);
    }

    /// <summary>True when the declared ratio is over the cap. Zero compressed size with content is over any cap.</summary>
    public static bool RatioExceeds(long uncompressed, long compressed, double maxRatio)
    {
        if (uncompressed <= 0)
        {
            return false;
        }

        if (compressed <= 0)
        {
            return true;
        }

        return (double)uncompressed / compressed > maxRatio;
    }

    private static void CheckName(ArchiveEntry entry, ArchiveLimits limits, List<string> hazards)
    {
        string name = entry.Name;

        if (name.Length > limits.MaxPathLength)
        {
            hazards.Add("PATH_TOO_LONG");
        }

        if (name.StartsWith('/') || name.StartsWith('\\'))
        {
            hazards.Add("ABSOLUTE_PATH");
        }

        if (name.Length >= 2 && char.IsAsciiLetter(name[0]) && name[1] == ':')
        {
            hazards.Add("DRIVE_LETTER");
        }

        if (name.StartsWith(@"\\", StringComparison.Ordinal))
        {
            hazards.Add("UNC_PATH");
        }

        if (name.Any(char.IsControl))
        {
            hazards.Add("CONTROL_CHARACTER");
        }

        foreach (string segment in name.Split(['/', '\\']))
        {
            if (segment == "..")
            {
                hazards.Add("PARENT_SEGMENT");
            }

            if (segment.Length > 0 && (segment.EndsWith('.') || segment.EndsWith(' ')))
            {
                hazards.Add("TRAILING_DOT_OR_SPACE");
            }

            string stem = segment.Split('.')[0].TrimEnd(' ');
            if (_reservedNames.Contains(stem, StringComparer.OrdinalIgnoreCase))
            {
                hazards.Add("RESERVED_WINDOWS_NAME");
            }
        }
    }

    private static void CheckCaseFoldCollisions(IReadOnlyList<ArchiveEntry> entries, List<string> hazards)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var folded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool duplicate = false;
        bool collision = false;

        foreach (ArchiveEntry entry in entries)
        {
            if (!seen.Add(entry.Name))
            {
                duplicate = true;
            }
            else if (!folded.Add(entry.Name))
            {
                // Same name except for letter case: a different entry on a case-insensitive file system.
                collision = true;
            }
        }

        if (duplicate)
        {
            hazards.Add("DUPLICATE_NAME");
        }

        if (collision)
        {
            hazards.Add("CASE_COLLISION");
        }
    }

    private static long SaturatingAdd(long a, long b)
    {
        long sum = a + b;
        return sum < a ? long.MaxValue : sum;
    }
}
