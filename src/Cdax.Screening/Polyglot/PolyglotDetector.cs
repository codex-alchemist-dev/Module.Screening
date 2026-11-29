using Cdax.Screening.Sniffing;

namespace Cdax.Screening.Polyglot;

/// <summary>
/// Looks for a second, independent format inside a file whose primary type is something else (doc 73 section 6.3).
/// Every signal is <c>Review</c> by default. Pure, synchronous, over the whole file in memory.
/// </summary>
/// <remarks>
/// Implemented here: a ZIP end-of-central-directory record in a non-ZIP file, a validated PE or ELF header
/// after offset zero of an image or PDF, and a PDF header after offset zero of an image.
/// Not yet implemented (doc 73 names them): an OLE header inside OOXML, an HTML script block inside SVG,
/// and a ZIP local header that is also a valid PDF.
/// </remarks>
public static class PolyglotDetector
{
    /// <summary>A ZIP end-of-central-directory record was found in a file that is not a ZIP.</summary>
    public const string ZipEndInNonZip = "zip-eocd-in-non-zip";
    /// <summary>A validated executable header was found after the start of an image or PDF.</summary>
    public const string ExecutableAfterHeader = "executable-after-header";
    /// <summary>A PDF header was found after the start of an image.</summary>
    public const string PdfAfterImageHeader = "pdf-after-image-header";

    private const int _zipEocdSize = 22;
    private const int _zipCommentWindow = 65535;

    /// <summary>Returns the signal names found. An empty list means no second format was seen.</summary>
    public static IReadOnlyList<string> Detect(ReadOnlySpan<byte> file, string primaryType)
    {
        var signals = new List<string>();

        if (primaryType != "application/zip" && HasZipEndOfCentralDirectory(file))
        {
            signals.Add(ZipEndInNonZip);
        }

        // Raster and PDF containers are searched for executables, but raster signatures are not searched
        // inside containers that embed images by design (doc 73 false-positive guard).
        if (primaryType is "image/png" or "image/jpeg" or "image/gif" or "application/pdf"
            && HasExecutableAfterStart(file))
        {
            signals.Add(ExecutableAfterHeader);
        }

        if (primaryType is "image/png" or "image/jpeg" or "image/gif"
            && file.Length > 5 && file[1..].IndexOf("%PDF-"u8) >= 0)
        {
            signals.Add(PdfAfterImageHeader);
        }

        return signals;
    }

    private static bool HasZipEndOfCentralDirectory(ReadOnlySpan<byte> file)
    {
        int windowStart = Math.Max(0, file.Length - (_zipEocdSize + _zipCommentWindow));
        ReadOnlySpan<byte> window = file[windowStart..];
        ReadOnlySpan<byte> signature = [0x50, 0x4B, 0x05, 0x06];

        int at = window.LastIndexOf(signature);
        return at >= 0 && window.Length - at >= _zipEocdSize;
    }

    private static bool HasExecutableAfterStart(ReadOnlySpan<byte> file)
    {
        // A PE header found after offset zero, validated by FileTypeSniffer.IsPortableExecutable.
        for (int i = 1; i + 0x40 <= file.Length; i++)
        {
            int next = file[i..].IndexOf((byte)'M');
            if (next < 0)
            {
                return false;
            }

            i += next;
            if (i + 0x40 <= file.Length && FileTypeSniffer.IsPortableExecutable(file, i))
            {
                return true;
            }
        }

        // An ELF header after offset zero: magic plus a valid class byte and data-encoding byte.
        ReadOnlySpan<byte> elf = [0x7F, 0x45, 0x4C, 0x46];
        for (int from = 1; from < file.Length;)
        {
            int at = file[from..].IndexOf(elf);
            if (at < 0)
            {
                break;
            }

            int pos = from + at;
            if (pos + 6 <= file.Length && file[pos + 4] is 1 or 2 && file[pos + 5] is 1 or 2)
            {
                return true;
            }

            from = pos + 1;
        }

        return false;
    }
}
