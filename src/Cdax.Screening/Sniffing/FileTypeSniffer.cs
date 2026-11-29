using System.Buffers.Binary;
using Cdax.Screening.Abstractions;

namespace Cdax.Screening.Sniffing;

/// <summary>
/// Detects the real type from magic bytes and a little structure (doc 73 section 6.3).
/// Pure and synchronous. The result is the only type a caller may trust; claimed types are recorded, never used.
/// </summary>
public static class FileTypeSniffer
{
    /// <summary>The type given to content that matches no known signature and is not text.</summary>
    public const string OctetStream = "application/octet-stream";
    /// <summary>The type given to valid UTF-8 text with no control bytes.</summary>
    public const string Text = "text/plain";

    /// <summary>Detects the type from the leading bytes of a file (a few kilobytes is enough).</summary>
    public static string Sniff(ReadOnlySpan<byte> head)
    {
        if (head.StartsWith("%PDF-"u8))
        {
            return "application/pdf";
        }

        if (head.StartsWith(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }))
        {
            return "image/png";
        }

        if (head.StartsWith(new byte[] { 0xFF, 0xD8, 0xFF }))
        {
            return "image/jpeg";
        }

        if (head.StartsWith("GIF87a"u8) || head.StartsWith("GIF89a"u8))
        {
            return "image/gif";
        }

        if (head.StartsWith(new byte[] { 0x50, 0x4B, 0x03, 0x04 }) || head.StartsWith(new byte[] { 0x50, 0x4B, 0x05, 0x06 }))
        {
            return "application/zip";
        }

        if (head.StartsWith(new byte[] { 0x1F, 0x8B }))
        {
            return "application/gzip";
        }

        if (head.StartsWith(new byte[] { 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C }))
        {
            return "application/x-7z-compressed";
        }

        if (head.StartsWith(new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }))
        {
            return "application/x-ole-storage";
        }

        if (head.StartsWith(new byte[] { 0x7F, 0x45, 0x4C, 0x46 }))
        {
            return "application/x-elf";
        }

        if (head.StartsWith(new byte[] { 0xCA, 0xFE, 0xBA, 0xBE }) || head.StartsWith(new byte[] { 0xFE, 0xED, 0xFA, 0xCE })
            || head.StartsWith(new byte[] { 0xFE, 0xED, 0xFA, 0xCF }) || head.StartsWith(new byte[] { 0xCF, 0xFA, 0xED, 0xFE }))
        {
            return "application/x-mach-binary";
        }

        if (IsPortableExecutable(head))
        {
            return "application/x-msdownload";
        }

        if (head.StartsWith("MZ"u8))
        {
            return "application/x-msdos-program";
        }

        return LooksLikeText(head) ? Text : OctetStream;
    }

    /// <summary>The coarse file classes a detected type belongs to. Surfaces decide what each class means.</summary>
    public static IReadOnlyList<FileClass> ClassesFor(string detectedType) => detectedType switch
    {
        "application/x-msdownload" or "application/x-msdos-program" or "application/x-elf" or "application/x-mach-binary"
            => [FileClass.Executable],
        "application/x-ole-storage" => [FileClass.MacroOffice],
        "application/zip" or "application/gzip" or "application/x-7z-compressed" => [FileClass.Container],
        _ => [],
    };

    /// <summary>
    /// True when the bytes are valid UTF-8 with no NUL or other C0 control bytes except tab, line feed,
    /// form feed and carriage return. Checked on a bounded sample only.
    /// </summary>
    public static bool LooksLikeText(ReadOnlySpan<byte> head)
    {
        if (head.IsEmpty)
        {
            return true;
        }

        foreach (byte b in head)
        {
            if (b < 0x20 && b is not (0x09 or 0x0A or 0x0C or 0x0D))
            {
                return false;
            }
        }

        return System.Text.Unicode.Utf8.IsValid(head);
    }

    /// <summary>True when "MZ" is present and the PE header at e_lfanew is "PE\0\0" and fits in the buffer.</summary>
    public static bool IsPortableExecutable(ReadOnlySpan<byte> data, int offset = 0)
    {
        if (data.Length - offset < 0x40 || data[offset] != (byte)'M' || data[offset + 1] != (byte)'Z')
        {
            return false;
        }

        uint peOffset = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset + 0x3C, 4));
        long peStart = offset + (long)peOffset;
        if (peStart + 4 > data.Length)
        {
            return false;
        }

        return data[(int)peStart] == (byte)'P' && data[(int)peStart + 1] == (byte)'E'
            && data[(int)peStart + 2] == 0 && data[(int)peStart + 3] == 0;
    }
}
