using System.Text;
using Cdax.Screening.Abstractions;
using Cdax.Screening.Polyglot;
using Cdax.Screening.Sniffing;

namespace Cdax.Screening.Tests;

public sealed class SnifferAndPolyglotTests
{
    private static byte[] PeFile()
    {
        var bytes = new byte[0x100];
        bytes[0] = (byte)'M';
        bytes[1] = (byte)'Z';
        BitConverter.GetBytes(0x80u).CopyTo(bytes, 0x3C);
        bytes[0x80] = (byte)'P';
        bytes[0x81] = (byte)'E';
        return bytes;
    }

    private static byte[] ZipEocd() => [0x50, 0x4B, 0x05, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    [Theory]
    [InlineData("%PDF-1.7\n", "application/pdf")]
    [InlineData("\x89PNG\r\n\x1a\nrest", "image/png")]
    [InlineData("GIF89a....", "image/gif")]
    [InlineData("PK\x03\x04rest", "application/zip")]
    [InlineData("\x1f\x8b\x08", "application/gzip")]
    [InlineData("hello world", "text/plain")]
    public void SniffRecognisesCommonHeaders(string text, string expected)
    {
        byte[] bytes = Encoding.Latin1.GetBytes(text);
        Assert.Equal(expected, FileTypeSniffer.Sniff(bytes));
    }

    [Fact]
    public void SniffRecognisesAPortableExecutableOnlyWhenThePeHeaderIsPresent()
    {
        Assert.Equal("application/x-msdownload", FileTypeSniffer.Sniff(PeFile()));

        byte[] mzOnly = PeFile();
        mzOnly[0x80] = 0;
        Assert.Equal("application/x-msdos-program", FileTypeSniffer.Sniff(mzOnly));
    }

    [Fact]
    public void SniffRecognisesElfAndUnknownBinaryAsOctetStream()
    {
        Assert.Equal("application/x-elf", FileTypeSniffer.Sniff([0x7F, 0x45, 0x4C, 0x46, 2, 1]));
        Assert.Equal(FileTypeSniffer.OctetStream, FileTypeSniffer.Sniff([0x00, 0x01, 0x02, 0x03]));
    }

    [Fact]
    public void SniffNeverReadsTheExtensionOrClaimedType()
    {
        // The bytes decide. A PE with a ".pdf" claim is still an executable.
        Assert.Equal("application/x-msdownload", FileTypeSniffer.Sniff(PeFile()));
        Assert.Contains(FileClass.Executable, FileTypeSniffer.ClassesFor("application/x-msdownload"));
    }

    [Fact]
    public void PolyglotFlagsAZipEndRecordInsideAPng()
    {
        byte[] png = Encoding.Latin1.GetBytes("\x89PNG\r\n\x1a\n");
        byte[] file = [.. png, .. new byte[50], .. ZipEocd()];

        IReadOnlyList<string> signals = PolyglotDetector.Detect(file, "image/png");

        Assert.Contains(PolyglotDetector.ZipEndInNonZip, signals);
    }

    [Fact]
    public void PolyglotFlagsAValidatedPeHeaderAfterAnImageHeader()
    {
        byte[] png = Encoding.Latin1.GetBytes("\x89PNG\r\n\x1a\n");
        byte[] pe = PeFile();
        byte[] file = [.. png, .. new byte[40], .. pe];

        IReadOnlyList<string> signals = PolyglotDetector.Detect(file, "image/png");

        Assert.Contains(PolyglotDetector.ExecutableAfterHeader, signals);
    }

    [Fact]
    public void PolyglotFlagsAPdfHeaderInsideAJpeg()
    {
        byte[] jpeg = [0xFF, 0xD8, 0xFF, 0xE0, .. new byte[10], .. Encoding.Latin1.GetBytes("%PDF-1.4")];

        Assert.Contains(PolyglotDetector.PdfAfterImageHeader, PolyglotDetector.Detect(jpeg, "image/jpeg"));
    }

    [Fact]
    public void PolyglotDoesNotFlagAPdfThatEmbedsAPngStream()
    {
        // Raster signatures are not searched inside PDF: a scanned PDF is ordinary.
        byte[] pdf = [.. Encoding.Latin1.GetBytes("%PDF-1.7\n"), .. Encoding.Latin1.GetBytes("\x89PNG\r\n\x1a\n"), .. new byte[20]];

        Assert.Empty(PolyglotDetector.Detect(pdf, "application/pdf"));
    }

    [Fact]
    public void PolyglotDoesNotFlagAPlainTextFile()
    {
        Assert.Empty(PolyglotDetector.Detect(Encoding.UTF8.GetBytes("just notes"), "text/plain"));
    }
}
