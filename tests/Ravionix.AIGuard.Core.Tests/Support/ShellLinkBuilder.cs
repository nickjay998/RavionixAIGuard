using System.Text;

namespace Ravionix.AIGuard.Core.Tests.Support;

/// <summary>
/// Writes Windows shortcut bytes ([MS-SHLLINK]) for tests, so no .lnk fixture sits in the repository
/// and no shell API is needed. Covers what the parser reads: LinkInfo local path (ANSI and Unicode),
/// the Unicode string fields, and the environment-variable target block.
/// </summary>
public static class ShellLinkBuilder
{
    public static byte[] Build(string? target = null, string? arguments = null, string? environmentTarget = null, string? workingDirectory = null, bool advertised = false)
    {
        uint flags = 0x80; // IsUnicode
        if (target is not null)
        {
            flags |= 0x2;
        }

        if (workingDirectory is not null)
        {
            flags |= 0x10;
        }

        if (arguments is not null)
        {
            flags |= 0x20;
        }

        if (environmentTarget is not null)
        {
            flags |= 0x200;
        }

        if (advertised)
        {
            flags |= 0x1000;
        }

        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream);
        writer.Write(0x4C);
        writer.Write(new Guid("00021401-0000-0000-C000-000000000046").ToByteArray());
        writer.Write(flags);
        writer.Write(new byte[0x4C - 24]);

        if (target is not null)
        {
            var ansi = Encoding.Latin1.GetBytes(target + "\0");
            var wide = Encoding.Unicode.GetBytes(target + "\0");
            const int header = 0x24;
            const int volumeSize = 0x11;
            var baseOffset = header + volumeSize;
            var suffixOffset = baseOffset + ansi.Length;
            var wideOffset = suffixOffset + 1;
            var wideSuffixOffset = wideOffset + wide.Length;
            var size = wideSuffixOffset + 2;

            writer.Write(size);
            writer.Write(header);
            writer.Write(1); // VolumeIDAndLocalBasePath
            writer.Write(header);
            writer.Write(baseOffset);
            writer.Write(0);
            writer.Write(suffixOffset);
            writer.Write(wideOffset);
            writer.Write(wideSuffixOffset);
            writer.Write(volumeSize);
            writer.Write(new byte[volumeSize - 4]);
            writer.Write(ansi);
            writer.Write((byte)0);
            writer.Write(wide);
            writer.Write((short)0);
        }

        if (workingDirectory is not null)
        {
            WriteString(writer, workingDirectory);
        }

        if (arguments is not null)
        {
            WriteString(writer, arguments);
        }

        if (environmentTarget is not null)
        {
            writer.Write(0x314);
            writer.Write(0xA0000001);
            var ansi = new byte[260];
            Encoding.Latin1.GetBytes(environmentTarget).CopyTo(ansi, 0);
            var wide = new byte[520];
            Encoding.Unicode.GetBytes(environmentTarget).CopyTo(wide, 0);
            writer.Write(ansi);
            writer.Write(wide);
        }

        writer.Write(0); // Terminal block.
        return stream.ToArray();
    }

    private static void WriteString(BinaryWriter writer, string value)
    {
        writer.Write((ushort)value.Length);
        writer.Write(Encoding.Unicode.GetBytes(value));
    }
}
