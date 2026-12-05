using System.Buffers.Binary;
using System.Text;

namespace Ravionix.AIGuard.Core.FakeApps;

/// <summary>What a Windows shortcut (.lnk) says it launches. Text is as stored, not expanded.</summary>
public sealed record ShellLink(string? Target, string? Arguments, string? WorkingDirectory, string? IconLocation, string? Description, bool IsAdvertised);

public sealed record ShellLinkParse(ShellLink? Link, string? Failure)
{
    public bool IsOk => Link is not null;
}

/// <summary>
/// A bounds-checked reader for the Shell Link binary format ([MS-SHLLINK]). Shortcuts are hostile
/// input: every offset and count is checked against the buffer, strings are capped, and nothing is
/// resolved, followed or launched (no IShellLink, no COM). The target comes from, in order: the
/// environment-variable block (when the link says it has one), the LinkInfo local path, the relative
/// path. Targets kept only as a shell item ID list, and Windows Installer "advertised" shortcuts, have
/// no readable path and are reported as such.
/// </summary>
public static class ShellLinkParser
{
    public const int MaxBytes = 256 * 1024;
    private const int HeaderSize = 0x4C;
    private const int MaxStringChars = 4096;

    private static readonly Guid LinkClsid = new("00021401-0000-0000-C000-000000000046");

    [Flags]
    private enum LinkFlags : uint
    {
        HasLinkTargetIdList = 0x1,
        HasLinkInfo = 0x2,
        HasName = 0x4,
        HasRelativePath = 0x8,
        HasWorkingDir = 0x10,
        HasArguments = 0x20,
        HasIconLocation = 0x40,
        IsUnicode = 0x80,
        HasExpString = 0x200,
        HasDarwinId = 0x1000,
    }

    public static ShellLinkParse Parse(ReadOnlySpan<byte> data)
    {
        if (data.Length < HeaderSize || data.Length > MaxBytes)
        {
            return Fail("not a shortcut file (wrong size)");
        }

        if (BinaryPrimitives.ReadUInt32LittleEndian(data) != HeaderSize || new Guid(data.Slice(4, 16)) != LinkClsid)
        {
            return Fail("not a shortcut file (bad header)");
        }

        var flags = (LinkFlags)BinaryPrimitives.ReadUInt32LittleEndian(data[20..]);
        var unicode = flags.HasFlag(LinkFlags.IsUnicode);
        var position = HeaderSize;

        if (flags.HasFlag(LinkFlags.HasLinkTargetIdList))
        {
            if (!TryReadUInt16(data, position, out var idListSize) || position + 2 + idListSize > data.Length)
            {
                return Fail("malformed shortcut (item list)");
            }

            position += 2 + idListSize;
        }

        string? linkInfoPath = null;
        if (flags.HasFlag(LinkFlags.HasLinkInfo))
        {
            if (!TryReadUInt32(data, position, out var size) || size < 0x1C || position + (long)size > data.Length)
            {
                return Fail("malformed shortcut (link info)");
            }

            linkInfoPath = LinkInfoPath(data.Slice(position, (int)size));
            position += (int)size;
        }

        string? description = null, relative = null, workingDir = null, arguments = null, icon = null;
        foreach (var (flag, assign) in new (LinkFlags, int)[]
        {
            (LinkFlags.HasName, 0), (LinkFlags.HasRelativePath, 1), (LinkFlags.HasWorkingDir, 2), (LinkFlags.HasArguments, 3), (LinkFlags.HasIconLocation, 4),
        })
        {
            if (!flags.HasFlag(flag))
            {
                continue;
            }

            if (!TryReadString(data, ref position, unicode, out var value))
            {
                return Fail("malformed shortcut (text field)");
            }

            switch (assign)
            {
                case 0: description = value; break;
                case 1: relative = value; break;
                case 2: workingDir = value; break;
                case 3: arguments = value; break;
                default: icon = value; break;
            }
        }

        var environmentTarget = flags.HasFlag(LinkFlags.HasExpString) ? EnvironmentTarget(data, position) : null;
        var target = Clean(environmentTarget) ?? Clean(linkInfoPath) ?? Clean(relative);
        return new ShellLinkParse(new ShellLink(target, arguments, workingDir, icon, description, flags.HasFlag(LinkFlags.HasDarwinId)), null);
    }

    private static ShellLinkParse Fail(string reason) => new(null, reason);

    private static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    /// <summary>LocalBasePath (Unicode when present) plus CommonPathSuffix, from the LinkInfo structure.</summary>
    private static string? LinkInfoPath(ReadOnlySpan<byte> info)
    {
        var headerSize = BinaryPrimitives.ReadUInt32LittleEndian(info[4..]);
        var infoFlags = BinaryPrimitives.ReadUInt32LittleEndian(info[8..]);
        if ((infoFlags & 0x1) == 0)
        {
            return null; // Network share only: no local path.
        }

        var baseOffset = (int)BinaryPrimitives.ReadUInt32LittleEndian(info[16..]);
        var suffixOffset = (int)BinaryPrimitives.ReadUInt32LittleEndian(info[24..]);
        if (headerSize >= 0x24 && info.Length >= 0x24)
        {
            var unicodeBase = (int)BinaryPrimitives.ReadUInt32LittleEndian(info[28..]);
            var unicodeSuffix = (int)BinaryPrimitives.ReadUInt32LittleEndian(info[32..]);
            var wide = NullTerminatedUtf16(info, unicodeBase);
            if (wide is not null)
            {
                return wide + (NullTerminatedUtf16(info, unicodeSuffix) ?? string.Empty);
            }
        }

        var ansi = NullTerminatedAnsi(info, baseOffset);
        return ansi is null ? null : ansi + (NullTerminatedAnsi(info, suffixOffset) ?? string.Empty);
    }

    /// <summary>The EnvironmentVariableDataBlock (signature 0xA0000001) target, Unicode form preferred.</summary>
    private static string? EnvironmentTarget(ReadOnlySpan<byte> data, int position)
    {
        for (var blocks = 0; blocks < 64 && TryReadUInt32(data, position, out var size) && size >= 8; blocks++)
        {
            if (position + (long)size > data.Length || !TryReadUInt32(data, position + 4, out var signature))
            {
                return null;
            }

            if (signature == 0xA0000001 && size >= 0x314)
            {
                var block = data.Slice(position, (int)size);
                return NullTerminatedUtf16(block[..(8 + 260 + 520)], 8 + 260) ?? NullTerminatedAnsi(block[..(8 + 260)], 8);
            }

            position += (int)size;
        }

        return null;
    }

    private static bool TryReadString(ReadOnlySpan<byte> data, ref int position, bool unicode, out string? value)
    {
        value = null;
        if (!TryReadUInt16(data, position, out var count))
        {
            return false;
        }

        var bytes = unicode ? count * 2 : count;
        if (position + 2 + bytes > data.Length)
        {
            return false;
        }

        var raw = data.Slice(position + 2, bytes);
        value = unicode ? Encoding.Unicode.GetString(raw) : Encoding.Latin1.GetString(raw);
        if (value.Length > MaxStringChars)
        {
            value = value[..MaxStringChars];
        }

        position += 2 + bytes;
        return true;
    }

    private static string? NullTerminatedAnsi(ReadOnlySpan<byte> data, int offset)
    {
        if (offset <= 0 || offset >= data.Length)
        {
            return null;
        }

        var span = data[offset..];
        var end = span.IndexOf((byte)0);
        span = end < 0 ? span : span[..end];
        return span.Length == 0 ? null : Encoding.Latin1.GetString(span[..Math.Min(span.Length, MaxStringChars)]);
    }

    private static string? NullTerminatedUtf16(ReadOnlySpan<byte> data, int offset)
    {
        if (offset <= 0 || offset >= data.Length - 1)
        {
            return null;
        }

        var span = data[offset..];
        var length = 0;
        while (length + 1 < span.Length && (span[length] != 0 || span[length + 1] != 0) && length < MaxStringChars * 2)
        {
            length += 2;
        }

        return length == 0 ? null : Encoding.Unicode.GetString(span[..length]);
    }

    private static bool TryReadUInt16(ReadOnlySpan<byte> data, int position, out int value)
    {
        value = 0;
        if (position < 0 || position + 2 > data.Length)
        {
            return false;
        }

        value = BinaryPrimitives.ReadUInt16LittleEndian(data[position..]);
        return true;
    }

    private static bool TryReadUInt32(ReadOnlySpan<byte> data, int position, out uint value)
    {
        value = 0;
        if (position < 0 || position + 4 > data.Length)
        {
            return false;
        }

        value = BinaryPrimitives.ReadUInt32LittleEndian(data[position..]);
        return true;
    }
}
