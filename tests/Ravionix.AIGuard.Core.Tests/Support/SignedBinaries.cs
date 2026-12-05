using System.Buffers.Binary;

namespace Ravionix.AIGuard.Core.Tests.Support;

/// <summary>
/// Real Authenticode cases without signing tools or processes: the .NET host (dotnet.exe) carries an
/// embedded Microsoft signature on every machine that runs these tests, including CI. A copy keeps
/// that signature; a copy with the certificate table removed is a genuine unsigned program; a copy with
/// one byte changed is a tampered one. Nothing is ever run.
/// </summary>
public static class SignedBinaries
{
    /// <summary>dotnet.exe, three folders above the shared framework that runs the tests.</summary>
    public static string DotnetHost
    {
        get
        {
            var framework = Path.GetDirectoryName(typeof(object).Assembly.Location)!;
            var root = Directory.GetParent(framework)!.Parent!.Parent!.FullName;
            var host = Path.Combine(root, "dotnet.exe");
            return File.Exists(host) ? host : throw new InvalidOperationException("dotnet.exe not found next to the shared framework.");
        }
    }

    public static string CopySigned(string destination)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
        File.Copy(DotnetHost, destination, overwrite: true);
        return destination;
    }

    /// <summary>Removes the PE certificate table (data directory 4) and the bytes it pointed at.</summary>
    public static string CopyUnsigned(string destination)
    {
        var bytes = File.ReadAllBytes(DotnetHost);
        var (entry, offset, _) = SecurityDirectory(bytes);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(entry), 0);
        Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
        File.WriteAllBytes(destination, bytes[..offset]);
        return destination;
    }

    /// <summary>Changes one byte of code, well away from the headers and the signature.</summary>
    public static string CopyTampered(string destination)
    {
        var bytes = File.ReadAllBytes(DotnetHost);
        var (_, offset, _) = SecurityDirectory(bytes);
        bytes[offset / 2] ^= 0xFF;
        Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
        File.WriteAllBytes(destination, bytes);
        return destination;
    }

    private static (int Entry, int Offset, int Size) SecurityDirectory(byte[] pe)
    {
        var header = BinaryPrimitives.ReadInt32LittleEndian(pe.AsSpan(0x3C));
        var optional = header + 4 + 20;
        var magic = BinaryPrimitives.ReadUInt16LittleEndian(pe.AsSpan(optional));
        var directories = optional + (magic == 0x20B ? 112 : 96);
        var entry = directories + (4 * 8);
        var offset = BinaryPrimitives.ReadInt32LittleEndian(pe.AsSpan(entry));
        var size = BinaryPrimitives.ReadInt32LittleEndian(pe.AsSpan(entry + 4));
        return offset > 0 && size > 0 ? (entry, offset, size) : throw new InvalidOperationException("dotnet.exe has no embedded signature.");
    }
}
