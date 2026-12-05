using System.Diagnostics;
using System.Text.Json;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Core.ClaudeCode;

public enum InstallKind
{
    /// <summary>The native launcher, %USERPROFILE%\.local\bin\claude.exe.</summary>
    NativeLauncher = 0,

    /// <summary>A folder or file under %USERPROFILE%\.local\share\claude\versions.</summary>
    NativeVersionStore = 1,

    /// <summary>The npm global package @anthropic-ai/claude-code.</summary>
    Npm = 2,
}

public sealed record InstalledCopy(InstallKind Kind, string Path, ClaudeVersion? Version, bool Authoritative);

/// <summary>
/// Which Claude Code copies are installed, and the version the scanner judges version-gated settings
/// against.
/// </summary>
public sealed record ClaudeInstallation(IReadOnlyList<InstalledCopy> Copies, ClaudeVersion? EffectiveVersion, string Basis)
{
    public bool Installed => Copies.Count > 0;
}

/// <summary>
/// Finds Claude Code installs and reads their versions from file metadata. It never runs
/// <c>claude --version</c> (promise 6).
/// <para>
/// Sources, from https://code.claude.com/docs/en/setup (checked 2026-10-08): the native launcher at
/// %USERPROFILE%\.local\bin\claude.exe and its data folder %USERPROFILE%\.local\share\claude; the npm
/// package @anthropic-ai/claude-code. Neither the PE version resource nor the Windows versions folder
/// is documented, so both are best-effort.
/// </para>
/// <para>
/// Choosing the version (fail-safe, per the reviewer): an authoritative source (the launcher's version
/// resource, npm's package.json) wins over the versions folder. If several authoritative copies
/// disagree we cannot tell which one runs, so the lowest is used. If only the versions folder is
/// readable, its highest entry is used, since the launcher points at the newest download. No version
/// at all means "unknown", and version-gated findings then assume the vulnerable behaviour.
/// </para>
/// </summary>
public static class ClaudeInstallationProbe
{
    public static ClaudeInstallation Probe(ScanEnvironment environment, SafeFileReader reader)
    {
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(reader);

        var copies = new List<InstalledCopy>();

        var launcher = Path.Combine(environment.UserProfile, ".local", "bin", "claude.exe");
        var probe = reader.Probe(launcher);
        if (probe.IsOk)
        {
            copies.Add(new InstalledCopy(InstallKind.NativeLauncher, probe.Path, ReadFileVersion(probe.Path, reader), Authoritative: true));
        }

        var store = Path.Combine(environment.UserProfile, ".local", "share", "claude", "versions");
        var lister = new SafeDirectoryLister(reader);
        foreach (var entry in lister.Walk(store, maxDepth: 0).Entries)
        {
            var version = ClaudeVersion.TryParse(entry.Name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? entry.Name[..^4] : entry.Name);
            if (version is not null)
            {
                copies.Add(new InstalledCopy(InstallKind.NativeVersionStore, entry.FullPath, version, Authoritative: false));
            }
        }

        var npmPackage = Path.Combine(environment.AppData, "npm", "node_modules", "@anthropic-ai", "claude-code", "package.json");
        var npm = reader.ReadAll(npmPackage, reader.Limits.MaxConfigBytes);
        if (npm.IsOk)
        {
            copies.Add(new InstalledCopy(InstallKind.Npm, npm.Path, ReadPackageVersion(npm.Content, reader.Limits.MaxJsonDepth), Authoritative: true));
        }

        return Decide(copies);
    }

    internal static ClaudeInstallation Decide(IReadOnlyList<InstalledCopy> copies)
    {
        var authoritative = copies.Where(c => c.Authoritative && c.Version is not null).Select(c => c.Version!).ToList();
        if (authoritative.Count > 0)
        {
            var lowest = authoritative.Min()!;
            var basis = authoritative.Distinct().Count() > 1
                ? $"Several installs disagree; using the oldest, {lowest}, because we cannot tell which one runs."
                : $"Read from the installed files: {lowest}.";
            return new ClaudeInstallation(copies, lowest, basis);
        }

        var stored = copies.Where(c => c.Kind == InstallKind.NativeVersionStore && c.Version is not null).Select(c => c.Version!).ToList();
        if (stored.Count > 0)
        {
            var highest = stored.Max()!;
            return new ClaudeInstallation(copies, highest, $"Inferred from the versions folder: {highest} (the launcher normally runs the newest download).");
        }

        return new ClaudeInstallation(
            copies,
            null,
            copies.Count > 0
                ? "Claude Code is installed, but its version could not be read from file metadata."
                : "No Claude Code install was found in the usual places.");
    }

    private static ClaudeVersion? ReadFileVersion(string path, SafeFileReader reader)
    {
        try
        {
            // Reads the version resource as data. Nothing is loaded or executed.
            reader.RecordOpened(path);
            var info = FileVersionInfo.GetVersionInfo(path);
            return ClaudeVersion.TryParse(info.ProductVersion) ?? ClaudeVersion.TryParse(info.FileVersion);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FileNotFoundException)
        {
            return null;
        }
    }

    private static ClaudeVersion? ReadPackageVersion(ReadOnlyMemory<byte> utf8, int maxDepth)
    {
        using var parsed = JsonInput.ParseObject(utf8, maxDepth);
        if (!parsed.IsUsable)
        {
            return null;
        }

        return parsed.Document!.RootElement.TryGetProperty("version", out var v) && v.ValueKind == JsonValueKind.String
            ? ClaudeVersion.TryParse(v.GetString())
            : null;
    }
}
