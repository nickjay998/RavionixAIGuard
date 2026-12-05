using Ravionix.AIGuard.Core.IO;

namespace Ravionix.AIGuard.Core.Reporting;

/// <summary>
/// Where the HTML report may be saved. The product never writes into a place it scans (CLAUDE.md hard
/// rule), so a path is refused when it is inside any scanned folder: every dot-folder in the user
/// profile (.claude, .codex, .cursor, ...), AppData (Roaming and Local), ProgramData, Program Files,
/// Windows, the PowerShell profile folders, and the project folders of this scan. The desktops are the
/// one exception, for .html only (see <see cref="DesktopRule"/>). Only .html/.htm files on a local drive are allowed; network,
/// device and alternate-stream paths are refused. The check is on the normalised path, so ".." cannot
/// step into a refused folder.
/// </summary>
public static class ExportPathPolicy
{
    /// <summary>Why the desktops are allowed (Advisor, M6c).</summary>
    public const string DesktopRule =
        "The desktops are scanned only for shortcuts (.lnk and .url files), so saving an .html report there cannot change what a scan sees. " +
        "Every other file type stays refused there.";

    /// <summary>Null when the path may be used; otherwise a plain-language reason.</summary>
    public static string? Refusal(string path, ScanEnvironment environment, IEnumerable<string> projectRoots)
    {
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(projectRoots);

        if (string.IsNullOrWhiteSpace(path))
        {
            return "no file was chosen.";
        }

        if (path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal) || !Path.IsPathFullyQualified(path))
        {
            return "choose a folder on one of this PC's own drives.";
        }

        if (path.IndexOf(':', 2) >= 0)
        {
            return "the file name is not valid.";
        }

        string full;
        try
        {
            full = Path.GetFullPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return "the file name is not valid.";
        }

        var extension = Path.GetExtension(full);
        if (!extension.Equals(".html", StringComparison.OrdinalIgnoreCase) && !extension.Equals(".htm", StringComparison.OrdinalIgnoreCase))
        {
            return "the report must be saved as an .html file.";
        }

        var home = environment.UserProfile;
        if (IsUnder(full, home))
        {
            var first = full[(home.TrimEnd('\\').Length + 1)..].Split('\\')[0];
            if (first.StartsWith('.') && full.Length > home.Length + first.Length + 1)
            {
                return $"\"{first}\" holds AI agent settings this app scans. Choose another folder, such as Documents.";
            }
        }

        foreach (var (folder, what) in ScannedFolders(environment, projectRoots))
        {
            if (!string.IsNullOrWhiteSpace(folder) && IsUnder(full, folder))
            {
                return $"{what} is scanned by this app, and it never writes where it scans. Choose another folder, such as Documents.";
            }
        }

        return null;
    }

    private static IEnumerable<(string Folder, string What)> ScannedFolders(ScanEnvironment e, IEnumerable<string> projectRoots)
    {
        yield return (e.AppData, "The AppData folder");
        yield return (e.LocalAppData, "The AppData folder");
        yield return (e.ProgramData, "ProgramData");
        yield return (e.ProgramFiles, "Program Files");
        yield return (e.ProgramFiles + " (x86)", "Program Files");
        yield return (e.WindowsDirectory, "The Windows folder");

        // The desktops are not listed: see DesktopRule. Only .html reaches this point, and the scan reads only .lnk/.url there.
        yield return (Path.Combine(e.Documents, "PowerShell"), "The PowerShell profile folder");
        yield return (Path.Combine(e.Documents, "WindowsPowerShell"), "The PowerShell profile folder");
        yield return (e.ClaudeConfigDir, "The Claude Code settings folder");
        yield return (e.CodexHome, "The Codex settings folder");
        yield return (e.CopilotHome, "The Copilot settings folder");
        foreach (var project in projectRoots)
        {
            yield return (project, "This project folder");
        }
    }

    private static bool IsUnder(string path, string folder) =>
        path.StartsWith(folder.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
}
