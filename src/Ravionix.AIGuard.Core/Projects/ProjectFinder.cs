using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;

namespace Ravionix.AIGuard.Core.Projects;

/// <summary>What marks a folder as set up for an agent (F8 step 2).</summary>
[Flags]
public enum ProjectMarkers
{
    None = 0,

    /// <summary>.claude\settings.json.</summary>
    ClaudeSettings = 1,

    /// <summary>.claude\settings.local.json: usually written by "Yes, and don't ask again".</summary>
    ClaudeLocalSettings = 2,

    /// <summary>.mcp.json: the project's tool servers for Claude Code.</summary>
    McpJson = 4,

    /// <summary>.vscode\settings.json or .vscode\mcp.json.</summary>
    VsCode = 8,

    /// <summary>.cursor\mcp.json.</summary>
    Cursor = 16,

    /// <summary>.codex\config.toml.</summary>
    Codex = 32,

    /// <summary>.gemini\settings.json.</summary>
    Gemini = 64,

    /// <summary>.roo\mcp.json.</summary>
    Roo = 128,

    /// <summary>A .continue folder.</summary>
    Continue = 256,
}

/// <summary>A folder set up for at least one agent, with a fingerprint of its settings files for spotting copies.</summary>
public sealed record FoundProject(string Root, ProjectMarkers Markers, string Fingerprint)
{
    /// <summary>When its settings files last changed (from the listing; nothing is opened for it). Picks the original among copies.</summary>
    public DateTime ChangedUtc { get; init; }
}

/// <summary>An agent's program found outside the usual install places.</summary>
public sealed record FoundProgram(AgentKind Agent, string Path);

/// <summary>How the search went on one drive. <see cref="StoppedEarly"/> names the limit when one was reached.</summary>
public sealed record DriveSearch(string Drive, int Folders, long Entries, TimeSpan Elapsed, string? StoppedEarly)
{
    /// <summary>
    /// OneDrive folders passed over: their files may be online-only, and opening one can download it, so the
    /// search never goes in (promise 4).
    /// </summary>
    public IReadOnlyList<string> CloudFolders { get; init; } = [];

    /// <summary>
    /// Folders in OneDrive that are not on this PC, or project folders whose settings are not (F8.2a): listing or
    /// opening them would download them, so they are named and not checked.
    /// </summary>
    public IReadOnlyList<string> NotDownloaded { get; init; } = [];

    /// <summary>F25c2: the drive or folder went away during the search (a USB drive pulled out); what was found before stays.</summary>
    public bool Removed { get; init; }
}

/// <summary>
/// Everything the folder search found. <see cref="CopyOf"/> maps a folder that holds the same settings as
/// another folder of the same name (a backup or a copy) to the one it copies.
/// </summary>
public sealed record ProjectSearchResult(IReadOnlyList<FoundProject> Projects, IReadOnlyList<FoundProgram> Programs, IReadOnlyList<DriveSearch> Drives)
{
    public IReadOnlyDictionary<string, string> CopyOf { get; init; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    public static ProjectSearchResult Empty { get; } = new([], [], []);

    /// <summary>F28: this search and every folder and program <paramref name="other"/> adds, keeping this one's drives.</summary>
    public ProjectSearchResult With(ProjectSearchResult other)
    {
        ArgumentNullException.ThrowIfNull(other);
        var copies = new Dictionary<string, string>(CopyOf, StringComparer.OrdinalIgnoreCase);
        foreach (var (copy, original) in other.CopyOf)
        {
            copies.TryAdd(copy, original);
        }

        return this with
        {
            Projects = [.. Projects.Concat(other.Projects).DistinctBy(p => p.Root, StringComparer.OrdinalIgnoreCase)],
            Programs = [.. Programs.Concat(other.Programs).Distinct()],
            CopyOf = copies,
        };
    }
}

/// <summary>The bounds of the folder search. Reaching one is reported as a scan limit, never silently.</summary>
public sealed record ProjectSearchOptions
{
    /// <summary>Folder levels below the drive root (E:\AI-PROJECTS\ShopFront is level 2).</summary>
    public int MaxDepth { get; init; } = 8;

    public TimeSpan MaxTimePerDrive { get; init; } = TimeSpan.FromMinutes(3);

    /// <summary>Files and folders looked at per drive.</summary>
    public long MaxEntriesPerDrive { get; init; } = 5_000_000;

    /// <summary>Project folders kept in all.</summary>
    public int MaxProjects { get; init; } = 2_000;

    /// <summary>F25: the drives and folders to walk (<see cref="ScanScope.Plan"/>). Null: the fixed local drives.</summary>
    public IReadOnlyList<string>? Roots { get; init; }

    /// <summary>F25: folders never entered, as chosen in "Where to search".</summary>
    public IReadOnlyList<string> SkipFolders { get; init; } = [];

    /// <summary>F25: Skip never enters a cloud folder; LocalOnly checks what is on this PC and names the rest.</summary>
    public CloudFolderMode Cloud { get; init; } = CloudFolderMode.Skip;

    /// <summary>
    /// F25c: each drive is searched on its own dedicated below-normal thread, so the search doesn't slow the PC down.
    /// Off: the pool, as before (tests, the CLI).
    /// </summary>
    public bool OwnThreads { get; init; }

    /// <summary>F25c: the search waits between folders while this is paused; paused time doesn't count against <see cref="MaxTimePerDrive"/>.</summary>
    public ScanPause? Pause { get; init; }
}

/// <summary>One entry of a folder listing: what the walk needs, taken from the listing itself.</summary>
internal sealed record FolderEntry(string FullName, FileAttributes Attributes, bool IsDirectory)
{
    public string Name => Path.GetFileName(FullName);
}

/// <summary>
/// F25: how the walk lists a folder and tells a cloud placeholder from a link. The disk in the app; a test can put a
/// lister here that fails if a folder it must never list is listed.
/// </summary>
internal interface IFolderLister
{
    IEnumerable<FolderEntry> List(string folder);

    /// <inheritdoc cref="CloudFiles.IsPlaceholder"/>
    bool IsPlaceholder(FolderEntry entry, IReadOnlyList<string> cloudRoots);

    /// <summary>F25c2: whether the folder being searched is still there (metadata only), after one of its folders couldn't be listed.</summary>
    bool Exists(string folder);
}

internal sealed class DiskFolderLister : IFolderLister
{
    private static readonly EnumerationOptions OneLevel = new()
    {
        RecurseSubdirectories = false,
        IgnoreInaccessible = true,
        AttributesToSkip = 0,
        ReturnSpecialDirectories = false,
    };

    public static DiskFolderLister Instance { get; } = new();

    public IEnumerable<FolderEntry> List(string folder) =>
        new DirectoryInfo(folder).EnumerateFileSystemInfos("*", OneLevel).Select(e => new FolderEntry(e.FullName, e.Attributes, e is DirectoryInfo));

    public bool IsPlaceholder(FolderEntry entry, IReadOnlyList<string> cloudRoots) =>
        CloudFiles.IsPlaceholder(entry.IsDirectory ? new DirectoryInfo(entry.FullName) : new FileInfo(entry.FullName), cloudRoots);

    public bool Exists(string folder) => Directory.Exists(folder);
}

/// <summary>
/// F8 step 2: finds every folder on the fixed local drives that is set up for an agent, and agent programs
/// outside the usual install places. Read-only: it lists folders one level at a time, checks that a few
/// settings files exist, and reads those small files only to fingerprint them. It never follows a junction or
/// symbolic link, never opens a never-read path, and skips system folders, other users' profiles, AppData,
/// package and build folders, and every dot-folder (the markers are found by name in the folder above).
/// Each drive is searched on its own thread, within a depth, a time and an entry budget.
/// </summary>
public static partial class ProjectFinder
{
    private static readonly TimeSpan ProgressEvery = TimeSpan.FromMilliseconds(250);

    /// <summary>Folders never entered, wherever they are.</summary>
    internal static readonly HashSet<string> SkipAnywhere = new(StringComparer.OrdinalIgnoreCase)
    {
        "node_modules", "bin", "obj", "__pycache__", "venv", "site-packages", "$Recycle.Bin", "System Volume Information",
    };

    /// <summary>System folders at a drive's root.</summary>
    internal static readonly HashSet<string> SkipAtRoot = new(StringComparer.OrdinalIgnoreCase)
    {
        "Windows", "Windows.old", "Program Files", "Program Files (x86)", "ProgramData", "PerfLogs", "Recovery", "$WinREAgent", "$SysReset",
        "$Windows.~BT", "$Windows.~WS", "Config.Msi", "MSOCache", "OneDriveTemp",
    };

    /// <summary>Agent programs by file name. Seen during the walk; never opened.</summary>
    private static readonly Dictionary<string, AgentKind> Programs = new(StringComparer.OrdinalIgnoreCase)
    {
        ["claude.exe"] = AgentKind.ClaudeCode,
        ["claude.cmd"] = AgentKind.ClaudeCode,
        ["codex.exe"] = AgentKind.Codex,
        ["codex.cmd"] = AgentKind.Codex,
        ["Code.exe"] = AgentKind.VsCodeCopilot,
        ["Cursor.exe"] = AgentKind.Cursor,
        ["Windsurf.exe"] = AgentKind.Windsurf,
        ["copilot.cmd"] = AgentKind.CopilotCli,
        ["gemini.cmd"] = AgentKind.GeminiCli,
    };

    /// <summary>The settings files that make up a folder's fingerprint, by marker.</summary>
    private static readonly (ProjectMarkers Marker, string Relative)[] FingerprintFiles =
    [
        (ProjectMarkers.ClaudeSettings, Path.Combine(".claude", "settings.json")),
        (ProjectMarkers.ClaudeLocalSettings, Path.Combine(".claude", "settings.local.json")),
        (ProjectMarkers.McpJson, ".mcp.json"),
        (ProjectMarkers.VsCode, Path.Combine(".vscode", "settings.json")),
        (ProjectMarkers.VsCode, Path.Combine(".vscode", "mcp.json")),
        (ProjectMarkers.Cursor, Path.Combine(".cursor", "mcp.json")),
        (ProjectMarkers.Codex, Path.Combine(".codex", "config.toml")),
        (ProjectMarkers.Gemini, Path.Combine(".gemini", "settings.json")),
        (ProjectMarkers.Roo, Path.Combine(".roo", "mcp.json")),
    ];

    public static ProjectSearchResult Search(ScanEnvironment environment, SafeFileReader reader, ProjectSearchOptions options, TimeProvider time, IProgress<ScanProgress>? progress, CancellationToken cancellationToken) =>
        Search(environment, reader, options, time, progress, DiskFolderLister.Instance, cancellationToken);

    internal static ProjectSearchResult Search(ScanEnvironment environment, SafeFileReader reader, ProjectSearchOptions options, TimeProvider time, IProgress<ScanProgress>? progress, IFolderLister lister, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(reader);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(lister);

        var drives = options.Roots ?? environment.FixedDrives;
        if (drives.Count == 0)
        {
            return ProjectSearchResult.Empty;
        }

        var shared = new Shared(time, progress, options.MaxProjects);
        var results = new Walk[drives.Count];
        if (options.OwnThreads)
        {
            ScanThreads.RunAll(
                [.. Enumerable.Range(0, drives.Count).Select(i => (Action)(() => results[i] = Search(drives[i], environment, reader, options, shared, lister, cancellationToken)))],
                "AI Guard folder search");
        }
        else
        {
            Parallel.For(
                0,
                drives.Count,
                new ParallelOptions { CancellationToken = cancellationToken, MaxDegreeOfParallelism = drives.Count },
                i => results[i] = Search(drives[i], environment, reader, options, shared, lister, cancellationToken));
        }

        var projects = results.SelectMany(r => r.Projects)
            .DistinctBy(p => p.Root, StringComparer.OrdinalIgnoreCase)
            .OrderBy(p => p.Root, StringComparer.OrdinalIgnoreCase)
            .Take(options.MaxProjects)
            .ToList();
        var programs = results.SelectMany(r => r.Programs)
            .DistinctBy(p => p.Path, StringComparer.OrdinalIgnoreCase)
            .OrderBy(p => p.Path, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var stats = results.Select(r => r.Stats).ToList();
        return new ProjectSearchResult(projects, programs, stats) { CopyOf = Copies(projects) };
    }

    /// <summary>
    /// Obvious backups and copies. Folders of the same name holding byte-for-byte the same settings are one
    /// setup copied, but only when it is plain which is the copy: its path looks like a backup ("backup",
    /// "archive", "snapshot", "rescue", "stale", "old", "copy", or a folder starting with "_"), or it sits on
    /// another drive under the same last two folder names. Separate projects made from the same template are
    /// left alone, and a folder whose settings differ is never a copy. The original (F8.2a) is the candidate that
    /// does not look like a backup, then the one whose settings changed last, then the first by path; a copy of a
    /// copy points at the original at the end of the chain.
    /// </summary>
    internal static Dictionary<string, string> Copies(IReadOnlyList<FoundProject> projects)
    {
        var copies = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var groups = projects
            .Where(p => p.Fingerprint.Length > 0)
            .GroupBy(p => (Name: Path.GetFileName(Path.TrimEndingDirectorySeparator(p.Root)).ToUpperInvariant(), p.Fingerprint))
            .Where(g => g.Key.Name.Length > 0 && g.Count() > 1);
        foreach (var group in groups)
        {
            // Most likely original first: not a backup, then changed last, then by path. A strict order, so no two folders copy each other.
            var ranked = group
                .OrderBy(p => LooksLikeBackup(p.Root))
                .ThenByDescending(p => p.ChangedUtc)
                .ThenBy(p => p.Root, StringComparer.OrdinalIgnoreCase)
                .Select(p => p.Root)
                .ToList();
            for (var i = 1; i < ranked.Count; i++)
            {
                var root = ranked[i];
                var backup = LooksLikeBackup(root);
                // Of the folders ranked above it, the one whose path ends most like this one's (PrepPilot\app goes with PrepPilot\app).
                var original = ranked.Take(i)
                    .Where(o => backup || (!SameDrive(o, root) && CommonTail(o, root) >= 2))
                    .OrderBy(o => LooksLikeBackup(o))
                    .ThenByDescending(o => CommonTail(o, root))
                    .FirstOrDefault();
                if (original is not null)
                {
                    copies[root] = original;
                }
            }
        }

        // A copy of a copy points at the original.
        foreach (var copy in copies.Keys.ToList())
        {
            var original = copies[copy];
            for (var hops = 0; copies.TryGetValue(original, out var next) && hops < 64; hops++)
            {
                original = next;
            }

            copies[copy] = original;
        }

        return copies;
    }

    public static bool LooksLikeBackup(string path) =>
        Segments(path).Skip(1).Any(s => BackupWord().IsMatch(s) || s.StartsWith('_'));

    private static bool SameDrive(string a, string b) =>
        string.Equals(Path.GetPathRoot(a), Path.GetPathRoot(b), StringComparison.OrdinalIgnoreCase);

    /// <summary>How many folder names the two paths share at their ends.</summary>
    private static int CommonTail(string a, string b)
    {
        var x = Segments(a);
        var y = Segments(b);
        var n = 0;
        while (n < x.Length - 1 && n < y.Length - 1 && string.Equals(x[^(n + 1)], y[^(n + 1)], StringComparison.OrdinalIgnoreCase))
        {
            n++;
        }

        return n;
    }

    private static string[] Segments(string path) => path.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);

    [GeneratedRegex(@"(?i)backup|archive|snapshot|rescue|stale|\bcopy\b|\bold\b|\bbak\b", RegexOptions.CultureInvariant)]
    private static partial Regex BackupWord();

    private static Walk Search(string drive, ScanEnvironment environment, SafeFileReader reader, ProjectSearchOptions options, Shared shared, IFolderLister lister, CancellationToken cancellationToken)
    {
        var walk = new Walk();
        var started = shared.Time.GetTimestamp();
        var root = Path.GetFullPath(drive);
        var label = Path.TrimEndingDirectorySeparator(root);
        long entries = 0;
        string? stopped = null;
        var skipCloud = options.Cloud == CloudFolderMode.Skip;

        // F25: a Custom folder keeps its real depth below its drive, so the root-level skips and MaxDepth mean the same.
        var driveRoot = environment.SearchDrives.Select(d => d.Root).Where(d => CloudFiles.IsUnder(root, [d])).MaxBy(d => d.Length)
            ?? Path.GetPathRoot(root) ?? root;
        var startDepth = Segments(Path.GetRelativePath(driveRoot, root)).Count(s => s != ".");

        // F25: a folder inside a cloud folder, or one the user skips, is named and never listed, opened or looked at.
        if ((skipCloud && CloudFiles.IsUnder(label, environment.CloudRoots)) || CloudFiles.IsUnder(label, options.SkipFolders))
        {
            if (skipCloud && CloudFiles.IsUnder(label, environment.CloudRoots))
            {
                walk.CloudFolders.Add(label);
            }

            walk.Stats = new DriveSearch(label, 0, 0, TimeSpan.Zero, null) { CloudFolders = walk.CloudFolders };
            return walk;
        }

        var home = Path.TrimEndingDirectorySeparator(environment.UserProfile);
        var profiles = Path.GetDirectoryName(home);
        var appData = Path.Combine(home, "AppData");
        var windows = Path.TrimEndingDirectorySeparator(environment.WindowsDirectory);
        string[] systemFolders = [environment.ProgramFiles, environment.ProgramData, windows];

        bool Skip(string full, string name, int depth) =>
            SkipAnywhere.Contains(name)
            || (depth == 1 && SkipAtRoot.Contains(name))
            || systemFolders.Any(s => s.Length > 0 && string.Equals(Path.TrimEndingDirectorySeparator(s), full, StringComparison.OrdinalIgnoreCase))
            || string.Equals(full, appData, StringComparison.OrdinalIgnoreCase)
            || (profiles is not null && string.Equals(Path.GetDirectoryName(full), profiles, StringComparison.OrdinalIgnoreCase) && !string.Equals(full, home, StringComparison.OrdinalIgnoreCase))
            || CloudFiles.IsUnder(full, options.SkipFolders)
            || reader.Policy.IsRefused(full, out _);

        var pending = new Stack<(string Path, int Depth)>();
        pending.Push((root, startDepth));
        while (pending.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            options.Pause?.WaitWhilePaused(cancellationToken);
            if (shared.Time.GetElapsedTime(started) - (options.Pause?.PausedFor ?? TimeSpan.Zero) > options.MaxTimePerDrive)
            {
                stopped = "the time limit";
                break;
            }

            if (entries > options.MaxEntriesPerDrive)
            {
                stopped = "the limit on files and folders looked at";
                break;
            }

            if (shared.Full)
            {
                stopped = "the limit on project folders";
                break;
            }

            var (folder, depth) = pending.Pop();
            shared.Report(folder);
            var markers = ProjectMarkers.None;
            var children = new List<string>();
            var isHome = string.Equals(folder, home, StringComparison.OrdinalIgnoreCase);

            try
            {
                foreach (var entry in lister.List(folder))
                {
                    entries++;

                    // F25: cloud folders set to Skip. Known by path alone, before its attributes or link target are used.
                    if (skipCloud && entry.IsDirectory && CloudFiles.IsUnder(entry.FullName, environment.CloudRoots))
                    {
                        walk.CloudFolders.Add(entry.FullName);
                        continue;
                    }

                    // F8.2a: not on this PC (OneDrive online-only, or offline storage). Known from the listing's
                    // attributes; neither listed nor opened. A project folder kept that way is named.
                    if (CloudFiles.NotLocal(entry.Attributes, entry.IsDirectory))
                    {
                        // A whole folder online-only: named once, not entered. A settings folder or .mcp.json: its project is named.
                        if (entry.IsDirectory && !entry.Name.StartsWith('.'))
                        {
                            walk.NotDownloaded.Add(entry.FullName);
                        }
                        else if (entry.IsDirectory || string.Equals(entry.Name, ".mcp.json", StringComparison.OrdinalIgnoreCase))
                        {
                            walk.NotDownloaded.Add(folder);
                        }

                        continue;
                    }

                    // NEVER FOLLOWED: a junction or symbolic link is neither entered nor read. A OneDrive placeholder
                    // that is on this PC is not a link and is walked like any folder.
                    if (entry.Attributes.HasFlag(FileAttributes.ReparsePoint) && !lister.IsPlaceholder(entry, environment.CloudRoots))
                    {
                        if (entry.IsDirectory && entry.Name.StartsWith("OneDrive", StringComparison.OrdinalIgnoreCase))
                        {
                            walk.CloudFolders.Add(entry.FullName);
                        }

                        continue;
                    }

                    if (entry.IsDirectory)
                    {
                        if (entry.Name.StartsWith('.'))
                        {
                            var (found, notHere) = Marker(entry.FullName, entry.Name, isHome, reader);
                            markers |= found;
                            if (notHere)
                            {
                                walk.NotDownloaded.Add(folder);
                            }
                        }
                        else if (depth < options.MaxDepth && !Skip(entry.FullName, entry.Name, depth + 1))
                        {
                            children.Add(entry.FullName);
                        }
                    }
                    else if (string.Equals(entry.Name, ".mcp.json", StringComparison.OrdinalIgnoreCase))
                    {
                        markers |= ProjectMarkers.McpJson;
                    }
                    else if (Programs.TryGetValue(entry.Name, out var agent))
                    {
                        walk.Programs.Add(new FoundProgram(agent, entry.FullName));
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                // F25c2: the drive itself is gone (a USB drive pulled out): the search of it ends here, and says so.
                if (ex is IOException && !lister.Exists(root))
                {
                    walk.Removed = true;
                    break;
                }

                // A folder that cannot be listed is passed over; IgnoreInaccessible covers the rest.
                continue;
            }

            if (markers != ProjectMarkers.None)
            {
                walk.Projects.Add(new FoundProject(folder, markers, Fingerprint(folder, markers, reader)) { ChangedUtc = Changed(folder, markers) });
                shared.Found();
            }

            // Pushed in reverse so folders are walked in name order.
            for (var i = children.Count - 1; i >= 0; i--)
            {
                pending.Push((children[i], depth + 1));
            }
        }

        walk.Stats = new DriveSearch(label, walk.Projects.Count, entries, shared.Time.GetElapsedTime(started), stopped)
        {
            CloudFolders = walk.CloudFolders,
            NotDownloaded = [.. walk.NotDownloaded.Distinct(StringComparer.OrdinalIgnoreCase)],
            Removed = walk.Removed,
        };
        return walk;
    }

    /// <summary>The marker a dot-folder adds, if the settings file that makes it one is there.</summary>
    /// <summary>When the folder's settings files last changed, from their metadata. No file is opened.</summary>
    private static DateTime Changed(string folder, ProjectMarkers markers)
    {
        var latest = DateTime.MinValue;
        foreach (var (marker, relative) in FingerprintFiles)
        {
            if (!markers.HasFlag(marker))
            {
                continue;
            }

            try
            {
                var info = new FileInfo(Path.Combine(folder, relative));
                if (info.Exists && info.LastWriteTimeUtc > latest)
                {
                    latest = info.LastWriteTimeUtc;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Unknown: it simply does not win the tie.
            }
        }

        return latest;
    }

    /// <summary>
    /// The marker a dot-folder adds, if the settings file that makes it one is there, and whether such a file is
    /// in OneDrive and not on this PC (then it is not opened, and the folder is named as not checked).
    /// </summary>
    private static (ProjectMarkers Markers, bool NotDownloaded) Marker(string folder, string name, bool isHome, SafeFileReader reader)
    {
        var notHere = false;
        bool Has(string file)
        {
            var failure = reader.Resolve(Path.Combine(folder, file), ignoreNeverRead: false).Failure;
            notHere |= failure?.Status == ReadStatus.NotDownloaded;
            return failure is null;
        }

        var markers = Markers(name, isHome, Has);
        return (markers, notHere);
    }

    private static ProjectMarkers Markers(string name, bool isHome, Func<string, bool> Has)
    {
        switch (name.ToUpperInvariant())
        {
            case ".CLAUDE":
                {
                    // The home folder's .claude is the user's own settings; only its settings.local.json acts as a project's.
                    var markers = ProjectMarkers.None;
                    if (!isHome && Has("settings.json"))
                    {
                        markers |= ProjectMarkers.ClaudeSettings;
                    }

                    if (Has("settings.local.json"))
                    {
                        markers |= ProjectMarkers.ClaudeLocalSettings;
                    }

                    return markers;
                }

            case ".VSCODE":
                return Has("settings.json") || Has("mcp.json") ? ProjectMarkers.VsCode : ProjectMarkers.None;
            case ".CURSOR":
                return !isHome && Has("mcp.json") ? ProjectMarkers.Cursor : ProjectMarkers.None;
            case ".CODEX":
                return !isHome && Has("config.toml") ? ProjectMarkers.Codex : ProjectMarkers.None;
            case ".GEMINI":
                return !isHome && Has("settings.json") ? ProjectMarkers.Gemini : ProjectMarkers.None;
            case ".ROO":
                return Has("mcp.json") ? ProjectMarkers.Roo : ProjectMarkers.None;
            case ".CONTINUE":
                return isHome ? ProjectMarkers.None : ProjectMarkers.Continue;
            default:
                return ProjectMarkers.None;
        }
    }

    /// <summary>A hash of the folder's settings files, read through the safe reader. Empty when none could be read.</summary>
    private static string Fingerprint(string folder, ProjectMarkers markers, SafeFileReader reader)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var any = false;
        foreach (var (marker, relative) in FingerprintFiles)
        {
            if (!markers.HasFlag(marker))
            {
                continue;
            }

            var read = reader.ReadAll(Path.Combine(folder, relative), reader.Limits.MaxConfigBytes);
            hash.AppendData(System.Text.Encoding.UTF8.GetBytes(relative.ToUpperInvariant() + "\n"));
            if (read.IsOk)
            {
                hash.AppendData(read.Content.Span);
                any = true;
            }
        }

        return any ? Convert.ToHexString(hash.GetHashAndReset())[..32] : string.Empty;
    }

    private sealed class Walk
    {
        public List<FoundProject> Projects { get; } = [];

        public List<FoundProgram> Programs { get; } = [];

        public List<string> CloudFolders { get; } = [];

        public List<string> NotDownloaded { get; } = [];

        public bool Removed { get; set; }

        public DriveSearch Stats { get; set; } = new(string.Empty, 0, 0, TimeSpan.Zero, null);
    }

    /// <summary>State shared by the drive threads: the folder count and the throttled progress line.</summary>
    private sealed class Shared(TimeProvider time, IProgress<ScanProgress>? progress, int maxProjects)
    {
        private int _found;
        private long _lastReport = long.MinValue;

        public TimeProvider Time { get; } = time;

        public bool Full => Volatile.Read(ref _found) >= maxProjects;

        public void Found() => Interlocked.Increment(ref _found);

        public void Report(string folder)
        {
            if (progress is null)
            {
                return;
            }

            var now = Time.GetTimestamp();
            var last = Interlocked.Read(ref _lastReport);
            if (last != long.MinValue && Time.GetElapsedTime(last, now) < ProgressEvery)
            {
                return;
            }

            if (Interlocked.CompareExchange(ref _lastReport, now, last) != last)
            {
                return;
            }

            var count = Volatile.Read(ref _found);
            progress.Report(new ScanProgress($"Searching {Shorten(folder, 60)} · {count} project folder{(count == 1 ? string.Empty : "s")} found"));
        }
    }

    /// <summary>Keeps the start and the end of a long path.</summary>
    internal static string Shorten(string path, int max)
    {
        if (path.Length <= max)
        {
            return path;
        }

        var keep = (max - 1) / 2;
        return string.Concat(path.AsSpan(0, keep), "…", path.AsSpan(path.Length - (max - 1 - keep)));
    }
}
