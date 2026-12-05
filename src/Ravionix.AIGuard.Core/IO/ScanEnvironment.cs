namespace Ravionix.AIGuard.Core.IO;

/// <summary>
/// The folders a scan looks in. Taken from the real process by <see cref="FromCurrentUser"/>, or
/// pointed at a fixture tree by tests, so every path the scanner touches is derived from here.
/// </summary>
public sealed record ScanEnvironment
{
    public required string UserProfile { get; init; }

    public required string AppData { get; init; }

    public required string LocalAppData { get; init; }

    public required string ProgramFiles { get; init; }

    public required string ProgramData { get; init; }

    /// <summary>The value of CLAUDE_CONFIG_DIR, when set. It moves every ~/.claude path.</summary>
    public string? ClaudeConfigDirOverride { get; init; }

    /// <summary>CODEX_HOME, when set. Moves Codex's whole folder.</summary>
    public string? CodexHomeOverride { get; init; }

    /// <summary>UV_TOOL_DIR, when set: where uv keeps tool environments (docs.astral.sh/uv/reference/storage).</summary>
    public string? UvToolDirOverride { get; init; }

    /// <summary>UV_CACHE_DIR, when set: the uv cache, where uvx keeps its environments.</summary>
    public string? UvCacheDirOverride { get; init; }

    /// <summary>COPILOT_HOME, when set. Moves the Copilot CLI folder.</summary>
    public string? CopilotHomeOverride { get; init; }

    /// <summary>CLINE_MCP_SETTINGS_PATH, when set. Points the Cline CLI at another MCP settings file.</summary>
    public string? ClineMcpSettingsOverride { get; init; }

    /// <summary>GEMINI_CLI_SYSTEM_SETTINGS_PATH, when set.</summary>
    public string? GeminiSystemSettingsOverride { get; init; }

    /// <summary>OPENCLAW_STATE_DIR, when set: moves OpenClaw's whole folder (docs.openclaw.ai/help/faq/where-things-live-on-disk).</summary>
    public string? OpenClawStateDirOverride { get; init; }

    public string OpenClawStateDir => string.IsNullOrWhiteSpace(OpenClawStateDirOverride) ? Path.Combine(UserProfile, ".openclaw") : OpenClawStateDirOverride;

    /// <summary>COPILOT_ALLOW_ALL as set for this user, which makes Copilot CLI approve every tool.</summary>
    public string? CopilotAllowAll { get; init; }

    /// <summary>
    /// The folders on PATH, for the install check only (F8): existence checks, nothing listed or run. Empty in
    /// tests unless set.
    /// </summary>
    public IReadOnlyList<string> PathDirectories { get; init; } = [];

    /// <summary>
    /// The roots of the fixed local drives, for the folder search (F8 step 2). Network, removable and optical
    /// drives are left out. Empty in tests unless set.
    /// </summary>
    public IReadOnlyList<string> FixedDrives { get; init; } = [];

    /// <summary>
    /// F25: every drive letter with its kind, for "Where to search". Empty in tests unless set; then
    /// <see cref="SearchDrives"/> treats <see cref="FixedDrives"/> as fixed drives.
    /// </summary>
    public IReadOnlyList<Projects.ScanDrive> Drives { get; init; } = [];

    public IReadOnlyList<Projects.ScanDrive> SearchDrives =>
        Drives.Count > 0 ? Drives : [.. FixedDrives.Select(d => new Projects.ScanDrive(d, Projects.DriveKind.Fixed))];

    /// <summary>
    /// The user's OneDrive folders (the OneDrive, OneDriveConsumer and OneDriveCommercial variables), where a
    /// reparse point that is not a link is a placeholder (<see cref="CloudFiles"/>). Empty in tests unless set.
    /// </summary>
    public IReadOnlyList<string> CloudRoots { get; init; } = [];

    /// <summary>
    /// F27b: the exact command of AI Guard's own Claude Code hook (Live mode watch) for this copy. A user hook with exactly
    /// this command is AI Guard's: an Info note, not a finding. Null in tests and the CLI unless set.
    /// </summary>
    public string? OwnHookCommand { get; init; }

    /// <summary>F27b: Live mode watch is on, so its hook being missing, or settings that stop it, are reported.</summary>
    public bool LiveModeOn { get; init; }

    /// <summary>F27d: the user set up the mode lock and asked AI Guard to watch it, so its absence is reported.</summary>
    public bool ModeLockWatched { get; init; }

    /// <summary>The Documents folder (may be redirected, e.g. to OneDrive). Holds PowerShell profiles.</summary>
    public string? DocumentsOverride { get; init; }

    /// <summary>The user's Desktop (may be redirected, e.g. to OneDrive).</summary>
    public string? DesktopOverride { get; init; }

    public string Desktop => string.IsNullOrWhiteSpace(DesktopOverride) ? Path.Combine(UserProfile, "Desktop") : DesktopOverride;

    /// <summary>The shared Public Desktop. Not scanned when unset.</summary>
    public string? PublicDesktop { get; init; }

    /// <summary>%WINDIR%. Used only to recognise Windows' own programs, never read.</summary>
    public string WindowsDirectory { get; init; } = @"C:\Windows";

    public string Documents => string.IsNullOrWhiteSpace(DocumentsOverride) ? Path.Combine(UserProfile, "Documents") : DocumentsOverride;

    public string CodexHome => string.IsNullOrWhiteSpace(CodexHomeOverride) ? Path.Combine(UserProfile, ".codex") : CodexHomeOverride;

    public string CopilotHome => string.IsNullOrWhiteSpace(CopilotHomeOverride) ? Path.Combine(UserProfile, ".copilot") : CopilotHomeOverride;

    /// <summary>The Claude Code config folder: CLAUDE_CONFIG_DIR when set, else %USERPROFILE%\.claude.</summary>
    public string ClaudeConfigDir =>
        string.IsNullOrWhiteSpace(ClaudeConfigDirOverride)
            ? Path.Combine(UserProfile, ".claude")
            : ClaudeConfigDirOverride;

    public static ScanEnvironment FromCurrentUser() => new()
    {
        UserProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        AppData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        LocalAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        ProgramFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        ClaudeConfigDirOverride = Environment.GetEnvironmentVariable("CLAUDE_CONFIG_DIR"),
        DocumentsOverride = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
        DesktopOverride = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
        PublicDesktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory),
        WindowsDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Windows),
        CodexHomeOverride = Environment.GetEnvironmentVariable("CODEX_HOME"),
        UvToolDirOverride = Environment.GetEnvironmentVariable("UV_TOOL_DIR"),
        UvCacheDirOverride = Environment.GetEnvironmentVariable("UV_CACHE_DIR"),
        CopilotHomeOverride = Environment.GetEnvironmentVariable("COPILOT_HOME"),
        ClineMcpSettingsOverride = Environment.GetEnvironmentVariable("CLINE_MCP_SETTINGS_PATH"),
        GeminiSystemSettingsOverride = Environment.GetEnvironmentVariable("GEMINI_CLI_SYSTEM_SETTINGS_PATH"),
        CopilotAllowAll = Environment.GetEnvironmentVariable("COPILOT_ALLOW_ALL"),
        OpenClawStateDirOverride = Environment.GetEnvironmentVariable("OPENCLAW_STATE_DIR"),
        PathDirectories = SplitPath(Environment.GetEnvironmentVariable("PATH")),
        FixedDrives = LocalFixedDrives(),
        CloudRoots = [.. OneDriveVariables
            .Select(Environment.GetEnvironmentVariable)
            .OfType<string>()
            .Where(p => Path.IsPathFullyQualified(p))
            .Concat(OneDriveFolders(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)))
            .Distinct(StringComparer.OrdinalIgnoreCase)],
    };

    private static readonly string[] OneDriveVariables = ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"];

    /// <summary>
    /// OneDrive folders directly in the profile ("OneDrive", "OneDrive - Contoso"): a work account may have no
    /// variable set. Only their names are listed here; nothing inside them is opened.
    /// </summary>
    private static List<string> OneDriveFolders(string profile)
    {
        try
        {
            return string.IsNullOrEmpty(profile)
                ? []
                : new DirectoryInfo(profile).EnumerateDirectories("OneDrive*", SearchOption.TopDirectoryOnly).Select(d => d.FullName).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return [];
        }
    }

    private static IReadOnlyList<string> LocalFixedDrives()
    {
        try
        {
            return [.. DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady).Select(d => d.RootDirectory.FullName)];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    /// <summary>How long one drive may take to say whether it is ready, with its label and file system (Advisor, F25).</summary>
    internal static readonly TimeSpan DriveAnswerLimit = TimeSpan.FromSeconds(2);

    /// <summary>
    /// F25: every drive letter, read now (a USB drive plugged in since the app started is included). A drive that is not
    /// ready (locked, empty card reader) is listed with Ready false; its label and file system are read only when it is
    /// ready. Can take up to <see cref="DriveAnswerLimit"/>, so the app calls it off the window's thread and
    /// <see cref="FromCurrentUser"/> leaves <see cref="Drives"/> empty.
    /// </summary>
    public static List<Projects.ScanDrive> CurrentDrives()
    {
        try
        {
            return ReadDrives(DriveInfo.GetDrives().Select(d => new DriveQuestion(d.RootDirectory.FullName, d.DriveType, () => Details(d))), DriveAnswerLimit);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }

        static DriveDetails Details(DriveInfo drive) =>
            drive.IsReady ? new DriveDetails(true, drive.VolumeLabel, drive.DriveFormat) : new DriveDetails(false, null, null);
    }

    internal sealed record DriveDetails(bool Ready, string? Label, string? Format);

    internal sealed record DriveQuestion(string Root, DriveType Type, Func<DriveDetails> Ask);

    /// <summary>
    /// Asks every drive at once and waits up to <paramref name="limit"/> in all, so a sleeping network or USB drive can't
    /// hold up the scan's start. A drive that has not answered by then is listed as not responding and left out; the
    /// question carries on in the background and its answer is dropped.
    /// </summary>
    internal static List<Projects.ScanDrive> ReadDrives(IEnumerable<DriveQuestion> questions, TimeSpan limit)
    {
        var asked = questions.ToList();
        var answers = new DriveDetails?[asked.Count];
        var left = new CountdownEvent(asked.Count);
        for (var i = 0; i < asked.Count; i++)
        {
            var slot = i;

            // Its own thread, not the pool: a busy pool must never make a quick drive look like a sleeping one.
            new Thread(() =>
            {
                DriveDetails details;
                try
                {
                    details = asked[slot].Ask();
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    details = new DriveDetails(false, null, null);
                }

                Volatile.Write(ref answers[slot], details);
                left.Signal();
            })
            {
                IsBackground = true,
                Name = "AI Guard drive check",
            }.Start();
        }

        // Not disposed: a drive that answers late still signals it.
        left.Wait(limit);

        var drives = new List<Projects.ScanDrive>();
        for (var i = 0; i < asked.Count; i++)
        {
            var q = asked[i];
            if (Volatile.Read(ref answers[i]) is not { } details)
            {
                drives.Add(new Projects.ScanDrive(q.Root, Projects.ScanDrive.Classify(q.Type, null, null), Ready: false, Responding: false));
                continue;
            }

            var label = Findings.DisplayText.Sanitize(details.Label ?? string.Empty, 64);
            drives.Add(new Projects.ScanDrive(q.Root, Projects.ScanDrive.Classify(q.Type, details.Format, details.Label), label.Length > 0 ? label : null, details.Ready));
        }

        return drives;
    }

    /// <summary>PATH split on ';', quotes and blanks removed. Relative entries are dropped by the install check.</summary>
    internal static IReadOnlyList<string> SplitPath(string? path) =>
        string.IsNullOrEmpty(path)
            ? []
            : [.. path.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(p => p.Trim('"'))
                .Where(p => p.Length > 0)
                .Distinct(StringComparer.OrdinalIgnoreCase)];
}
