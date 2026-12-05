using System.Globalization;
using Ravionix.AIGuard.Core.AddOns;
using Ravionix.AIGuard.Core.FakeApps;
using Ravionix.AIGuard.Core.IO;

namespace Ravionix.AIGuard.Core.Risk;

/// <summary>
/// The "what this scan can't see" box, generated from each scanner's own data: the never-read lists,
/// the add-on caps, and the vendor list's unverified publishers. Change the data and the box changes;
/// there is no separate hand-written copy to fall out of date.
/// </summary>
public static class ScanLimits
{
    public const string UnverifiedPublishersArea = "AI app publishers not yet confirmed";

    public static IReadOnlyList<ScanLimit> Default { get; } = For(AddOnScanLimits.Default, AiVendorPack.Embedded);

    public static IReadOnlyList<ScanLimit> For(AddOnScanLimits addOns, AiVendorPack vendors)
    {
        ArgumentNullException.ThrowIfNull(addOns);
        ArgumentNullException.ThrowIfNull(vendors);

        var placeholder = new ScanEnvironment { UserProfile = "~", AppData = "~", LocalAppData = "~", ProgramFiles = "~", ProgramData = "~" };
        var agentData = NeverReadPolicy.AgentDataFolders(placeholder).Select(f => f.Reason).Distinct().ToList();
        var unverified = vendors.Vendors.Where(v => !v.HasVerifiedPublisher).Select(v => v.Brand).Distinct().ToList();
        var mb = ReadLimits.Default.MaxConfigBytes / (1024 * 1024);
        var search = new Projects.ProjectSearchOptions();

        return
        [
            new("Conversations and session data",
                $"Never opened, by design. Claude Code folders: {Join(NeverReadPolicy.ClaudeConfigFolders)}. Files: {Join(NeverReadPolicy.ClaudeConfigFiles)}. " +
                $"Other agents: {Join(agentData)}."),
            // F25: from the folder search's own bounds and skip lists.
            new("Folders the search doesn't enter",
                "A Quick scan checks your AI tools and the project folders they record, not your drives. "
                + string.Create(CultureInfo.InvariantCulture, $"A Full scan searches your drives down to {search.MaxDepth} folder levels, and stops a drive after {search.MaxTimePerDrive.TotalMinutes:0} minutes or {search.MaxEntriesPerDrive:N0} files and folders ({search.MaxProjects:N0} project folders in all), saying so when it does. ")
                + $"It never enters {Join([.. Projects.ProjectFinder.SkipAnywhere.Order(StringComparer.OrdinalIgnoreCase)])} folders, the system folders at a drive's root ({Join([.. Projects.ProjectFinder.SkipAtRoot.Order(StringComparer.OrdinalIgnoreCase)])}), or folders you chose never to search. "
                + string.Create(CultureInfo.InvariantCulture, $"Cloud folders such as OneDrive are skipped unless you choose to check the files already on this PC; online-only files are never opened. USB and network drives are searched only when you tick them in Where to search, and a locked drive, or one that doesn't answer within {ScanEnvironment.DriveAnswerLimit.TotalSeconds:0} seconds, is left out. Each scan's report lists what it left out.")),
            new("Live tool server tools",
                "Tool servers are never started, so the tool descriptions they send while running are not seen. Tool poisoning is checked only in code on disk."),
            new("Tool server code not on disk",
                "Remote servers, and uvx or pip servers whose package is not in the uv tool folder, the uv cache or beside the configured Python, have no local code this scan can find."),
            new("Editor extensions",
                "VS Code extensions (and Cursor, Windsurf, Insiders and VSCodium ones) are checked for hidden payloads and risky code, but not for marketplace reputation or who published them: VSIX signatures cannot be verified offline here. Extensions kept in a folder set with --extensions-dir are not found."),
            new("Add-on limits",
                string.Create(CultureInfo.InvariantCulture, $"Add-ons are read up to {addOns.MaxFilesPerAddOn} text files per add-on, {addOns.MaxFilesTotal:N0} per scan and {mb} MB per file. ") +
                "Anything over a limit is listed as not fully inspected. Programs and other binaries inside add-ons are not inspected (binary scanning comes with v2)."),
            new("Launch options",
                "Command-line flags such as --permission-mode, --yolo or --allow-all-tools used when an agent is started."),
            new("Mode switched inside a running Claude Code session",
                "Shift+Tab or the desktop app's mode picker change the mode only in the running session, so a scan can't see it. "
                + "Live mode watch (Protection page) notices it, at the next prompt or tool use, while AI Guard is running. It covers "
                + "Claude Code on this PC only (not cloud sessions or other AI tools), and an organisation's managed settings can block it. "
                + "If AI Guard is busy or stuck and doesn't answer within about half a second, Claude Code carries on without it: "
                + "nothing is noticed for that action, and with Ask me first it isn't asked about."),
            new("Policy from claude.ai or a gateway",
                "Claude Code can also get administrator settings from claude.ai (server-managed settings) or a Claude apps gateway. "
                + "They aren't stored where this scan reads, so a mode lock or other policy delivered that way isn't seen here. "
                + "Run /status in Claude Code: the Setting sources line says which policy it uses."),
            new("Normal-looking work",
                "Data leaks through tools you allowed look like normal work and cannot be told apart by reading settings."),
            new("Revoked certificates",
                "Whether a signing certificate was revoked: checking needs the internet, and this scan never goes online. A stolen vendor certificate that was later revoked still looks valid."),
            new("Catalog-signed and Store files",
                "Programs signed through a Windows catalog rather than in the file itself, and Store app files in the protected WindowsApps folder (their publisher is checked instead)."),
            new(UnverifiedPublishersArea,
                unverified.Count == 0
                    ? "None: every AI app in the vendor list has a confirmed publisher."
                    : $"Who genuinely signs {Join(unverified)} programs is not confirmed yet, so a valid signature on a program using those names is shown for review rather than judged."),
        ];
    }

    private static string Join(IReadOnlyList<string> items) => items.Count switch
    {
        0 => string.Empty,
        1 => items[0],
        _ => string.Join(", ", items.Take(items.Count - 1)) + " and " + items[^1],
    };
}
