extern alias hook;

using System.Text;
using System.Text.RegularExpressions;
using NetArchTest.Rules;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Architecture;

/// <summary>
/// M7a: docs/privacy-facts.md is generated from the code, so the privacy page can be checked against
/// facts rather than recollection. The test runs a real scan on a test machine and records every place
/// the file gate was asked about and every registry value read, lists the only code that writes files,
/// and checks every shipping assembly for network types. If the committed file is out of date the
/// test fails; run the tests with AIGUARD_UPDATE_FACTS=1 to rewrite it, then review the diff.
/// </summary>
public sealed partial class PrivacyFactsTests : IDisposable
{
    /// <summary>The only places in shipping code allowed to write a file, and what each writes.</summary>
    private static readonly (string File, string What)[] AllowedWriters =
    [
        (Path.Combine("Ravionix.AIGuard.Core", "Secrets", "SecretDetector.cs"), "Fingerprint salt: 32 random bytes in %LOCALAPPDATA%\\RavionixAIGuard\\fingerprint.salt, so a key's fingerprint is stable between scans. No scan data."),
        (Path.Combine("Ravionix.AIGuard.Desktop", "Agreement", "AgreementStore.cs"), "F15: first-run agreement: %LOCALAPPDATA%\\RavionixAIGuard\\agreement.json, only when the user ticks the box and chooses Agree (the version of the text they agreed to and when). Nothing is written if they quit. No scan data."),
        (Path.Combine("Ravionix.AIGuard.Desktop", "Protection", "Integrity.cs"), "F11: AI Guard's own integrity files in %LOCALAPPDATA%\\RavionixAIGuard: integrity.key (32 random bytes protected with DPAPI for this Windows user), a .sig beside fixes.json, watch-settings.json and heartbeat.json (HMAC-SHA256 of the file and of each undo record, and the records the user reviewed), and heartbeat.json (whether Watch was on, when AI Guard was last alive, and whether it stopped cleanly). No scan data."),
        (Path.Combine("Ravionix.AIGuard.Desktop", "Watch", "WatchSettingsStore.cs"), "Watch choices: %LOCALAPPDATA%\\RavionixAIGuard\\watch-settings.json (Watch on or off, paused until when, the things not to mention again by key and masked title, whether the tray was explained, what the user set for Start with Windows, (F11) the less safe actions that were blocked because they were not confirmed, (F21) the robot's choices: in the app, on the desktop, its size, side, style and sound, and until when it is hidden, and the alerts answered from its bubble by time and masked title, (F25) the scan type to offer next and Where to search: the drives a Full scan searches, folders never searched, and whether cloud folders are skipped; (F25c) whether to pause the drive search on battery, and how long the last Quick and Full scans took, for the estimate; (F25c2) whether to offer to scan USB drives when they are plugged in; (F27) the Live mode watch choice: off, tell me or ask me first; (F27d) whether to watch the Claude Code mode lock). No scan data."),
        (Path.Combine("Ravionix.AIGuard.Desktop", "WindowsServices.cs"), "HTML report, only when the user exports it, only to the file they pick in the Save dialog, never inside a scanned folder (ExportPathPolicy)."),
        (Path.Combine("Ravionix.AIGuard.Fix", "FixJournal.cs"), "Undo list: %LOCALAPPDATA%\\RavionixAIGuard\\fixes.json, one record per fix (the file, the setting, its value before and after or the exact text added, and the file's hash before and after). Never a copy of a settings file."),
        (Path.Combine("Ravionix.AIGuard.Fix", "SettingsFixWriter.cs"), "\"Fix this\", only when the user confirms a previewed change in the desktop app: one value changed, a few lines added (a plugin or a project tool server turned off, the opt-in hardening profile, or (F27b) Live mode watch's hook, after Windows Hello), or (F9) a risky entry removed (F27b: or Live mode watch's own hook, after Windows Hello; F27c: or hooks that run another copy's helper, before this copy's are added), in %USERPROFILE%\\.claude\\settings.json, an existing .claude\\settings.local.json of a project, or (removals only) a project's .claude\\settings.json, written beside the file and swapped in. Undo puts the old value back, removes exactly the added lines, or puts a removed entry back; a removed token is never kept, so that removal can't be undone."),
    ];

    private static readonly System.Reflection.Assembly[] Shipping =
    [
        typeof(Product).Assembly, typeof(Cli.CliApp).Assembly, typeof(global::Ravionix.AIGuard.Desktop.ViewModels.MainViewModel).Assembly,
        typeof(Native.ToolhelpProcessSnapshot).Assembly, typeof(Native.Shell.ShellLocation).Assembly, typeof(global::Ravionix.AIGuard.Fix.FixPlanner).Assembly,
        typeof(hook::Ravionix.AIGuard.Hook.Program).Assembly,
    ];

    private static readonly string[] NetworkNamespaces =
    [
        "System.Net.Http", "System.Net.Sockets", "System.Net.WebClient", "System.Net.WebRequest", "System.Net.Dns", "System.Net.NetworkInformation", "System.Net.Mail", "System.Net.WebSockets",
    ];

    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    [Fact]
    public void OnlyTheListedCodeWritesFiles()
    {
        var writers = Repo.SourceFiles("src")
            .Where(f => WriteApi().IsMatch(File.ReadAllText(f)))
            .Select(f => Path.GetRelativePath(Repo.At("src"), f))
            .Order(StringComparer.Ordinal)
            .ToList();

        writers.ShouldBe(AllowedWriters.Select(w => w.File).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void NoShippingAssemblyCanReachTheNetwork()
    {
        foreach (var assembly in Shipping)
        {
            var result = Types.InAssembly(assembly).ShouldNot().HaveDependencyOnAny(NetworkNamespaces).GetResult();
            result.IsSuccessful.ShouldBeTrue($"{assembly.GetName().Name}: {string.Join(", ", result.FailingTypeNames ?? [])}");
        }
    }

    [Fact]
    public void ThePrivacyFactsFileMatchesTheCode()
    {
        var generated = Generate();
        var path = Repo.At("docs", "privacy-facts.md");

        if (Environment.GetEnvironmentVariable("AIGUARD_UPDATE_FACTS") == "1")
        {
            File.WriteAllText(path, generated, new UTF8Encoding(false));
        }

        File.Exists(path).ShouldBeTrue("docs/privacy-facts.md is missing; run the tests with AIGUARD_UPDATE_FACTS=1");
        File.ReadAllText(path).ReplaceLineEndings("\n").ShouldBe(generated, "docs/privacy-facts.md is out of date; run the tests with AIGUARD_UPDATE_FACTS=1 and review the diff");
    }

    private string Generate()
    {
        var project = _tree.Project("my-project");
        var reader = _tree.Reader();
        _tree.ScanMachine(reader, project);

        var looked = reader.LookedAt
            .Select(p => (Place: Token(p, project), ExistenceOnly: reader.Policy.IsRefused(p, out _)))
            .DistinctBy(p => p.Place, StringComparer.OrdinalIgnoreCase)
            .OrderBy(p => p.Place, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var registry = _tree.Registry.Reads.Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
        var placeholder = new ScanEnvironment { UserProfile = "%USERPROFILE%", AppData = "%APPDATA%", LocalAppData = "%LOCALAPPDATA%", ProgramFiles = "%PROGRAMFILES%", ProgramData = "%PROGRAMDATA%" };

        var md = new StringBuilder();
        md.Append("# Privacy facts\n\n");
        md.Append("<!-- Generated by tests/Ravionix.AIGuard.Core.Tests/Architecture/PrivacyFactsTests.cs. Do not edit by hand:\n");
        md.Append("     run the tests with AIGUARD_UPDATE_FACTS=1 to refresh, then review the diff. -->\n\n");
        md.Append("An auditable list of what the app writes, where it looks, and what it never touches, produced from the\n");
        md.Append("code by the test suite. The public privacy page should say nothing this file contradicts.\n\n");
        md.Append("Privacy policy: https://ravionix.com/legal/privacy · privacy@ravionix.com. ").Append(global::Ravionix.AIGuard.Desktop.ViewModels.Contacts.Maker).Append("\n\n");

        md.Append("## Network\n\n");
        md.Append("No network code is reachable. Each shipping assembly is checked for any dependency on these namespaces,\n");
        md.Append("and none has one: ").Append(string.Join(", ", NetworkNamespaces.Select(n => $"`{n}`"))).Append(".\n");
        md.Append("Assemblies checked: ").Append(string.Join(", ", Shipping.Select(a => $"`{a.GetName().Name}`"))).Append(".\n");
        md.Append("The same types are banned at compile time (`BannedSymbols.txt`). The signature check runs offline\n");
        md.Append("(no revocation or certificate download). There is no telemetry and no update check.\n\n");

        md.Append("## Files the app writes\n\n");
        md.Append("These are the only places in shipping code that call a file-writing API (checked by the test):\n\n");
        foreach (var (file, what) in AllowedWriters)
        {
            md.Append("- ").Append(what).Append(" (`src/").Append(file.Replace('\\', '/')).Append("`)\n");
        }

        md.Append("\nThe scan itself changes nothing. Settings change only through \"Fix this\" in the desktop app, one value\n");
        md.Append("per click, after the user has seen the exact change and said yes; the command-line tool cannot change\n");
        md.Append("anything. Other effects, only when the user asks: \"Copy path\" puts one file location on the clipboard,\n");
        md.Append("\"Copy the text to use\" puts the setting name, command or ${VAR} reference from a guided fix there (never\n");
        md.Append("a secret), \"Copy the text\" for the mode lock puts its fixed two settings there, and \"Open file location\"\n");
        md.Append("asks the File Explorer that is already running to show a folder.\n");
        md.Append("Guided fixes are steps the user carries out; web addresses in them are plain text and are never opened.\n");
        md.Append("No other file, setting or registry value is ever changed, and no program is started.\n\n");

        md.Append("## Places the scan looks\n\n");
        md.Append("Generated by scanning a test machine with nothing installed and one project folder. On a real PC the\n");
        md.Append("scan also looks inside what it finds in these places (skills, plugins, the code of tool servers named in\n");
        md.Append("configs, shortcut targets). Every read goes through one gate that refuses the never-read list below,\n");
        md.Append("links and network paths.\n\n");
        foreach (var (place, existenceOnly) in looked)
        {
            md.Append("- `").Append(place).Append('`').Append(existenceOnly ? " (on the never-read list: existence only, never opened)" : string.Empty).Append('\n');
        }

        md.Append("\n## Registry values read\n\n");
        md.Append("Read-only, from the same scan:\n\n");
        foreach (var value in registry)
        {
            md.Append("- `").Append(value).Append("`\n");
        }

        md.Append("\n## Where a scan searches\n\n");
        md.Append("A Quick scan (the default) searches no drive: it checks the AI tools' own settings and the project folders\n");
        md.Append("they record (the project paths in ~/.claude.json, read through a key allow-list so prompt history is never\n");
        md.Append("read, and the [projects] table in Codex's config.toml). A Full scan also searches the drives ticked in Where\n");
        md.Append("to search; only the drives in the PC are ticked to start with. USB, network and cloud drives are searched only\n");
        md.Append("when the user ticks them, and a drive is only read: nothing on it is run. A Custom scan searches only the\n");
        md.Append("drives and folders the user picks for it. Folders the user chooses to skip are never entered.\n\n");
        md.Append("Cloud folders (OneDrive, and every folder Windows lists as a cloud sync root) are skipped by default and are\n");
        md.Append("known by their path, before anything inside is listed. Set to check what is on this PC, a cloud file or folder\n");
        md.Append("that is only online is never opened or listed, because that would download it. Of each sync root only its\n");
        md.Append("folder path is used; its Id, which can name the account, is never kept, shown or exported. A network path or\n");
        md.Append("a folder on a network drive is searched only when a network drive is ticked; a device path never is. A drive\n");
        md.Append("that does not answer within two seconds is left out. Every scan's results and saved report say what it\n");
        md.Append("searched and what it did not, and why, with the user's folder written as %USERPROFILE%.\n");
        md.Append("\nScans run on AI Guard's own threads at below-normal processor priority, so the PC stays quick to use; disk\n");
        md.Append("reads keep normal priority. With \"Pause the drive search while this PC is on battery\" on (it is\n");
        md.Append("off at first), the drive search waits while the PC runs on battery; whether it does is read from Windows'\n");
        md.Append("power manager, nothing else.\n");
        md.Append("\nWith \"Offer to scan USB drives when they're plugged in\" on (it is off at first), AI Guard, while it is open or\n");
        md.Append("in the notification area, asks whether to scan a USB drive plugged in after it started, once per drive and\n");
        md.Append("session. Windows' device message only makes it read the drive list again; nothing in the message is read. It\n");
        md.Append("never scans by itself, a locked drive is only named (never a prompt to unlock it), and on a drive nothing is\n");
        md.Append("ever opened except the AI tools' settings files a scan reads anywhere: never autorun.inf, a shortcut or a\n");
        md.Append("program. Each offer and answer is listed in History.\n");

        md.Append("\n## Live mode watch for Claude Code\n\n");
        md.Append("Off at first. With it on, Claude Code runs a small AI Guard helper (aiguard-hook.exe) each time you send a\n");
        md.Append("prompt or it uses a tool. The helper reads only the event name, the mode, the tool name, the folder (with your\n");
        md.Append("user folder written as %USERPROFILE%) and a fingerprint of the session id. It never reads your prompt, the\n");
        md.Append("transcript, or what a tool was given or returned, and it opens no file. It tells AI Guard on this PC over a\n");
        md.Append("connection only your Windows account can open, adding about 0.07 s, and writes nothing. If AI Guard isn't\n");
        md.Append("running it does nothing at all. If AI Guard is busy it waits at most about half a second, and whatever goes\n");
        md.Append("wrong, Claude Code carries on as if it weren't there.\n");
        md.Append("Nothing leaves your PC.\n");
        md.Append("With \"Ask me first\", while a session is in auto or bypass permissions mode, the helper gives Claude Code its\n");
        md.Append("documented \"ask\" answer before each action, so Claude asks you first. That fixed answer is the only thing it\n");
        md.Append("ever writes back to Claude Code: it never allows or denies anything, and never passes on text from elsewhere.\n");

        md.Append("\n## Mode lock for Claude Code\n\n");
        md.Append("AI Guard shows the exact settings that lock Claude Code out of bypass and auto mode, and the steps to save\n");
        md.Append("them as an administrator in C:\\Program Files\\ClaudeCode\\managed-settings.d. You save the file; AI Guard never\n");
        md.Append("writes it, never asks for administrator rights and never starts a program. \"Check again\" only reads the\n");
        md.Append("managed settings files and registry policy listed above. With \"Watch the lock\" on (it is off at first), Watch\n");
        md.Append("also keeps an eye on the lock's folders and tells you if the lock goes away; turning it off asks Windows Hello.\n");

        md.Append("\n## Never read, by design\n\n");
        md.Append("Refused by the file gate itself, so no caller can open them by mistake.\n\n");
        md.Append("Claude Code config folder (`%USERPROFILE%\\.claude`), folders: ")
            .Append(string.Join(", ", NeverReadPolicy.ClaudeConfigFolders.Select(f => $"`{f}`"))).Append(".\n");
        md.Append("Files: ").Append(string.Join(", ", NeverReadPolicy.ClaudeConfigFiles.Select(f => $"`{f}`"))).Append(".\n\n");
        md.Append("Other apps' data folders, refused except for the named settings files:\n\n");
        foreach (var (root, reason, allowed) in NeverReadPolicy.AgentDataFolders(placeholder))
        {
            md.Append("- `").Append(root).Append("`: ").Append(reason);
            md.Append(allowed.Length == 0 ? ". Nothing in it is read." : ". Only " + string.Join(", ", allowed.Select(a => $"`{a}`")) + (allowed.Length == 1 ? " is read." : " are read."));
            md.Append('\n');
        }

        md.Append("\n## Running programs\n\n");
        md.Append("One read-only snapshot of running processes: name, process id, parent id and program path. Memory is\n");
        md.Append("never read. A process is only ever opened with PROCESS_QUERY_LIMITED_INFORMATION, and the handle is\n");
        md.Append("closed at once. For an agent in this user's own session (an agent's program, or node.exe started by a\n");
        md.Append("shell, terminal or editor), Watch mode and the account check read its command line to pick out known\n");
        md.Append("launch flags: the text is matched in place and zeroed; only the names of known launch flags it contains\n");
        md.Append("are kept, and the rest is never stored. For a process already known to be an agent, the account check\n");
        md.Append("asks one more thing on the same handle: whether it runs as administrator (its token opened with\n");
        md.Append("TOKEN_QUERY only, asked for TokenElevation only, closed at once).\n");

        md.Append("\n## Keys agents can read\n\n");
        md.Append("Shell history, sign-in files of developer tools and SSH keys (listed above) are checked for keys an AI\n");
        md.Append("agent could read. Only the kind and how many are kept, never a value. History files are read at most\n");
        md.Append("the first ").Append(Core.Secrets.ReadableSecrets.MaxHistoryBytes / (1024 * 1024)).Append(" MB. Of an SSH key only the first 200 bytes are read, to see whether it has a\n");
        md.Append("passphrase, and they are cleared at once. AI chat logs are on the never-read list: only whether the\n");
        md.Append("folder exists is checked. Exports show these files as %USERPROFILE% paths with the kind and count.\n");

        md.Append("\n## Your Windows account\n\n");
        md.Append("Read-only: whether this user is in Administrators (from the user's own sign-in token); the UAC values\n");
        md.Append("`EnableLUA`, `ConsentPromptBehaviorAdmin`, `PromptOnSecureDesktop` and `TypeOfAdminApprovalMode` under\n");
        md.Append("`HKLM\\").Append(Core.Account.AccountRules.UacKey).Append("`; the program names and compatibility flags under\n");
        md.Append("`HKCU\\").Append(Core.Account.AccountRules.LayersKey).Append("` and the same key in HKLM (only agents, shells and\n");
        md.Append("editors are kept); and who may write to each fixed drive's root and the top-level folders on the Windows\n");
        md.Append("drive (their access rules, never their contents). A linked folder is not followed: only where the link\n");
        md.Append("points is read from the link itself. Nothing is changed: the How to\n");
        md.Append("page shows commands to copy and runs none.\n");
        return md.ToString();
    }

    private string Token(string path, string project)
    {
        var env = _tree.Environment;
        foreach (var (root, token) in new[]
        {
            (project, "<project>"), (env.LocalAppData, "%LOCALAPPDATA%"), (env.AppData, "%APPDATA%"), (env.ProgramData, "%PROGRAMDATA%"),
            (env.ProgramFiles + " (x86)", "%PROGRAMFILES(X86)%"), (env.ProgramFiles, "%PROGRAMFILES%"), (env.PublicDesktop!, "%PUBLIC%\\Desktop"),
            (env.WindowsDirectory, "%WINDIR%"), (env.Desktop, "%USERPROFILE%\\Desktop"), (env.Documents, "%USERPROFILE%\\Documents"), (env.UserProfile, "%USERPROFILE%"),
        })
        {
            if (path.StartsWith(root, StringComparison.OrdinalIgnoreCase))
            {
                return token + path[root.Length..];
            }
        }

        return path;
    }

    [GeneratedRegex(@"File\.(Write|Create|Append|Copy|Move|Delete|Replace|Encrypt|SetAttributes|SetLastWrite)|FileAccess\.(Write|ReadWrite)|new StreamWriter\(|Directory\.(Create|Delete|Move)|FileMode\.(Create|Append|OpenOrCreate|Truncate|CreateNew)|\.SetAccessControl\(|Registry\w*\.(SetValue|CreateSubKey|DeleteValue|DeleteSubKey)", RegexOptions.CultureInvariant)]
    private static partial Regex WriteApi();
}
