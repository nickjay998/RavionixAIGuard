using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Views;

namespace Ravionix.AIGuard.Core.Account;

/// <summary>
/// F12: "How to" on the Your Windows account card, and one page per folder open to every account. It mirrors the
/// owner's guide to running AI agents in their own Windows account: what was found, then the steps, each command
/// shown to copy with its undo. AI Guard never runs any of them; they are an administrator's job, done by hand.
/// Built from the scan already shown; nothing is read here.
/// </summary>
public static class AccountPages
{
    private const string Group = "AI-Agents";

    public static PermissionPage Page(MachineScanResult result, string? folder)
    {
        ArgumentNullException.ThrowIfNull(result);
        var facts = result.Account ?? new AccountFacts(string.Empty, null, new UacState(null, null, null, null), [], [], []);
        var card = AccountRules.Card(facts);
        var page = folder is null ? HowTo(facts, card) : Folder(facts, card, folder);

        // Paths and commands only, but every page line is masked all the same.
        return page with { Sections = [.. page.Sections.Select(s => s with { Lines = [.. s.Lines.Select(l => l with { Text = PermissionText.Mask(l.Text, out _) })] })] };
    }

    private static PermissionPage HowTo(AccountFacts facts, AgentCard card)
    {
        var sections = new List<PermissionSection>
        {
            new("What we found", Found(facts)),
        };

        if (facts.Elevated.Count > 0 || facts.RunAsAdmin.Count > 0)
        {
            List<PermissionLine> lines = [.. facts.Elevated.Select(e => new PermissionLine($"Close {CrossAgentRules.Display(e.Agent)} and start it again from a normal window") { Note = "Not from a window opened with \"Run as administrator\"." })];
            lines.AddRange(facts.RunAsAdmin.Select(r => new PermissionLine($"Untick \"Run this program as an administrator\" for {Path.GetFileName(r.Program)}")
            {
                Note = $"Right-click the program, Properties, Compatibility (and \"Change settings for all users\"). Set in {r.Where}.",
            }));
            sections.Add(new PermissionSection("First: stop agents running as administrator", lines));
        }

        sections.Add(new PermissionSection("The goal", [])
        {
            Note = $"Run your agents in a separate standard account, here called ai-agent, that can open only the project folders you give it. It can't open your profile (browser logins, SSH keys, OneDrive, your own AI settings) or the rest of your drives. Microsoft does not treat UAC as a security boundary; separate accounts are one.",
        });

        sections.Add(new PermissionSection("Before you start", [
            new PermissionLine("Rotate any leaked keys AI Guard found") { Note = "Any project you open to the AI account can still be read by it, so its .env files should hold test keys only." },
            new PermissionLine("Make a restore point") { Note = "Start, search \"Create a restore point\", then Create." },
            .. facts.OpenFolders.Where(f => IsDriveRoot(f.Path)).Select(f => new PermissionLine($"icacls {f.Path} /save C:\\acl-backup\\{f.Path[0]}-root.acl")
            {
                Note = $"Saves the permissions on {f.Path} first (run mkdir C:\\acl-backup once). Restore: icacls {f.Path} /restore C:\\acl-backup\\{f.Path[0]}-root.acl",
            }),
            new PermissionLine("Write down the projects the agents may work in") { Note = "Anything not on the list stays closed." },
        ])
        {
            Note = "Run the commands below in PowerShell opened as administrator, one at a time. Each has an undo.",
        });

        sections.Add(new PermissionSection("Step 1: Create the account and group", [
            new PermissionLine("net user ai-agent * /add") { Note = "Asks for a new password; pick a strong one that's different from yours. Undo: net user ai-agent /delete" },
            new PermissionLine($"net localgroup {Group} /add") { Note = $"Undo: net localgroup {Group} /delete" },
            new PermissionLine($"net localgroup {Group} ai-agent /add"),
        ])
        {
            Note = "The account is a standard user. Don't add it to Administrators. Sign in to it once (Win+L, then ai-agent) so Windows creates its profile, then sign out.",
        });

        sections.Add(new PermissionSection("Step 2: Close the open folders to the AI group", [
            .. facts.OpenFolders.Select(f => Deny(f.Path)),
            new PermissionLine($"New folders made at the top of {facts.WindowsDrive} start open to every account")
            {
                Note = $"Windows gives them \"every account can change\" from {facts.WindowsDrive} by default, so add the same Deny rule to each new one.",
            },
        ])
        {
            Note = "One Deny rule per folder for the AI group only. Your own access, SYSTEM, backups and services stay as they are. On a big drive this can take several minutes.",
            EmptyText = "No drive root or top-level folder on this PC is open to every account.",
        });

        sections.Add(new PermissionSection("Step 3: Open only the chosen projects", [
            new PermissionLine($"icacls \"E:\\path\\to\\project\" /grant \"{Group}:(OI)(CI)M\"") { Note = $"Repeat for each project on your list, with its real path. M means modify: read, write and delete, but not change permissions. Undo: icacls \"E:\\path\\to\\project\" /remove:g {Group}" },
        ])
        {
            Note = "A rule set on a folder wins over the Deny inherited from above. Projects inside your own profile (OneDrive, Documents) should be moved or cloned out; don't open your profile to the AI account.",
        });

        sections.Add(new PermissionSection("Step 4: Set up the tools in the AI account", [
            new PermissionLine("git config --global --add safe.directory E:/path/to/project") { Note = "In the AI account, once per project: Git refuses repositories another user owns. Never use safe.directory *." },
        ])
        {
            Note = "Sign in as ai-agent and install the agents fresh; don't copy your own .claude folder. Give it a GitHub token limited to the repositories it needs, or none, and push from your own account. Don't sign in to a browser, password manager, OneDrive or email there.",
        });

        sections.Add(new PermissionSection("Step 5: Use it day to day", [
            new PermissionLine("runas /user:ai-agent powershell") { Note = "Quicker but weaker: it shares your desktop and clipboard. Switching user (Win+L, then ai-agent) is a fully separate session." },
        ]));

        sections.Add(new PermissionSection("Step 6: Check that it worked", [
            new PermissionLine("whoami /groups | findstr /i \"Administrators\"") { Note = "In the AI account. Should print nothing." },
            .. facts.OpenFolders.Take(1).Select(f => new PermissionLine($"dir {Quote(f.Path)}") { Note = "Should say Access is denied." }),
            new PermissionLine("dir \"$env:SystemDrive\\Users\\<your user name>\"") { Note = "Should say Access is denied." },
        ]));

        if (facts.IsAdmin == true)
        {
            sections.Add(new PermissionSection("Make your own admin rights harder to use", [
                new PermissionLine(facts.Uac.Strict || facts.Uac.AdministratorProtection ? "UAC is already at Always notify" : "Move UAC to Always notify")
                {
                    Note = "Settings, search \"Change User Account Control settings\", slider to the top.",
                    Tone = facts.Uac.Strict || facts.Uac.AdministratorProtection ? AgentLevel.AsksFirst : AgentLevel.ALotOfFreedom,
                },
                new PermissionLine(facts.Uac.AdministratorProtection ? "Administrator Protection is on" : "Turn on Administrator Protection, where Windows offers it")
                {
                    Note = "Windows Security, Account protection, on recent Windows 11 builds: admin rights need Windows Hello each time.",
                },
                new PermissionLine("Or make your everyday account standard, and keep a separate admin account for installing"),
            ]));
        }

        sections.Add(new PermissionSection("What this does not protect", [
            new PermissionLine("The network") { Note = "The agent can still reach the internet and send out anything it can read." },
            new PermissionLine("Machine-wide places") { Note = "Program Files, ProgramData, Users\\Public and most of the registry stay readable." },
            new PermissionLine("New drives and new top-level folders") { Note = "They start open to every account. Add the Deny rule to each." },
        ])
        {
            Note = "A virtual machine or Windows Sandbox isolates fully, at the cost of setting up tools inside it.",
        });

        return new PermissionPage(AgentKind.WindowsAccount, $"{AccountRules.Name}: how to", null, card.Level, AgentLevels.Label(card.Level), card.Why, sections)
        {
            TrustNote = "AI Guard never runs these commands or changes your account. Copy one at a time into PowerShell opened as administrator.",
        };
    }

    private static PermissionPage Folder(AccountFacts facts, AgentCard card, string path)
    {
        var open = facts.OpenFolders.FirstOrDefault(f => string.Equals(f.Path, path, StringComparison.OrdinalIgnoreCase));
        var who = open is null ? string.Empty : string.Join(", ", open.Who);
        var sections = new List<PermissionSection>
        {
            new("Who can change files here", [.. (open?.Who ?? []).Select(w => new PermissionLine(w) { Note = "Every signed-in account is in this group.", Tone = AgentLevel.SomeFreedom })])
            {
                EmptyText = "Only you and Windows.",
            },
            new("How to close it to a separate AI account", open is null ? [] : [Deny(path)])
            {
                Note = "Create the AI account and group first (\"How to\" on the Your Windows account card). Then open only the projects it needs.",
            },
        };

        return new PermissionPage(AgentKind.WindowsAccount, $"Open to every account: {DisplayText.Sanitize(Path.GetFileName(Path.TrimEndingDirectorySeparator(path)) is { Length: > 0 } name ? name : path, 80)}", path,
            open is null ? AgentLevel.CantTell : AgentLevel.SomeFreedom, open is null ? AgentLevels.Label(AgentLevel.CantTell) : "Open to every account",
            open is null ? card.Why : $"Any account on this PC, including a separate AI account, can change files here ({who}).", sections)
        {
            TrustNote = "AI Guard never runs these commands or changes permissions. Copy them into PowerShell opened as administrator.",
        };
    }

    private static List<PermissionLine> Found(AccountFacts facts)
    {
        var lines = new List<PermissionLine>
        {
            new(facts.IsAdmin switch { true => "Your account is an administrator", false => "Your account is a standard account", _ => "Your account type couldn't be read" })
            {
                Tone = facts.IsAdmin == true ? AgentLevel.SomeFreedom : facts.IsAdmin == false ? AgentLevel.AsksFirst : AgentLevel.CantTell,
            },
            new(facts.Uac.Text)
            {
                Tone = facts.Uac.Off ? AgentLevel.FullControl : facts.Uac.Strict || facts.Uac.AdministratorProtection ? AgentLevel.AsksFirst : AgentLevel.ALotOfFreedom,
                Note = facts.Uac.AdministratorProtection ? "Read from TypeOfAdminApprovalMode = 2; Microsoft has not documented that value yet, so this is inferred." : null,
            },
        };
        lines.AddRange(facts.Elevated.Select(e => new PermissionLine($"{CrossAgentRules.Display(e.Agent)} is running as administrator (process {e.ProcessId})")
        {
            Tone = AgentLevel.FullControl,
            Note = e.Inferred ? "Likely: its token could not be read, which is how an administrator process looks from here." : null,
        }));
        lines.AddRange(facts.RunAsAdmin.Select(r => new PermissionLine($"{Path.GetFileName(r.Program)} is set to always run as administrator") { Tone = AgentLevel.FullControl, Note = r.Program }));
        lines.Add(new PermissionLine(facts.OpenFolders.Count switch
        {
            0 => "No drive root or top-level folder is open to every account",
            1 => "1 folder is open to every account",
            var n => $"{n} folders are open to every account",
        })
        {
            Tone = facts.OpenFolders.Count == 0 ? AgentLevel.AsksFirst : AgentLevel.SomeFreedom,
        });
        lines.AddRange(facts.Links.Select(l => new PermissionLine(l.Text) { Note = "Links are never followed; where it points is read from the link itself." }));
        lines.AddRange(facts.NotChecked.Select(n => new PermissionLine(n)));
        return lines;
    }

    private static PermissionLine Deny(string path) => new($"icacls {Quote(path)} /deny \"{Group}:(OI)(CI)F\"")
    {
        Note = $"Undo: icacls {Quote(path)} /remove:d {Group}",
        Tone = AgentLevel.SomeFreedom,
    };

    /// <summary>Quotes only a path with a space: a quoted drive root ("D:\") would end in \", which Windows reads as a quote.</summary>
    private static string Quote(string path) => path.Contains(' ', StringComparison.Ordinal) ? $"\"{path}\"" : path;

    private static bool IsDriveRoot(string path) => path.Length == 3 && path[1] == ':' && path[2] == '\\';
}
