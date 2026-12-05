using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Processes;
using Ravionix.AIGuard.Core.Views;

namespace Ravionix.AIGuard.Core.Account;

/// <summary>Whether a process runs with administrator rights, as far as AI Guard can tell.</summary>
public enum Elevation
{
    Unknown = 0,
    NotElevated = 1,
    Elevated = 2,

    /// <summary>Its token could not be read from this non-elevated app, which is how an elevated process looks (inferred).</summary>
    ProbablyElevated = 3,
}

/// <summary>
/// User Account Control as the registry sets it (HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System,
/// https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration).
/// <see cref="TypeOfAdminApprovalMode"/> 2 is Windows 11's Administrator Protection; that value is not in Microsoft's
/// documentation yet, so it is inferred.
/// </summary>
public sealed record UacState(int? EnableLua, int? ConsentPromptBehaviorAdmin, int? PromptOnSecureDesktop, int? TypeOfAdminApprovalMode)
{
    public bool Off => EnableLua == 0;

    /// <summary>On, and asking on the secure desktop every time (credentials or consent): "always notify" or stricter.</summary>
    public bool Strict => !Off && ConsentPromptBehaviorAdmin is 1 or 2 && PromptOnSecureDesktop != 0;

    public bool AdministratorProtection => TypeOfAdminApprovalMode == 2;

    /// <summary>F14: the level in three or four words, for the calm card ("UAC always asks").</summary>
    public string Brief => Off ? "UAC is off"
        : AdministratorProtection ? "Administrator Protection is on"
        : (ConsentPromptBehaviorAdmin ?? 5) switch
        {
            0 => "UAC never asks",
            1 or 2 or 3 or 4 => "UAC always asks",
            _ => "UAC asks for some programs",
        };

    /// <summary>The level in plain words.</summary>
    public string Text => Off ? "UAC is off: programs get administrator rights without asking"
        : AdministratorProtection ? "Administrator Protection is on: admin rights need Windows Hello each time"
        : (ConsentPromptBehaviorAdmin ?? 5) switch
        {
            0 => "UAC never asks: programs get administrator rights without asking",
            1 => "UAC always asks for an administrator password, on the secure screen",
            2 => PromptOnSecureDesktop == 0 ? "UAC always asks, but not on the secure screen" : "UAC always asks, on the secure screen",
            3 => "UAC always asks for an administrator password",
            4 => "UAC always asks, but not on the secure screen",
            _ => "UAC asks only for programs that aren't part of Windows (the default)",
        };
}

/// <summary>A program set to always run as administrator (a RUNASADMIN compatibility flag).</summary>
public sealed record RunAsAdmin(string Program, PolicyHive Hive)
{
    public string Where => Hive == PolicyHive.CurrentUser ? @"HKCU\" + AccountRules.LayersKey : @"HKLM\" + AccountRules.LayersKey;
}

/// <summary>A drive root or top-level C:\ folder where every account may change files, and which groups allow it.</summary>
public sealed record OpenFolder(string Path, IReadOnlyList<string> Who);

/// <summary>
/// A top-level folder that is a link (junction or symbolic link). It is never followed; <see cref="Target"/> is read
/// from the link itself, and <see cref="CheckedThere"/> says whether the drive it points to is checked on its own.
/// </summary>
public sealed record FolderLink(string Path, string Target, bool CheckedThere)
{
    public string Text => $"{Path} is a link to {Target} ({(CheckedThere ? "checked there" : "not followed")})";
}

/// <summary>An agent process running as administrator right now.</summary>
public sealed record ElevatedAgent(AgentKind Agent, string Image, int ProcessId, bool Inferred);

/// <summary>F12: the Windows account the agents run under, as the scan found it.</summary>
public sealed record AccountFacts(string UserName, bool? IsAdmin, UacState Uac, IReadOnlyList<RunAsAdmin> RunAsAdmin, IReadOnlyList<OpenFolder> OpenFolders, IReadOnlyList<ElevatedAgent> Elevated)
{
    /// <summary>What could not be checked, said on the card ("Folder permissions on D:\ could not be read").</summary>
    public IReadOnlyList<string> NotChecked { get; init; } = [];

    /// <summary>Top-level folders that are links, shown with where they point (F12.1).</summary>
    public IReadOnlyList<FolderLink> Links { get; init; } = [];

    /// <summary>The drive Windows is on, whose new top-level folders start open to every account.</summary>
    public string WindowsDrive { get; init; } = @"C:\";
}

/// <summary>Reads the account facts. The Native assembly implements it on the real PC; tests use fakes.</summary>
public interface IAccountProbe
{
    AccountFacts Read(IReadOnlyList<RunningProcess> processes, CancellationToken cancellationToken);
}

/// <summary>
/// F12 (owner-approved 2026-10-21): "Your Windows account". Agent permissions decide when an AI asks; the Windows account
/// decides what a command can do once it runs. Read-only: nothing here changes Windows, and the fixes are steps the user
/// runs (an administrator's job), shown with the commands to copy.
/// <list type="bullet">
/// <item>Red: an agent runs as administrator right now, or is set to always run as administrator.</item>
/// <item>Orange: the account is an administrator and UAC is off or asks less than "always notify".</item>
/// <item>Yellow: the account is an administrator with strict UAC.</item>
/// <item>Green: a standard account.</item>
/// </list>
/// Folders every account can change are a note and a Medium finding of their own, not the level.
/// </summary>
public static class AccountRules
{
    public const string UacKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";

    public const string LayersKey = @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers";

    public const string Name = "Your Windows account";

    /// <summary>Programs that are agents, or start them (shells, terminals, editors): run as admin, so would every agent they start.</summary>
    public static IReadOnlySet<string> AgentPrograms { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "claude.exe", "codex.exe", "copilot.exe", "node.exe", "Claude.exe", "Code.exe", "Cursor.exe", "Windsurf.exe", "LM Studio.exe",
        "pwsh.exe", "powershell.exe", "cmd.exe", "WindowsTerminal.exe", "wt.exe", "bash.exe", "idea64.exe", "pycharm64.exe", "webstorm64.exe", "rider64.exe",
    };

    public static UacState ReadUac(IPolicyRegistry registry)
    {
        ArgumentNullException.ThrowIfNull(registry);
        int? Dword(string name) => registry.ReadDword(PolicyHive.LocalMachine, UacKey, name) is { Status: PolicyValueStatus.Ok, Value: { } v }
            && int.TryParse(v, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var n) ? n : null;
        return new UacState(Dword("EnableLUA"), Dword("ConsentPromptBehaviorAdmin"), Dword("PromptOnSecureDesktop"), Dword("TypeOfAdminApprovalMode"));
    }

    /// <summary>Agent programs with the RUNASADMIN compatibility flag, for this user and for all users.</summary>
    public static IReadOnlyList<RunAsAdmin> ReadRunAsAdmin(IPolicyRegistry registry)
    {
        ArgumentNullException.ThrowIfNull(registry);
        var found = new List<RunAsAdmin>();
        foreach (var hive in new[] { PolicyHive.CurrentUser, PolicyHive.LocalMachine })
        {
            foreach (var program in registry.ValueNames(hive, LayersKey, 2_000))
            {
                if (!AgentPrograms.Contains(Path.GetFileName(program)))
                {
                    continue;
                }

                var flags = registry.ReadString(hive, LayersKey, program, 512);
                if (flags is { Status: PolicyValueStatus.Ok, Value: { } text }
                    && text.Split(' ', StringSplitOptions.RemoveEmptyEntries).Contains("RUNASADMIN", StringComparer.OrdinalIgnoreCase))
                {
                    found.Add(new RunAsAdmin(DisplayText.Sanitize(program, 260), hive));
                }
            }
        }

        return found;
    }

    public static AgentLevel Level(AccountFacts facts)
    {
        ArgumentNullException.ThrowIfNull(facts);
        return facts.Elevated.Count > 0 || facts.RunAsAdmin.Count > 0 ? AgentLevel.FullControl
            : facts.IsAdmin == true && !facts.Uac.Strict && !facts.Uac.AdministratorProtection ? AgentLevel.ALotOfFreedom
            : facts.IsAdmin == true ? AgentLevel.SomeFreedom
            : facts.IsAdmin == false ? AgentLevel.AsksFirst
            : AgentLevel.CantTell;
    }

    public static IReadOnlyList<Finding> Findings(AccountFacts facts)
    {
        ArgumentNullException.ThrowIfNull(facts);
        var findings = new List<Finding>();
        const string HowTo = " See \"How to\" on the Your Windows account card for the steps; AI Guard never runs them.";

        foreach (var agent in facts.Elevated)
        {
            findings.Add(new Finding
            {
                RuleId = "ACCOUNT-AGENT-ELEVATED",
                Agent = AgentKind.WindowsAccount,
                Severity = Severity.High,
                Title = $"{Agents.CrossAgentRules.Display(agent.Agent)} is running as administrator",
                Location = new FindingLocation(DisplayText.Sanitize(agent.Image, 260), $"process {agent.ProcessId}"),
                Why = "Every command it runs has administrator rights: it can change Windows, other accounts and every program, not only your files."
                    + (agent.Inferred ? " (Likely: AI Guard could not read its token, which is how an administrator process looks from here.)" : string.Empty),
                Fix = "Close it and start it again from a normal (not \"Run as administrator\") window." + HowTo,
                Confidence = agent.Inferred ? Confidence.Inferred : Confidence.Certain,
                Scope = ConfigScope.Machine,
            });
        }

        foreach (var entry in facts.RunAsAdmin)
        {
            findings.Add(new Finding
            {
                RuleId = "ACCOUNT-RUNASADMIN",
                Agent = AgentKind.WindowsAccount,
                Severity = Severity.High,
                Title = $"{Path.GetFileName(entry.Program)} is set to always run as administrator",
                Location = new FindingLocation(entry.Where, entry.Program),
                Why = "Windows starts it with administrator rights every time, and any agent it starts gets them too.",
                Fix = "Right-click the program, Properties, Compatibility, untick \"Run this program as an administrator\" (Change settings for all users, too)." + HowTo,
                Scope = entry.Hive == PolicyHive.CurrentUser ? ConfigScope.User : ConfigScope.Machine,
            });
        }

        if (facts.IsAdmin == true && !facts.Uac.Strict && !facts.Uac.AdministratorProtection)
        {
            findings.Add(new Finding
            {
                RuleId = "ACCOUNT-UAC-WEAK",
                Agent = AgentKind.WindowsAccount,
                Severity = Severity.Medium,
                Title = facts.Uac.Off ? "User Account Control is off" : "Windows doesn't always ask before giving a program administrator rights",
                Location = new FindingLocation(@"HKLM\" + UacKey, facts.Uac.Off ? "EnableLUA" : "ConsentPromptBehaviorAdmin"),
                Why = $"{facts.Uac.Text}. Your account is an administrator, so a command an agent runs can get administrator rights with little or no warning.",
                Fix = "Settings, search \"Change User Account Control settings\", move the slider to the top (Always notify)." + HowTo,
                Scope = ConfigScope.Machine,
            });
        }

        if (facts.IsAdmin == true)
        {
            findings.Add(new Finding
            {
                RuleId = "ACCOUNT-ADMIN",
                Agent = AgentKind.WindowsAccount,
                Severity = Severity.Info,
                Title = "Your everyday account is an administrator",
                Location = new FindingLocation(DisplayText.Sanitize(facts.UserName, 120), "Administrators"),
                Why = "Agents run as your account. UAC asks before admin rights are used, but Microsoft does not treat UAC as a security boundary; a separate standard account for AI agents is.",
                Fix = "Run AI agents in a separate standard Windows account that can open only the project folders you choose." + HowTo,
                Scope = ConfigScope.Machine,
            });
        }

        foreach (var folder in facts.OpenFolders)
        {
            findings.Add(new Finding
            {
                RuleId = "ACCOUNT-FOLDER-OPEN",
                Agent = AgentKind.WindowsAccount,
                Severity = Severity.Medium,
                Title = "Folders any account on this PC can change",
                Location = new FindingLocation(DisplayText.Sanitize(folder.Path, 260), string.Join(", ", folder.Who)),
                Why = "Any account on this PC, including a separate AI account, can change files here.",
                Fix = "Close it to a separate AI account with a Deny rule for that account's group, and open only the project folders it needs." + HowTo,
                Scope = ConfigScope.Machine,
            });
        }

        return findings;
    }

    /// <summary>The card at the top of the Agents tab; its folders are the ones every account can change.</summary>
    public static AgentCard Card(AccountFacts facts)
    {
        ArgumentNullException.ThrowIfNull(facts);
        var level = Level(facts);
        var account = facts.IsAdmin switch { true => "an administrator", false => "a standard account", _ => "an account whose type couldn't be read" };
        var running = facts.Elevated.Count switch
        {
            0 => "No agent is running as administrator.",
            1 => $"{Agents.CrossAgentRules.Display(facts.Elevated[0].Agent)} is running as administrator right now.",
            var n => $"{n} agents are running as administrator right now.",
        };
        var runAs = facts.RunAsAdmin.Count == 0 ? string.Empty : $" {string.Join(", ", facts.RunAsAdmin.Select(r => Path.GetFileName(r.Program)).Distinct(StringComparer.OrdinalIgnoreCase))} always run{(facts.RunAsAdmin.Count == 1 ? "s" : string.Empty)} as administrator.";
        var why = $"You're {account}. {facts.Uac.Text}. {running}{runAs}";

        List<AgentChip> chips =
        [
            new($"Account: {(facts.IsAdmin == true ? "administrator" : facts.IsAdmin == false ? "standard" : "can't tell")}", facts.IsAdmin == true ? AgentLevel.SomeFreedom : facts.IsAdmin == false ? AgentLevel.AsksFirst : AgentLevel.CantTell),
            new($"UAC: {(facts.Uac.Off ? "off" : facts.Uac.AdministratorProtection ? "Administrator Protection" : facts.Uac.Strict ? "always notify" : "default or lower")}", facts.Uac.Off ? AgentLevel.FullControl : facts.Uac.Strict || facts.Uac.AdministratorProtection ? AgentLevel.AsksFirst : AgentLevel.ALotOfFreedom),
            new($"Agents as admin: {(facts.Elevated.Count + facts.RunAsAdmin.Count == 0 ? "none" : (facts.Elevated.Count + facts.RunAsAdmin.Count).ToString(System.Globalization.CultureInfo.InvariantCulture))}", facts.Elevated.Count + facts.RunAsAdmin.Count == 0 ? AgentLevel.AsksFirst : AgentLevel.FullControl),
            new($"Folders open to every account: {facts.OpenFolders.Count}", facts.OpenFolders.Count == 0 ? AgentLevel.AsksFirst : AgentLevel.SomeFreedom),
        ];

        var note = "Agent permissions decide when an AI asks; your Windows account decides what a command can do once it runs."
            + (facts.Links.Count > 0 ? " " + string.Join(" ", facts.Links.Select(l => l.Text + ".")) : string.Empty)
            + (facts.NotChecked.Count > 0 ? " " + string.Join(" ", facts.NotChecked) : string.Empty);
        // F14 calm card: "Administrator. UAC always asks. 14 folders open to every account."
        var admins = facts.Elevated.Count + facts.RunAsAdmin.Count;
        var brief = string.Join(" ", new[]
        {
            facts.Elevated.Count > 0 ? running : null,
            facts.IsAdmin switch { true => "Administrator.", false => "Standard account.", _ => "Account type unknown." },
            facts.Uac.Brief + ".",
            facts.OpenFolders.Count switch { 0 => "No folders open to every account.", 1 => "1 folder open to every account.", var n => $"{n} folders open to every account." },
        }.Where(t => t is not null));
        List<AgentChip> listChips =
        [
            admins == 0 ? new AgentChip("No agent runs as admin", AgentLevel.AsksFirst) : new AgentChip(admins == 1 ? "1 agent runs as admin" : $"{admins} agents run as admin", AgentLevel.FullControl),
            facts.OpenFolders.Count == 0 ? new AgentChip("No open folders", AgentLevel.AsksFirst)
                : new AgentChip(facts.OpenFolders.Count == 1 ? "1 open folder" : $"{facts.OpenFolders.Count} open folders", AgentLevel.ALotOfFreedom),
        ];

        return new AgentCard(AgentKind.WindowsAccount, Name, "Windows", level, why, chips)
        {
            Brief = brief,
            ListChips = listChips,
            Note = note,
            MainLevel = level,
            Folders = [.. facts.OpenFolders.Select(f => new AgentFolder(f.Path, AgentLevel.SomeFreedom, $"Any account on this PC, including a separate AI account, can change files here ({string.Join(", ", f.Who)})")
            {
                SetsItsOwn = true,
                OwnLevel = AgentLevel.SomeFreedom,
                PillOverride = "Open to every account",
            })],
        };
    }
}
