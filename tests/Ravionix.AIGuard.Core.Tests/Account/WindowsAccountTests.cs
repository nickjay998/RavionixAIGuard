using System.Security.AccessControl;
using System.Security.Principal;
using Ravionix.AIGuard.Core.Account;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Processes;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Ravionix.AIGuard.Core.Watch;
using Ravionix.AIGuard.Native;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Account;

/// <summary>
/// F12: "Your Windows account", the card at the top of the Agents tab. Red when an agent runs (or is set to run) as
/// administrator; orange for an administrator whose UAC asks less than "always notify"; yellow for an administrator
/// with strict UAC; green for a standard account. Folders open to every account are a Medium finding and a note,
/// never the level. Nothing is changed: every fix is a step the user runs.
/// </summary>
public sealed class WindowsAccountTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private static readonly UacState AlwaysNotify = new(1, 2, 1, null);
    private static readonly UacState Default = new(1, 5, 1, null);

    private static AccountFacts Facts(bool? admin, UacState uac, IReadOnlyList<RunAsAdmin>? runAs = null, IReadOnlyList<OpenFolder>? open = null, IReadOnlyList<ElevatedAgent>? elevated = null) =>
        new(@"PC\someone", admin, uac, runAs ?? [], open ?? [], elevated ?? []);

    [Fact]
    public void TheLevelFollowsTheAccountNotTheFolders()
    {
        var open = new[] { new OpenFolder(@"D:\", ["Authenticated Users"]) };

        AccountRules.Level(Facts(false, Default, open: open)).ShouldBe(AgentLevel.AsksFirst);
        AccountRules.Level(Facts(true, AlwaysNotify, open: open)).ShouldBe(AgentLevel.SomeFreedom);
        AccountRules.Level(Facts(true, Default)).ShouldBe(AgentLevel.ALotOfFreedom);
        AccountRules.Level(Facts(true, new UacState(0, 0, 0, null))).ShouldBe(AgentLevel.ALotOfFreedom);
        AccountRules.Level(Facts(true, new UacState(1, 5, 1, 2))).ShouldBe(AgentLevel.SomeFreedom, "Administrator Protection counts as strict");
        AccountRules.Level(Facts(null, Default)).ShouldBe(AgentLevel.CantTell);
        AccountRules.Level(Facts(false, AlwaysNotify, elevated: [new ElevatedAgent(AgentKind.ClaudeCode, "claude.exe", 7, false)])).ShouldBe(AgentLevel.FullControl);
        AccountRules.Level(Facts(true, AlwaysNotify, runAs: [new RunAsAdmin(@"C:\Tools\Cursor.exe", PolicyHive.CurrentUser)])).ShouldBe(AgentLevel.FullControl);
    }

    [Theory]
    [InlineData(0, 2, 1, null, "UAC is off: programs get administrator rights without asking")]
    [InlineData(1, 0, 1, null, "UAC never asks: programs get administrator rights without asking")]
    [InlineData(1, 2, 1, null, "UAC always asks, on the secure screen")]
    [InlineData(1, 2, 0, null, "UAC always asks, but not on the secure screen")]
    [InlineData(1, 5, 1, null, "UAC asks only for programs that aren't part of Windows (the default)")]
    [InlineData(1, null, null, null, "UAC asks only for programs that aren't part of Windows (the default)")]
    [InlineData(1, 5, 1, 2, "Administrator Protection is on: admin rights need Windows Hello each time")]
    public void UacIsSaidInPlainWords(int? lua, int? consent, int? secure, int? mode, string text)
    {
        var uac = new UacState(lua, consent, secure, mode);

        uac.Text.ShouldBe(text);
        uac.Strict.ShouldBe(lua == 1 && consent is 1 or 2 && secure != 0);
    }

    [Fact]
    public void UacIsReadFromThePolicyKeyOnly()
    {
        var registry = new FakePolicyRegistry();
        registry.SetDword(PolicyHive.LocalMachine, AccountRules.UacKey, "EnableLUA", 1);
        registry.SetDword(PolicyHive.LocalMachine, AccountRules.UacKey, "ConsentPromptBehaviorAdmin", 2);
        registry.SetDword(PolicyHive.LocalMachine, AccountRules.UacKey, "PromptOnSecureDesktop", 1);

        var uac = AccountRules.ReadUac(registry);

        uac.ShouldBe(new UacState(1, 2, 1, null));
        uac.Strict.ShouldBeTrue();
        registry.Reads.ShouldAllBe(r => r.StartsWith(@"HKLM\" + AccountRules.UacKey, StringComparison.Ordinal));
    }

    [Fact]
    public void RunAsAdminIsFoundOnlyForAgentsAndTheProgramsThatStartThem()
    {
        var registry = new FakePolicyRegistry();
        registry.SetString(PolicyHive.CurrentUser, AccountRules.LayersKey, @"C:\Users\someone\AppData\Local\Programs\cursor\Cursor.exe", "~ RUNASADMIN");
        registry.SetString(PolicyHive.LocalMachine, AccountRules.LayersKey, @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "~ HIGHDPIAWARE RUNASADMIN");
        registry.SetString(PolicyHive.CurrentUser, AccountRules.LayersKey, @"C:\Games\game.exe", "~ RUNASADMIN");
        registry.SetString(PolicyHive.CurrentUser, AccountRules.LayersKey, @"C:\Tools\Code.exe", "~ HIGHDPIAWARE");
        registry.SetString(PolicyHive.CurrentUser, AccountRules.LayersKey, @"C:\Tools\node.exe", "~ RUNASADMINISTRATOR");

        var found = AccountRules.ReadRunAsAdmin(registry);

        found.Select(f => Path.GetFileName(f.Program)).ShouldBe(["Cursor.exe", "powershell.exe"]);
        found[1].Where.ShouldBe(@"HKLM\" + AccountRules.LayersKey);
    }

    [Fact]
    public void EachFactIsAFindingWithItsLocationReasonAndAFixTheUserRuns()
    {
        var facts = Facts(
            true,
            Default,
            runAs: [new RunAsAdmin(@"C:\Tools\Cursor.exe", PolicyHive.CurrentUser)],
            open: [new OpenFolder(@"D:\", ["Authenticated Users", "Users"])],
            elevated: [new ElevatedAgent(AgentKind.ClaudeCode, @"C:\Users\someone\.local\bin\claude.exe", 42, true)]);

        var findings = AccountRules.Findings(facts);

        findings.Select(f => (f.RuleId, f.Severity)).ShouldBe(
        [
            ("ACCOUNT-AGENT-ELEVATED", Severity.High),
            ("ACCOUNT-RUNASADMIN", Severity.High),
            ("ACCOUNT-UAC-WEAK", Severity.Medium),
            ("ACCOUNT-ADMIN", Severity.Info),
            ("ACCOUNT-FOLDER-OPEN", Severity.Medium),
        ]);
        findings.ShouldAllBe(f => f.Agent == AgentKind.WindowsAccount && f.Location.Path.Length > 0 && f.Why.Length > 0 && f.Fix.Contains("AI Guard never runs them"));
        findings[0].Confidence.ShouldBe(Confidence.Inferred, "an unreadable token is only how an elevated process looks");
        findings[0].Location.Key.ShouldBe("process 42");
        findings[4].Why.ShouldBe("Any account on this PC, including a separate AI account, can change files here.");
        findings[4].Location.Key.ShouldBe("Authenticated Users, Users");
    }

    [Fact]
    public void AStandardAccountWithStrictUacHasNoFindings()
    {
        AccountRules.Findings(Facts(false, AlwaysNotify)).ShouldBeEmpty();
        AccountRules.Findings(Facts(true, AlwaysNotify)).Select(f => f.RuleId).ShouldBe(["ACCOUNT-ADMIN"]);
    }

    [Fact]
    public void TheAccountCardComesFirstWithItsOpenFoldersAsRows()
    {
        _tree.InstallProgram(AgentKind.ClaudeCode);
        _tree.Account = new FixedProbe(Facts(true, AlwaysNotify, open: [new OpenFolder(@"E:\", ["Authenticated Users"])]));

        var result = _tree.ScanMachine();
        var cards = AgentLevels.Build(result).Cards;

        cards[0].Agent.ShouldBe(AgentKind.WindowsAccount);
        cards[0].Name.ShouldBe("Your Windows account");
        cards[0].Level.ShouldBe(AgentLevel.SomeFreedom);
        cards[0].Why.ShouldBe("You're an administrator. UAC always asks, on the secure screen. No agent is running as administrator.");
        cards[0].Folders.Single().PillText.ShouldBe("Open to every account");
        cards.Skip(1).ShouldContain(c => c.Agent == AgentKind.ClaudeCode);
        result.AccountFindings.Select(f => f.RuleId).ShouldBe(["ACCOUNT-ADMIN", "ACCOUNT-FOLDER-OPEN"]);
        result.AllFindings.ShouldContain(f => f.RuleId == "ACCOUNT-FOLDER-OPEN");
    }

    /// <summary>F12.1: a linked top-level folder is not followed; the card and page say where it points.</summary>
    [Fact]
    public void ALinkedFolderIsShownWithWhereItPoints()
    {
        _tree.Account = new FixedProbe(Facts(true, AlwaysNotify) with
        {
            Links = [new FolderLink(@"C:\AI-PROJECTS", @"E:\AI-PROJECTS", true), new FolderLink(@"C:\Elsewhere", @"\\server\share", false)],
        });
        var result = _tree.ScanMachine();

        var card = AgentLevels.Build(result).Cards[0];
        card.Note!.ShouldContain(@"C:\AI-PROJECTS is a link to E:\AI-PROJECTS (checked there).");
        card.Note!.ShouldContain(@"C:\Elsewhere is a link to \\server\share (not followed).");
        AccountPages.Page(result, null).Sections[0].Lines.Select(l => l.Text).ShouldContain(@"C:\AI-PROJECTS is a link to E:\AI-PROJECTS (checked there)");
        result.AccountFindings.ShouldNotContain(f => f.RuleId == "ACCOUNT-FOLDER-OPEN");
    }

    /// <summary>F14c calm card (Advisor): one short sentence and two chips; the full why stays for the details.</summary>
    [Fact]
    public void TheCalmCardSaysItInOneSentenceAndTwoChips()
    {
        var card = AccountRules.Card(Facts(true, AlwaysNotify, open: [new OpenFolder(@"D:\", ["Authenticated Users"]), new OpenFolder(@"E:\", ["Users"])]));

        card.Brief.ShouldBe("Administrator. UAC always asks. 2 folders open to every account.");
        card.ListChips!.Select(c => (c.Text, c.Tone)).ShouldBe([("No agent runs as admin", AgentLevel.AsksFirst), ("2 open folders", AgentLevel.ALotOfFreedom)]);
        card.Why.ShouldStartWith("You're an administrator.");

        var elevated = AccountRules.Card(Facts(false, Default, elevated: [new ElevatedAgent(AgentKind.ClaudeCode, "claude.exe", 7, false)]));
        elevated.Brief.ShouldBe("Claude Code is running as administrator right now. Standard account. UAC asks for some programs. No folders open to every account.");
        elevated.ListChips![0].ShouldBe(new AgentChip("1 agent runs as admin", AgentLevel.FullControl));
    }

    [Theory]
    [InlineData("Anyone in the WhatsApp groups it's in can message it (2 groups set up)", "Anyone in 2 WhatsApp groups can message it")]
    [InlineData("Anyone in the Telegram groups it's in can message it (1 group set up)", "Anyone in 1 Telegram group can message it")]
    [InlineData("Anyone in the Slack groups it's in can message it", "Anyone in the Slack groups can message it")]
    [InlineData("Anyone can message it directly on Discord", "Anyone can message it directly on Discord")]
    public void OpenClawsReachIsShortenedForTheCard(string reach, string brief)
    {
        AgentLevels.ShortReach(reach).ShouldBe(brief);
    }

    [Fact]
    public void WithoutAProbeThereIsNoAccountCard()
    {
        _tree.InstallProgram(AgentKind.ClaudeCode);

        var result = _tree.ScanMachine();

        result.Account.ShouldBeNull();
        AgentLevels.Build(result).Cards.ShouldNotContain(c => c.Agent == AgentKind.WindowsAccount);
    }

    [Fact]
    public void HowToShowsCommandsToCopyForTheFoldersFoundAndRunsNothing()
    {
        _tree.Account = new FixedProbe(Facts(true, Default, open: [new OpenFolder(@"D:\", ["Authenticated Users"]), new OpenFolder(@"C:\temp", ["Users"])]));
        var result = _tree.ScanMachine();

        var page = AccountPages.Page(result, null);

        page.Title.ShouldBe("Your Windows account: how to");
        page.TrustNote!.ShouldContain("never runs these commands");
        var lines = page.Sections.SelectMany(s => s.Lines).Select(l => l.Text).ToList();
        lines.ShouldContain("net user ai-agent * /add");
        lines.ShouldContain(@"icacls D:\ /deny ""AI-Agents:(OI)(CI)F""");
        lines.ShouldContain(@"icacls C:\temp /deny ""AI-Agents:(OI)(CI)F""");
        lines.ShouldNotContain(l => l.Contains(@"\""", StringComparison.Ordinal), "a quoted root ends in \\\", which Windows reads as a quote");
        lines.ShouldContain(@"icacls D:\ /save C:\acl-backup\D-root.acl");
        lines.ShouldContain("Move UAC to Always notify");
        page.Sections.SelectMany(s => s.Lines).Where(l => l.Text.Contains("/deny", StringComparison.Ordinal)).ShouldAllBe(l => l.Note!.Contains("Undo: icacls"));

        lines.ShouldContain(@"New folders made at the top of C:\ start open to every account");

        var folder = AccountPages.Page(result, @"C:\temp");
        folder.Title.ShouldBe("Open to every account: temp");
        folder.Sections.SelectMany(s => s.Lines).Select(l => l.Text).ShouldContain(@"icacls C:\temp /deny ""AI-Agents:(OI)(CI)F""");
    }

    [Fact]
    public void AnAgentStartedAsAdministratorIsAWatchAlert()
    {
        var claude = new RunningProcess(50, 10, "claude.exe", null);
        var shell = new RunningProcess(10, 1, "pwsh.exe", null);
        var read = new LaunchRead(LaunchStatus.Read, LaunchFlags.Read(AgentKind.ClaudeCode, [])) { Elevation = Elevation.ProbablyElevated };

        var rises = LaunchTracker.Rises([claude], [shell, claude], new FixedRead(read), out _);

        var rise = rises.ShouldHaveSingleItem();
        rise.Key.ShouldBe("elevated|ClaudeCode");
        rise.Title.ShouldBe("Claude Code was started as administrator");
        rise.Level.ShouldBe(AgentLevel.FullControl);
        rise.Why.ShouldContain("Likely");

        LaunchTracker.Rises([claude], [shell, claude], new FixedRead(read with { Elevation = Elevation.NotElevated }), out _).ShouldBeEmpty();
    }

    /// <summary>The real probe on a folder this test opens to Everyone, and one it leaves alone.</summary>
    [Fact]
    public void TheProbeFindsAFolderEveryAccountCanChange()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var open = _tree.Dir("open-drive");
        var closed = _tree.Dir("closed-drive");
        var info = new DirectoryInfo(open);
        var security = info.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.Modify, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        info.SetAccessControl(security);
        var environment = _tree.Environment with { FixedDrives = [open, closed], WindowsDirectory = string.Empty };
        var elevated = new LaunchRead(LaunchStatus.Read, LaunchFlags.Read(AgentKind.Codex, [])) { Elevation = Elevation.Elevated };

        var facts = new WindowsAccountProbe(environment, new FakePolicyRegistry(), new FixedRead(elevated)).Read([new RunningProcess(9, 1, "codex.exe", @"C:\Tools\codex.exe")], CancellationToken.None);

        facts.OpenFolders.ShouldHaveSingleItem().ShouldBe(new OpenFolder(open, ["Everyone"]), new OpenFolderComparer());
        facts.Elevated.ShouldHaveSingleItem().ShouldBe(new ElevatedAgent(AgentKind.Codex, @"C:\Tools\codex.exe", 9, false));
        facts.IsAdmin.ShouldNotBeNull();
        facts.UserName.ShouldBe(WindowsIdentity.GetCurrent().Name);
    }

    /// <summary>
    /// A Windows drive root's default rules: Authenticated Users may create folders there (AppendData) and get Modify
    /// on what is made inside (inherit-only). Nobody can change a file in the root itself, so it is not open.
    /// </summary>
    [Fact]
    public void ADriveRootWhereOthersCanOnlyCreateFoldersIsNotOpen()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var root = _tree.Dir("like-c-root");
        var info = new DirectoryInfo(root);
        var security = info.GetAccessControl();
        var users = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
        security.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.AppendData, InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.Modify, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly, AccessControlType.Allow));
        info.SetAccessControl(security);
        var environment = _tree.Environment with { FixedDrives = [root], WindowsDirectory = string.Empty };

        var facts = new WindowsAccountProbe(environment, new FakePolicyRegistry(), new FixedRead(LaunchRead.Skipped)).Read([], CancellationToken.None);

        facts.OpenFolders.ShouldBeEmpty();
        facts.Elevated.ShouldBeEmpty();
    }

    private sealed class OpenFolderComparer : IEqualityComparer<OpenFolder>
    {
        public bool Equals(OpenFolder? x, OpenFolder? y) => x is not null && y is not null && x.Path == y.Path && x.Who.SequenceEqual(y.Who);

        public int GetHashCode(OpenFolder obj) => obj.Path.GetHashCode(StringComparison.Ordinal);
    }

    private sealed class FixedProbe(AccountFacts facts) : IAccountProbe
    {
        public AccountFacts Read(IReadOnlyList<RunningProcess> processes, CancellationToken cancellationToken) => facts;
    }

    private sealed class FixedRead(LaunchRead read) : ILaunchReader
    {
        public LaunchRead Read(int processId, string image, string? parentImage) => read;
    }
}
