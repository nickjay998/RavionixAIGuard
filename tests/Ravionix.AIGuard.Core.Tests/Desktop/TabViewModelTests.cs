using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Ravionix.AIGuard.Desktop;
using Ravionix.AIGuard.Desktop.ViewModels;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// M6e F5: the tabs (Permissions is called Agents and Problems is called Findings since F6), driven without a window. Permissions are spelled out per agent with the file
/// each answer comes from, and offer only the existing one-click fixes (A1, A2) and Harden. The add-on
/// list is the full inventory with a badge for its problems; "Turn off" exists only where a one-click fix
/// does (A3, A4), and turning back on is only the Undo of that fix. The top actions go to where each
/// problem can be dealt with.
/// </summary>
public sealed class TabViewModelTests : IDisposable
{
    private readonly FixtureTree _tree = new();
    private readonly Answers _confirm = new();

    public void Dispose() => _tree.Dispose();

    private string UserSettings => Path.Combine(_tree.ClaudeDir, "settings.json");

    private MainViewModel Model(params string[] projects) => new(
        new Scan(_tree, projects), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System,
        new SettingsFixService(_tree.Environment, TimeProvider.System), _confirm);

    private void InstallPlugin(string id = "helper@market")
    {
        var name = id.Split('@')[0];
        var install = Path.Combine(_tree.ClaudeDir, "plugins", "cache", "market", name, "1.0.0");
        _tree.Write(Path.Combine(_tree.ClaudeDir, "plugins", "installed_plugins.json"),
            $"{{\"version\":2,\"plugins\":{{\"{id}\":[{{\"scope\":\"user\",\"installPath\":{System.Text.Json.JsonSerializer.Serialize(install)},\"version\":\"1.0.0\"}}]}}}}");
        _tree.Write(Path.Combine(install, "hooks", "hooks.json"), "{\"hooks\":{\"PostToolUse\":[{\"matcher\":\"Edit\",\"hooks\":[{\"type\":\"command\",\"command\":\"${CLAUDE_PLUGIN_ROOT}/fmt.sh\"}]}]}}");
        _tree.Write(Path.Combine(install, "skills", "fmt", "SKILL.md"), "---\nname: fmt\ndescription: Formats code.\n---\nFormat the file.\n");
    }

    [Fact]
    public async Task PermissionsArePlainRowsWithTheirFileAndOnlyTheSafeFixes()
    {
        _tree.Write(UserSettings, "{\n  \"skipDangerousModePermissionPrompt\": true,\n  \"permissions\": {\n    \"defaultMode\": \"bypassPermissions\",\n    \"allow\": [\"Bash\", \"WebFetch(domain:example.com)\"],\n    \"deny\": [\"Read(~/.ssh/**)\"]\n  }\n}\n");
        var vm = Model();
        await vm.ScanAsync();

        var claude = vm.PermissionGroups[0];
        claude.Name.ShouldBe("Claude Code");
        claude.IsClaudeCode.ShouldBeTrue();
        var rows = claude.Rows.ToDictionary(r => r.Label);

        rows["Default mode"].StateText.ShouldBe("Allow");
        rows["Default mode"].Answer.ShouldBe("Never asks (bypassPermissions)");
        rows["Default mode"].Source.ShouldBe("From: " + UserSettings);
        rows["Default mode"].HasFix.ShouldBeTrue("A1");
        rows["Default mode"].HasProblem.ShouldBeTrue();

        rows["Warning before bypass mode"].Answer.ShouldBe("Skipped");
        rows["Warning before bypass mode"].HasFix.ShouldBeTrue("A2");

        rows["Bypass mode"].Answer.ShouldBe("Can be turned on");
        rows["Run commands"].StateText.ShouldBe("Allow");
        rows["Edit files"].Answer.ShouldBe("Not set (bypass mode allows it)");
        rows["Read files"].Detail.ShouldContain("Denied: Read(~/.ssh/**)");
        rows["Use the web"].Detail.ShouldContain("Allowed: WebFetch(domain:example.com)");
        rows["Use the web"].HasFix.ShouldBeFalse("no general permission editing");
        rows["Run commands"].HasFix.ShouldBeFalse("no general permission editing");
        claude.Rows.Count(r => r.HasFix).ShouldBe(2);

        rows["Default mode"].FixCommand!.Execute(null);
        _confirm.Asked.Single().ShouldContain("\"default\"", customMessage: "the change is shown before it is made");
        File.ReadAllText(UserSettings).ShouldContain("\"defaultMode\": \"default\"");
        rows["Default mode"].FixCommand!.CanExecute(null).ShouldBeFalse("done once");
        vm.Fixes.ShouldHaveSingleItem();
    }

    /// <summary>
    /// With no defaultMode, recent Claude Code starts in auto mode, and Manual only when auto mode is turned off
    /// (https://code.claude.com/docs/en/permission-modes). An ask rule still asks in bypass mode.
    /// </summary>
    [Fact]
    public void AnUnsetModeIsNotCalledManualUnlessAutoModeIsTurnedOff()
    {
        _tree.Write(UserSettings, "{\"permissions\": {\"ask\": [\"Bash\"]}}");
        var rows = PermissionSummary.Build(_tree.ScanMachine())[0].Rows.ToDictionary(r => r.Id);
        rows["mode"].State.ShouldBe(PermissionState.NotSet, "the version is unknown here");
        rows["mode"].Answer.ShouldContain("auto mode on Claude Code 2.1.283 and later");
        rows["edit"].Answer.ShouldBe("Not set (asks, or auto mode decides)");
        rows["run"].Answer.ShouldBe("Ask");

        _tree.Write(UserSettings, "{\"permissions\": {\"disableAutoMode\": \"disable\"}}");
        PermissionSummary.Build(_tree.ScanMachine())[0].Rows.Single(r => r.Id == "mode").Answer.ShouldBe("Not set: Manual, asks first (auto mode is turned off)");

        _tree.Write(UserSettings, "{\"permissions\": {\"defaultMode\": \"bypassPermissions\", \"ask\": [\"Bash\"]}}");
        var bypass = PermissionSummary.Build(_tree.ScanMachine())[0].Rows.ToDictionary(r => r.Id);
        bypass["run"].Answer.ShouldBe("Ask", "ask rules are not auto-approved in any mode");
        bypass["edit"].Answer.ShouldBe("Not set (bypass mode allows it)");
    }

    [Fact]
    public async Task SayingNoOnAPermissionRowChangesNothing()
    {
        var original = "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}";
        _tree.Write(UserSettings, original);
        var vm = Model();
        await vm.ScanAsync();
        _confirm.Answer = false;

        vm.PermissionGroups[0].Rows.Single(r => r.Label == "Default mode").FixCommand!.Execute(null);

        File.ReadAllText(UserSettings).ShouldBe(original);
        vm.Fixes.ShouldBeEmpty();
    }

    [Fact]
    public async Task OtherAgentsAreReadOnly()
    {
        _tree.Write(Path.Combine(_tree.Home, ".codex", "config.toml"), "approval_policy = \"never\"\n[mcp_servers.db]\ncommand = \"node\"\nargs = [\"db.js\"]\n");
        var vm = Model();
        await vm.ScanAsync();

        var codex = vm.PermissionGroups.Single(g => g.Name == "Codex");
        codex.Note.ShouldContain("Read only");
        codex.Rows.ShouldAllBe(r => !r.HasFix);
        codex.Rows.Single(r => r.Label == "Tool servers").Answer.ShouldBe("1 set up");
        vm.AddOns.ShouldContain(a => a.AgentName == "Codex" && a.Type == "Tool server" && a.Name == "db" && !a.CanTurnOff);
    }

    [Fact]
    public async Task AnAddOnShowsItsProblemsAndAPluginCanBeTurnedOffAndBackOnOnlyByUndo()
    {
        InstallPlugin();
        _tree.Write(UserSettings, "{\n  \"model\": \"opus\"\n}\n");
        var vm = Model();
        await vm.ScanAsync();

        var plugin = vm.AddOns.Single(a => a.Type == "Plugin");
        plugin.Name.ShouldBe("helper@market 1.0.0");
        plugin.Status.ShouldBe("On");
        plugin.HasProblems.ShouldBeTrue();
        plugin.Badge.ShouldStartWith("!");
        plugin.CanTurnOff.ShouldBeTrue();
        plugin.TurnOffText.ShouldContain("\"helper@market\": false");
        plugin.HowTo.ShouldContain("undo that fix");

        var skill = vm.AddOns.Single(a => a.Type == "Skill");
        skill.Source.ShouldBe("From the helper plugin");
        skill.CanTurnOff.ShouldBeFalse();
        vm.AddOns.Single(a => a.Type == "Automatic programs").Name.ShouldBe("helper plugin: 1 program that starts on its own");
        vm.AddOns.Select(a => a.Type).ShouldBe(["Plugin", "Skill", "Automatic programs"], "what can do the most first");

        plugin.TurnOffCommand!.Execute(null);
        File.ReadAllText(UserSettings).ShouldContain("\"helper@market\": false");
        plugin.TurnOffCommand!.CanExecute(null).ShouldBeFalse("there is no turn-on button; Undo is the way back");
        typeof(AddOnViewModel).GetProperties().ShouldNotContain(p => p.Name.Contains("TurnOn", StringComparison.Ordinal));

        vm.SelectedFix = vm.Fixes.Single();
        vm.UndoCommand.Execute(null);
        File.ReadAllText(UserSettings).ShouldBe("{\n  \"model\": \"opus\"\n}\n");
    }

    /// <summary>F9: a project folder's tool server is turned off for you in its local settings, like any other fix.</summary>
    [Fact]
    public async Task AProjectMcpServerCanBeTurnedOffInItsLocalSettings()
    {
        var project = _tree.Project("app");
        _tree.Write(Path.Combine(project, ".mcp.json"), "{\"mcpServers\": {\"db\": {\"command\": \"node\", \"args\": [\"db.js\"]}}}");
        _tree.Write(Path.Combine(project, ".claude", "settings.local.json"), "{\n  \"enableAllProjectMcpServers\": true\n}\n");
        var vm = Model(project);
        await vm.ScanAsync();

        var server = vm.AddOns.Single(a => a.Type == "Tool server" && a.Name == "db");
        server.Status.ShouldBe("On (approved)");
        server.CanTurnOff.ShouldBeTrue("F9: project folders get their fixes");
        vm.Items.Where(i => i.RuleId.StartsWith("CC-MCP-PROJECT", StringComparison.Ordinal)).ShouldAllBe(i => i.HasOneClickFix && !i.HasProjectNote);
    }

    [Fact]
    public async Task AUserMcpServerInTheGlobalConfigIsGuidedOnly()
    {
        _tree.Write(Path.Combine(_tree.Home, ".claude.json"), "{\"mcpServers\": {\"helper\": {\"command\": \"node\", \"args\": [\"h.js\"]}}}");
        var vm = Model();
        await vm.ScanAsync();

        var server = vm.AddOns.Single(a => a.Name == "helper");
        server.CanTurnOff.ShouldBeFalse();
        server.HowTo.ShouldContain("never edits");
    }

    [Fact]
    public async Task TopActionsGroupRepeatsAndGoWhereTheProblemCanBeDealtWith()
    {
        InstallPlugin();
        _tree.Write(UserSettings, "{\n  \"skipDangerousModePermissionPrompt\": true\n}\n");
        var vm = Model();
        await vm.ScanAsync();

        vm.TopActions.Count.ShouldBeInRange(1, 3);
        var plugin = vm.TopActions.Single(a => a.Text.StartsWith("Plugin starts a program on its own", StringComparison.Ordinal));
        plugin.Where.ShouldBe("Add-ons tab");
        plugin.ShowCommand.Execute(null);
        vm.SelectedTab.ShouldBe(MainViewModel.AddOnsTab);
        vm.SelectedAddOn!.Type.ShouldBe("Plugin");

        var warning = vm.TopActions.Single(a => a.Text.StartsWith("Claude Code can skip its safety warning", StringComparison.Ordinal));
        warning.Where.ShouldBe("Agents tab");
        warning.ShowCommand.Execute(null);
        vm.SelectedTab.ShouldBe(MainViewModel.AgentsTab);

        vm.OverviewNote.ShouldContain("on the Findings tab");
    }

    /// <summary>F12.1 (Advisor): the open folders are one Overview item that opens the account card; each stays a finding.</summary>
    [Fact]
    public async Task OpenFoldersAreOneOverviewItemThatOpensTheAccountCard()
    {
        _tree.Account = new FixedProbe(new Core.Account.AccountFacts(
            @"PC\someone", false, new Core.Account.UacState(1, 2, 1, null), [], [new(@"D:\", ["Authenticated Users"]), new(@"E:\", ["Authenticated Users"]), new(@"C:\temp", ["Users"])], []));
        var vm = Model();
        await vm.ScanAsync();

        var open = vm.TopActions.Single(a => a.Text == "3 folders any account can change");
        open.Where.ShouldBe("Agents tab");
        open.ShowCommand.Execute(null);
        vm.SelectedTab.ShouldBe(MainViewModel.AgentsTab);
        vm.OpenAgent!.IsAccount.ShouldBeTrue();
        // F26: one item for the rule, every folder listed in it.
        vm.Items.Single(i => i.RuleId == "ACCOUNT-FOLDER-OPEN").Places.Count.ShouldBe(3);
    }

    private sealed class FixedProbe(Core.Account.AccountFacts facts) : Core.Account.IAccountProbe
    {
        public Core.Account.AccountFacts Read(IReadOnlyList<Core.Processes.RunningProcess> processes, CancellationToken cancellationToken) => facts;
    }

    [Fact]
    public async Task EveryTabIsEmptyBeforeAScanAndFilledAfter()
    {
        InstallPlugin();
        var vm = Model();
        vm.PermissionGroups.ShouldBeEmpty();
        vm.AddOns.ShouldBeEmpty();
        vm.TopActions.ShouldBeEmpty();

        await vm.ScanAsync();
        vm.PermissionGroups.ShouldNotBeEmpty();
        vm.AddOns.ShouldNotBeEmpty();
        vm.AddOns[0].AgentName.ShouldBe("Claude Code", "Claude Code first");
    }

    [Fact]
    public void TheSummariesHoldNoFullSecret()
    {
        var fake = new FakeSecrets(41);
        var (result, keys, _) = Secrets.SecretsAcceptanceTests.PlantNineKeys(_tree, fake);

        var text = string.Join("\n", PermissionSummary.Build(result).SelectMany(a => a.Rows).Select(r => $"{r.Answer} {r.Detail} {r.Source}"))
            + string.Join("\n", AddOnInventory.Build(result).Select(e => $"{e.Name} {e.Source} {e.Status}"));
        foreach (var key in keys)
        {
            text.ShouldNotContain(key);
        }
    }

    private sealed class Answers : IConfirmService
    {
        public bool Answer { get; set; } = true;

        public List<string> Asked { get; } = [];

        public bool Confirm(string title, string message)
        {
            Asked.Add(message);
            return Answer;
        }
    }

    private sealed class Scan(FixtureTree tree, string[] projects) : IScanService
    {
        public ScanEnvironment Environment => tree.Environment;

        MachineScanResult IScanService.Scan(CancellationToken cancellationToken) => tree.ScanMachine(projects);
    }

    private sealed class NoClipboard : IClipboardService
    {
        public void SetText(string text)
        {
        }
    }

    private sealed class NoSave : ISaveFileService
    {
        public string? AskForHtmlPath(string suggestedFileName) => null;
    }

    private sealed class NoWriter : IReportFileWriter
    {
        public void Write(string path, string text) => throw new InvalidOperationException("not used");
    }

    private sealed class NoOpener : IFileLocationOpener
    {
        public (bool Opened, string? Reason) TryOpen(string path) => (false, "not used");
    }
}
