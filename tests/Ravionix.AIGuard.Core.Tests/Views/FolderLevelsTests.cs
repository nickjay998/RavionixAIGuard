using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Views;

/// <summary>
/// F8 step 2: each folder an agent is set up in, with the level the agent really has when started there, and
/// one plain why. Rules from code.claude.com/docs/en/permission-modes and /permissions (checked 2026-10-19).
/// </summary>
public sealed class FolderLevelsTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private string UserSettings => Path.Combine(_tree.ClaudeDir, "settings.json");

    private void InstallClaude(string version) =>
        _tree.Write(
            Path.Combine(_tree.Environment.AppData, "npm", "node_modules", "@anthropic-ai", "claude-code", "package.json"),
            $"{{\"name\": \"@anthropic-ai/claude-code\", \"version\": \"{version}\"}}");

    private AgentCard Claude(params string[] projects) => AgentLevels.Build(_tree.ScanMachine(projects)).Cards.Single(c => c.Agent == AgentKind.ClaudeCode);

    private string Project(string name, string file, string json)
    {
        var project = _tree.Project(name);
        _tree.Write(Path.Combine(project, ".claude", file), json);
        return project;
    }

    [Fact]
    public void AWholeShellAllowYouClickedIsALotOfFreedomAndWaitsForYouToLeaveAutoMode()
    {
        InstallClaude("2.1.303");
        var shopFront = Project("ShopFront", "settings.local.json", "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");

        var folder = Claude(shopFront).Folders.ShouldHaveSingleItem();

        folder.Level.ShouldBe(AgentLevel.ALotOfFreedom);
        folder.Why.ShouldBe("Can run any command without asking once you leave auto mode (you allowed Bash(*)). You allowed these when Claude asked.");
        folder.SetsItsOwn.ShouldBeTrue();
    }

    [Fact]
    public void AWholeShellAllowRaisesAnAskFirstCardAndTheCardNamesTheFolder()
    {
        InstallClaude("2.1.303");
        _tree.Write(UserSettings, "{\"permissions\": {\"defaultMode\": \"default\"}}");
        var shopFront = Project("ShopFront", "settings.json", "{\"permissions\": {\"allow\": [\"Bash\"]}}");

        var card = Claude(shopFront);

        card.MainLevel.ShouldBe(AgentLevel.AsksFirst);
        card.Level.ShouldBe(AgentLevel.ALotOfFreedom);
        card.WorstBecause.ShouldBe($"Orange because of {shopFront}");
        card.Folders.Single().Why.ShouldBe("Can run any command without asking (you allowed Bash).");
    }

    [Fact]
    public void NarrowAllowsAreYellowAtMostAndNamedByTheirCommand()
    {
        InstallClaude("2.1.303");
        _tree.Write(UserSettings, "{\"permissions\": {\"defaultMode\": \"default\"}}");
        var app = Project("app", "settings.json", "{\"permissions\": {\"allow\": [\"Bash(npm install *)\", \"Bash(dotnet build:*)\", \"Bash(python -c *)\"]}}");

        var folder = Claude(app).Folders.Single();

        folder.Level.ShouldBe(AgentLevel.SomeFreedom, "even an allow the classifier calls dangerous stays yellow unless it covers the whole shell");
        folder.Why.ShouldBe("Allows 3 specific commands like npm install.");
    }

    [Fact]
    public void ADenyForTheShellBeatsAnyAllow()
    {
        InstallClaude("2.1.303");
        _tree.Write(UserSettings, "{\"permissions\": {\"defaultMode\": \"default\", \"deny\": [\"Bash\"]}}");
        var app = Project("app", "settings.local.json", "{\"permissions\": {\"allow\": [\"Bash(*)\", \"Bash(npm test)\"]}}");

        var folder = Claude(app).Folders.Single();

        folder.Level.ShouldBe(AgentLevel.AsksFirst);
        folder.Why.ShouldBe("Nothing here changes your main settings.");
    }

    [Fact]
    public void AFolderThatOnlyCarriesTheMainSettingsSaysSo()
    {
        InstallClaude("2.1.303");
        var plain = Project("plain", "settings.json", "{\"model\": \"opus\"}");

        var folder = Claude(plain).Folders.Single();

        folder.Level.ShouldBe(AgentLevel.ALotOfFreedom, "auto mode is the built-in start mode there too");
        folder.Why.ShouldBe("Nothing here changes your main settings.");
        folder.SetsItsOwn.ShouldBeFalse();
        folder.PillText.ShouldBe("Nothing extra", "F8.2a: not painted with the main auto mode");
        folder.PillLevel.ShouldBe(AgentLevel.CantTell);
    }

    [Fact]
    public void ANarrowAllowUnderAutoModeSaysAutoModeCarriesOver()
    {
        InstallClaude("2.1.303");
        var app = Project("app", "settings.local.json", "{\"permissions\": {\"allow\": [\"Bash(git status)\"]}}");

        var folder = Claude(app).Folders.Single();
        folder.Why.ShouldBe("Allows 1 specific command like git status. You allowed these when Claude asked. Plus your main auto mode.");
        folder.PillText.ShouldBe("Some freedom", "the pill is what the folder adds");
        folder.Level.ShouldBe(AgentLevel.ALotOfFreedom, "the real level, which sets the card's colour");
    }

    [Fact]
    public void AProjectHookStartsProgramsOnItsOwn()
    {
        InstallClaude("2.1.303");
        _tree.Write(UserSettings, "{\"permissions\": {\"defaultMode\": \"default\"}}");
        var app = Project("app", "settings.json", "{\"hooks\":{\"PostToolUse\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"fmt.cmd\"}]}]}}");

        var folder = Claude(app).Folders.Single();

        folder.Level.ShouldBe(AgentLevel.SomeFreedom);
        folder.Why.ShouldBe("Starts programs on its own when Claude Code works here.");
    }

    [Fact]
    public void FoldersAreListedWorstFirstThenByWhatTheyAdd()
    {
        InstallClaude("2.1.303");
        _tree.Write(UserSettings, "{\"permissions\": {\"defaultMode\": \"default\"}}");
        var plain = Project("a-plain", "settings.json", "{\"model\": \"opus\"}");
        var narrow = Project("b-narrow", "settings.json", "{\"permissions\": {\"allow\": [\"Bash(npm test)\"]}}");
        var wide = Project("c-wide", "settings.json", "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");

        Claude(plain, narrow, wide).Folders.Select(f => f.Path).ShouldBe([wide, narrow, plain]);
    }

    [Fact]
    public void AnotherAgentsFolderUsesItsOwnRulesAndCanSetTheCardsColour()
    {
        _tree.InstallProgram(AgentKind.Codex);
        _tree.Write(Path.Combine(_tree.Home, ".codex", "config.toml"), "model = \"gpt-5\"\n");
        var project = _tree.Project("risky");
        _tree.Write(Path.Combine(project, ".codex", "config.toml"), "approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n");

        var card = AgentLevels.Build(_tree.ScanMachine(project)).Cards.Single(c => c.Agent == AgentKind.Codex);

        card.MainLevel.ShouldBe(AgentLevel.SomeFreedom);
        card.Why.ShouldBe("Works freely inside your project folder. Asks before going outside it.", "a project's files no longer change the card's own why");
        card.Level.ShouldBe(AgentLevel.FullControl);
        card.WorstBecause.ShouldBe($"Red because of {project}");
        var folder = card.Folders.ShouldHaveSingleItem();
        folder.Level.ShouldBe(AgentLevel.FullControl);
        folder.Why.ShouldNotContain("A project's own settings do this.");
    }

    [Fact]
    public void AnAgentThatIsNotInstalledListsItsFoldersWithoutALevel()
    {
        var app = Project("app", "settings.local.json", "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");

        var card = Claude(app);

        card.NotInstalled.ShouldBeTrue();
        var folder = card.Folders.Single();
        folder.Level.ShouldBe(AgentLevel.CantTell);
        folder.Why.ShouldBe("Not installed, so nothing here applies.");
        card.WorstBecause.ShouldBeNull();
    }

    [Fact]
    public void ACopyOnAnotherDriveFoldsUnderItsOriginal()
    {
        InstallClaude("2.1.303");
        var e = _tree.Drive("E");
        var d = _tree.Drive("D");
        _tree.Write(Path.Combine(e, "AI", "Ravionix", ".claude", "settings.json"), "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}");
        _tree.Write(Path.Combine(d, "AI-backup", "Ravionix", ".claude", "settings.json"), "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}");

        var folders = AgentLevels.Build(_tree.ScanMachineFindingProjects()).Cards.Single(c => c.Agent == AgentKind.ClaudeCode).Folders;

        var folder = folders.ShouldHaveSingleItem("F8.2a: a copy folds under its original");
        folder.Path.ShouldBe(Path.Combine(e, "AI", "Ravionix"));
        folder.CopyOf.ShouldBeNull();
        folder.Copies.ShouldBe([Path.Combine(d, "AI-backup", "Ravionix")]);
        folder.Why.ShouldBe("Asks for bypass mode, but Claude Code ignores it here.");
    }

    [Theory]
    [InlineData("Bash(*)", "Bash(*)")]
    [InlineData("Bash", "Bash")]
    [InlineData("Bash(dotnet build:*)", "dotnet build")]
    [InlineData("Bash(npm install *)", "npm install")]
    [InlineData("Bash(curl sk-ant-api03-AAAA1111 https://x.example)", "curl")]
    [InlineData("Bash(TOKEN=abc123 deploy)", null)]
    [InlineData("Bash(C:\\tools\\run.exe)", null)]
    [InlineData("Read(~/.ssh/**)", null)]
    public void ACommandRuleIsShownOnlyByPlainCommandNames(string rule, string? shown) =>
        AgentLevels.Shown(rule).ShouldBe(shown);
}
