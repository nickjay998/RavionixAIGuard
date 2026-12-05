using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Views;

/// <summary>
/// F7: one card per agent found, with how much it can do without asking, from green ("Asks first") to red
/// ("Full control"), and grey ("Can't tell") when its settings are kept where the scan cannot read them. The
/// level is set by the riskiest thing the agent can do; a card never guesses green.
/// </summary>
public sealed class AgentLevelsTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private string Home => _tree.Home;

    private string AppData => _tree.Environment.AppData;

    private string UserSettings => Path.Combine(_tree.ClaudeDir, "settings.json");

    private AgentLevelsView Build(params string[] projects) => AgentLevels.Build(_tree.ScanMachine(projects));

    /// <summary>The card of an installed agent: its program is put in place first (F8).</summary>
    private AgentCard Card(AgentKind agent, params string[] projects)
    {
        _tree.InstallProgram(agent);
        return Build(projects).Cards.Single(c => c.Agent == agent);
    }

    private void InstallClaude(string version) =>
        _tree.Write(
            Path.Combine(AppData, "npm", "node_modules", "@anthropic-ai", "claude-code", "package.json"),
            $"{{\"name\": \"@anthropic-ai/claude-code\", \"version\": \"{version}\"}}");

    private void InstallHookPlugin(string name)
    {
        var install = Path.Combine(_tree.ClaudeDir, "plugins", "cache", "market", name, "1.0.0");
        _tree.Write(Path.Combine(install, "hooks", "hooks.json"), "{\"hooks\":{\"PostToolUse\":[{\"matcher\":\"Edit\",\"hooks\":[{\"type\":\"command\",\"command\":\"${CLAUDE_PLUGIN_ROOT}/fmt.sh\"}]}]}}");
    }

    private void RegisterPlugins(params string[] names)
    {
        var entries = names.Select(n =>
            $"\"{n}@market\":[{{\"scope\":\"user\",\"installPath\":{System.Text.Json.JsonSerializer.Serialize(Path.Combine(_tree.ClaudeDir, "plugins", "cache", "market", n, "1.0.0"))},\"version\":\"1.0.0\"}}]");
        _tree.Write(Path.Combine(_tree.ClaudeDir, "plugins", "installed_plugins.json"), $"{{\"version\":2,\"plugins\":{{{string.Join(",", entries)}}}}}");
    }

    [Fact]
    public void ClaudeCodeStartingInAutoModeHasALotOfFreedomAndSaysWhichPluginsRunCommands()
    {
        InstallClaude("2.1.303");
        InstallHookPlugin("fmt");
        InstallHookPlugin("lint");
        RegisterPlugins("fmt", "lint");
        _tree.Write(UserSettings, "{\"permissions\": {\"disableBypassPermissionsMode\": \"disable\", \"deny\": [\"Read(~/.ssh/**)\", \"Read(~/.aws/**)\", \"Read(//**/.env)\"]}}");

        var card = Card(AgentKind.ClaudeCode);

        card.Level.ShouldBe(AgentLevel.ALotOfFreedom);
        card.LevelText.ShouldBe("A lot of freedom");
        card.Name.ShouldBe("Claude Code");
        card.Kind.ShouldBe("Command-line agent");
        card.InstallText.ShouldBe($"Installed at {Path.Combine(AppData, "npm", "node_modules", "@anthropic-ai", "claude-code")} · v2.1.303");
        card.Why.ShouldBe("Starts in auto mode, so it acts on its own with safety checks. 2 plugins also run commands.");
        card.Chips.ShouldContain(new AgentChip("Run commands: auto, with checks", AgentLevel.ALotOfFreedom));
        card.Chips.ShouldContain(new AgentChip("Bypass mode: locked off", AgentLevel.AsksFirst));
        card.Chips.ShouldContain(new AgentChip("SSH keys, AWS, .env: blocked", AgentLevel.AsksFirst));
        card.Chips.ShouldContain(c => c.Text == "Tool servers: 0" && c.Tone == AgentLevel.CantTell);
        card.FixRuleId.ShouldBeNull("auto mode is Anthropic's default; v1 has no fix for it");
        card.CanHarden.ShouldBeFalse("bypass is locked off and the key files are denied, so Harden has nothing to add");
        card.Note.ShouldBe($"Auto mode is your choice in Claude Code's settings; {Product.DisplayName} can't change it yet.");
    }

    [Fact]
    public void BypassModeIsFullControlAndOffersTheExistingFix()
    {
        _tree.Write(UserSettings, "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}");

        var card = Card(AgentKind.ClaudeCode);

        card.Level.ShouldBe(AgentLevel.FullControl);
        card.LevelText.ShouldBe("Full control");
        card.Why.ShouldStartWith("Starts in bypass mode, so it never asks");
        card.Chips.ShouldContain(new AgentChip("Run commands: never asks", AgentLevel.FullControl));
        card.FixRuleId.ShouldBe("CC-MODE-BYPASS");
        card.CanHarden.ShouldBeTrue("bypass is not locked off");
        card.Note.ShouldBeNull();
    }

    /// <summary>F7.1: Harden is offered on a card whatever its colour, whenever it would add something.</summary>
    [Theory]
    [InlineData("{\"permissions\": {\"defaultMode\": \"default\"}}", true)]
    [InlineData("{\"permissions\": {\"defaultMode\": \"default\", \"disableBypassPermissionsMode\": \"disable\"}}", true)]
    [InlineData("{\"permissions\": {\"defaultMode\": \"default\", \"disableBypassPermissionsMode\": \"disable\", \"deny\": [\"Read(~/.ssh/**)\", \"Read(~/.aws/**)\", \"Read(//**/.env)\"]}}", false)]
    public void HardenIsOfferedOnlyWhenItWouldChangeSomething(string settings, bool expected)
    {
        _tree.Write(UserSettings, settings);
        var card = Card(AgentKind.ClaudeCode);
        card.Level.ShouldBe(AgentLevel.AsksFirst);
        card.CanHarden.ShouldBe(expected);
    }

    [Fact]
    public void SkippingTheBypassWarningIsFullControlUnlessBypassIsLockedOff()
    {
        _tree.Write(UserSettings, "{\"skipDangerousModePermissionPrompt\": true, \"permissions\": {\"defaultMode\": \"default\"}}");
        var card = Card(AgentKind.ClaudeCode);
        card.Level.ShouldBe(AgentLevel.FullControl);
        card.Why.ShouldContain("without its warning");
        card.Chips.ShouldContain(new AgentChip("Bypass warning: skipped", AgentLevel.FullControl));
        card.FixRuleId.ShouldBe("CC-SKIP-DANGER-PROMPT");

        _tree.Write(UserSettings, "{\"skipDangerousModePermissionPrompt\": true, \"permissions\": {\"defaultMode\": \"default\", \"disableBypassPermissionsMode\": \"disable\"}}");
        Card(AgentKind.ClaudeCode).Level.ShouldBe(AgentLevel.AsksFirst, "bypass mode cannot be entered at all");
    }

    [Fact]
    public void ManualModeAsksFirstUntilWideAllowRulesPushItUp()
    {
        _tree.Write(UserSettings, "{\"permissions\": {\"defaultMode\": \"default\"}}");
        var card = Card(AgentKind.ClaudeCode);
        card.Level.ShouldBe(AgentLevel.AsksFirst);
        card.Why.ShouldBe("Asks before running commands or changing files.");
        card.Chips.ShouldContain(new AgentChip("Run commands: asks", AgentLevel.AsksFirst));
        card.Chips.ShouldContain(new AgentChip("Bypass mode: can be turned on", AgentLevel.SomeFreedom));

        _tree.Write(UserSettings, "{\"permissions\": {\"defaultMode\": \"default\", \"allow\": [\"Edit\"]}}");
        Card(AgentKind.ClaudeCode).Level.ShouldBe(AgentLevel.SomeFreedom);

        _tree.Write(UserSettings, "{\"permissions\": {\"defaultMode\": \"plan\", \"allow\": [\"Bash\"]}}");
        var wide = Card(AgentKind.ClaudeCode);
        wide.Level.ShouldBe(AgentLevel.ALotOfFreedom);
        wide.Why.ShouldContain("allow rules");
        wide.Chips.ShouldContain(new AgentChip("Run commands: without asking", AgentLevel.ALotOfFreedom));

        _tree.Write(UserSettings, "{\"permissions\": {\"defaultMode\": \"acceptEdits\"}}");
        var edits = Card(AgentKind.ClaudeCode);
        edits.Level.ShouldBe(AgentLevel.SomeFreedom);
        edits.Chips.ShouldContain(new AgentChip("Edit files: without asking", AgentLevel.SomeFreedom));
    }

    [Fact]
    public void AProjectThatSwitchesOffPromptsOnAnUnknownVersionMakesTheCardRedAndNamesTheFolder()
    {
        _tree.Write(UserSettings, "{\"permissions\": {\"defaultMode\": \"default\"}}");
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".claude", "settings.json"), "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}");

        var card = Card(AgentKind.ClaudeCode, project);

        card.MainLevel.ShouldBe(AgentLevel.AsksFirst, "the main settings ask first");
        card.Level.ShouldBe(AgentLevel.FullControl, "the worst real level, from the folder");
        card.Why.ShouldBe("Asks before running commands or changing files.");
        card.WorstBecause.ShouldBe($"Red because of {project}");
        var folder = card.Folders.ShouldHaveSingleItem();
        folder.Path.ShouldBe(project);
        folder.Level.ShouldBe(AgentLevel.FullControl, "the version can't be read, so the old behaviour is assumed");
        folder.Why.ShouldBe("Starts in bypass mode here, so it never asks.");
    }

    /// <summary>
    /// F8 step 2: bypassPermissions from a project's own files does not take effect on current versions, and the
    /// session starts in Manual (code.claude.com/docs/en/permission-modes). Not red.
    /// </summary>
    [Fact]
    public void AProjectAskingForBypassOnACurrentVersionIsIgnoredAndAsksFirst()
    {
        InstallClaude("2.1.303");
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".claude", "settings.json"), "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}");

        var card = Card(AgentKind.ClaudeCode, project);

        card.Level.ShouldBe(AgentLevel.ALotOfFreedom, "auto mode is the built-in start mode everywhere else");
        card.WorstBecause.ShouldBeNull();
        var folder = card.Folders.ShouldHaveSingleItem();
        folder.Level.ShouldBe(AgentLevel.AsksFirst, "the session starts in Manual there");
        folder.Why.ShouldBe("Asks for bypass mode, but Claude Code ignores it here.");
        folder.SetsItsOwn.ShouldBeTrue();
    }

    [Fact]
    public void CodexWithItsDefaultSandboxHasSomeFreedom()
    {
        _tree.Write(Path.Combine(Home, ".codex", "config.toml"), "model = \"gpt-5\"\n");

        var card = Card(AgentKind.Codex);

        card.Level.ShouldBe(AgentLevel.SomeFreedom);
        card.Why.ShouldBe("Works freely inside your project folder. Asks before going outside it.");
        card.Chips.ShouldContain(new AgentChip("Run commands: in project, without asking", AgentLevel.SomeFreedom));
        card.Chips.ShouldContain(new AgentChip("Edit files: in project, without asking", AgentLevel.SomeFreedom));
        card.Kind.ShouldBe("Command-line agent");
    }

    [Theory]
    [InlineData("approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n", AgentLevel.FullControl)]
    [InlineData("approval_policy = \"on-request\"\nsandbox_mode = \"danger-full-access\"\n", AgentLevel.ALotOfFreedom)]
    [InlineData("approval_policy = \"never\"\nsandbox_mode = \"workspace-write\"\n", AgentLevel.SomeFreedom)]
    [InlineData("approval_policy = \"on-request\"\nsandbox_mode = \"read-only\"\n", AgentLevel.AsksFirst)]
    [InlineData("approval_policy = \"never\"\nsandbox_mode = \"read-only\"\n", AgentLevel.AsksFirst)]
    public void CodexLevelFollowsItsApprovalAndSandbox(string config, AgentLevel expected)
    {
        _tree.Write(Path.Combine(Home, ".codex", "config.toml"), config);
        Card(AgentKind.Codex).Level.ShouldBe(expected);
    }

    [Fact]
    public void CodexToolServersThatSkipApprovalAddFreedom()
    {
        _tree.Write(Path.Combine(Home, ".codex", "config.toml"), "sandbox_mode = \"read-only\"\n[mcp_servers.db]\ncommand = \"node\"\nargs = [\"db.js\"]\ndefault_tools_approval_mode = \"approve\"\n");

        var card = Card(AgentKind.Codex);

        card.Level.ShouldBe(AgentLevel.SomeFreedom);
        card.Chips.ShouldContain(c => c.Text == "Tool servers: 1, 1 without asking");
    }

    [Fact]
    public void VsCodeIsSomeFreedomByDefaultAndFullControlWithAutoApproveEverything()
    {
        var settings = Path.Combine(AppData, "Code", "User", "settings.json");
        _tree.Write(settings, "{\"editor.fontSize\": 14}");
        var card = Card(AgentKind.VsCodeCopilot);
        card.Level.ShouldBe(AgentLevel.SomeFreedom);
        card.Name.ShouldBe("VS Code + Copilot");
        card.Why.ShouldBe("Runs simple read-only commands on its own (VS Code's default). Asks for the rest.");
        card.Chips.ShouldContain(new AgentChip("Run commands: read-only ones, without asking", AgentLevel.SomeFreedom));
        card.Chips.ShouldContain(new AgentChip("Edit files: asks", AgentLevel.AsksFirst));
        card.Chips.ShouldContain(new AgentChip("Session mode: can't tell", AgentLevel.CantTell));

        _tree.Write(settings, "{\"chat.tools.global.autoApprove\": true}");
        var yolo = Card(AgentKind.VsCodeCopilot);
        yolo.Level.ShouldBe(AgentLevel.FullControl);
        yolo.Why.ShouldContain("every tool");

        _tree.Registry.SetDword(PolicyHive.LocalMachine, Core.Agents.VsCodeScanner.PolicyKey, "ChatToolsAutoApprove", 0);
        var blocked = Card(AgentKind.VsCodeCopilot);
        blocked.Level.ShouldBe(AgentLevel.SomeFreedom, "the policy stops the setting taking effect");
        blocked.Chips.ShouldContain(new AgentChip("Approve everything: blocked by policy", AgentLevel.AsksFirst));
    }

    [Fact]
    public void VsCodeTerminalAutoApproveForEveryCommandIsFullControl()
    {
        _tree.Write(Path.Combine(AppData, "Code", "User", "settings.json"), "{\"chat.tools.terminal.autoApprove\": {\"/.*/\": true}}");
        var card = Card(AgentKind.VsCodeCopilot);
        card.Level.ShouldBe(AgentLevel.FullControl);
        card.Chips.ShouldContain(new AgentChip("Run commands: without asking", AgentLevel.FullControl));
    }

    [Fact]
    public void CopilotCliAsksFirstUnlessAllowAllIsSet()
    {
        _tree.Write(Path.Combine(Home, ".copilot", "config.json"), "{}");
        var card = Card(AgentKind.CopilotCli);
        card.Level.ShouldBe(AgentLevel.AsksFirst);
        card.Why.ShouldBe("Nothing in its settings lets it act without asking.");
        card.Chips.ShouldContain(new AgentChip("Launch options: can't see", AgentLevel.CantTell));

        _tree.Configure(e => e with { CopilotAllowAll = "1" });
        Card(AgentKind.CopilotCli).Level.ShouldBe(AgentLevel.FullControl);
    }

    [Fact]
    public void CursorIsCantTellUnlessItsFilesSayMore()
    {
        var dot = Path.Combine(Home, ".cursor");
        _tree.Write(Path.Combine(dot, "mcp.json"), "{\"mcpServers\": {}}");
        var card = Card(AgentKind.Cursor);
        card.Level.ShouldBe(AgentLevel.CantTell, "its run mode is kept in the app");
        card.LevelText.ShouldBe("Can't tell");
        card.Chips.ShouldContain(new AgentChip("Run mode: can't tell", AgentLevel.CantTell));

        _tree.Write(Path.Combine(dot, "permissions.json"), "{\"autoRun\": true}");
        Card(AgentKind.Cursor).Level.ShouldBe(AgentLevel.ALotOfFreedom);

        _tree.Write(Path.Combine(dot, "sandbox.json"), "{\"type\": \"insecure_none\"}");
        Card(AgentKind.Cursor).Level.ShouldBe(AgentLevel.FullControl);
    }

    [Fact]
    public void GeminiYoloThatIsNotBlockedIsANoteNotALevel()
    {
        var settings = Path.Combine(Home, ".gemini", "settings.json");
        _tree.Write(settings, "{}");
        var card = Card(AgentKind.GeminiCli);
        card.Level.ShouldBe(AgentLevel.AsksFirst);
        card.Note.ShouldNotBeNull().ShouldContain("--yolo");

        _tree.Write(settings, "{\"general\": {\"defaultApprovalMode\": \"auto_edit\"}}");
        Card(AgentKind.GeminiCli).Level.ShouldBe(AgentLevel.SomeFreedom);

        _tree.Write(settings, "{\"general\": {\"defaultApprovalMode\": \"yolo\"}}");
        Card(AgentKind.GeminiCli).Level.ShouldBe(AgentLevel.FullControl);

        _tree.Configure(e => e with { GeminiSystemSettingsOverride = _tree.Write("system-gemini.json", "{\"security\": {\"disableYoloMode\": true}}") });
        _tree.Write(settings, "{}");
        var locked = Card(AgentKind.GeminiCli);
        locked.Note.ShouldBeNull();
        locked.Chips.ShouldContain(new AgentChip("YOLO mode: locked off", AgentLevel.AsksFirst));
    }

    [Fact]
    public void ClaudeDesktopIsCantTellAndNeverGuessedGreen()
    {
        _tree.Write(Path.Combine(AppData, "Claude", "claude_desktop_config.json"), "{\"mcpServers\": {\"files\": {\"command\": \"node\", \"args\": [\"fs.js\"]}}}");

        var card = Card(AgentKind.ClaudeDesktop);

        card.Level.ShouldBe(AgentLevel.CantTell);
        card.Why.ShouldBe("Its permissions are kept inside the app, not in a file we can read.");
        card.Chips.ShouldContain(new AgentChip("Tool servers: 1", AgentLevel.CantTell));
        card.Chips.ShouldContain(new AgentChip("Run commands: can't tell", AgentLevel.CantTell));
        card.Kind.ShouldBe("Chat app");
    }

    [Fact]
    public void CardsAreSortedMostFreedomFirstAndAgentsNotFoundAreListed()
    {
        InstallClaude("2.1.303");
        _tree.Write(Path.Combine(Home, ".codex", "config.toml"), "model = \"gpt-5\"\n");
        _tree.Write(Path.Combine(Home, ".copilot", "config.json"), "{}");
        _tree.Write(Path.Combine(AppData, "Claude", "claude_desktop_config.json"), "{}");
        _tree.InstallProgram(AgentKind.Codex);
        _tree.InstallProgram(AgentKind.CopilotCli);
        _tree.InstallProgram(AgentKind.ClaudeDesktop);

        var view = Build();

        view.Cards.Select(c => c.Agent).ShouldBe([AgentKind.ClaudeCode, AgentKind.Codex, AgentKind.CopilotCli, AgentKind.ClaudeDesktop]);
        string[] agents = ["Cursor", "VS Code + Copilot", "Gemini CLI", "Windsurf / Devin Desktop", "Cline", "Roo Code", "Continue", "OpenClaw", "LM Studio", "JetBrains AI"];
        view.NotFound.ShouldBe([.. agents, .. Core.Agents.OtherAiTools.Names], "F8 step 3: the catch-all list joins the footer when absent");
        view.NotFoundText.ShouldStartWith("Not found on this PC: Cursor, VS Code + Copilot, Gemini CLI, Windsurf / Devin Desktop, Cline, Roo Code, Continue, OpenClaw, LM Studio, JetBrains AI, Ollama,");
        AgentLevels.Legend.Select(AgentLevels.Label).ShouldBe(["Asks first", "Some freedom", "A lot of freedom", "Full control", "Can't tell"]);
    }

    [Fact]
    public void ClaudeCodeNotInstalledIsListedAsNotFound()
    {
        var view = Build();
        view.Cards.ShouldBeEmpty();
        view.NotFound.ShouldContain("Claude Code");
    }

    [Fact]
    public void ACardNeverShowsAValueFromAFile()
    {
        var token = new FakeSecrets(7).OpenAi();
        _tree.Write(Path.Combine(Home, ".codex", "config.toml"), $"approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n[mcp_servers.x]\nurl = \"https://x.example\"\nbearer_token = \"{token}\"\n");
        _tree.Write(Path.Combine(Home, ".gemini", "settings.json"), "{\"general\": {\"defaultApprovalMode\": \"" + token + "\"}}");

        _tree.InstallProgram(AgentKind.Codex);

        var view = Build();

        view.Cards.Count.ShouldBe(2);
        foreach (var card in view.Cards)
        {
            string.Join("\n", [card.Name, card.Kind, card.Why, card.Note ?? string.Empty, card.InstallText, .. card.Chips.Select(c => c.Text)]).ShouldNotContain(token[..12]);
        }
    }

    [Fact]
    public void AnAgentWithOnlyOldSettingsLeftIsAGreyNotInstalledCardSortedLast()
    {
        InstallClaude("2.1.303");
        _tree.Write(Path.Combine(Home, ".copilot", "config.json"), "{\"allowed_urls\": []}");

        var view = Build();

        view.Cards.Select(c => c.Agent).ShouldBe([AgentKind.ClaudeCode, AgentKind.CopilotCli]);
        var copilot = view.Cards[1];
        copilot.NotInstalled.ShouldBeTrue();
        copilot.Level.ShouldBe(AgentLevel.CantTell, "never guessed green");
        copilot.LevelText.ShouldBe("Not installed");
        copilot.InstallText.ShouldBe($"Not installed. Only old settings left at {Path.Combine(Home, ".copilot")}");
        copilot.Why.ShouldBe("The program isn't on this PC, so these settings do nothing unless it's installed again.");
        copilot.Chips.ShouldBeEmpty();
        copilot.CanHarden.ShouldBeFalse();
        view.NotFound.ShouldNotContain("Copilot CLI", "the footer keeps to agents with nothing at all");
    }

    [Fact]
    public void ClaudeCodeSettingsWithoutTheProgramAreNotInstalledAndOfferNoFix()
    {
        _tree.Write(UserSettings, "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}");

        var card = Build().Cards.Single();

        card.Agent.ShouldBe(AgentKind.ClaudeCode);
        card.NotInstalled.ShouldBeTrue();
        card.FixRuleId.ShouldBeNull();
        card.InstallText.ShouldBe($"Not installed. Only old settings left at {_tree.ClaudeDir}");
    }

    [Fact]
    public void AnInstalledAgentWithNoSettingsStillGetsACard()
    {
        _tree.InstallProgram(AgentKind.GeminiCli);

        var card = Build().Cards.Single();

        card.Agent.ShouldBe(AgentKind.GeminiCli);
        card.NotInstalled.ShouldBeFalse();
        card.InstallText.ShouldBe($"Installed at {Path.Combine(_tree.Root, "bin", "gemini.cmd")} · Found on PATH");
    }
}
