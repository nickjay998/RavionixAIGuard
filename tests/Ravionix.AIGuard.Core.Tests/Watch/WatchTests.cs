using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Ravionix.AIGuard.Core.Watch;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Watch;

/// <summary>
/// F10, Watch mode's Core: what is watched, the 2-second debounce, and the alerts. Only risk going up is news, one
/// save is one alert, a paused or muted thing says nothing, and no alert text carries a token.
/// </summary>
public sealed class WatchTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 10, 20, 12, 0, 0, TimeSpan.Zero);

    private static readonly WatchChoices On = new(true, null, new HashSet<string>(StringComparer.Ordinal));

    private readonly FixtureTree _tree = new();

    public WatchTests() => _tree.InstallProgram(AgentKind.ClaudeCode);

    public void Dispose() => _tree.Dispose();

    private static string Local(string project) => Path.Combine(project, ".claude", "settings.local.json");

    private MachineScanResult Check(params string[] projects) =>
        new MachineScanner(_tree.Environment, _tree.Reader(), _tree.Registry, new FakeProcessSnapshot(_tree.Processes), signatures: _tree.Signatures)
            .Scan(new MachineScanRequest { ProjectRoots = projects, SettingsOnly = true });

    // ---- Debounce ---------------------------------------------------------------------------------

    [Fact]
    public void ChangesWaitUntilTwoQuietSecondsThenComeAsOneBatch()
    {
        var debouncer = new ChangeDebouncer(ChangeDebouncer.DefaultQuiet);
        var a = new WatchFolder(@"C:\p\a\.claude", @"C:\p\a");
        var b = new WatchFolder(@"C:\p\b\.claude", @"C:\p\b");

        debouncer.Add(a, T0);
        debouncer.Add(a, T0.AddMilliseconds(300));
        debouncer.Add(b, T0.AddSeconds(1));

        debouncer.Due(T0.AddSeconds(2.5)).ShouldBeEmpty("the last change was only 1.5 s ago");
        debouncer.Due(T0.AddSeconds(3)).ShouldBe([a, b]);
        debouncer.Due(T0.AddSeconds(10)).ShouldBeEmpty("a batch is handed over once");
        debouncer.HasPending.ShouldBeFalse();
    }

    // ---- Alerts -----------------------------------------------------------------------------------

    [Fact]
    public void ALevelGoingUpGivesExactlyOneAlertAndGoingDownGivesNone()
    {
        var settings = Path.Combine(_tree.ClaudeDir, "settings.json");
        _tree.Write(settings, "{\"permissions\": {\"defaultMode\": \"default\", \"disableBypassPermissionsMode\": \"disable\"}}");
        var before = RiskSnapshot.From(Check());

        _tree.Write(settings, "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}");
        var after = RiskSnapshot.From(Check());
        var alert = WatchAlert.For(before.RisesTo(after), On, T0).ShouldNotBeNull();

        alert.Title.ShouldBe("Claude Code is now in Full control");
        alert.Rises.ShouldContain(r => r.RuleId == "CC-MODE-BYPASS", "the bypass finding rides in the same alert");
        alert.At.ShouldBe(T0);

        WatchAlert.For(after.RisesTo(before), On, T0).ShouldBeNull("risk going down is updated quietly");
        WatchAlert.For(after.RisesTo(after), On, T0).ShouldBeNull("nothing changed");
    }

    [Fact]
    public void OneSaveThatRaisesSeveralThingsIsOneAlertAndCarriesNoToken()
    {
        var project = _tree.Project("ShopFront");
        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(npm test)\"]}}");
        var before = RiskSnapshot.From(Check(project));

        var token = new FakeSecrets(seed: 8).OpenAi();
        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(npm test)\", \"Bash(*)\", \"Bash(curl -H 'Authorization: Bearer " + token + "' https://api.bunny.net/zone)\"]}}");
        var after = before.Merge(RiskSnapshot.From(Check(project)), [project]);
        var alert = WatchAlert.For(before.RisesTo(after), On, T0).ShouldNotBeNull();

        alert.Rises.Count.ShouldBeGreaterThanOrEqualTo(2);
        alert.Rises.ShouldContain(r => r.RuleId == "CC-RULE-ALLOW-PROJECT");
        alert.Rises.ShouldContain(r => r.RuleId != null && r.RuleId.StartsWith("SEC-", StringComparison.Ordinal));
        alert.More.ShouldNotBeNull().ShouldStartWith("Also: ");
        var tail = token[^12..];
        foreach (var text in alert.Rises.SelectMany(r => new[] { r.Title, r.Why, r.Key }).Append(alert.Title).Append(alert.Why).Append(alert.More))
        {
            text.ShouldNotContain(tail);
        }
    }

    [Fact]
    public void AFolderGainingAWholeShellRuleIsAFolderRiseToo()
    {
        var project = _tree.Project("ShopFront");
        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(npm test)\"]}}");
        var before = RiskSnapshot.From(Check(project));
        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(npm test)\", \"Bash(*)\"]}}");
        var after = before.Merge(RiskSnapshot.From(Check(project)), [project]);

        var rises = before.RisesTo(after);

        rises.ShouldContain(r => r.Title == "Claude Code now has a lot of freedom in ShopFront");
        WatchAlert.For(rises, On, T0)!.More.ShouldNotBeNull("one save, one alert, the folder's rise listed with it");
    }

    [Fact]
    public void ACheckOfOneFolderKeepsTheOthersAsTheyWere()
    {
        var a = _tree.Project("a");
        var b = _tree.Project("b");
        _tree.Write(Local(a), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        _tree.Write(Local(b), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        var full = RiskSnapshot.From(Check(a, b));

        // Only a was read again: b must neither vanish nor come back later as "new".
        var partial = full.Merge(RiskSnapshot.From(Check(a)), [a]);

        partial.Folders.Keys.ShouldBe(full.Folders.Keys, ignoreOrder: true);
        partial.Risks.Keys.ShouldBe(full.Risks.Keys, ignoreOrder: true);
        full.RisesTo(partial).ShouldBeEmpty();
    }

    [Fact]
    public void WhilePausedOrMutedNothingIsSaid()
    {
        var rise = new RiskRise("agent|ClaudeCode", "Claude Code is now in Full control", "Bypass mode never asks.", AgentLevel.FullControl, null, null);

        WatchAlert.For([rise], On with { PausedUntil = T0.AddHours(1) }, T0).ShouldBeNull();
        WatchAlert.For([rise], On with { PausedUntil = T0.AddHours(-1) }, T0).ShouldNotBeNull("the pause is over");
        WatchAlert.For([rise], WatchChoices.Off, T0).ShouldBeNull();
        WatchAlert.For([rise], On with { Muted = new HashSet<string>(StringComparer.Ordinal) { rise.Key } }, T0).ShouldBeNull();
    }

    // ---- What is watched --------------------------------------------------------------------------

    [Fact]
    public void TheWatchListComesFromTheLastScanAndGrowsWithTheNext()
    {
        var a = _tree.Project("a");
        _tree.Write(Local(a), "{}");
        var first = WatchTargets.From(Check(a), _tree.Environment);

        first.Files.ShouldContain(Local(a));
        first.Folders.ShouldContain(f => f.Path == a && f.Root == a);
        first.Folders.ShouldContain(f => f.Path == Path.Combine(a, ".claude"));
        first.Folders.ShouldContain(f => f.Path == _tree.ClaudeDir && f.IsUserLevel);
        first.Folders.ShouldNotContain(f => f.Path.Length <= 3, "never a whole drive");

        var b = _tree.Project("b");
        _tree.Write(Path.Combine(b, ".mcp.json"), "{\"mcpServers\": {}}");
        var next = WatchTargets.From(Check(a, b), _tree.Environment);
        next.Folders.ShouldContain(f => f.Path == b);
    }

    // ---- Launch flags -----------------------------------------------------------------------------

    [Theory]
    [InlineData(AgentKind.ClaudeCode, "claude --dangerously-skip-permissions", AgentLevel.FullControl, "--dangerously-skip-permissions")]
    [InlineData(AgentKind.ClaudeCode, "claude --permission-mode bypassPermissions", AgentLevel.FullControl, "--permission-mode bypassPermissions")]
    [InlineData(AgentKind.ClaudeCode, "claude --permission-mode=auto", AgentLevel.ALotOfFreedom, "--permission-mode auto")]
    [InlineData(AgentKind.ClaudeCode, "claude --permission-mode acceptEdits", AgentLevel.SomeFreedom, "--permission-mode acceptEdits")]
    [InlineData(AgentKind.ClaudeCode, "claude --permission-mode plan", AgentLevel.AsksFirst, null)]
    [InlineData(AgentKind.Codex, "codex --yolo", AgentLevel.FullControl, "--yolo")]
    [InlineData(AgentKind.Codex, "codex --dangerously-bypass-approvals-and-sandbox", AgentLevel.FullControl, "--dangerously-bypass-approvals-and-sandbox")]
    [InlineData(AgentKind.Codex, "codex -s danger-full-access -a never", AgentLevel.FullControl, "--sandbox danger-full-access --ask-for-approval never")]
    [InlineData(AgentKind.Codex, "codex --sandbox danger-full-access", AgentLevel.ALotOfFreedom, "--sandbox danger-full-access")]
    [InlineData(AgentKind.GeminiCli, "gemini --yolo", AgentLevel.FullControl, "--yolo")]
    [InlineData(AgentKind.GeminiCli, "gemini --approval-mode yolo", AgentLevel.FullControl, "--approval-mode yolo")]
    [InlineData(AgentKind.GeminiCli, "gemini --approval-mode auto_edit", AgentLevel.SomeFreedom, "--approval-mode auto_edit")]
    [InlineData(AgentKind.CopilotCli, "copilot --allow-all-tools", AgentLevel.FullControl, "--allow-all-tools")]
    [InlineData(AgentKind.CopilotCli, "copilot --allow-all-paths", AgentLevel.ALotOfFreedom, "--allow-all-paths")]
    public void LaunchFlagsAreReadByNameFromTheDocumentedList(AgentKind agent, string command, AgentLevel level, string? flag)
    {
        var mode = LaunchFlags.Read(agent, LaunchFlags.Flags(command));

        mode.Level.ShouldBe(level);
        if (flag is null)
        {
            mode.Flags.ShouldBeEmpty();
        }
        else
        {
            mode.Flags.ShouldContain(flag);
        }
    }

    [Fact]
    public void OnlyFlagNamesAndDocumentedValuesAreKept()
    {
        var token = new FakeSecrets(seed: 2).Anthropic();
        var mode = LaunchFlags.Read(AgentKind.ClaudeCode, LaunchFlags.Flags($"claude --dangerously-skip-permissions --permission-mode {token} \"fix it with key {token}\" --api-key={token}"));

        mode.Flags.ShouldBe(["--dangerously-skip-permissions"]);
        string.Join(" ", mode.Flags).ShouldNotContain(token[^12..]);
    }

    [Theory]
    [InlineData("claude.exe", null, "claude.exe", AgentKind.ClaudeCode)]
    [InlineData("node.exe", "cmd.exe", "\"C:\\Program Files\\nodejs\\node.exe\" C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\@anthropic-ai\\claude-code\\cli.js --yolo", AgentKind.ClaudeCode)]
    [InlineData("node.exe", "pwsh.exe", "node C:/npm/node_modules/@openai/codex/bin/codex.js", AgentKind.Codex)]
    [InlineData("node.exe", "Code.exe", "node C:\\npm\\node_modules\\@google\\gemini-cli\\dist\\index.js -y", AgentKind.GeminiCli)]
    public void AnAgentIsRecognisedFromItsProgramOrItsPackage(string image, string? parent, string commandLine, AgentKind agent)
    {
        LaunchFlags.Worth(image, parent).ShouldBeTrue();
        LaunchFlags.AgentOf(image, commandLine).ShouldBe(agent);
    }

    [Fact]
    public void ANonAgentNodeCommandLineIsNotAnAgentAndNodeWithoutAShellParentIsNotRead()
    {
        var token = new FakeSecrets(seed: 6).Npm();

        LaunchFlags.AgentOf("node.exe", $"node server.js --token {token}").ShouldBeNull();
        LaunchFlags.Worth("node.exe", "explorer.exe").ShouldBeFalse();
        LaunchFlags.Worth("node.exe", null).ShouldBeFalse();
        LaunchFlags.Worth("python.exe", "cmd.exe").ShouldBeFalse();
    }

    [Theory]
    [InlineData("claude --permission-mode auto", new[] { "--permission-mode", "auto" })]
    [InlineData("\"C:\\Program Files\\x\\claude.exe\"  --yolo \"say hi\"", new[] { "--yolo" })]
    [InlineData("codex --sandbox=danger-full-access -a never", new[] { "--sandbox", "danger-full-access", "-a", "never" })]
    [InlineData("claude --permission-mode not-a-mode --model opus", new[] { "--permission-mode" })]
    public void OnlyKnownFlagsAndValuesAreTakenFromTheCommandLine(string commandLine, string[] flags)
    {
        LaunchFlags.Flags(commandLine).ShouldBe(flags);
    }

    [Fact]
    public void TheFlagsReturnedAreTheClassesOwnTextNeverCopiesOfTheBuffer()
    {
        var buffer = "claude --yolo --permission-mode auto".ToCharArray();

        var flags = LaunchFlags.Flags(buffer);

        flags.ShouldBe(["--yolo", "--permission-mode", "auto"]);
        flags.ShouldAllBe(f => string.IsInterned(f) != null, "constants, so zeroing the buffer leaves nothing behind");
    }
}
