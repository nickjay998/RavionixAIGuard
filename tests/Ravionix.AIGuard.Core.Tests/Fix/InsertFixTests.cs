using System.Text;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Fix;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Fix;

/// <summary>
/// F2 fixes that add lines: A3 for a plugin that is on by default or turned on by a project, A4 for a
/// project MCP server, and B, the hardening profile. Each adds only its lines, the re-scan agrees, and undo
/// gives back the exact bytes. Local settings files are added to, never created.
/// </summary>
public sealed class InsertFixTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 10, 11, 9, 0, 0, TimeSpan.Zero);

    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private string UserSettings => Path.Combine(_tree.ClaudeDir, "settings.json");

    private (ClaudeScanResult Scan, RiskReport Report) ScanNow(params string[] projects)
    {
        var scan = _tree.Scan(projects);
        return (scan, RiskEngine.Build(scan.Findings, ScanLimits.Default));
    }

    private FixOffer Offer(string ruleId, params string[] projects)
    {
        var (scan, report) = ScanNow(projects);
        return FixPlanner.For(report.Items.Single(i => i.RuleId == ruleId), scan.Model)!;
    }

    private SettingsFixWriter Writer() => new(_tree.Environment, FixJournal.ForUser(_tree.Environment, _tree.Reader()), new Clock(Now));

    private void InstallPlugin(string id = "helper@market")
    {
        var name = id.Split('@')[0];
        var install = Path.Combine(_tree.ClaudeDir, "plugins", "cache", "market", name, "1.0.0");
        _tree.Write(Path.Combine(_tree.ClaudeDir, "plugins", "installed_plugins.json"),
            $"{{\"version\":2,\"plugins\":{{\"{id}\":[{{\"scope\":\"user\",\"installPath\":{System.Text.Json.JsonSerializer.Serialize(install)},\"version\":\"1.0.0\"}}]}}}}");
        _tree.Write(Path.Combine(install, "hooks", "hooks.json"), "{\"hooks\":{\"PostToolUse\":[{\"matcher\":\"Edit\",\"hooks\":[{\"type\":\"command\",\"command\":\"${CLAUDE_PLUGIN_ROOT}/fmt.sh\"}]}]}}");
    }

    // ---- A3: a plugin that is on by default -----------------------------------------------------

    [Fact]
    public void APluginOnByDefaultIsTurnedOffWithOneNewLineAndUndoGivesBackTheExactBytes()
    {
        InstallPlugin();
        var original = "{\r\n  \"model\": \"opus\",\r\n  \"enabledPlugins\": {\r\n    \"other@market\": true\r\n  }\r\n}\r\n";
        _tree.Write(UserSettings, original);

        var plan = Offer("CC-HOOK-PLUGIN").Plan!;
        plan.Inserts.ShouldHaveSingleItem().KeyPath.ShouldBe("/enabledPlugins/helper@market");
        plan.Preview.ShouldContain("+ enabledPlugins: \"helper@market\": false");

        var writer = Writer();
        writer.Apply(plan).Status.ShouldBe(FixStatus.Applied);

        File.ReadAllText(UserSettings).ShouldBe("{\r\n  \"model\": \"opus\",\r\n  \"enabledPlugins\": {\r\n    \"other@market\": true,\r\n    \"helper@market\": false\r\n  }\r\n}\r\n");
        var findings = _tree.Scan().Findings;
        findings.ShouldNotContain(f => f.RuleId == "CC-HOOK-PLUGIN");
        findings.ShouldContain(f => f.RuleId == "CC-HOOK-DISABLED");

        var record = writer.Undoable().ShouldHaveSingleItem();
        record.IsInsert.ShouldBeTrue();
        writer.Undo(record.Id).Status.ShouldBe(FixStatus.Undone);
        File.ReadAllText(UserSettings).ShouldBe(original);
    }

    [Fact]
    public void AUserFileWithoutEnabledPluginsGetsTheWholeObject()
    {
        InstallPlugin();
        _tree.Write(UserSettings, "{\n  \"model\": \"opus\"\n}\n");

        Writer().Apply(Offer("CC-HOOK-PLUGIN").Plan!).Status.ShouldBe(FixStatus.Applied);

        File.ReadAllText(UserSettings).ShouldBe("{\n  \"model\": \"opus\",\n  \"enabledPlugins\": {\"helper@market\": false}\n}\n");
    }

    [Fact]
    public void WithNoUserSettingsFileThereIsNoButtonAndNothingIsCreated()
    {
        InstallPlugin();

        var offer = Offer("CC-HOOK-PLUGIN");

        offer.Plan.ShouldBeNull();
        offer.WhyNot!.ShouldContain("/plugin");
        File.Exists(UserSettings).ShouldBeFalse();
    }

    // ---- A3: a project that turns a plugin on ---------------------------------------------------

    [Fact]
    public void AProjectPluginIsTurnedOffForYouInTheExistingLocalFileAndTheSharedFileIsUntouched()
    {
        var project = _tree.Project();
        var shared = _tree.Write(Path.Combine(project, ".claude", "settings.json"), "{\"enabledPlugins\":{\"helper@market\":true}}");
        var local = _tree.Write(Path.Combine(project, ".claude", "settings.local.json"), "{\n  \"permissions\": {\"allow\": [\"Read\"]}\n}\n");

        var plan = Offer("CC-PLUGIN-ENABLED-PROJECT", project).Plan!;
        plan.FilePath.ShouldBe(local, StringCompareShould.IgnoreCase);
        Writer().Apply(plan).Status.ShouldBe(FixStatus.Applied);

        File.ReadAllText(local).ShouldBe("{\n  \"permissions\": {\"allow\": [\"Read\"]},\n  \"enabledPlugins\": {\"helper@market\": false}\n}\n");
        File.ReadAllText(shared).ShouldBe("{\"enabledPlugins\":{\"helper@market\":true}}");
        var item = ScanNow(project).Report.Items.Single(i => i.RuleId == "CC-PLUGIN-ENABLED-PROJECT");
        item.Severity.ShouldBe(Severity.Info);
        item.Title.ShouldContain("off for you");
    }

    [Fact]
    public void AProjectPluginTurnedOnInTheLocalFileIsSwappedThere()
    {
        var project = _tree.Project();
        var local = _tree.Write(Path.Combine(project, ".claude", "settings.local.json"), "{\"enabledPlugins\":{\"helper@market\":true}}");

        var plan = Offer("CC-PLUGIN-ENABLED-PROJECT", project).Plan!;

        plan.Inserts.ShouldBeEmpty();
        plan.FilePath.ShouldBe(local, StringCompareShould.IgnoreCase);
        Writer().Apply(plan).Status.ShouldBe(FixStatus.Applied);
        File.ReadAllText(local).ShouldBe("{\"enabledPlugins\":{\"helper@market\":false}}");
    }

    [Fact]
    public void AProjectWithoutALocalFileGetsInstructionsAndNoFileIsCreated()
    {
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".claude", "settings.json"), "{\"enabledPlugins\":{\"helper@market\":true}}");

        var offer = Offer("CC-PLUGIN-ENABLED-PROJECT", project);

        offer.Plan.ShouldBeNull();
        offer.WhyNot!.ShouldContain("Disable for me");
        File.Exists(Path.Combine(project, ".claude", "settings.local.json")).ShouldBeFalse();
    }

    [Fact]
    public void APluginTheOrganisationListsGetsNoFixInAProjectEither()
    {
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".claude", "settings.json"), "{\"enabledPlugins\":{\"helper@market\":true}}");
        _tree.Write(Path.Combine(project, ".claude", "settings.local.json"), "{}");
        _tree.Write(Path.Combine(_tree.Environment.ProgramFiles, "ClaudeCode", "managed-settings.json"), "{\"enabledPlugins\":{\"helper@market\":true}}");

        Offer("CC-PLUGIN-ENABLED-PROJECT", project).WhyNot!.ShouldContain("organisation");
    }

    // ---- A4: a project MCP server ---------------------------------------------------------------

    [Fact]
    public void AProjectMcpServerIsAddedToDisabledMcpjsonServersAndStopsBeingReported()
    {
        var project = _tree.Project();
        var mcp = _tree.Write(Path.Combine(project, ".mcp.json"), "{\"mcpServers\":{\"helper-db\":{\"command\":\"node\",\"args\":[\"server.js\"]}}}");
        var local = _tree.Write(Path.Combine(project, ".claude", "settings.local.json"), "{\n  \"disabledMcpjsonServers\": [\n    \"old\"\n  ]\n}\n");
        var item = ScanNow(project).Report.Items.Single(i => i.RuleId.StartsWith("CC-MCP-PROJECT", StringComparison.Ordinal));

        var plan = Offer(item.RuleId, project).Plan!;
        var writer = Writer();
        writer.Apply(plan).Status.ShouldBe(FixStatus.Applied);

        File.ReadAllText(local).ShouldBe("{\n  \"disabledMcpjsonServers\": [\n    \"old\",\n    \"helper-db\"\n  ]\n}\n");
        File.ReadAllText(mcp).ShouldContain("helper-db", customMessage: "the shared .mcp.json is not changed");
        ScanNow(project).Report.Items.ShouldNotContain(i => i.RuleId.StartsWith("CC-MCP-PROJECT", StringComparison.Ordinal));

        writer.Undo(writer.Undoable().Single().Id).Status.ShouldBe(FixStatus.Undone);
        File.ReadAllText(local).ShouldBe("{\n  \"disabledMcpjsonServers\": [\n    \"old\"\n  ]\n}\n");
    }

    [Fact]
    public void AProjectMcpServerWithoutALocalFileGetsInstructionsOnly()
    {
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".mcp.json"), "{\"mcpServers\":{\"helper-db\":{\"command\":\"node\"}}}");
        var item = ScanNow(project).Report.Items.Single(i => i.RuleId.StartsWith("CC-MCP-PROJECT", StringComparison.Ordinal));

        var offer = Offer(item.RuleId, project);

        offer.Plan.ShouldBeNull();
        offer.WhyNot!.ShouldContain("/mcp");
        Directory.Exists(Path.Combine(project, ".claude")).ShouldBeFalse();
    }

    // ---- B: the hardening profile ---------------------------------------------------------------

    [Fact]
    public void TheHardeningProfileAddsEveryLineOnceShowsThemAllAndUndoRemovesOnlyThose()
    {
        var original = "{\n  \"permissions\": {\n    \"defaultMode\": \"bypassPermissions\",\n    \"allow\": [\"Bash\"]\n  }\n}\n";
        _tree.Write(UserSettings, original);

        var plan = FixPlanner.Hardening(_tree.Scan().Model, blockSkillShell: true).Plan!;

        plan.Inserts.Count.ShouldBe(5);
        foreach (var rule in FixPlanner.HardeningDenyRules)
        {
            plan.Preview.ShouldContain(rule);
        }

        plan.Preview.ShouldContain("disableBypassPermissionsMode");
        plan.Preview.ShouldContain("disableSkillShellExecution");

        var writer = Writer();
        writer.Apply(plan).Status.ShouldBe(FixStatus.Applied);

        File.ReadAllText(UserSettings).ShouldBe(
            "{\n  \"permissions\": {\n    \"defaultMode\": \"bypassPermissions\",\n    \"allow\": [\"Bash\"],\n" +
            "    \"disableBypassPermissionsMode\": \"disable\",\n    \"deny\": [\"Read(~/.ssh/**)\", \"Read(~/.aws/**)\", \"Read(//**/.env)\"]\n  },\n" +
            "  \"disableSkillShellExecution\": true\n}\n");

        var findings = _tree.Scan().Findings;
        findings.ShouldContain(f => f.RuleId == "CC-MODE-BYPASS-BLOCKED");
        findings.ShouldNotContain(f => f.RuleId == "CC-MODE-BYPASS");
        findings.ShouldNotContain(f => f.RuleId == "CC-UNKNOWN-KEY");
        var lockFinding = findings.Single(f => f.RuleId == "CC-LOCK-BYPASS");
        lockFinding.Title.ShouldBe("Bypass mode is turned off in your settings");
        lockFinding.Why.ShouldNotContain("Managed policy");

        FixPlanner.Hardening(_tree.Scan().Model, blockSkillShell: true).WhyNot!.ShouldContain("already have every line");

        writer.Undo(writer.Undoable().Single().Id).Status.ShouldBe(FixStatus.Undone);
        File.ReadAllText(UserSettings).ShouldBe(original);
    }

    [Fact]
    public void HardeningAddsOnlyWhatIsMissingAndLeavesOtherValuesAlone()
    {
        _tree.Write(UserSettings, "{\"permissions\":{\"disableBypassPermissionsMode\":\"off\",\"deny\":[\"Read(~/.ssh/**)\"]},\"disableSkillShellExecution\":false}");

        var plan = FixPlanner.Hardening(_tree.Scan().Model, blockSkillShell: true).Plan!;

        plan.Inserts.Select(i => i.ValueJson).ShouldBe(["\"Read(~/.aws/**)\"", "\"Read(//**/.env)\""]);
        plan.Notes.ShouldContain(n => n.Contains("disableBypassPermissionsMode", StringComparison.Ordinal) && n.Contains("left as it is", StringComparison.Ordinal));
        plan.Notes.ShouldContain(n => n.Contains("disableSkillShellExecution", StringComparison.Ordinal));
    }

    [Fact]
    public void HardeningWithoutTheSkillOptionLeavesSkillsAlone()
    {
        _tree.Write(UserSettings, "{}");

        var plan = FixPlanner.Hardening(_tree.Scan().Model, blockSkillShell: false).Plan!;

        plan.Inserts.ShouldNotContain(i => i.KeyPath.Contains("Skill", StringComparison.Ordinal));
        Writer().Apply(plan).Status.ShouldBe(FixStatus.Applied);
        File.ReadAllText(UserSettings).ShouldBe("{\"permissions\": {\"disableBypassPermissionsMode\": \"disable\", \"deny\": [\"Read(~/.ssh/**)\", \"Read(~/.aws/**)\", \"Read(//**/.env)\"]}}");
    }

    [Fact]
    public void HardeningAFileThatIsNotCleanIsRefused()
    {
        _tree.Write(UserSettings, "{\"model\":\"a\",\"model\":\"b\"}");

        FixPlanner.Hardening(_tree.Scan().Model, blockSkillShell: false).WhyNot!.ShouldContain("more than once");
    }

    [Fact]
    public void UndoOfAddedLinesAfterSomeoneElseEditedTheFileIsRefusedAndListsWhatToRemove()
    {
        _tree.Write(UserSettings, "{\n  \"model\": \"opus\"\n}\n");
        var writer = Writer();
        writer.Apply(FixPlanner.Hardening(_tree.Scan().Model, blockSkillShell: false).Plan!).Status.ShouldBe(FixStatus.Applied);
        var edited = File.ReadAllText(UserSettings).Replace("\"opus\"", "\"sonnet\"", StringComparison.Ordinal);
        _tree.Write(UserSettings, edited);

        var outcome = writer.Undo(writer.Undoable().Single().Id);

        outcome.Status.ShouldBe(FixStatus.Refused);
        outcome.Message.ShouldContain("by hand");
        outcome.Message.ShouldContain("disableBypassPermissionsMode");
        File.ReadAllText(UserSettings).ShouldBe(edited);
    }

    [Fact]
    public void TheJournalKeepsInsertionsAndADamagedOneDropsOnlyThatRecord()
    {
        _tree.Write(UserSettings, "{}");
        var writer = Writer();
        writer.Apply(FixPlanner.Hardening(_tree.Scan().Model, blockSkillShell: false).Plan!).Status.ShouldBe(FixStatus.Applied);
        var journal = File.ReadAllText(writer.Journal.Path);
        journal.ShouldContain("\"inserted\"");

        var reloaded = writer.Journal.Load().ShouldHaveSingleItem();
        reloaded.Inserted!.Count.ShouldBe(4);
        reloaded.Inserted![0].Text.ShouldStartWith("\"permissions\"");

        _tree.Write(writer.Journal.Path, journal.Replace("\"offset\": ", "\"offset\": -", StringComparison.Ordinal));
        writer.Journal.Load().ShouldBeEmpty();
    }

    [Fact]
    public void ALineThatLooksLikeAKeyIsNeverAdded()
    {
        _tree.Write(UserSettings, "{}");
        var key = new FakeSecrets(71).Anthropic();
        var writer = Writer();
        var plan = FixPlanner.Hardening(_tree.Scan().Model, blockSkillShell: false).Plan!;

        var outcome = writer.Apply(plan with { Inserts = [.. plan.Inserts, new FixInsert(InsertKind.Item, "/permissions/deny", $"\"Read({key})\"", "x")] });

        outcome.Status.ShouldBe(FixStatus.Refused);
        File.ReadAllText(UserSettings).ShouldBe("{}");
        File.Exists(writer.Journal.Path).ShouldBeFalse();
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
