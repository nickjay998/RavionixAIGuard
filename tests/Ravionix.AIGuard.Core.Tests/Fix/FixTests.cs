using System.Text;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Fix;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Fix;

/// <summary>
/// M6d "Fix this" (design note section 22): which items get a one-click fix (A1 bypass mode, A2 the bypass
/// warning, A3 a plugin), and the writer's promises. It changes only the one value, refuses when in doubt
/// (changed since the scan, duplicate keys, comments, links, read-only, in use, any other file), and
/// undoes only a file exactly as the fix left it. The undo journal never holds a secret.
/// </summary>
public sealed class FixTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 10, 10, 12, 0, 0, TimeSpan.Zero);

    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private string UserSettings => Path.Combine(_tree.ClaudeDir, "settings.json");

    private static string Fixture(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "Fix", name));

    private (ClaudeScanResult Scan, RiskReport Report) ScanNow(params string[] projects)
    {
        var scan = _tree.Scan(projects);
        return (scan, RiskEngine.Build(scan.Findings, ScanLimits.Default));
    }

    private FixOffer? Offer(string ruleId, params string[] projects)
    {
        var (scan, report) = ScanNow(projects);
        return FixPlanner.For(report.Items.Single(i => i.RuleId == ruleId), scan.Model);
    }

    private SettingsFixWriter Writer() => new(_tree.Environment, FixJournal.ForUser(_tree.Environment, _tree.Reader()), new FixedClock(Now));

    private void InstallPlugin(string id = "helper@market")
    {
        var name = id.Split('@')[0];
        var install = Path.Combine(_tree.ClaudeDir, "plugins", "cache", "market", name, "1.0.0");
        _tree.Write(Path.Combine(_tree.ClaudeDir, "plugins", "installed_plugins.json"),
            $"{{\"version\":2,\"plugins\":{{\"{id}\":[{{\"scope\":\"user\",\"installPath\":{System.Text.Json.JsonSerializer.Serialize(install)},\"version\":\"1.0.0\"}}]}}}}");
        _tree.Write(Path.Combine(install, "hooks", "hooks.json"), "{\"hooks\":{\"PostToolUse\":[{\"matcher\":\"Edit\",\"hooks\":[{\"type\":\"command\",\"command\":\"${CLAUDE_PLUGIN_ROOT}/fmt.sh\"}]}]}}");
    }

    // ---- Which items get a fix -------------------------------------------------------------------

    [Fact]
    public void UserBypassModeGetsAFixThatShowsTheExactChange()
    {
        _tree.Write(UserSettings, Fixture("user-bypass-odd.json"));

        var plan = Offer("CC-MODE-BYPASS")!.Plan!;

        plan.FilePath.ShouldBe(UserSettings);
        plan.KeyPath.ShouldBe("/permissions/defaultMode");
        plan.OldJson.ShouldBe("\"bypassPermissions\"");
        plan.NewJson.ShouldBe("\"default\"");
        plan.Preview.ShouldContain(UserSettings);
        plan.Preview.ShouldContain("Now:   \"bypassPermissions\"");
        plan.Preview.ShouldContain("After: \"default\"");
        plan.Preview.ShouldContain("--dangerously-skip-permissions", customMessage: "the launch flag still overrides for one session");
    }

    [Fact]
    public void ProjectBypassModeGetsNoOneClickFix()
    {
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".claude", "settings.local.json"), "{\"permissions\":{\"defaultMode\":\"bypassPermissions\"}}");
        var (scan, report) = ScanNow(project);

        var item = report.Items.Single(i => i.RuleId.StartsWith("CC-MODE-BYPASS-PROJECT", StringComparison.Ordinal));
        FixPlanner.For(item, scan.Model).ShouldBeNull("Claude Code ignores it there; the advice stays manual");
    }

    [Fact]
    public void ManagedBypassModeIsTheAdministratorsToChange()
    {
        _tree.Write(Path.Combine(_tree.Environment.ProgramFiles, "ClaudeCode", "managed-settings.json"), "{\"permissions\":{\"defaultMode\":\"bypassPermissions\"}}");

        var offer = Offer("CC-MODE-BYPASS")!;

        offer.Plan.ShouldBeNull();
        offer.WhyNot!.ShouldContain("administrator");
    }

    [Fact]
    public void AFileWithCommentsGetsNoFix()
    {
        _tree.Write(UserSettings, Fixture("lenient-bypass.json"));

        var offer = Offer("CC-MODE-BYPASS")!;

        offer.Plan.ShouldBeNull();
        offer.WhyNot!.ShouldContain("comments or trailing commas");
    }

    [Fact]
    public void ADuplicateKeyOnTheWayToTheValueIsRefusedAndTheFileIsLeftAlone()
    {
        // The scan reports top-level duplicates; one inside "permissions" is caught by the writer itself.
        _tree.Write(UserSettings, Fixture("duplicate-mode.json"));
        var offer = Offer("CC-MODE-BYPASS")!;

        if (offer.Plan is { } plan)
        {
            var outcome = Writer().Apply(plan);
            outcome.Status.ShouldBe(FixStatus.Refused);
            outcome.Message.ShouldContain("more than once");
        }
        else
        {
            offer.WhyNot!.ShouldContain("more than once");
        }

        File.ReadAllText(UserSettings).ShouldBe(Fixture("duplicate-mode.json"));
    }

    [Fact]
    public void ATopLevelDuplicateKeyMeansNoFix()
    {
        _tree.Write(UserSettings, "{\"permissions\":{\"defaultMode\":\"bypassPermissions\"},\"model\":\"a\",\"model\":\"b\"}");

        var offer = Offer("CC-MODE-BYPASS")!;

        offer.Plan.ShouldBeNull();
        offer.WhyNot!.ShouldContain("more than once");
    }

    [Fact]
    public void TheBypassWarningIsSwappedToFalseAndOtherFilesThatStillSkipItAreNamed()
    {
        var project = _tree.Project();
        var local = _tree.Write(Path.Combine(project, ".claude", "settings.local.json"), "{\"skipDangerousModePermissionPrompt\":true}");
        _tree.Write(UserSettings, Fixture("skip-danger.json"));
        var (scan, report) = ScanNow(project);

        var items = report.Items.Where(i => i.RuleId == "CC-SKIP-DANGER-PROMPT").ToList();
        items.Count.ShouldBe(2);

        var user = FixPlanner.For(items.Single(i => i.CopyPath == UserSettings), scan.Model)!.Plan!;
        user.OldJson.ShouldBe("true");
        user.NewJson.ShouldBe("false");
        user.Notes.ShouldContain(n => n.Contains(local, StringComparison.OrdinalIgnoreCase));

        var localPlan = FixPlanner.For(items.Single(i => i.CopyPath.Equals(local, StringComparison.OrdinalIgnoreCase)), scan.Model)!.Plan!;
        localPlan.FilePath.ShouldBe(local, StringCompareShould.IgnoreCase);
        localPlan.Notes.ShouldContain(n => n.Contains(UserSettings, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void ThePluginIsTurnedOffWhereTheUserSettingsListItAndProjectsThatKeepItOnAreNamed()
    {
        InstallPlugin();
        _tree.Write(UserSettings, Fixture("plugins-user.json"));
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".claude", "settings.json"), "{\"enabledPlugins\":{\"helper@market\":true}}");

        var plan = Offer("CC-HOOK-PLUGIN", project)!.Plan!;

        plan.FilePath.ShouldBe(UserSettings);
        plan.KeyPath.ShouldBe("/enabledPlugins/helper@market");
        plan.NewJson.ShouldBe("false");
        plan.Notes.ShouldContain(n => n.Contains(project, StringComparison.OrdinalIgnoreCase) && n.Contains("stays on", StringComparison.Ordinal));
    }

    [Fact]
    public void APluginNotListedInTheUserSettingsNeedsANewLineSoItIsGuided()
    {
        InstallPlugin();

        var offer = Offer("CC-HOOK-PLUGIN")!;

        offer.Plan.ShouldBeNull();
        offer.WhyNot!.ShouldContain("/plugin");
    }

    [Fact]
    public void APluginTheOrganisationListsCannotBeTurnedOffHere()
    {
        InstallPlugin();
        _tree.Write(UserSettings, Fixture("plugins-user.json"));
        _tree.Write(Path.Combine(_tree.Environment.ProgramFiles, "ClaudeCode", "managed-settings.json"), "{\"enabledPlugins\":{\"helper@market\":true}}");

        var offer = Offer("CC-HOOK-PLUGIN")!;

        offer.Plan.ShouldBeNull();
        offer.WhyNot!.ShouldContain("organisation");
    }

    [Fact]
    public void OtherFindingsHaveNoFixSection()
    {
        _tree.Write(UserSettings, "{\"permissions\":{\"allow\":[\"Bash\"]}}");
        var (scan, report) = ScanNow();

        report.Items.ShouldNotBeEmpty();
        report.Items.ShouldAllBe(i => FixPlanner.For(i, scan.Model) == null);
    }

    // ---- Applying and undoing --------------------------------------------------------------------

    [Fact]
    public void AFixChangesOnlyTheValueKeepsBomAndCrlfAndUndoRestoresTheExactBytes()
    {
        var text = Fixture("user-bypass-odd.json").ReplaceLineEndings("\r\n");
        var original = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(Encoding.UTF8.GetBytes(text)).ToArray();
        _tree.WriteBytes(UserSettings, original);
        var plan = Offer("CC-MODE-BYPASS")!.Plan!;
        var writer = Writer();

        var applied = writer.Apply(plan);

        applied.Status.ShouldBe(FixStatus.Applied, applied.Message);
        var expected = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(Encoding.UTF8.GetBytes(text.Replace("\"bypassPermissions\"", "\"default\"", StringComparison.Ordinal))).ToArray();
        File.ReadAllBytes(UserSettings).ShouldBe(expected);
        File.Exists(UserSettings + SettingsFixWriter.TempSuffix).ShouldBeFalse();
        ScanNow().Report.Items.ShouldNotContain(i => i.RuleId == "CC-MODE-BYPASS");

        var record = writer.Undoable().ShouldHaveSingleItem();
        record.AppliedAt.ShouldBe(Now);
        record.SettingName.ShouldBe("permissions.defaultMode");

        var undone = writer.Undo(record.Id);

        undone.Status.ShouldBe(FixStatus.Undone, undone.Message);
        File.ReadAllBytes(UserSettings).ShouldBe(original);
        writer.Undoable().ShouldBeEmpty();
        writer.Undo(record.Id).Status.ShouldBe(FixStatus.Refused, "an undo runs once");
        ScanNow().Report.Items.ShouldContain(i => i.RuleId == "CC-MODE-BYPASS");
    }

    [Fact]
    public void TheSkipWarningAndPluginFixesApplyAndTheRescanAgrees()
    {
        InstallPlugin();
        _tree.Write(UserSettings, "{\n  \"skipDangerousModePermissionPrompt\": true,\n  \"enabledPlugins\": {\"helper@market\": true}\n}\n");
        var writer = Writer();

        writer.Apply(Offer("CC-SKIP-DANGER-PROMPT")!.Plan!).Status.ShouldBe(FixStatus.Applied);
        writer.Apply(Offer("CC-HOOK-PLUGIN")!.Plan!).Status.ShouldBe(FixStatus.Applied);

        File.ReadAllText(UserSettings).ShouldBe("{\n  \"skipDangerousModePermissionPrompt\": false,\n  \"enabledPlugins\": {\"helper@market\": false}\n}\n");
        var findings = _tree.Scan().Findings;
        findings.ShouldNotContain(f => f.RuleId == "CC-SKIP-DANGER-PROMPT" || f.RuleId == "CC-HOOK-PLUGIN");
        findings.ShouldContain(f => f.RuleId == "CC-HOOK-DISABLED");
        writer.Undoable().Count.ShouldBe(2);
    }

    [Fact]
    public void AFileChangedSinceTheScanIsLeftAlone()
    {
        _tree.Write(UserSettings, Fixture("user-bypass-odd.json"));
        var plan = Offer("CC-MODE-BYPASS")!.Plan!;
        var edited = Fixture("user-bypass-odd.json") + " ";
        _tree.Write(UserSettings, edited);
        var writer = Writer();

        var outcome = writer.Apply(plan);

        outcome.Status.ShouldBe(FixStatus.Refused);
        outcome.Message.ShouldContain("changed since the scan");
        File.ReadAllText(UserSettings).ShouldBe(edited);
        writer.Undoable().ShouldBeEmpty();
    }

    [Fact]
    public void UndoAfterSomeoneElseEditedTheFileIsRefusedAndSaysWhatToDoByHand()
    {
        _tree.Write(UserSettings, Fixture("user-bypass-odd.json"));
        var writer = Writer();
        writer.Apply(Offer("CC-MODE-BYPASS")!.Plan!).Status.ShouldBe(FixStatus.Applied);
        var edited = File.ReadAllText(UserSettings).Replace("\"opus\"", "\"sonnet\"", StringComparison.Ordinal);
        _tree.Write(UserSettings, edited);
        var record = writer.Undoable().Single();

        var outcome = writer.Undo(record.Id);

        outcome.Status.ShouldBe(FixStatus.Refused);
        outcome.Message.ShouldContain("by hand");
        outcome.Message.ShouldContain("permissions.defaultMode");
        File.ReadAllText(UserSettings).ShouldBe(edited);
        writer.Undoable().ShouldHaveSingleItem("it can still be undone by hand, and stays listed");
    }

    [Fact]
    public void AFileHeldOpenByAnotherProgramIsNotChangedAndTheUserIsAskedToCloseClaudeCode()
    {
        _tree.Write(UserSettings, Fixture("user-bypass-odd.json"));
        var plan = Offer("CC-MODE-BYPASS")!.Plan!;
        var writer = Writer();
        var before = File.ReadAllBytes(UserSettings);

        FixOutcome outcome;
        using (new FileStream(UserSettings, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            outcome = writer.Apply(plan);
        }

        outcome.Status.ShouldBe(FixStatus.Refused);
        outcome.Message.ShouldBe(SettingsFixWriter.InUseMessage);
        File.ReadAllBytes(UserSettings).ShouldBe(before);
        File.Exists(UserSettings + SettingsFixWriter.TempSuffix).ShouldBeFalse();
        writer.Undoable().ShouldBeEmpty("a fix that did not happen is not in the undo list");
    }

    [Fact]
    public void AReadOnlyFileIsNotChanged()
    {
        _tree.Write(UserSettings, Fixture("user-bypass-odd.json"));
        var plan = Offer("CC-MODE-BYPASS")!.Plan!;
        File.SetAttributes(UserSettings, FileAttributes.ReadOnly);
        try
        {
            var outcome = Writer().Apply(plan);

            outcome.Status.ShouldBe(FixStatus.Refused);
            outcome.Message.ShouldContain("read-only");
            File.ReadAllText(UserSettings).ShouldBe(Fixture("user-bypass-odd.json"));
        }
        finally
        {
            File.SetAttributes(UserSettings, FileAttributes.Normal);
        }
    }

    [Fact]
    public void ASettingsFileReachedThroughALinkIsNotChanged()
    {
        var real = Path.Combine(_tree.Root, "elsewhere");
        Directory.CreateDirectory(real);
        var linkedClaude = Path.Combine(_tree.Home, "linked");
        if (!Links.TryCreateJunction(linkedClaude, real))
        {
            return;
        }

        _tree.UseClaudeConfigDir(Path.Combine("home", "linked"));
        var target = Path.Combine(linkedClaude, "settings.json");
        File.WriteAllText(Path.Combine(real, "settings.json"), Fixture("user-bypass-odd.json"));
        var plan = Plan(target, "/permissions/defaultMode", "\"bypassPermissions\"", "\"default\"");

        var outcome = Writer().Apply(plan);

        outcome.Status.ShouldBe(FixStatus.Refused);
        outcome.Message.ShouldContain("link");
        File.ReadAllText(Path.Combine(real, "settings.json")).ShouldBe(Fixture("user-bypass-odd.json"));
    }

    [Theory]
    [InlineData(".mcp.json")]
    [InlineData(".claude\\settings.json")]
    [InlineData(".claude\\settings.local.json.bak")]
    public void OnlyTheUserAndLocalSettingsFilesCanEverBeWritten(string relative)
    {
        var project = _tree.Project();
        var target = _tree.Write(Path.Combine(project, relative), "{\"permissions\":{\"defaultMode\":\"bypassPermissions\"}}");

        var outcome = Writer().Apply(Plan(target, "/permissions/defaultMode", "\"bypassPermissions\"", "\"default\""));

        outcome.Status.ShouldBe(FixStatus.Refused);
        File.ReadAllText(target).ShouldContain("bypassPermissions");
    }

    [Fact]
    public void ALeftoverTempFileIsClearedAtStart()
    {
        var leftover = _tree.Write(UserSettings + SettingsFixWriter.TempSuffix, "{}");

        Writer().CleanUpLeftovers();

        File.Exists(leftover).ShouldBeFalse();
    }

    // ---- The undo journal ------------------------------------------------------------------------

    [Fact]
    public void TheJournalNeverHoldsASecretFromTheSettingsFile()
    {
        var key = new FakeSecrets(61).Anthropic();
        _tree.Write(UserSettings, $"{{\"env\":{{\"ANTHROPIC_API_KEY\":\"{key}\"}},\"permissions\":{{\"defaultMode\":\"bypassPermissions\"}}}}");
        var plan = Offer("CC-MODE-BYPASS")!.Plan!;
        var writer = Writer();

        var outcome = writer.Apply(plan);

        outcome.Status.ShouldBe(FixStatus.Applied);
        File.ReadAllText(writer.Journal.Path).ShouldNotContain(key);
        File.ReadAllText(writer.Journal.Path).ShouldNotContain(key[^8..]);
        plan.Preview.ShouldNotContain(key);
        outcome.Message.ShouldNotContain(key);
    }

    [Fact]
    public void AValueThatLooksLikeAKeyIsNeverStoredOrWritten()
    {
        var key = new FakeSecrets(62).Anthropic();
        _tree.Write(UserSettings, "{\"model\":\"opus\"}");
        var writer = Writer();
        var plan = Plan(UserSettings, "/model", "\"opus\"", $"\"{key}\"");

        var outcome = writer.Apply(plan);

        outcome.Status.ShouldBe(FixStatus.Refused, outcome.Message);
        File.ReadAllText(UserSettings).ShouldBe("{\"model\":\"opus\"}");
        File.Exists(writer.Journal.Path).ShouldBeFalse();
    }

    [Theory]
    [InlineData("not json at all")]
    [InlineData("{\"fixes\":\"wrong type\"}")]
    [InlineData("{\"fixes\":[1,null,{\"id\":\"not-a-guid\"},{\"id\":{}}]}")]
    [InlineData("[]")]
    public void ADamagedJournalReadsAsEmptyAndIsRepairedByTheNextFix(string damage)
    {
        _tree.Write(UserSettings, Fixture("user-bypass-odd.json"));
        var plan = Offer("CC-MODE-BYPASS")!.Plan!;
        var writer = Writer();
        _tree.Write(writer.Journal.Path, damage);

        writer.Undoable().ShouldBeEmpty();
        writer.Apply(plan).Status.ShouldBe(FixStatus.Applied);
        writer.Undoable().ShouldHaveSingleItem();
    }

    [Fact]
    public void AnOversizedJournalIsNotRead()
    {
        var writer = Writer();
        _tree.Write(writer.Journal.Path, "{\"fixes\":[" + string.Join(',', Enumerable.Repeat("\"" + new string('x', 1000) + "\"", 400)) + "]}");

        writer.Undoable().ShouldBeEmpty();
    }

    [Fact]
    public void TheJournalKeepsOnlyTheNewestRecords()
    {
        var journal = FixJournal.ForUser(_tree.Environment, _tree.Reader());
        var records = Enumerable.Range(0, FixJournal.MaxRecords + 20)
            .Select(i => new FixRecord(Guid.NewGuid(), Now.AddMinutes(i), "CC-MODE-BYPASS", $"fix {i}", UserSettings, "/permissions/defaultMode", "permissions.defaultMode", "\"bypassPermissions\"", "\"default\"", "aa", "bb"))
            .ToList();

        journal.Save(records);
        var loaded = journal.Load();

        loaded.Count.ShouldBe(FixJournal.MaxRecords);
        loaded[^1].Title.ShouldBe($"fix {FixJournal.MaxRecords + 19}");
    }

    private static FixPlan Plan(string path, string keyPath, string oldJson, string newJson) => new()
    {
        RuleId = "TEST",
        Title = "Test fix",
        FilePath = path,
        Scope = ConfigScope.User,
        KeyPath = keyPath,
        SettingName = keyPath,
        OldJson = oldJson,
        NewJson = newJson,
        ExpectedSha256 = File.Exists(path) ? Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path))) : string.Empty,
    };

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
