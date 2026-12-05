using System.Text;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Fix;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Fix;

/// <summary>
/// F9: removing a risky entry from a project folder's Claude Code settings. One list entry per removal, cut
/// with the comma and spacing that belonged to it; undo puts back the exact bytes, only into the file as the
/// fix left it. A rule that holds a token is removed without keeping any copy of it, so it can't be undone.
/// </summary>
public sealed class RemovalFixTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 10, 20, 9, 0, 0, TimeSpan.Zero);

    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private static byte[] Bytes(string text) => Encoding.UTF8.GetBytes(text);

    private SettingsFixWriter Writer() => new(_tree.Environment, FixJournal.ForUser(_tree.Environment, _tree.Reader()), new Clock(Now));

    private string Journal => Path.Combine(_tree.Environment.LocalAppData, "RavionixAIGuard");

    private FixOffer? Offer(Func<RiskItem, bool> which, params string[] projects)
    {
        var scan = _tree.Scan(projects);
        var report = RiskEngine.Build(scan.Findings, ScanLimits.Default);
        return FixPlanner.For(report.Items.First(which), scan.Model);
    }

    private static FixOffer? Offer(MachineScanResult result, Func<RiskItem, bool> which) =>
        FixPlanner.For(RiskEngine.Build(result).Items.First(which), result.ClaudeCode.Model);

    // ---- The cut itself ---------------------------------------------------------------------------

    [Theory]
    [InlineData("{\"a\": [\"x\", \"y\", \"z\"]}", "/a/0", "{\"a\": [\"y\", \"z\"]}")]
    [InlineData("{\"a\": [\"x\", \"y\", \"z\"]}", "/a/1", "{\"a\": [\"x\", \"z\"]}")]
    [InlineData("{\"a\": [\"x\", \"y\", \"z\"]}", "/a/2", "{\"a\": [\"x\", \"y\"]}")]
    [InlineData("{\"a\": [\"x\"]}", "/a/0", "{\"a\": []}")]
    [InlineData("{\"a\": [ \"x\" ]}", "/a/0", "{\"a\": []}")]
    [InlineData("{\n  \"a\": [\n    \"x\",\n    \"y\"\n  ]\n}\n", "/a/0", "{\n  \"a\": [\n    \"y\"\n  ]\n}\n")]
    [InlineData("{\n  \"a\": [\n    \"x\",\n    \"y\"\n  ]\n}\n", "/a/1", "{\n  \"a\": [\n    \"x\"\n  ]\n}\n")]
    [InlineData("{\r\n  \"a\": [\r\n    \"x\",\r\n    \"y\",\r\n    \"z\"\r\n  ]\r\n}\r\n", "/a/1", "{\r\n  \"a\": [\r\n    \"x\",\r\n    \"z\"\r\n  ]\r\n}\r\n")]
    [InlineData("{\r\n  \"a\": [\r\n    \"x\"\r\n  ]\r\n}\r\n", "/a/0", "{\r\n  \"a\": []\r\n}\r\n")]
    [InlineData("{\"p\": {\"allow\": [\"Bash(*)\", \"Read(*)\"]}}", "/p/allow/0", "{\"p\": {\"allow\": [\"Read(*)\"]}}")]
    public void AnEntryIsCutWithItsCommaAndRestoringPutsBackTheExactBytes(string json, string at, string expected)
    {
        var (result, cut, refusal) = JsonInserter.RemoveItem(Bytes(json), at);

        refusal.ShouldBeNull();
        Encoding.UTF8.GetString(result!).ShouldBe(expected);
        JsonInserter.Restore(result!, cut!).Result.ShouldBe(Bytes(json));
    }

    [Fact]
    public void AByteOrderMarkStaysAndTheCutIsStillExact()
    {
        byte[] json = [0xEF, 0xBB, 0xBF, .. Bytes("{\"a\": [\"x\", \"y\"]}")];

        var (result, cut, _) = JsonInserter.RemoveItem(json, "/a/1");

        result.ShouldBe([0xEF, 0xBB, 0xBF, .. Bytes("{\"a\": [\"x\"]}")]);
        JsonInserter.Restore(result!, cut!).Result.ShouldBe(json);
    }

    [Theory]
    [InlineData("{\"a\": [\"x\"]}", "/a/1")]
    [InlineData("{\"a\": {\"b\": 1}}", "/a/0")]
    [InlineData("{\"a\": [\"x\"]}", "/a/-1")]
    [InlineData("{\"a\": [\"x\"]}", "/a")]
    [InlineData("{\"a\": [\"x\"], \"a\": []}", "/a/0")]
    public void AnEntryThatIsNotThereOrIsAmbiguousIsNotCut(string json, string at)
    {
        JsonInserter.RemoveItem(Bytes(json), at).Result.ShouldBeNull();
    }

    // ---- Whole-shell rules ------------------------------------------------------------------------

    [Fact]
    public void AWholeShellRuleIsRemovedFromALocalFileAndUndoGivesBackTheExactBytes()
    {
        var project = _tree.Project("ShopFront");
        var local = Path.Combine(project, ".claude", "settings.local.json");
        var original = "{\r\n  \"permissions\": {\r\n    \"allow\": [\r\n      \"Bash(npm test)\",\r\n      \"Bash(*)\",\r\n      \"Read(*)\"\r\n    ]\r\n  }\r\n}\r\n";
        _tree.Write(local, original);

        var plan = Offer(i => i.RuleId == "CC-RULE-ALLOW-PROJECT", project)!.Plan!;
        plan.Title.ShouldBe("Remove the rule that lets Claude run any command");
        var removal = plan.Removals.ShouldHaveSingleItem();
        removal.KeyPath.ShouldBe("/permissions/allow/1");
        removal.Display.ShouldBe("permissions.allow: Bash(*)");
        removal.Before.ShouldBe(["Bash(npm test)"]);
        removal.After.ShouldBe(["Read(*)"]);
        plan.Undoable.ShouldBeTrue();
        plan.Notes.ShouldNotContain(FixPlanner.SharedNote);

        var writer = Writer();
        var applied = writer.Apply(plan);
        applied.Status.ShouldBe(FixStatus.Applied);
        File.ReadAllText(local).ShouldBe("{\r\n  \"permissions\": {\r\n    \"allow\": [\r\n      \"Bash(npm test)\",\r\n      \"Read(*)\"\r\n    ]\r\n  }\r\n}\r\n");
        _tree.Scan(project).Findings.ShouldNotContain(f => f.RuleId == "CC-RULE-ALLOW-PROJECT" && f.Severity == Findings.Severity.High);

        var record = writer.Undoable().ShouldHaveSingleItem();
        record.IsRemoval.ShouldBeTrue();
        record.Undoable.ShouldBeTrue();
        writer.Undo(record.Id).Status.ShouldBe(FixStatus.Undone);
        File.ReadAllBytes(local).ShouldBe(Bytes(original));
    }

    [Fact]
    public void UndoIsRefusedWhenTheFileChangedAfterTheRemoval()
    {
        var project = _tree.Project();
        var local = _tree.Write(Path.Combine(project, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash\"]}}");
        var writer = Writer();
        writer.Apply(Offer(i => i.RuleId == "CC-RULE-ALLOW-PROJECT", project)!.Plan!).Status.ShouldBe(FixStatus.Applied);
        File.WriteAllText(local, "{\"permissions\": {\"allow\": [], \"deny\": []}}");

        var outcome = writer.Undo(writer.Undoable().Single().Id);

        outcome.Status.ShouldBe(FixStatus.Refused);
        outcome.Message.ShouldContain("add permissions.allow: Bash back");
        File.ReadAllText(local).ShouldBe("{\"permissions\": {\"allow\": [], \"deny\": []}}");
    }

    [Fact]
    public void ARuleInTheSharedFileCanBeRemovedAndThePreviewSaysOthersMayShareIt()
    {
        var project = _tree.Project();
        var shared = _tree.Write(Path.Combine(project, ".claude", "settings.json"), "{\"permissions\": {\"allow\": [\"PowerShell(*)\"]}}");

        var plan = Offer(i => i.RuleId == "CC-RULE-ALLOW-PROJECT", project)!.Plan!;

        plan.Notes.ShouldContain(FixPlanner.SharedNote);
        Writer().Apply(plan).Status.ShouldBe(FixStatus.Applied);
        File.ReadAllText(shared).ShouldBe("{\"permissions\": {\"allow\": []}}");
    }

    [Fact]
    public void AnyWebsiteIsOfferedOnlyWhenTheFolderHasNoWholeShellRuleAndNarrowRulesGetNoButton()
    {
        var web = _tree.Project("web");
        _tree.Write(Path.Combine(web, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(git status)\", \"WebFetch(*)\"]}}");
        var narrow = _tree.Project("narrow");
        _tree.Write(Path.Combine(narrow, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(python *)\"]}}");

        // Each folder on its own: together, their allow rules are one "Allowed without asking in your projects" item (F26).
        var plan = Offer(i => i.RuleId == "CC-RULE-ALLOW-PROJECT" && i.Title.StartsWith("web", StringComparison.Ordinal), web)!.Plan!;
        plan.Title.ShouldBe("Remove the rule that lets Claude reach any website");
        plan.Removals.ShouldHaveSingleItem().KeyPath.ShouldBe("/permissions/allow/1");

        var none = Offer(i => i.RuleId == "CC-RULE-ALLOW-PROJECT" && i.Title.StartsWith("narrow", StringComparison.Ordinal), narrow)!;
        none.Plan.ShouldBeNull();
        none.WhyNot.ShouldNotBeNull().ShouldContain("by hand");
    }

    // ---- Tokens -----------------------------------------------------------------------------------

    [Fact]
    public void ARuleHoldingATokenIsRemovedWithoutKeepingAnyCopyAndCannotBeUndone()
    {
        var token = new FakeSecrets(seed: 9).OpenAi();
        var project = _tree.Project("AppPortal");
        var local = _tree.Write(Path.Combine(project, ".claude", "settings.local.json"),
            "{\n  \"permissions\": {\n    \"allow\": [\n      \"Bash(npm test)\",\n      \"Bash(curl -H 'Authorization: Bearer " + token + "' https://api.bunny.net/zone)\"\n    ]\n  }\n}\n");

        var plan = Offer(_tree.ScanMachine(project), i => i.RuleId.StartsWith("SEC-", StringComparison.Ordinal))!.Plan!;

        plan.Undoable.ShouldBeFalse();
        plan.Title.ShouldBe("Remove the approved command that holds a token");
        plan.Notes.ShouldContain(FixPlanner.TokenNote("bunny.net"));
        plan.Notes.ShouldContain(FixPlanner.NoUndoNote);
        var tail = token[^12..];
        List<string> shown = [plan.Preview, plan.SettingName, plan.KeyPath, .. plan.Notes];
        foreach (var removal in plan.Removals)
        {
            shown.AddRange([removal.Display, .. removal.Before, .. removal.After]);
        }

        foreach (var text in shown)
        {
            text.ShouldNotContain(tail);
        }

        var writer = Writer();
        var applied = writer.Apply(plan);
        applied.Status.ShouldBe(FixStatus.Applied);
        applied.Message.ShouldNotContain(tail);
        applied.Message.ShouldEndWith("This one can't be undone.");
        File.ReadAllText(local).ShouldBe("{\n  \"permissions\": {\n    \"allow\": [\n      \"Bash(npm test)\"\n    ]\n  }\n}\n");

        var record = writer.Undoable().ShouldHaveSingleItem();
        record.Undoable.ShouldBeFalse();
        record.Removed.ShouldBeNull();
        var undo = writer.Undo(record.Id);
        undo.Status.ShouldBe(FixStatus.Refused);
        undo.Message.ShouldContain("can't be undone");

        foreach (var file in Directory.EnumerateFiles(Journal, "*", SearchOption.AllDirectories))
        {
            File.ReadAllText(file).ShouldNotContain(tail, customMessage: file);
        }

        foreach (var text in new[] { record.Title, record.SettingName, record.OldJson, record.NewJson })
        {
            text.ShouldNotContain(tail);
        }
    }

    [Fact]
    public void AnUndoablePlanThatWouldCutATokenIsRefusedAndNothingIsJournalled()
    {
        var token = new FakeSecrets(seed: 4).OpenAi();
        var project = _tree.Project();
        var local = _tree.Write(Path.Combine(project, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(curl -H 'Authorization: Bearer " + token + "' *)\"]}}");
        var plan = Offer(_tree.ScanMachine(project), i => i.RuleId.StartsWith("SEC-", StringComparison.Ordinal))!.Plan! with { Undoable = true };
        var before = File.ReadAllBytes(local);
        var writer = Writer();

        writer.Apply(plan).Status.ShouldBe(FixStatus.Refused);

        File.ReadAllBytes(local).ShouldBe(before);
        writer.Undoable().ShouldBeEmpty();
    }

    [Theory]
    [InlineData("Bash(curl -H 'Authorization: Bearer ••••' https://api.bunny.net/zone)", "bunny.net")]
    [InlineData("Bash(curl https://storage.example.co.uk/x)", "example.co.uk")]
    [InlineData("Bash(curl https://ravionix-web-two.vercel.app/api/health)", "ravionix-web-two.vercel.app")]
    [InlineData("Bash(SESSION_SECRET=•••• npm start)", null)]
    public void TheServiceIsNamedFromTheCommandsWebAddress(string rule, string? service)
    {
        FixPlanner.Service(rule).ShouldBe(service);
    }

    // ---- Hooks ------------------------------------------------------------------------------------

    [Fact]
    public void AProjectHookIsRemovedWithItsGroupWhenItIsAloneAndUndoRestoresIt()
    {
        var project = _tree.Project();
        var original = "{\n  \"hooks\": {\n    \"PostToolUse\": [\n      {\"matcher\": \"Edit\", \"hooks\": [{\"type\": \"command\", \"command\": \"node fmt.js\"}]}\n    ]\n  }\n}\n";
        var local = _tree.Write(Path.Combine(project, ".claude", "settings.local.json"), original);

        var plan = Offer(i => i.RuleId == "CC-HOOK-PROJECT", project)!.Plan!;
        plan.Removals.ShouldHaveSingleItem().KeyPath.ShouldBe("/hooks/PostToolUse/0");
        plan.Title.ShouldBe("Remove the project's PostToolUse hook");

        var writer = Writer();
        writer.Apply(plan).Status.ShouldBe(FixStatus.Applied);
        File.ReadAllText(local).ShouldBe("{\n  \"hooks\": {\n    \"PostToolUse\": []\n  }\n}\n");
        _tree.Scan(project).Findings.ShouldNotContain(f => f.RuleId == "CC-HOOK-PROJECT");

        writer.Undo(writer.Undoable().Single().Id).Status.ShouldBe(FixStatus.Undone);
        File.ReadAllText(local).ShouldBe(original);
    }

    // ---- Copies -----------------------------------------------------------------------------------

    [Fact]
    public void TheSameRuleInACopyIsItsOwnFixWithItsOwnUndoRecord()
    {
        var original = Path.Combine(_tree.Drive("E"), "AI-PROJECTS", "ShopFront");
        var backup = Path.Combine(_tree.Drive("D"), "AI-PROJECTS-backup", "ShopFront");
        foreach (var folder in new[] { original, backup })
        {
            _tree.Write(Path.Combine(folder, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        }

        var plan = Offer(_tree.ScanMachineFindingProjects(), i => i.RuleId == "CC-RULE-ALLOW-PROJECT")!.Plan!;
        plan.FilePath.ShouldBe(Path.Combine(original, ".claude", "settings.local.json"));
        var copy = plan.Copies.ShouldHaveSingleItem();
        copy.FilePath.ShouldBe(Path.Combine(backup, ".claude", "settings.local.json"));

        var writer = Writer();
        writer.Apply(plan).Status.ShouldBe(FixStatus.Applied);
        writer.Apply(copy).Status.ShouldBe(FixStatus.Applied);
        writer.Undoable().Count.ShouldBe(2);
        File.ReadAllText(copy.FilePath).ShouldBe("{\"permissions\": {\"allow\": []}}");

        writer.Undo(writer.Undoable().First(r => r.FilePath == copy.FilePath).Id).Status.ShouldBe(FixStatus.Undone);
        File.ReadAllText(copy.FilePath).ShouldBe("{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        File.ReadAllText(plan.FilePath).ShouldBe("{\"permissions\": {\"allow\": []}}", "each copy is undone on its own");
    }

    // ---- Refusals ---------------------------------------------------------------------------------

    [Fact]
    public void AFileInUseOrReadOnlyIsLeftAlone()
    {
        var project = _tree.Project();
        var local = _tree.Write(Path.Combine(project, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        var plan = Offer(i => i.RuleId == "CC-RULE-ALLOW-PROJECT", project)!.Plan!;
        var before = File.ReadAllBytes(local);
        var writer = Writer();

        using (new FileStream(local, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            writer.Apply(plan).Message.ShouldBe(SettingsFixWriter.InUseMessage);
        }

        File.SetAttributes(local, FileAttributes.ReadOnly);
        try
        {
            writer.Apply(plan).Message.ShouldContain("read-only");
        }
        finally
        {
            File.SetAttributes(local, FileAttributes.Normal);
        }

        File.ReadAllBytes(local).ShouldBe(before);
        writer.Undoable().ShouldBeEmpty();
    }

    [Fact]
    public void AFileReachedThroughALinkIsLeftAlone()
    {
        var real = Path.Combine(_tree.Root, "elsewhere");
        _tree.Write(Path.Combine(real, "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        var project = _tree.Project();
        if (!Links.TryCreateJunction(Path.Combine(project, ".claude"), real))
        {
            return;
        }

        var target = Path.Combine(project, ".claude", "settings.local.json");
        var plan = new FixPlan
        {
            RuleId = "CC-RULE-ALLOW-PROJECT",
            Title = "Remove",
            FilePath = target,
            Scope = Findings.ConfigScope.Local,
            KeyPath = "/permissions/allow/0",
            SettingName = "permissions.allow: Bash(*)",
            Removals = [new FixRemoval("/permissions/allow/0", "permissions.allow: Bash(*)")],
            ExpectedSha256 = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(target))),
        };

        var outcome = Writer().Apply(plan);

        outcome.Status.ShouldBe(FixStatus.Refused);
        outcome.Message.ShouldContain("link");
        File.ReadAllText(Path.Combine(real, "settings.local.json")).ShouldContain("Bash(*)");
    }

    [Fact]
    public void TheJournalKeepsARemovalAndReadsItBack()
    {
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(npm test)\", \"Bash\"]}}");
        Writer().Apply(Offer(i => i.RuleId == "CC-RULE-ALLOW-PROJECT", project)!.Plan!).Status.ShouldBe(FixStatus.Applied);

        var record = Writer().Undoable().ShouldHaveSingleItem();

        record.IsRemoval.ShouldBeTrue();
        record.Undoable.ShouldBeTrue();
        record.Removed.ShouldNotBeNull().ShouldHaveSingleItem().Text.ShouldBe(", \"Bash\"");
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
