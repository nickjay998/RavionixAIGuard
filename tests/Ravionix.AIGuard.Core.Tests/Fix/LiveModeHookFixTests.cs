using System.Text.Json;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Watch;
using Ravionix.AIGuard.Fix;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Fix;

/// <summary>
/// F27b: Live mode watch's hook in ~/.claude/settings.json. Added beside the user's own hooks (never replacing them),
/// shown as the exact JSON first, removed by its exact command and nothing else, undone to the exact bytes. AI Guard's
/// own hook is an Info note, a lookalike is not; and while Live mode watch is on, a missing hook, disableAllHooks or
/// managed-only hooks are said plainly and watched.
/// </summary>
public sealed class LiveModeHookFixTests : IDisposable
{
    private const string Command = "\"C:\\Program Files\\AI Guard\\aiguard-hook.exe\"";

    private const string UsersOwn = "{\"hooks\":{\"PreToolUse\":[{\"matcher\":\"Bash\",\"hooks\":[{\"type\":\"command\",\"command\":\"my-linter.cmd\"}]}]},\"model\":\"opus\"}";

    private readonly FixtureTree _tree = new();

    public LiveModeHookFixTests() => _tree.Configure(e => e with { OwnHookCommand = Command });

    public void Dispose() => _tree.Dispose();

    private string UserSettings => Path.Combine(_tree.ClaudeDir, "settings.json");

    private SettingsFixWriter Writer() => new(_tree.Environment, FixJournal.ForUser(_tree.Environment, _tree.Reader()), TimeProvider.System);

    [Fact]
    public void TurningItOnAddsOneGroupPerEventBesideTheUsersOwnHooksAndShowsTheExactJson()
    {
        _tree.Write(UserSettings, UsersOwn);
        var original = File.ReadAllText(UserSettings);

        var plan = FixPlanner.LiveModeOn(_tree.Scan().Model, Command).Plan.ShouldNotBeNull();

        plan.Inserts.Select(i => i.KeyPath).ShouldBe(["/hooks/UserPromptSubmit", "/hooks/PreToolUse", "/hooks/PostToolUse", "/hooks/PermissionRequest"]);
        plan.Preview.ShouldContain("hooks.PreToolUse: " + FixPlanner.LiveModeGroup("PreToolUse", Command));
        plan.Preview.ShouldContain("\"timeout\":5");
        plan.Notes.ShouldContain(n => n.Contains("about 0.07 s", StringComparison.Ordinal));
        var writer = Writer();
        writer.Apply(plan).Status.ShouldBe(FixStatus.Applied);

        using var doc = JsonDocument.Parse(File.ReadAllText(UserSettings));
        var pre = doc.RootElement.GetProperty("hooks").GetProperty("PreToolUse");
        pre.GetArrayLength().ShouldBe(2);
        pre[0].GetProperty("hooks")[0].GetProperty("command").GetString().ShouldBe("my-linter.cmd", "the user's own hook stays first and unchanged");
        pre[1].GetProperty("matcher").GetString().ShouldBe("*");
        pre[1].GetProperty("hooks")[0].GetProperty("command").GetString().ShouldBe(Command);
        doc.RootElement.GetProperty("hooks").GetProperty("UserPromptSubmit")[0].TryGetProperty("matcher", out _).ShouldBeFalse();
        doc.RootElement.GetProperty("model").GetString().ShouldBe("opus");

        FixPlanner.LiveModeOn(_tree.Scan().Model, Command).WhyNot.ShouldNotBeNull().ShouldStartWith("AI Guard's hook is already");

        writer.Undo(writer.Undoable().Single().Id).Status.ShouldBe(FixStatus.Undone);
        File.ReadAllText(UserSettings).ShouldBe(original);
    }

    [Fact]
    public void TurningItOffRemovesExactlyAiGuardsHookAndNothingElse()
    {
        _tree.Write(UserSettings, UsersOwn);
        Writer().Apply(FixPlanner.LiveModeOn(_tree.Scan().Model, Command).Plan!).Status.ShouldBe(FixStatus.Applied);

        // A hook of the user's that only looks like ours stays.
        var withLookalike = File.ReadAllText(UserSettings).Replace("\"my-linter.cmd\"", "\"C:\\\\Temp\\\\aiguard-hook.exe\"", StringComparison.Ordinal);
        _tree.Write(UserSettings, withLookalike);

        var plan = FixPlanner.LiveModeOff(_tree.Scan().Model, Command).Plan.ShouldNotBeNull();
        plan.Removals.Count.ShouldBe(4);
        plan.Preview.ShouldContain("AI Guard's helper");
        Writer().Apply(plan).Status.ShouldBe(FixStatus.Applied);

        using var doc = JsonDocument.Parse(File.ReadAllText(UserSettings));
        var hooks = doc.RootElement.GetProperty("hooks");
        hooks.GetProperty("PreToolUse").GetArrayLength().ShouldBe(1);
        hooks.GetProperty("PreToolUse")[0].GetProperty("hooks")[0].GetProperty("command").GetString().ShouldBe(@"C:\Temp\aiguard-hook.exe");
        File.ReadAllText(UserSettings).ShouldNotContain("Program Files");

        FixPlanner.LiveModeOff(_tree.Scan().Model, Command).WhyNot.ShouldNotBeNull().ShouldContain("nothing to remove");
    }

    [Fact]
    public void ASettingsFileThatIsntSafeToEditOrAnOrganisationsLockGetsNoPlanAndAReason()
    {
        _tree.Write(UserSettings, "{\n  // a comment\n  \"model\": \"opus\",\n}");
        FixPlanner.LiveModeOn(_tree.Scan().Model, Command).WhyNot.ShouldNotBeNull().ShouldContain("comments or trailing commas");

        _tree.Write(UserSettings, "{}");
        _tree.Write(Path.Combine(_tree.Environment.ProgramFiles, "ClaudeCode", "managed-settings.json"), "{\"allowManagedHooksOnly\": true}");
        FixPlanner.LiveModeOn(_tree.Scan().Model, Command).WhyNot.ShouldNotBeNull().ShouldContain("allow only their own hooks");
    }

    [Fact]
    public void AiGuardsOwnHookIsAnInfoNoteButALookalikeIsStillAFinding()
    {
        _tree.Write(UserSettings, "{}");
        Writer().Apply(FixPlanner.LiveModeOn(_tree.Scan().Model, Command).Plan!);

        var findings = _tree.Scan().Findings;
        findings.ShouldNotContain(f => f.RuleId == "CC-HOOK-USER");
        findings.Single(f => f.RuleId == ClaudeRules.OwnHookRule).Severity.ShouldBe(Severity.Info);

        // F27c: a helper of AI Guard's name elsewhere isn't this copy's: it is said once, with a way to re-point it.
        _tree.Configure(e => e with { OwnHookCommand = "\"C:\\Other\\aiguard-hook.exe\"" });
        var other = _tree.Scan().Findings;
        other.ShouldNotContain(f => f.RuleId == ClaudeRules.OwnHookRule, "only this copy's exact command is AI Guard's");
        other.Single(f => f.RuleId == ClaudeRules.LiveModeStaleRule).Title.ShouldBe("Live mode watch points to another copy of AI Guard");
    }

    [Fact]
    public void WhileOnAMissingHookAllHooksOffOrManagedOnlyHooksAreSaidPlainlyAndWatched()
    {
        _tree.Write(UserSettings, "{}");
        _tree.Scan().Findings.ShouldNotContain(f => f.RuleId.StartsWith("CC-LIVE-MODE", StringComparison.Ordinal), "nothing while Live mode watch is off");

        _tree.Configure(e => e with { LiveModeOn = true });
        _tree.Scan().Findings.Single(f => f.RuleId == ClaudeRules.LiveModeHookMissingRule).Title.ShouldBe("Live mode watch is on, but its hook is gone");

        Writer().Apply(FixPlanner.LiveModeOn(_tree.Scan().Model, Command).Plan!);
        _tree.Scan().Findings.ShouldNotContain(f => f.RuleId == ClaudeRules.LiveModeHookMissingRule);

        var project = _tree.Project("shop");
        _tree.Write(Path.Combine(project, ".claude", "settings.local.json"), "{\"disableAllHooks\": true}");
        var off = _tree.Scan(project).Findings.Single(f => f.RuleId == ClaudeRules.LiveModeAllHooksOffRule);
        off.Title.ShouldBe("Live mode watch is switched off in a project");
        off.Location.Path.ShouldEndWith("settings.local.json");

        _tree.Write(Path.Combine(_tree.Environment.ProgramFiles, "ClaudeCode", "managed-settings.json"), "{\"allowManagedHooksOnly\": true}");
        _tree.Scan().Findings.Single(f => f.RuleId == ClaudeRules.LiveModeManagedOnlyRule).Why.ShouldContain("can't run on this PC");

        foreach (var rule in new[] { ClaudeRules.LiveModeHookMissingRule, ClaudeRules.LiveModeAllHooksOffRule, ClaudeRules.LiveModeManagedOnlyRule })
        {
            RiskSnapshot.WatchedRules.ShouldContain(rule);
        }
    }
}
