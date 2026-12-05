using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Ravionix.AIGuard.Fix;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.ClaudeCode;

/// <summary>
/// F27e (Advisor): every place that says a mode or hook lock is in force follows Claude Code's ranking of managed
/// sources, so a lock written only in a source Claude Code passes over never reads as locked. With an HKLM policy that
/// has a policy key, a lock only in C:\Program Files\ClaudeCode is not in force: not in the findings, not in the
/// posture, not on the permission pages, not on the agent card. False reassurance matters more than a missed finding.
/// </summary>
public sealed class ManagedRankingTests : IDisposable
{
    private const string BothLocks = "{\"disableAutoMode\": \"disable\", \"permissions\": {\"disableBypassPermissionsMode\": \"disable\"}, \"allowManagedHooksOnly\": true}";

    private readonly FixtureTree _tree = new();

    public ManagedRankingTests()
    {
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}");
        _tree.Write(Path.Combine(_tree.Environment.ProgramFiles, "ClaudeCode", "managed-settings.json"), BothLocks);
    }

    public void Dispose() => _tree.Dispose();

    private void RegistryPolicy() => _tree.Registry.Set(PolicyHive.LocalMachine, "{\"model\": \"opus\"}");

    [Fact]
    public void WithAnHklmPolicyALockOnlyInTheFileIsNotInForceInTheFindings()
    {
        var locked = _tree.Scan().Findings;
        locked.ShouldContain(f => f.RuleId == "CC-MODE-BYPASS-BLOCKED", "the file's lock applies when nothing outranks it");
        locked.ShouldNotContain(f => f.RuleId == "CC-MODE-BYPASS");
        locked.ShouldContain(f => f.RuleId == "CC-LOCK-HOOKS");

        RegistryPolicy();
        var findings = _tree.Scan().Findings;
        findings.Single(f => f.RuleId == "CC-MODE-BYPASS").Severity.ShouldBe(Severity.High);
        findings.ShouldNotContain(f => f.RuleId == "CC-MODE-BYPASS-BLOCKED");
        findings.ShouldNotContain(f => f.RuleId.StartsWith("CC-LOCK-", StringComparison.Ordinal));
        findings.ShouldContain(f => f.RuleId == ClaudeRules.ModeLockSkippedRule);
    }

    [Fact]
    public void WithAnHklmPolicyThePostureIsBypassNotTheDefault()
    {
        ClaudePosture.For(_tree.Scan().Model, project: null).EffectiveMode.ShouldBe("default");

        RegistryPolicy();
        var posture = ClaudePosture.For(_tree.Scan().Model, project: null);
        posture.EffectiveMode.ShouldBe("bypassPermissions");
        posture.Approval.ShouldBe(ApprovalLevel.Automatic);
    }

    [Fact]
    public void WithAnHklmPolicyThePermissionPagesAndTheCardDontSayLockedOff()
    {
        _tree.InstallProgram(AgentKind.ClaudeCode);
        var before = _tree.ScanMachine();
        Lines(PermissionPages.ClaudeMain(before)).ShouldContain("Bypass mode: locked off");
        Rows(before).Single(r => r.Id == "bypass").Answer.ShouldBe("Locked off");
        Chips(before).ShouldContain("Bypass mode: locked off");

        RegistryPolicy();
        var after = _tree.ScanMachine();
        var lines = Lines(PermissionPages.ClaudeMain(after));
        lines.ShouldContain("Bypass mode: can be turned on");
        lines.ShouldContain("Auto mode: available");
        lines.ShouldNotContain("Bypass mode: locked off");
        Rows(after).Single(r => r.Id == "bypass").Answer.ShouldBe("Can be turned on");
        Chips(after).ShouldNotContain("Bypass mode: locked off");
    }

    [Fact]
    public void ALaterDropInThatLoosensTheLockWinsAndMergeTakesTheStrictest()
    {
        _tree.Write(Path.Combine(_tree.Environment.ProgramFiles, "ClaudeCode", "managed-settings.d", "50-team.json"), "{\"permissions\": {\"disableBypassPermissionsMode\": \"allow\"}}");
        _tree.Scan().Findings.ShouldContain(f => f.RuleId == "CC-MODE-BYPASS", "the later drop-in's value replaces the lock");

        _tree.Registry.Set(PolicyHive.LocalMachine, "{\"managedSourcesBehavior\": \"merge\", \"model\": \"opus\"}");
        _tree.Scan().Findings.ShouldContain(f => f.RuleId == "CC-MODE-BYPASS-BLOCKED", "under merge a lock takes the strictest value any admin source sets");
    }

    [Fact]
    public void ManagedOnlyHooksInASkippedFileDontStopLiveModeWatch()
    {
        const string Command = "\"C:\\Program Files\\AI Guard\\aiguard-hook.exe\"";
        _tree.Configure(e => e with { LiveModeOn = true, OwnHookCommand = Command });
        _tree.Scan().Findings.ShouldContain(f => f.RuleId == ClaudeRules.LiveModeManagedOnlyRule);
        FixPlanner.LiveModeOn(_tree.Scan().Model, Command).WhyNot.ShouldNotBeNull().ShouldContain("allow only their own hooks");

        RegistryPolicy();
        _tree.Scan().Findings.ShouldNotContain(f => f.RuleId == ClaudeRules.LiveModeManagedOnlyRule);
        FixPlanner.LiveModeOn(_tree.Scan().Model, Command).Plan.ShouldNotBeNull();

        // The same for disableAllHooks in a skipped file.
        _tree.Write(Path.Combine(_tree.Environment.ProgramFiles, "ClaudeCode", "managed-settings.json"), "{\"disableAllHooks\": true}");
        _tree.Scan().Findings.ShouldNotContain(f => f.RuleId == ClaudeRules.LiveModeAllHooksOffRule);
        _tree.Registry.Set(PolicyHive.LocalMachine, "{}");
        _tree.Scan().Findings.ShouldContain(f => f.RuleId == ClaudeRules.LiveModeAllHooksOffRule, "with no policy key in the registry, the file applies");
    }

    private static List<string> Lines(PermissionPage page) => [.. page.Sections.SelectMany(s => s.Lines).Select(l => l.Text)];

    private static IReadOnlyList<PermissionRow> Rows(Core.Agents.MachineScanResult result) =>
        PermissionSummary.Build(result).Single(a => a.Agent == AgentKind.ClaudeCode).Rows;

    private static List<string> Chips(Core.Agents.MachineScanResult result) =>
        [.. AgentLevels.Build(result).Cards.Single(c => c.Agent == AgentKind.ClaudeCode).Chips.Select(c => c.Text)];
}
