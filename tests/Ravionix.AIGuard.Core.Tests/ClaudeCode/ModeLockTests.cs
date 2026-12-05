using System.Text.Json;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Watch;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.ClaudeCode;

/// <summary>
/// F27d: the guided mode lock. The suggested file is exactly the two switches and valid JSON; the check follows Claude
/// Code's ranking of managed sources (the registry policy outranks the files, a later drop-in replaces an earlier
/// value, "merge" takes the strictest lock); a lock Claude Code passes over is said so; and a watched lock that is no
/// longer in force is a finding Watch alerts on.
/// </summary>
public sealed class ModeLockTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private string ManagedDir => Path.Combine(_tree.Environment.ProgramFiles, "ClaudeCode");

    private string OwnFile => ModeLock.FilePath(_tree.Environment.ProgramFiles);

    private ModeLockStatus Status() => ModeLock.Evaluate(_tree.Scan().Model);

    [Fact]
    public void TheSuggestedFileIsValidJsonWithExactlyTheTwoSwitchesAndLocksBothModes()
    {
        using (var doc = JsonDocument.Parse(ModeLock.Json))
        {
            doc.RootElement.EnumerateObject().Select(p => p.Name).ShouldBe(["disableAutoMode", "permissions"]);
            doc.RootElement.GetProperty("disableAutoMode").GetString().ShouldBe("disable");
            doc.RootElement.GetProperty("permissions").EnumerateObject().Single().Name.ShouldBe("disableBypassPermissionsMode");
        }

        OwnFile.ShouldBe(Path.Combine(ManagedDir, "managed-settings.d", "aiguard-mode-lock.json"));
        Status().State.ShouldBe(ModeLockState.NotSet);

        _tree.Write(OwnFile, ModeLock.Json);
        var status = Status();
        status.State.ShouldBe(ModeLockState.On);
        status.OwnFileFound.ShouldBeTrue();
        status.OtherPolicy.ShouldBeFalse("AI Guard's own file is not someone else's policy");
        status.Where!.Path.ShouldBe(OwnFile);

        var findings = _tree.Scan().Findings;
        findings.Single(f => f.RuleId == "CC-LOCK-BYPASS").Location.Path.ShouldBe(OwnFile);
        findings.ShouldContain(f => f.RuleId == "CC-LOCK-AUTO");
        findings.ShouldNotContain(f => f.RuleId == "CC-SETTINGS-UNKNOWN-KEY" || f.Severity > Severity.Info);
    }

    [Fact]
    public void ARegistryPolicyOutranksTheFilesSoALockInAFileIsSaidToDoNothing()
    {
        _tree.Write(OwnFile, ModeLock.Json);
        _tree.Registry.Set(PolicyHive.LocalMachine, "{\"model\": \"opus\"}");

        var status = Status();
        status.State.ShouldBe(ModeLockState.Skipped);
        status.RegistryWins.ShouldBeTrue();
        status.OtherPolicy.ShouldBeTrue();

        var findings = _tree.Scan().Findings;
        findings.ShouldNotContain(f => f.RuleId == "CC-LOCK-BYPASS" || f.RuleId == "CC-LOCK-AUTO");
        findings.Single(f => f.RuleId == ClaudeRules.ModeLockSkippedRule).Location.Path.ShouldBe(OwnFile);

        // A registry value with only the control keys has no policy key, so Claude Code moves on to the files.
        _tree.Registry.Set(PolicyHive.LocalMachine, "{\"managedSourcesBehavior\": \"first-wins\"}");
        Status().State.ShouldBe(ModeLockState.On);

        // "merge" in the highest source: a lock in any admin source applies.
        _tree.Registry.Set(PolicyHive.LocalMachine, "{\"managedSourcesBehavior\": \"merge\", \"model\": \"opus\"}");
        Status().State.ShouldBe(ModeLockState.On);

        // The lock in the registry itself.
        File.Delete(OwnFile);
        _tree.Registry.Set(PolicyHive.LocalMachine, "{\"disableAutoMode\": \"disable\", \"permissions\": {\"disableBypassPermissionsMode\": \"disable\"}}");
        Status().State.ShouldBe(ModeLockState.On);
    }

    [Fact]
    public void ALaterDropInReplacesTheValueAndAnotherPolicyIsNoticed()
    {
        _tree.Write(Path.Combine(ManagedDir, "managed-settings.json"), "{\"permissions\": {\"disableBypassPermissionsMode\": \"disable\"}}");
        var status = Status();
        status.State.ShouldBe(ModeLockState.Partial);
        status.BypassLocked.ShouldBeTrue();
        status.OtherPolicy.ShouldBeTrue("a company's managed-settings.json may be there");

        _tree.Write(OwnFile, ModeLock.Json);
        Status().State.ShouldBe(ModeLockState.On);

        // "zz" sorts after "aiguard": its value replaces the lock's.
        _tree.Write(Path.Combine(ManagedDir, "managed-settings.d", "zz-team.json"), "{\"disableAutoMode\": \"allow\"}");
        Status().State.ShouldBe(ModeLockState.Partial);
    }

    [Fact]
    public void AManagedFileClaudeCodeCantParseIsListedAndTheHkcuPolicyIsNotALock()
    {
        _tree.Write(OwnFile, "{ \"disableAutoMode\": \"disable\", ");
        var status = Status();
        status.Unreadable.ShouldBe([OwnFile]);
        status.OwnFileFound.ShouldBeTrue();
        status.OtherPolicy.ShouldBeFalse();
        status.State.ShouldBe(ModeLockState.NotSet);

        File.Delete(OwnFile);
        _tree.Registry.Set(PolicyHive.CurrentUser, "{\"disableAutoMode\": \"disable\", \"permissions\": {\"disableBypassPermissionsMode\": \"disable\"}}");
        Status().State.ShouldBe(ModeLockState.NotSet, "the user-writable registry policy is not an administrator's lock");
    }

    [Fact]
    public void AWatchedLockThatIsNoLongerInForceIsAWatchedFinding()
    {
        _tree.Write(OwnFile, ModeLock.Json);
        _tree.Scan().Findings.ShouldNotContain(f => f.RuleId == ClaudeRules.ModeLockGoneRule, "not watched yet");

        _tree.Configure(e => e with { ModeLockWatched = true });
        _tree.Scan().Findings.ShouldNotContain(f => f.RuleId == ClaudeRules.ModeLockGoneRule);

        _tree.Write(OwnFile, "{\"disableAutoMode\": \"disable\"}");
        _tree.Scan().Findings.Single(f => f.RuleId == ClaudeRules.ModeLockGoneRule).Title.ShouldBe("The mode lock is only half there");

        File.Delete(OwnFile);
        var gone = _tree.Scan().Findings.Single(f => f.RuleId == ClaudeRules.ModeLockGoneRule);
        gone.Title.ShouldBe("The mode lock is gone");
        gone.Severity.ShouldBe(Severity.Medium);
        gone.Location.Path.ShouldBe(OwnFile);
        gone.Fix.ShouldContain("Watch the lock");
        RiskSnapshot.WatchedRules.ShouldContain(ClaudeRules.ModeLockGoneRule);
    }
}
