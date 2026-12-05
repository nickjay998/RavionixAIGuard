using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.ClaudeCode;

/// <summary>
/// F27f (Advisor): a managed file Claude Code passes over (an HKLM policy with a policy key outranks it) never
/// reassures. Its defaultMode doesn't lower the level, its deny rules don't block commands or protect a key file, and
/// it switches no plugin or tool server off. What it raises concern about is still reported, labelled as being in a
/// file Claude Code currently skips, since it applies again if the registry policy goes away.
/// </summary>
public sealed class SkippedManagedTests : IDisposable
{
    private const string Plugin = "helper@market";

    private const string Skipped = "{\"permissions\": {\"defaultMode\": \"default\", \"deny\": [\"Bash\", \"Read(~/.aws/**)\"]},"
        + " \"enabledPlugins\": {\"helper@market\": false}, \"disabledMcpjsonServers\": [\"shop-db\"],"
        + " \"hooks\": {\"PreToolUse\": [{\"matcher\": \"Bash\", \"hooks\": [{\"type\": \"command\", \"command\": \"audit.cmd\"}]}]}}";

    private readonly FixtureTree _tree = new();
    private readonly FakeSecrets _fake = new(seed: 29);
    private readonly string _project;

    public SkippedManagedTests()
    {
        _tree.InstallProgram(AgentKind.ClaudeCode);
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}");
        _tree.Write(Path.Combine(_tree.Environment.ProgramFiles, "ClaudeCode", "managed-settings.json"), Skipped);
        _project = _tree.Project("shop");
        _tree.Write(Path.Combine(_project, ".mcp.json"), "{\"mcpServers\": {\"shop-db\": {\"command\": \"node\", \"args\": [\"db.js\"]}}}");
        var aws = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "Readable", "aws-credentials"));
        _tree.Write(Path.Combine(_tree.Home, ".aws", "credentials"), aws.Replace("__FAKE_TOKEN__", _fake.GitHub(), StringComparison.Ordinal));
    }

    public void Dispose() => _tree.Dispose();

    private void RegistryPolicy() => _tree.Registry.Set(PolicyHive.LocalMachine, "{\"model\": \"opus\"}");

    [Fact]
    public void ItsDefaultModeDoesntLowerTheLevel()
    {
        ClaudePosture.For(_tree.Scan().Model, project: null).EffectiveMode.ShouldBe("default", "applied, the managed mode wins");

        RegistryPolicy();
        var posture = ClaudePosture.For(_tree.Scan().Model, project: null);
        posture.EffectiveMode.ShouldBe("bypassPermissions");
        posture.Approval.ShouldBe(ApprovalLevel.Automatic);
        PermissionSummary.Build(_tree.ScanMachine()).Single(a => a.Agent == AgentKind.ClaudeCode).Rows.Single(r => r.Id == "mode").Answer.ShouldContain("bypassPermissions");
    }

    [Fact]
    public void ItsDenyRulesBlockNothing()
    {
        Chips().ShouldContain("Run commands: blocked");

        RegistryPolicy();
        Chips().ShouldNotContain("Run commands: blocked");
        var page = PermissionPages.ClaudeMain(_tree.ScanMachine());
        page.Sections.Single(s => s.Heading == "Blocked").Lines.ShouldNotContain(l => l.Text.Contains("Bash", StringComparison.Ordinal));
    }

    [Fact]
    public void AKeyFileIsNotSaidToBeProtectedByASkippedDenyRule()
    {
        var before = _tree.ScanMachine().ReadableFindings.Single(f => f.RuleId == "SEC-CREDFILE-AWS");
        before.Why.ShouldContain("Claude Code is blocked from reading it (Read(~/.aws/**))");
        before.Severity.ShouldBe(Severity.Medium);

        RegistryPolicy();
        var after = _tree.ScanMachine().ReadableFindings.Single(f => f.RuleId == "SEC-CREDFILE-AWS");
        after.Why.ShouldContain("No deny rule stops Claude Code from opening it.");
        after.Why.ShouldNotContain("is blocked from reading");
        after.Severity.ShouldBe(Severity.High);
    }

    [Fact]
    public void ItSwitchesNoPluginOrToolServerOff()
    {
        ClaudeScanModel.PluginEnabled(Plugin, _tree.Scan().Model.AppliedChain).ShouldBe(false);
        _tree.Scan(_project).Findings.ShouldNotContain(f => f.Location.Path.EndsWith(".mcp.json", StringComparison.Ordinal), "applied, the server is off");

        RegistryPolicy();
        var model = _tree.Scan().Model;
        ClaudeScanModel.PluginEnabled(Plugin, model.AppliedChain).ShouldBeNull("only settings Claude Code applies switch a plugin off");
        ClaudeScanModel.PluginEnabled(Plugin, model.UserChain).ShouldBe(false, "the file is still read");
        _tree.Scan(_project).Findings.ShouldContain(f => f.Location.Path.EndsWith(".mcp.json", StringComparison.Ordinal) && f.Location.Key!.Contains("shop-db", StringComparison.Ordinal));
    }

    [Fact]
    public void WhatItRaisesIsStillReportedAndLabelled()
    {
        _tree.Scan().Findings.Where(f => f.Location.Path.EndsWith("managed-settings.json", StringComparison.Ordinal))
            .ShouldNotContain(f => f.Title.Contains("currently skips", StringComparison.Ordinal), "applied, there is nothing to label");

        RegistryPolicy();
        var hook = _tree.Scan().Findings.Single(f => f.RuleId == "CC-HOOK-MANAGED");
        hook.Title.ShouldEndWith(" (in a managed file Claude Code currently skips)");
        hook.Why.ShouldContain("it applies again if that policy is removed");
        hook.Location.Path.ShouldEndWith("managed-settings.json");
    }

    private List<string> Chips() =>
        [.. AgentLevels.Build(_tree.ScanMachine()).Cards.Single(c => c.Agent == AgentKind.ClaudeCode).Chips.Select(c => c.Text)];
}
