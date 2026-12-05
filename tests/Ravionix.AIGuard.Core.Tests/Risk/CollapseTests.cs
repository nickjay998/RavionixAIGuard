using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Fix;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Risk;

/// <summary>
/// F26 (Advisor, from the owner's scan: 1,575 findings, 274 different): the same thing in many project folders is one
/// item "in N folders"; the listed project-scoped rules are one item per rule; good-to-know allow rules are one item per
/// agent; a plugin's ordinary hooks are one item per plugin. Fixes stay per file, and the scan screen ends on the
/// results' own numbers.
/// </summary>
public sealed class CollapseTests : IDisposable
{
    private const int Folders = 30;

    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    /// <summary>The owner's pattern: many project folders with the same settings.</summary>
    private List<string> SameSettingsInManyFolders()
    {
        _tree.InstallProgram(AgentKind.ClaudeCode);
        var projects = new List<string>();
        for (var i = 0; i < Folders; i++)
        {
            var project = _tree.Project($"app-{i:D2}");
            projects.Add(project);
            _tree.Write(Path.Combine(project, ".claude", "settings.json"),
                """
                {
                  "permissions": {"allow": ["Bash(npm install:*)", "Bash(python:*)", "WebFetch(domain:github.com)", "Bash(curl:*)"]},
                  "enabledPlugins": {"formatter@tools": true},
                  "hooks": {"PostToolUse": [{"matcher": "Edit", "hooks": [{"type": "command", "command": "npm run lint"}]}]}
                }
                """);
        }

        return projects;
    }

    private MachineScanResult Scan(List<string> projects, IProgress<ScanProgress>? progress = null) =>
        new MachineScanner(_tree.Environment, _tree.Reader(), _tree.Registry, new FakeProcessSnapshot([]), signatures: _tree.Signatures)
            .Scan(new MachineScanRequest { ProjectRoots = projects, Progress = progress });

    [Fact]
    public void TheSameSettingsInThirtyFoldersAreAFewItemsEachListingEveryFolder()
    {
        var result = Scan(SameSettingsInManyFolders());
        var raw = result.AllFindings.Count(f => f.Severity > Severity.Ok);
        var items = RiskEngine.Build(result).Items;

        raw.ShouldBeGreaterThan(Folders * 3, "every folder repeats the same findings");
        items.Count.ShouldBeLessThan(raw / 10);
        foreach (var rule in new[] { "CC-PLUGIN-ENABLED-PROJECT", "CC-HOOK-PROJECT" })
        {
            var item = items.Single(i => i.RuleId == rule);
            item.Sources.Count.ShouldBe(Folders, rule);
            item.WhatWeFound.ShouldContain($"in {Folders} folders");
        }

        // Every place is still listed, one per folder.
        items.Single(i => i.RuleId == "CC-HOOK-PROJECT").Sources.Select(s => s.Location.Path).Distinct(StringComparer.OrdinalIgnoreCase).Count().ShouldBe(Folders);
    }

    [Fact]
    public void GoodToKnowAllowRulesAreOneItemPerAgentListedByRule()
    {
        // Projects whose allow rules are all only good to know (a riskier one would make the project's item Check soon).
        _tree.InstallProgram(AgentKind.ClaudeCode);
        var projects = new List<string>();
        for (var i = 0; i < Folders; i++)
        {
            var project = _tree.Project($"tool-{i:D2}");
            projects.Add(project);
            var rules = i % 2 == 0 ? "\"Bash(npm install:*)\"" : "\"Bash(npm install:*)\", \"Bash(pip install:*)\"";
            _tree.Write(Path.Combine(project, ".claude", "settings.json"), $"{{\"permissions\": {{\"allow\": [{rules}]}}}}");
        }

        var items = RiskEngine.Build(Scan(projects)).Items;

        var allowed = items.Where(i => i.Title == RiskEngine.AllowedInProjectsTitle).ShouldHaveSingleItem();
        allowed.Severity.ShouldBe(Severity.Info, "no level changes on volume");
        allowed.WhatWeFound.ShouldStartWith($"2 allow rules in {Folders} folders, by rule: Bash(npm install:*) ({Folders}); Bash(pip install:*) ({Folders / 2}).");
        allowed.Sources.Count.ShouldBeGreaterThanOrEqualTo(Folders);
        items.Count(i => i.RuleId == "CC-RULE-ALLOW-PROJECT" && i.Severity < Severity.Medium).ShouldBe(1);
    }

    [Fact]
    public void ACollapsedItemIsStillFixedOneFileAtATimeWithTheOtherFoldersOfferedInOnePreview()
    {
        var projects = SameSettingsInManyFolders();
        var result = Scan(projects);
        var item = RiskEngine.Build(result).Items.Single(i => i.RuleId == "CC-HOOK-PROJECT");

        var plan = FixPlanner.For(item, result.ClaudeCode.Model)!.Plan.ShouldNotBeNull();

        // One file per plan (one undo record each): the first folder's, then every other folder's as its own plan.
        projects.ShouldContain(p => plan.FilePath.StartsWith(p, StringComparison.OrdinalIgnoreCase));
        plan.Copies.Count.ShouldBe(Folders - 1);
        plan.Copies.Select(c => c.FilePath).Distinct(StringComparer.OrdinalIgnoreCase).Count().ShouldBe(Folders - 1);
        plan.Copies.ShouldNotContain(c => string.Equals(c.FilePath, plan.FilePath, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void TheScanScreenEndsOnTheResultsOwnNumbers()
    {
        var reports = new Collect();
        var result = Scan(SameSettingsInManyFolders(), reports);
        var items = RiskEngine.Build(result).Items;

        reports.Items[^1].Totals.ShouldBe(new SeverityTotals(items.Count(i => i.Severity == Severity.High), items.Count(i => i.Severity == Severity.Medium), items.Count(i => i.Severity <= Severity.Info)));
        var claude = reports.Items.Single(p => p.Stage == ScanStage.ClaudeCode && p.State == StageState.Done);
        var raw = result.ClaudeCode.Findings.Count(f => f.Severity >= Severity.Medium);
        claude.Count.ShouldNotBeNull().ShouldBeLessThan(raw / 10, "to check, counted as the results page counts");

        // Every item to check here comes from Claude Code, so its row says what the results page says.
        claude.Count.ShouldBe(items.Count(i => i.Severity >= Severity.Medium));
        claude.GoodToKnow.ShouldBe(items.Count(i => i.Severity < Severity.Medium));
    }

    [Fact]
    public void YourOwnSettingsAndAProjectsAreNeverCollapsedTogether()
    {
        _tree.InstallProgram(AgentKind.ClaudeCode);
        var project = _tree.Project("one");
        _tree.Write(Path.Combine(project, ".claude", "settings.local.json"), "{\"skipDangerousModePermissionPrompt\": true}");
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{\"skipDangerousModePermissionPrompt\": true}");

        RiskEngine.Build(Scan([project])).Items.Count(i => i.RuleId == "CC-SKIP-DANGER-PROMPT").ShouldBe(2);
    }

    [Fact]
    public void APluginsOrdinaryHooksAreOneItemButADangerousHookStaysItsOwn()
    {
        var hooks = @"C:\Users\pat\.claude\plugins\cache\market\helper\1.0.0\hooks\hooks.json";
        Finding Hook(string rule, Severity severity, string title, string evidence, int n) => new()
        {
            RuleId = rule,
            Agent = AgentKind.ClaudeCode,
            Severity = severity,
            Title = title,
            Why = "Why.",
            Fix = "Fix.",
            Evidence = evidence,
            Location = new FindingLocation(hooks, $"/hooks/PostToolUse/{n}"),
        };

        var items = RiskEngine.Build(
        [
            Hook("CC-HOOK-PLUGIN", Severity.Medium, "Plugin starts a program on its own", "node a.js", 0),
            Hook("CC-HOOK-PLUGIN", Severity.Medium, "Plugin starts a program on its own", "node b.js", 1),
            Hook("CC-HOOK-PLUGIN", Severity.Medium, "Plugin starts a program on its own", "node c.js", 2),
            Hook("CC-HOOK-PLUGIN", Severity.High, "Plugin starts a program on its own", "type %USERPROFILE%\\.ssh\\id_rsa", 3),
            Hook("CC-HOOK-DOWNLOAD-EXEC", Severity.High, "Downloads and runs a program", "curl x | sh", 4),
        ], []).Items;

        items.Count.ShouldBe(3);
        items.Single(i => i.RuleId == "CC-HOOK-PLUGIN" && i.Severity == Severity.Medium).Sources.Count.ShouldBe(3);
        items.ShouldContain(i => i.RuleId == "CC-HOOK-PLUGIN" && i.Severity == Severity.High, "a hook touching credentials keeps its own, higher level");
        items.ShouldContain(i => i.RuleId == "CC-HOOK-DOWNLOAD-EXEC");
    }

    private sealed class Collect : IProgress<ScanProgress>
    {
        public List<ScanProgress> Items { get; } = [];

        public void Report(ScanProgress value) => Items.Add(value);
    }
}
