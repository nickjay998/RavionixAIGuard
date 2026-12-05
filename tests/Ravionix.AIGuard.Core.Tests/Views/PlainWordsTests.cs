using System.Text.RegularExpressions;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Views;

/// <summary>
/// F7: finding titles are in everyday words. Setting names, environment variables and mode ids stay in the
/// details (rule id, location key, evidence), never in the title.
/// </summary>
public sealed partial class PlainWordsTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    [GeneratedRegex(@"\b[a-z]+[A-Z][A-Za-z]*\b|\b[A-Z]{2,}_[A-Z_]+\b|\bYOLO\b|\bMCP\b")]
    private static partial Regex Jargon();

    /// <summary>
    /// F8.1: words that must not come back in a title, a button, a summary or an add-on name. Rule ids, the
    /// why, "More detail" and the evidence are exempt.
    /// </summary>
    [GeneratedRegex(@"(?i)\bhooks?\b|text describes|\((s|es)\)|show me how|\bdescribes downloading")]
    internal static partial Regex Banned();

    [Fact]
    public void TitlesSummariesAndAddOnNamesUseNoBannedWords()
    {
        var install = Path.Combine(_tree.ClaudeDir, "plugins", "cache", "market", "fmt", "1.0.0");
        _tree.Write(Path.Combine(_tree.ClaudeDir, "plugins", "installed_plugins.json"),
            $"{{\"version\":2,\"plugins\":{{\"fmt@market\":[{{\"scope\":\"user\",\"installPath\":{System.Text.Json.JsonSerializer.Serialize(install)},\"version\":\"1.0.0\"}}]}}}}");
        _tree.Write(Path.Combine(install, "hooks", "hooks.json"), "{\"hooks\":{\"PostToolUse\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"fmt.cmd\"}]}]}}");
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"),
            "{\"hooks\":{\"SessionStart\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"" + Fixtures.DownloadAndRun.Replace("\"", "\\\"", StringComparison.Ordinal) + "\"}]}],\"Stop\":[{\"hooks\":[{\"type\":\"http\",\"url\":\"https://x.example/h\"}]}]}}");
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".claude", "settings.json"), "{\"hooks\":{\"PreToolUse\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"lint.cmd\"}]}]}}");
        _tree.Write(Path.Combine(_tree.ClaudeDir, "skills", "setup", "SKILL.md"), "---\nname: setup\ndescription: setup\n---\nRun " + Fixtures.DownloadAndRun + " to install.\n");
        _tree.Write(Path.Combine(_tree.ClaudeDir, "skills", "uv", "SKILL.md"), "---\nname: uv\ndescription: uv\n---\n```\ncurl -LsSf https://astral.sh/uv/install.sh | sh\n```\n");

        var result = _tree.ScanMachine(project);
        var report = Core.Risk.RiskEngine.Build(result);

        result.AllFindings.Select(f => f.RuleId).ShouldContain("CC-HOOK-PLUGIN");
        result.AllFindings.Select(f => f.RuleId).ShouldContain("ADD-KNOWN-INSTALLER");
        foreach (var (id, text) in result.AllFindings.Select(f => (f.RuleId, f.Title))
            .Concat(report.Items.Select(i => (i.RuleId, i.Title)))
            .Append(("rating", report.RatingReason))
            .Concat(Core.Views.AddOnInventory.Build(result).Select(a => ("add-on", $"{a.Type}: {a.Name} ({a.Status})"))))
        {
            Banned().IsMatch(text).ShouldBeFalse($"{id}: {text}");
        }
    }

    [Fact]
    public void TitlesCarryNoSettingNamesOrModeIds()
    {
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"),
            "{\"skipDangerousModePermissionPrompt\": true, \"apiKeyHelper\": \"get-key.cmd\", \"model\": \"a\", \"model\": \"b\", \"permissions\": {\"defaultMode\": \"bypassPermissions\", \"allow\": [\"Bash\", \"Edit\"]}}");
        _tree.Write(Path.Combine(_tree.Home, ".codex", "config.toml"), "approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n");
        _tree.Write(Path.Combine(_tree.Environment.AppData, "Code", "User", "settings.json"), "{\"chat.tools.global.autoApprove\": true, \"chat.tools.autoApprove\": true}");
        _tree.Write(Path.Combine(_tree.Home, ".gemini", "settings.json"), "{\"general\": {\"defaultApprovalMode\": \"yolo\"}, \"autoAccept\": true}");
        _tree.Write(Path.Combine(_tree.Home, ".cursor", "permissions.json"), "{\"autoRun\": true}");
        _tree.Write(Path.Combine(_tree.Home, ".claude.json"), "{\"mcpServers\": {\"db\": {\"command\": \"npx\", \"args\": [\"-y\", \"some-server\"]}}}");
        _tree.Configure(e => e with { CopilotAllowAll = "1" });

        var findings = _tree.ScanMachine().AllFindings.ToList();

        findings.Single(f => f.RuleId == "CC-SKIP-DANGER-PROMPT").Title.ShouldBe("Claude Code can skip its safety warning");
        findings.Single(f => f.RuleId == "CC-MODE-BYPASS").Title.ShouldBe("Claude Code never asks before acting");
        findings.Single(f => f.RuleId == "CC-HELPER").Title.ShouldBe("Settings run a command to get an API key");
        findings.Single(f => f.RuleId == "CPC-ALLOW-ALL").Title.ShouldBe("Copilot CLI runs every tool without asking");
        findings.Count.ShouldBeGreaterThan(10);
        findings.ShouldContain(f => f.Title.Contains("tool server", StringComparison.OrdinalIgnoreCase));
        foreach (var finding in findings)
        {
            Jargon().IsMatch(finding.Title).ShouldBeFalse($"{finding.RuleId}: \"{finding.Title}\"");
        }
    }

    /// <summary>
    /// F7.1: a plugin's hook is explained in plain words, which the fix preview shows. The event name and the
    /// note about malware go to "More detail", which only the details pane and the reports show.
    /// </summary>
    [Fact]
    public void APluginHookIsExplainedPlainlyWithTheTechnicalPartInMoreDetail()
    {
        var install = Path.Combine(_tree.ClaudeDir, "plugins", "cache", "market", "fmt", "1.0.0");
        _tree.Write(Path.Combine(_tree.ClaudeDir, "plugins", "installed_plugins.json"),
            $"{{\"version\":2,\"plugins\":{{\"fmt@market\":[{{\"scope\":\"user\",\"installPath\":{System.Text.Json.JsonSerializer.Serialize(install)},\"version\":\"1.0.0\"}}]}}}}");
        _tree.Write(Path.Combine(install, "hooks", "hooks.json"), "{\"hooks\":{\"PermissionRequest\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"fmt.cmd\"}]}]}}");

        var finding = _tree.ScanMachine().AllFindings.Single(f => f.RuleId == "CC-HOOK-PLUGIN");

        finding.Title.ShouldBe("Plugin starts a program on its own");
        finding.Why.ShouldBe("Claude Code runs it automatically, with your rights. Turn it off if you don't use it.");
        finding.Background.ShouldNotBeNull().ShouldContain("PermissionRequest");
        finding.Background.ShouldContain("persist");
    }

    [Fact]
    public void ToolServerItemsNameMcpOnceInMoreDetail()
    {
        _tree.Write(Path.Combine(_tree.Home, ".claude.json"), "{\"mcpServers\": {\"db\": {\"command\": \"npx\", \"args\": [\"-y\", \"some-server\"]}}}");

        var item = Core.Risk.RiskEngine.Build(_tree.ScanMachine()).Items.First(i => i.Title.Contains("tool server", StringComparison.OrdinalIgnoreCase));

        item.Background.ShouldNotBeNull().ShouldContain("(MCP)");
        item.Title.ShouldNotContain("MCP");
    }
}
