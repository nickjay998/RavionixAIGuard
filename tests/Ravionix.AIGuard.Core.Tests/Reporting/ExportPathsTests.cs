using System.Text;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Reporting;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Reporting;

/// <summary>
/// F8 step 2: saved reports write the user's folder as %USERPROFILE%, in every path old and new; project folders
/// on other drives stay as they are. Items about agents that are not installed are marked, not dropped.
/// </summary>
public sealed class ExportPathsTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    [Theory]
    [InlineData(@"C:\Users\ann\.claude\settings.json", @"%USERPROFILE%\.claude\settings.json")]
    [InlineData(@"c:\users\ANN\x", @"%USERPROFILE%\x")]
    [InlineData(@"C:\Users\ann", "%USERPROFILE%")]
    [InlineData(@"""path"": ""C:\\Users\\ann\\.codex""", @"""path"": ""%USERPROFILE%\\.codex""")]
    [InlineData("C:/Users/ann/.claude.json", "%USERPROFILE%/.claude.json")]
    [InlineData(@"C:\Users\anna\x", @"C:\Users\anna\x")]
    [InlineData(@"C:\Users\ann.old\x", @"C:\Users\ann.old\x")]
    [InlineData(@"E:\AI-PROJECTS\ShopFront", @"E:\AI-PROJECTS\ShopFront")]
    public void TheUserFolderIsRewrittenOnlyWhereItEnds(string text, string expected) =>
        ExportPaths.Rewrite(text, @"C:\Users\ann").ShouldBe(expected);

    [Fact]
    public void NoSavedReportCarriesTheUserFolder()
    {
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}");
        _tree.Write(Path.Combine(_tree.Home, ".copilot", "config.json"), "{}");
        var project = _tree.Project("app");
        _tree.Write(Path.Combine(project, ".claude", "settings.json"), "{\"permissions\": {\"allow\": [\"Bash\"]}}");
        var result = _tree.ScanMachine(project);
        result.AllFindings.ShouldContain(f => f.Location.Path.StartsWith(_tree.Home, StringComparison.OrdinalIgnoreCase));

        using var json = new MemoryStream();
        ScanReportWriter.WriteJson(json, result);
        var text = new StringWriter();
        ScanReportWriter.WriteText(text, result);
        var html = new StringWriter();
        HtmlReportWriter.Write(html, result, DateTimeOffset.UnixEpoch);

        foreach (var report in new[] { Encoding.UTF8.GetString(json.ToArray()), text.ToString(), html.ToString() })
        {
            report.ShouldContain("%USERPROFILE%");
            report.ShouldNotContain(_tree.Home, Case.Insensitive);
            report.ShouldNotContain(_tree.Home.Replace("\\", "\\\\", StringComparison.Ordinal), Case.Insensitive);
        }
    }

    [Fact]
    public void AnItemAboutAnAgentWhoseProgramIsGoneIsMarkedAndKept()
    {
        _tree.Write(Path.Combine(_tree.Home, ".copilot", "config.json"), "{\"trusted_folders\": [\"C:\\\\\"]}");
        var result = _tree.ScanMachine();

        var item = RiskEngine.Build(result).Items.First(i => i.Sources.All(s => s.Agent == AgentKind.CopilotCli));

        item.ProgramNotInstalled.ShouldBeTrue();
        ItemOrigin.Subtitles([item])[0].ShouldEndWith("(program not installed)");
        var text = new StringWriter();
        ScanReportWriter.WriteText(text, result);
        text.ToString().ShouldContain("Program not installed: The program is not installed, so these settings do nothing until it is installed again.");
    }

    [Fact]
    public void AProjectItemNamesItsFolder()
    {
        _tree.InstallProgram(AgentKind.ClaudeCode);
        var project = _tree.Project("ShopFront");
        _tree.Write(Path.Combine(project, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");

        var item = RiskEngine.Build(_tree.ScanMachine(project)).Items.First(i => i.RuleId == "CC-RULE-ALLOW-PROJECT");

        item.Project.ShouldBe(project);
        ItemOrigin.Subtitles([item])[0].ShouldBe($@".claude\settings.local.json in {project}");
    }
}
