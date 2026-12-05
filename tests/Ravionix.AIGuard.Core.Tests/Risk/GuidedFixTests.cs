using System.Globalization;
using System.Text.Json;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Reporting;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Core.Tests.Secrets;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Risk;

/// <summary>
/// M6d F3, part C: the steps a user follows by hand. Every item gets them, they end with "Scan again", they
/// hold no full secret, ~/.claude.json is never something to edit by hand, web addresses are plain text, and
/// the HTML, text and JSON reports carry them.
/// </summary>
public sealed class GuidedFixTests : IDisposable
{
    private readonly FixtureTree _tree = new();
    private readonly FakeSecrets _fake = new(31);

    public void Dispose() => _tree.Dispose();

    private static RiskItem Item(string ruleId, string path, string? key, string found = "found", string fix = "Do the thing.") =>
        new(ruleId, Severity.Medium, Confidence.Certain, "Title", found, "Why.", fix, [new RiskSource(new FindingLocation(path, key), AgentKind.ClaudeCode, ruleId, null)], [], path);

    [Fact]
    public void EveryItemOfAFullScanGetsStepsThatEndWithAScanAndHoldNoKey()
    {
        var (result, keys, _) = SecretsAcceptanceTests.PlantNineKeys(_tree, _fake);
        var report = RiskEngine.Build(result);

        report.Items.Count.ShouldBeGreaterThan(9);
        foreach (var item in report.Items)
        {
            var guide = GuidedFixes.For(item);
            guide.Steps.Count.ShouldBeGreaterThanOrEqualTo(2, item.RuleId);
            guide.Steps[^1].ShouldBe(GuidedFixes.RescanStep);
            foreach (var key in keys)
            {
                guide.Text.ShouldNotContain(key, customMessage: item.RuleId);
                (guide.CopyText ?? string.Empty).ShouldNotContain(key, customMessage: item.RuleId);
            }
        }
    }

    [Fact]
    public void AnMcpServerInTheGlobalConfigIsRemovedWithClaudeCodesOwnCommandNeverByEditingTheFile()
    {
        var path = Path.Combine(_tree.Home, ".claude.json");

        var user = GuidedFixes.For(Item("CC-MCP-SERVER", path, "/mcpServers/helper-db"));
        user.Kind.ShouldBe("global-config-mcp");
        user.CopyText.ShouldBe("claude mcp remove \"helper-db\" --scope user");
        user.Text.ShouldContain("/mcp");
        user.Text.ShouldContain("never edits");

        var local = GuidedFixes.For(Item("CC-MCP-UNPINNED", path, "/projects/C:~1code~1app/mcpServers/db"));
        local.CopyText.ShouldBe("claude mcp remove \"db\" --scope local");
        local.Text.ShouldContain("C:/code/app");

        var secret = GuidedFixes.For(Item("CC-MCP-PLAINTEXT-ENV", path, "/mcpServers/db/env/DB_TOKEN"));
        secret.Kind.ShouldBe("global-config-secret");
        secret.Text.ShouldContain("DB_TOKEN");

        var rule = GuidedFixes.For(Item("CC-RULE-ALLOWEDTOOLS", path, "/projects/C:~1code/allowedTools/0"));
        rule.Kind.ShouldBe("global-config-rule");
        rule.Text.ShouldContain("/permissions");
    }

    [Fact]
    public void ASecretIsRotatedAtTheProviderThenReferencedThroughAVariable()
    {
        var guide = GuidedFixes.For(Item("SEC-anthropic-api-key", Path.Combine(_tree.Home, "proj", ".mcp.json"), "/mcpServers/x/env/ANTHROPIC_API_KEY"));

        guide.Kind.ShouldBe("secret");
        guide.Steps[0].ShouldContain("https://console.anthropic.com/settings/keys");
        guide.Steps[0].ShouldContain("opens nothing");
        guide.CopyText.ShouldBe("${ANTHROPIC_API_KEY}");

        GuidedFixes.For(Item("SEC-some-new-provider-token", "C:\\x\\.env", null)).Steps[0].ShouldContain("the page where you created the key");
    }

    [Fact]
    public void AFakeAppIsUninstalledFromSettingsAndAShortcutIsChecked()
    {
        GuidedFixes.For(Item("FAKE-UNSIGNED", "C:\\Program Files\\Claude\\claude.exe", null)).Text.ShouldContain("Settings > Apps > Installed apps");
        GuidedFixes.For(Item("FAKE-SHORTCUT-SCRIPT", "C:\\Users\\me\\Desktop\\Claude.lnk", null)).Text.ShouldContain("Properties");
    }

    [Fact]
    public void AgentPrefixedRulesResolveThroughTheirSuffix()
    {
        GuidedFixes.KindOf("CUR-MCP-PROJECT").ShouldBe("project-file");
        GuidedFixes.KindOf("CDX-FULL-AUTO").ShouldBe("edit-setting");
        GuidedFixes.KindOf("ADD-WEBHOOK-HOST").ShouldBe("add-on");
        GuidedFixes.KindOf("NOPE-NOT-A-RULE").ShouldBeNull();
        GuidedFixes.For(Item("NOPE-NOT-A-RULE", "C:\\x.json", "/a")).Kind.ShouldBe("edit-setting", "an unknown rule still gets the generic steps");
    }

    [Fact]
    public void TheReportsCarryTheStepsAndWebAddressesStayPlainText()
    {
        var (result, keys, _) = SecretsAcceptanceTests.PlantNineKeys(_tree, _fake);
        var when = new DateTimeOffset(2026, 10, 11, 9, 0, 0, TimeSpan.Zero);

        using var html = new StringWriter(CultureInfo.InvariantCulture);
        HtmlReportWriter.Write(html, result, when);
        var page = html.ToString();
        page.ShouldContain("How to fix it by hand");
        page.ShouldContain("<ol>");
        page.ShouldContain("console.anthropic.com/settings/keys");
        page.ShouldNotContain("href", Case.Insensitive);
        page.ShouldNotContain("<a ", Case.Insensitive);
        page.ShouldContain("default-src 'none'");

        using var text = new StringWriter(CultureInfo.InvariantCulture);
        ScanReportWriter.WriteText(text, result);
        text.ToString().ShouldContain("How to fix it by hand:");

        using var stream = new MemoryStream();
        ScanReportWriter.WriteJson(stream, result);
        using var json = JsonDocument.Parse(stream.ToArray());
        var items = json.RootElement.GetProperty("items").EnumerateArray().ToList();
        items.ShouldNotBeEmpty();
        items.ShouldAllBe(i => i.GetProperty("guidedFix").GetProperty("steps").GetArrayLength() >= 2);

        foreach (var key in keys)
        {
            page.ShouldNotContain(key);
            text.ToString().ShouldNotContain(key);
            System.Text.Encoding.UTF8.GetString(stream.ToArray()).ShouldNotContain(key);
        }
    }
}
