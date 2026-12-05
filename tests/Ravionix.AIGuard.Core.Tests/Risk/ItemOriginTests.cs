using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Risk;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Risk;

/// <summary>
/// M6d F4: items with the same title can be told apart (a subtitle naming the add-on or file), the
/// summary names a repeated title once with a count, and steps that depend on where an add-on came from
/// give only the one that applies.
/// </summary>
public sealed class ItemOriginTests
{
    private const string Home = @"C:\Users\pat";
    private const string Cache = Home + @"\.claude\plugins\cache\claude-plugins-official";

    private static RiskItem Item(string ruleId, string path, string? key = null, string title = "Title", Severity severity = Severity.Medium, Confidence confidence = Confidence.Certain) =>
        new(ruleId, severity, confidence, title, "found", "Why.", "Do the thing.", [new RiskSource(new FindingLocation(path, key), AgentKind.ClaudeCode, ruleId, null)], [], path);

    [Theory]
    [InlineData(Home + @"\.claude\skills\cloudflare\references\sandbox\patterns.md", OriginKind.Skill, "cloudflare skill", Home + @"\.claude\skills\cloudflare")]
    [InlineData(Cache + @"\semgrep\2.3.0\skills\install-mfw\SKILL.md", OriginKind.Plugin, "semgrep plugin", Cache + @"\semgrep\2.3.0")]
    [InlineData(Cache + @"\vercel\0.45.1", OriginKind.Plugin, "vercel plugin", Cache + @"\vercel\0.45.1")]
    [InlineData(Home + @"\.vscode\extensions\ms-python.vscode-python-envs-1.38.0-win32-x64\dist\extension.js", OriginKind.Extension, "ms-python.vscode-python-envs extension", Home + @"\.vscode\extensions\ms-python.vscode-python-envs-1.38.0-win32-x64")]
    [InlineData(Home + @"\.cursor\extensions\github.vscode-github-actions-0.32.3", OriginKind.Extension, "github.vscode-github-actions extension", Home + @"\.cursor\extensions\github.vscode-github-actions-0.32.3")]
    [InlineData(@"C:\code\app\.claude\skills\deploy\SKILL.md", OriginKind.Skill, "deploy skill", @"C:\code\app\.claude\skills\deploy")]
    [InlineData(Home + @"\.claude\settings.json", OriginKind.Other, @".claude\settings.json", Home + @"\.claude")]
    public void TheOriginComesFromThePath(string path, OriginKind kind, string label, string root)
    {
        var origin = ItemOrigin.Of(path);

        origin.Kind.ShouldBe(kind);
        origin.Label.ShouldBe(label);
        origin.Root.ShouldBe(root);
    }

    [Fact]
    public void APluginKnowsItsIdAndAnExtensionItsEditor()
    {
        ItemOrigin.Of(Cache + @"\vercel\0.45.1\hooks\hooks.json").PluginId.ShouldBe("vercel@claude-plugins-official");
        ItemOrigin.Of(Home + @"\.windsurf\extensions\a.b-1.0.0").Editor.ShouldBe("Windsurf");
        ItemOrigin.Of(Home + @"\.claude\settings.json").PluginId.ShouldBeNull();
    }

    [Fact]
    public void ItemsWithTheSameTitleGetSubtitlesThatTellThemApart()
    {
        const string installer = "Add-on installs a program from the internet";
        const string download = "Add-on tells the AI to download and run a program";
        var items = new[]
        {
            Item("ADD-KNOWN-INSTALLER", Home + @"\.claude\skills\cloudflare\references\sandbox\patterns.md", "line 40", installer),
            Item("ADD-KNOWN-INSTALLER", Home + @"\.vscode\extensions\ms-python.vscode-python-envs-1.38.0-win32-x64\dist\extension.js", "line 2", installer),
            Item("ADD-DOWNLOAD-EXEC", Cache + @"\semgrep\2.3.0\skills\install-mfw\SKILL.md", "line 3", download),
            Item("ADD-DOWNLOAD-EXEC", Cache + @"\semgrep\2.3.0\skills\install-mfw\scripts\install-binary.sh", "line 6", download),
            Item("CC-HOOK-PLUGIN", Cache + @"\vercel\0.45.1\hooks\hooks.json", "/hooks/SessionStart/0/hooks/0", "Plugin starts a program on its own"),
            Item("CC-HOOK-PLUGIN", Cache + @"\semgrep\2.3.0\hooks\hooks.json", "/hooks/PreToolUse/0/hooks/0", "Plugin starts a program on its own"),
            Item("CC-MCP-SERVER", Cache + @"\semgrep\2.3.0\.mcp.json", "/mcpServers/guardian", "Tool server configured"),
            Item("CDX-MCP-SERVER", Home + @"\.codex\config.toml", "/mcp_servers/node_repl", "Tool server configured"),
        };

        var subtitles = ItemOrigin.Subtitles(items);

        subtitles.ShouldBe(
        [
            "cloudflare skill",
            "ms-python.vscode-python-envs extension",
            "semgrep plugin: SKILL.md",
            "semgrep plugin: install-binary.sh",
            "vercel plugin",
            "semgrep plugin",
            "guardian server, in semgrep plugin",
            @"node_repl server, in .codex\config.toml",
        ]);
        items.Select((item, i) => (item.Title, subtitles[i])).Distinct().Count().ShouldBe(items.Length);
    }

    [Fact]
    public void TheSummaryNamesARepeatedTitleOnceWithACount()
    {
        var items = new[]
        {
            Item("ADD-KNOWN-INSTALLER", @"C:\a\1.md", title: "Installer"),
            Item("ADD-KNOWN-INSTALLER", @"C:\a\2.md", title: "Installer"),
            Item("CC-HOOK-PLUGIN", @"C:\b1\hooks\hooks.json", title: "Hook"),
            Item("CC-HOOK-PLUGIN", @"C:\b2\hooks\hooks.json", title: "Hook"),
            Item("CC-HOOK-PLUGIN", @"C:\b3\hooks\hooks.json", title: "Hook"),
            Item("CC-SKIP-DANGER-PROMPT", @"C:\c.json", title: "Skip"),
            Item("X-ONE", @"C:\d.json", title: "One"),
            Item("X-TWO", @"C:\e.json", title: "Two"),
            Item("X-INFO", @"C:\f.json", title: "Note", severity: Severity.Info),
        };
        var findings = items.Select(i => new Finding
        {
            RuleId = i.RuleId,
            Severity = i.Severity,
            Confidence = i.Confidence,
            Title = i.Title,
            Why = "Why.",
            Fix = "Fix.",
            Location = i.Sources[0].Location,
            Agent = AgentKind.ClaudeCode,
        });

        var report = RiskEngine.Build(findings, []);

        report.RatingReason.ShouldBe("Check soon: 8 findings worth checking soon: Hook (3); Installer (2); One and 2 more.");
    }

    [Fact]
    public void AnAddOnGetsOnlyTheRemovalStepForWhereItCameFrom()
    {
        var skill = GuidedFixes.For(Item("ADD-KNOWN-INSTALLER", Home + @"\.claude\skills\cloudflare\references\sandbox\patterns.md", "line 40")).Text;
        skill.ShouldContain(@"This is the cloudflare skill, in C:\Users\pat\.claude\skills\cloudflare.");
        skill.ShouldNotContain("/plugin");
        skill.ShouldNotContain("extension", Case.Insensitive);

        var plugin = GuidedFixes.For(Item("ADD-DOWNLOAD-EXEC", Cache + @"\semgrep\2.3.0\skills\install-mfw\SKILL.md", "line 3")).Text;
        plugin.ShouldContain("This comes with the semgrep plugin.");
        plugin.ShouldContain("select semgrep and choose Uninstall");
        plugin.ShouldNotContain("delete that folder");
        plugin.ShouldNotContain("editor extension");

        var extension = GuidedFixes.For(Item("ADD-KNOWN-INSTALLER", Home + @"\.vscode\extensions\ms-python.vscode-python-envs-1.38.0-win32-x64\dist\extension.js", "line 2")).Text;
        extension.ShouldContain("Extensions view in VS Code, find ms-python.vscode-python-envs and choose Uninstall");
        extension.ShouldNotContain("/plugin");

        var other = GuidedFixes.For(Item("ADD-KNOWN-INSTALLER", @"C:\code\app\AGENTS.md", "line 1")).Text;
        other.ShouldContain("remove it with the tool that installed it");
        other.ShouldNotContain("for a plugin");
    }

    [Fact]
    public void APluginHookNamesThePluginAndItsIdAndASecretOnlyMentionsMcpJsonInOne()
    {
        var hook = GuidedFixes.For(Item("CC-HOOK-PLUGIN", Cache + @"\vercel\0.45.1\hooks\hooks.json", "/hooks/SessionStart/0/hooks/0")).Text;
        hook.ShouldContain("select vercel and choose Disable");
        hook.ShouldContain("\"vercel@claude-plugins-official\": false");
        hook.ShouldNotContain("<name>@<marketplace>");

        GuidedFixes.For(Item("SEC-github-pat", @"C:\code\app\.mcp.json", "/mcpServers/gh/env/GITHUB_TOKEN")).Text.ShouldContain("in a Claude Code .mcp.json, ${GITHUB_TOKEN} works");
        var env = GuidedFixes.For(Item("SEC-github-pat", @"C:\code\app\.env", "line 3")).Text;
        env.ShouldNotContain(".mcp.json");
        env.ShouldContain("Where the file supports it, refer to the variable instead of the value.");
    }
}
