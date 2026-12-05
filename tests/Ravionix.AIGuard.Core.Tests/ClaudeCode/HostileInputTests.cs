using System.Text;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Reporting;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.ClaudeCode;

/// <summary>
/// Malformed, oversized and deliberately hostile config files. The scanner must never crash, never
/// silently drop a file it could not read, and never let file content reorder or hide report text.
/// </summary>
public sealed class HostileInputTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private string ProjectSettings(string content)
    {
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".claude", "settings.json"), content);
        return project;
    }

    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("\"just a string\"")]
    [InlineData("{\"permissions\": {\"allow\": [\"Bash\"")]
    [InlineData("\u0000\u0001\u0002")]
    public void MalformedProjectSettingsBecomeAFindingNotACrash(string content)
    {
        var project = ProjectSettings(content);

        var finding = _tree.Scan(project).Findings.Single(f => f.RuleId is "CC-FILE-UNREADABLE" or "CC-FILE-OVERSIZED");

        finding.Severity.ShouldBe(Severity.Medium);
        finding.Location.Path.ShouldEndWith(@".claude\settings.json");
        finding.Project.ShouldBe(project);
    }

    [Fact]
    public void InvalidUtf8IsAFinding()
    {
        var project = _tree.Project();
        _tree.WriteBytes(Path.Combine(project, ".claude", "settings.json"), [(byte)'{', (byte)'"', 0xFF, 0xFE, (byte)'"', (byte)':', (byte)'1', (byte)'}']);

        _tree.Scan(project).Findings.ShouldContain(f => f.RuleId == "CC-FILE-UNREADABLE");
    }

    [Fact]
    public void LenientSyntaxIsReadFailSafeAndFlagged()
    {
        _tree.WriteFixture("trailing-comma.settings.json", Path.Combine(_tree.ClaudeDir, "settings.json"));

        var findings = _tree.Scan().Findings;

        findings.ShouldContain(f => f.RuleId == "CC-FILE-SYNTAX");
        var bypass = findings.Single(f => f.RuleId == "CC-MODE-BYPASS");
        bypass.Confidence.ShouldBe(Confidence.Inferred);
    }

    [Fact]
    public void AnOversizedFileIsNotReadAndIsReported()
    {
        var project = ProjectSettings("{\"a\": \"" + new string('x', 2 * 1024 * 1024) + "\"}");
        var reader = _tree.Reader();

        var result = _tree.Scan(reader, project);

        result.Findings.ShouldContain(f => f.RuleId == "CC-FILE-OVERSIZED");
        reader.OpenedPaths.ShouldNotContain(p => p.EndsWith(@".claude\settings.json", StringComparison.OrdinalIgnoreCase) && p.Contains(project, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void DeepNestingIsReportedNotRecursed()
    {
        var project = ProjectSettings("{\"permissions\": " + new string('[', 10_000) + new string(']', 10_000) + "}");

        _tree.Scan(project).Findings.ShouldContain(f => f.RuleId == "CC-FILE-OVERSIZED");
    }

    [Fact]
    public void HugeListsAreCappedAndReported()
    {
        var rules = string.Join(',', Enumerable.Range(0, 200).Select(i => $"\"Bash(tool{i} *)\""));
        var project = ProjectSettings($"{{\"permissions\": {{\"allow\": [{rules}]}}}}");
        var reader = _tree.Reader(ReadLimits.Default with { MaxListItems = 50 });

        var result = _tree.Scan(reader, project);

        result.Findings.ShouldContain(f => f.RuleId == "CC-TRUNCATED");
        result.Model.Projects.Single().Shared!.Rules.Count.ShouldBe(50);
    }

    [Fact]
    public void WrongTypesAndUnknownKeysAreReportedNotThrown()
    {
        _tree.WriteFixture("wrong-types.settings.json", Path.Combine(_tree.ClaudeDir, "settings.json"));

        var findings = _tree.Scan().Findings;

        findings.Count(f => f.RuleId == "CC-WRONG-TYPE").ShouldBeGreaterThanOrEqualTo(6);
        var unknown = findings.Single(f => f.RuleId == "CC-UNKNOWN-KEY");
        unknown.Evidence!.ShouldContain("someFutureSetting");
        unknown.Evidence!.ShouldContain("anotherNewKey");
    }

    [Fact]
    public void DuplicateKeysAreReportedAndEveryCopyIsRead()
    {
        _tree.WriteFixture("duplicate-keys.settings.json", Path.Combine(_tree.ClaudeDir, "settings.json"));

        var findings = _tree.Scan().Findings;

        findings.ShouldContain(f => f.RuleId == "CC-DUPLICATE-KEY" && f.Location.Key == "/permissions");
        findings.ShouldContain(f => f.RuleId == "CC-MODE-BYPASS");
        findings.ShouldContain(f => f.RuleId == "CC-RULE-ALLOW" && f.Evidence == "Bash");
    }

    [Fact]
    public void DuplicateKeysInsideNestedObjectsAreReportedToo()
    {
        _tree.WriteFixture("nested-duplicate-keys.settings.json", Path.Combine(_tree.ClaudeDir, "settings.json"));

        var findings = _tree.Scan().Findings.Where(f => f.RuleId == "CC-DUPLICATE-KEY").Select(f => f.Location.Key).ToList();

        findings.ShouldBe(["/permissions/defaultMode", "/env/EDITOR", "/hooks/PostToolUse/0/matcher"], ignoreOrder: true);
    }

    [Fact]
    public void ATopLevelDisableAutoModeBlocksAutoMode()
    {
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{\"disableAutoMode\":\"disable\",\"permissions\":{\"defaultMode\":\"auto\"}}");

        var findings = _tree.Scan().Findings;

        findings.ShouldContain(f => f.RuleId == "CC-MODE-AUTO-BLOCKED");
        findings.ShouldNotContain(f => f.RuleId == "CC-MODE-AUTO");
    }

    [Fact]
    public void ManyNestedDuplicatesAreCappedNotExploded()
    {
        var body = string.Join(',', Enumerable.Repeat("\"k\":1", 5000));
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{\"env\":{" + body + "}}");

        _tree.Scan().Findings.Count(f => f.RuleId == "CC-DUPLICATE-KEY").ShouldBeLessThanOrEqualTo(100);
    }

    [Fact]
    public void InvisibleCharactersAreFlaggedAndShownAsEscapes()
    {
        _tree.WriteFixture("hostile-unicode.settings.json", Path.Combine(_tree.ClaudeDir, "settings.json"));

        var result = _tree.Scan();

        result.Findings.Count(f => f.RuleId == "CC-HIDDEN-CHARS").ShouldBeGreaterThanOrEqualTo(3);
        result.Findings.ShouldContain(f => f.RuleId == "CC-HOOK-DOWNLOAD-EXEC");

        foreach (var finding in result.Findings)
        {
            foreach (var text in new[] { finding.Title, finding.Evidence, finding.Why, finding.Location.Key })
            {
                DisplayText.ContainsInvisible(text).ShouldBeFalse($"{finding.RuleId} shows raw invisible characters");
                (text ?? string.Empty).ShouldNotContain('\u001b');
            }
        }

        var hook = result.Findings.Single(f => f.RuleId == "CC-HOOK-DOWNLOAD-EXEC");
        hook.Evidence!.ShouldContain("\\u200B");
        hook.Evidence!.ShouldContain("\\U000E0041");
    }

    [Fact]
    public void ALinkedProjectSettingsFolderIsNotFollowed()
    {
        var project = _tree.Project();
        var outside = Path.Combine(_tree.Root, "elsewhere");
        _tree.WriteFixture("bypass-permissions.settings.json", Path.Combine(outside, "settings.json"));

        if (!Junction(Path.Combine(project, ".claude"), outside))
        {
            return;
        }

        var result = _tree.Scan(project);

        result.Findings.ShouldContain(f => f.RuleId == "CC-FILE-LINK");
        result.Findings.ShouldNotContain(f => f.RuleId.StartsWith("CC-MODE-BYPASS", StringComparison.Ordinal));
    }

    [Fact]
    public void AProjectPathInsideANeverReadFolderIsRefused()
    {
        var sneaky = Path.Combine(_tree.ClaudeDir, "projects", "C--work");
        _tree.Write(Path.Combine(sneaky, ".claude", "settings.json"), "{\"permissions\":{\"defaultMode\":\"bypassPermissions\"}}");
        var reader = _tree.Reader();

        var result = _tree.Scan(reader, sneaky);

        result.Model.Projects.ShouldBeEmpty();
        reader.OpenedPaths.ShouldNotContain(p => p.StartsWith(sneaky, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void HtmlAndScriptInNamesStayTextInJsonOutput()
    {
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".mcp.json"), "{\"mcpServers\": {\"<script>alert(1)</script>\": {\"command\": \"node\", \"args\": [\"</textarea><img src=x onerror=alert(1)>\"]}}}");

        var result = _tree.Scan(project);
        using var stream = new MemoryStream();
        ScanReportWriter.WriteJson(stream, result);
        var json = Encoding.UTF8.GetString(stream.ToArray());

        json.ShouldNotContain("<script>");
        json.ShouldNotContain("<img");
        json.ShouldContain("\\u003Cscript\\u003E");
    }

    private static bool Junction(string link, string target)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        Directory.CreateDirectory(target);
        using var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe")
        {
            ArgumentList = { "/c", "mklink", "/J", link, target },
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        });
        process!.WaitForExit();
        return process.ExitCode == 0;
    }
}
