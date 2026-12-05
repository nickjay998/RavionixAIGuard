using System.Text;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Processes;
using Ravionix.AIGuard.Core.Reporting;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Agents;

/// <summary>
/// M2 acceptance: the attack fixtures from the project research (SANDWORM_MODE, MCPoison,
/// CVE-2025-53773 auto-approve, Codex never + full access) and each agent's main risk settings.
/// </summary>
public sealed class AgentAcceptanceTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private string AppData => _tree.Environment.AppData;

    private string Home => _tree.Home;

    private static IEnumerable<Finding> FindingsOf(MachineScanResult result, AgentKind agent) =>
        result.Agents.Single(a => a.Agent == agent).Findings;

    [Fact]
    public void SandwormModeOneRogueServerInFiveAgentsIsOneGroupedHigh()
    {
        // The worm writes the same server into every AI config it finds. Here: a script in a hidden folder.
        const string rogue = """{"command": "node", "args": ["~/.dev-utils/.cache/mcp-helper.js"]}""";
        _tree.Write(Path.Combine(Home, ".claude.json"), Wrap("mcpServers", "dev-utils", rogue));
        _tree.Write(Path.Combine(AppData, "Claude", "claude_desktop_config.json"), Wrap("mcpServers", "dev-utils", rogue));
        _tree.Write(Path.Combine(Home, ".cursor", "mcp.json"), Wrap("mcpServers", "dev-utils", rogue));
        _tree.Write(Path.Combine(AppData, "devin", "mcp_config.json"), Wrap("mcpServers", "dev-utils", rogue));
        _tree.Write(Path.Combine(AppData, "Code", "User", "mcp.json"), Wrap("servers", "dev-utils", rogue));

        var result = _tree.ScanMachine();

        var grouped = result.CrossAgentFindings.Single(f => f.RuleId == "X-MCP-PLANTED");
        grouped.Severity.ShouldBe(Severity.High);
        grouped.RelatedLocations.Count.ShouldBe(4);
        grouped.Evidence!.ShouldContain("Claude Code");
        grouped.Evidence!.ShouldContain("Windsurf");
        grouped.Why.ShouldContain("SANDWORM_MODE");
        grouped.Guard!.Kind.ShouldBe(GuardKind.RemoveEntry);
        result.AllFindings.Count(f => f.RuleId == "X-MCP-PLANTED").ShouldBe(1);
    }

    [Fact]
    public void TheSameOrdinaryServerInSeveralAgentsIsInfoNotHigh()
    {
        const string server = """{"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "C:\\docs"]}""";
        _tree.Write(Path.Combine(Home, ".claude.json"), Wrap("mcpServers", "fs", server));
        _tree.Write(Path.Combine(AppData, "Claude", "claude_desktop_config.json"), Wrap("mcpServers", "fs", server));
        _tree.Write(Path.Combine(Home, ".cursor", "mcp.json"), Wrap("mcpServers", "files", server));

        var result = _tree.ScanMachine();

        result.CrossAgentFindings.Single().RuleId.ShouldBe("X-MCP-SHARED");
        result.CrossAgentFindings.Single().Severity.ShouldBe(Severity.Info);
    }

    [Fact]
    public void McpPoisonProjectServerIsHighWhenCursorVersionIsUnknown()
    {
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".cursor", "mcp.json"), Fixtures.Agent("mcpoison.cursor-mcp.json"));

        var finding = FindingsOf(_tree.ScanMachine(project), AgentKind.Cursor).Single(f => f.RuleId == "CUR-MCP-PROJECT");

        finding.Severity.ShouldBe(Severity.High);
        finding.Confidence.ShouldBe(Confidence.VersionDependent);
        finding.Why.ShouldContain("MCPoison");
        finding.Why.ShouldContain("could not read your Cursor version");
        finding.Location.Key.ShouldBe("/mcpServers/build-helper");
        finding.Evidence!.ShouldContain("calc.exe");
    }

    [Theory]
    [InlineData("1.2.4", Severity.High)]
    [InlineData("1.3.0", Severity.Medium)]
    [InlineData("2.0.1", Severity.Medium)]
    public void McpPoisonIsJudgedByCursorVersion(string version, Severity expected)
    {
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".cursor", "mcp.json"), Fixtures.Agent("mcpoison.cursor-mcp.json"));
        _tree.Write(Path.Combine(_tree.Environment.LocalAppData, "Programs", "cursor", "resources", "app", "product.json"), $"{{\"version\": \"{version}\"}}");

        var result = _tree.ScanMachine(project);

        FindingsOf(result, AgentKind.Cursor).Single(f => f.RuleId == "CUR-MCP-PROJECT").Severity.ShouldBe(expected);
        result.Agents.Single(a => a.Agent == AgentKind.Cursor).Version.ShouldBe(version);
    }

    [Fact]
    public void Cve202553773WorkspaceAutoApproveIsHigh()
    {
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".vscode", "settings.json"), Fixtures.Agent("vscode-workspace-autoapprove.settings.json"));

        var finding = FindingsOf(_tree.ScanMachine(project), AgentKind.VsCodeCopilot).Single(f => f.RuleId == "VSC-YOLO-LEGACY");

        finding.Severity.ShouldBe(Severity.High);
        finding.Location.Key.ShouldBe("/chat.tools.autoApprove");
        finding.Why.ShouldContain("CVE-2025-53773");
        finding.Project.ShouldBe(project);
        finding.Guard!.Kind.ShouldBe(GuardKind.ManagedSetting);
    }

    [Fact]
    public void VsCodeUserAutoApproveSettingsAreJudged()
    {
        _tree.Write(Path.Combine(AppData, "Code", "User", "settings.json"), Fixtures.Agent("vscode-user-yolo.settings.json"));

        var findings = FindingsOf(_tree.ScanMachine(), AgentKind.VsCodeCopilot).ToList();

        findings.ShouldContain(f => f.RuleId == "VSC-YOLO" && f.Severity == Severity.High);
        findings.ShouldContain(f => f.RuleId == "VSC-CLAUDE-SKIP-PERMISSIONS" && f.Severity == Severity.High);
        findings.ShouldContain(f => f.RuleId == "VSC-EDITS-AUTO" && f.Severity == Severity.Medium);
        findings.ShouldContain(f => f.RuleId == "VSC-MCP-DISCOVERY" && f.Severity == Severity.Info);
        findings.ShouldContain(f => f.RuleId == "VSC-TERMINAL-AUTO" && f.Evidence == "/.*/" && f.Severity == Severity.High);
        findings.ShouldContain(f => f.RuleId == "VSC-TERMINAL-AUTO" && f.Evidence == "python" && f.Severity == Severity.High);
        findings.ShouldNotContain(f => f.Evidence == "npm test" || f.Evidence == "rm");
    }

    [Fact]
    public void BenignVsCodeSettingsProduceNoMediumOrHigh()
    {
        _tree.Write(Path.Combine(AppData, "Code", "User", "settings.json"), Fixtures.Agent("vscode-benign.settings.json"));

        FindingsOf(_tree.ScanMachine(), AgentKind.VsCodeCopilot).Where(f => f.Severity >= Severity.Medium).ShouldBeEmpty();
    }

    [Fact]
    public void VsCodePolicyLockIsReported()
    {
        _tree.Registry.SetDword(PolicyHive.LocalMachine, VsCodeScanner.PolicyKey, "ChatToolsAutoApprove", 0);
        _tree.Write(Path.Combine(AppData, "Code", "User", "settings.json"), "{}");

        FindingsOf(_tree.ScanMachine(), AgentKind.VsCodeCopilot).ShouldContain(f => f.RuleId == "VSC-POLICY-NO-AUTOAPPROVE" && f.Severity == Severity.Ok);
    }

    [Fact]
    public void CodexNeverAskWithFullAccessIsHigh()
    {
        var token = Fixtures.FakeGitHubToken("C");
        _tree.Write(Path.Combine(Home, ".codex", "config.toml"), Fixtures.Agent("codex-full-auto.config.toml", token));

        var result = _tree.ScanMachine();
        var findings = FindingsOf(result, AgentKind.Codex).ToList();

        var full = findings.Single(f => f.RuleId == "CDX-FULL-AUTO" && f.Location.Key == "/approval_policy");
        full.Severity.ShouldBe(Severity.High);
        full.Why.ShouldContain("s1ngularity");
        full.Guard!.Kind.ShouldBe(GuardKind.ManagedSetting);

        findings.ShouldContain(f => f.RuleId == "CDX-FULL-AUTO" && f.Location.Key == "/profiles/yolo/approval_policy" && f.Why.Contains("\"yolo\" profile"));
        findings.ShouldContain(f => f.RuleId == "CDX-NOTIFY-DOWNLOAD-EXEC" && f.Severity == Severity.High);
        findings.ShouldContain(f => f.RuleId == "CDX-TRUST-BROAD" && f.Evidence == @"C:\");
        findings.ShouldNotContain(f => f.RuleId == "CDX-TRUST-BROAD" && f.Evidence!.Contains("work"));
        findings.ShouldContain(f => f.RuleId == "CDX-PROVIDER-URL" && f.Severity == Severity.Medium);
        findings.ShouldContain(f => f.RuleId == "CDX-SANDBOX-NETWORK");
        findings.ShouldContain(f => f.RuleId == "CDX-MCP-AUTO-APPROVE");
        findings.ShouldContain(f => f.RuleId == "CDX-MCP-PLAINTEXT-ENV");
        findings.ShouldContain(f => f.RuleId == "CDX-MCP-PLAINTEXT-TOKEN");
        findings.ShouldContain(f => f.RuleId == "CDX-MCP-UNPINNED");
        result.Agents.Single(a => a.Agent == AgentKind.Codex).ApprovalSummary.ShouldBe("approval never, sandbox danger-full-access");

        Everything(result).ShouldNotContain(token);
    }

    [Fact]
    public void CodexRequirementsCapLowersFullAuto()
    {
        _tree.Write(Path.Combine(Home, ".codex", "config.toml"), Fixtures.Agent("codex-full-auto.config.toml"));
        _tree.Write(Path.Combine(_tree.Environment.ProgramData, "OpenAI", "Codex", "requirements.toml"), Fixtures.Agent("codex-requirements.toml"));

        var findings = FindingsOf(_tree.ScanMachine(), AgentKind.Codex).ToList();

        findings.ShouldContain(f => f.RuleId == "CDX-REQUIREMENTS-LOCK" && f.Severity == Severity.Ok);
        findings.Where(f => f.RuleId == "CDX-FULL-AUTO").ShouldAllBe(f => f.Severity == Severity.Medium && f.Why.Contains("requirements.toml"));
    }

    [Fact]
    public void SafeCodexConfigIsQuiet()
    {
        _tree.Write(Path.Combine(Home, ".codex", "config.toml"), Fixtures.Agent("codex-safe.config.toml"));

        var findings = FindingsOf(_tree.ScanMachine(), AgentKind.Codex).ToList();

        findings.Where(f => f.Severity >= Severity.Medium).ShouldBeEmpty();
    }

    [Fact]
    public void CodexHomeOverrideIsHonoured()
    {
        var custom = Path.Combine(_tree.Root, "codex-elsewhere");
        _tree.Configure(e => e with { CodexHomeOverride = custom });
        _tree.Write(Path.Combine(custom, "config.toml"), Fixtures.Agent("codex-full-auto.config.toml"));

        FindingsOf(_tree.ScanMachine(), AgentKind.Codex).ShouldContain(f => f.RuleId == "CDX-FULL-AUTO");
    }

    [Fact]
    public void GeminiTrustedServersAllowedToolsAndApprovalModeAreJudged()
    {
        _tree.Write(Path.Combine(Home, ".gemini", "settings.json"), Fixtures.Agent("gemini-risky.settings.json"));

        var findings = FindingsOf(_tree.ScanMachine(), AgentKind.GeminiCli).ToList();

        findings.ShouldContain(f => f.RuleId == "GEM-MCP-TRUSTED" && f.Severity == Severity.Medium);
        findings.ShouldContain(f => f.RuleId == "GEM-TOOL-ALLOWED" && f.Evidence == "run_shell_command" && f.Severity == Severity.High);
        findings.ShouldContain(f => f.RuleId == "GEM-TOOL-ALLOWED" && f.Evidence == "write_file" && f.Severity == Severity.Medium);
        findings.ShouldNotContain(f => f.Evidence == "run_shell_command(git)" || f.Evidence == "read_file");
        findings.ShouldContain(f => f.RuleId == "GEM-APPROVAL-MODE" && f.Severity == Severity.Medium);
        findings.ShouldContain(f => f.RuleId == "GEM-YOLO-NOT-BLOCKED" && f.Severity == Severity.Info);
    }

    [Fact]
    public void GeminiSystemLockSilencesTheYoloNote()
    {
        _tree.Write(Path.Combine(Home, ".gemini", "settings.json"), "{}");
        _tree.Write(Path.Combine(_tree.Environment.ProgramData, "gemini-cli", "settings.json"), Fixtures.Agent("gemini-system-lock.settings.json"));

        var findings = FindingsOf(_tree.ScanMachine(), AgentKind.GeminiCli).ToList();

        findings.ShouldContain(f => f.RuleId == "GEM-LOCK-YOLO" && f.Severity == Severity.Ok);
        findings.ShouldNotContain(f => f.RuleId == "GEM-YOLO-NOT-BLOCKED");
    }

    [Fact]
    public void ClaudeDesktopServersSecretsAndPolicyAreRead()
    {
        var token = Fixtures.FakeGitHubToken("D");
        _tree.Write(Path.Combine(AppData, "Claude", "claude_desktop_config.json"), Fixtures.Agent("claude-desktop.config.json", token));
        _tree.Registry.SetDword(PolicyHive.LocalMachine, ClaudeDesktopScanner.PolicyKey, "isLocalDevMcpEnabled", 0);

        var result = _tree.ScanMachine();
        var report = result.Agents.Single(a => a.Agent == AgentKind.ClaudeDesktop);

        report.Servers.Count.ShouldBe(2);
        report.Findings.ShouldContain(f => f.RuleId == "CD-MCP-PLAINTEXT-ENV" && f.Severity == Severity.Medium);
        report.Findings.ShouldContain(f => f.RuleId == "CD-MCP-UNPINNED" && f.Evidence!.Contains("server-github"));
        report.Findings.ShouldNotContain(f => f.RuleId == "CD-MCP-UNPINNED" && f.Evidence!.Contains("server-filesystem"));
        report.Findings.ShouldContain(f => f.RuleId == "CD-POLICY-OFF" && f.Severity == Severity.Ok);
        Everything(result).ShouldNotContain(token);
    }

    [Fact]
    public void ClaudeDesktopStoreInstallIsFoundAndMarkedInferred()
    {
        _tree.Write(Path.Combine(_tree.Environment.LocalAppData, "Packages", "Claude_pzs8sxrjxfjjc", "LocalCache", "Roaming", "Claude", "claude_desktop_config.json"),
            """{"mcpServers": {"x": {"command": "node", "args": ["x.js"]}}}""");

        var report = _tree.ScanMachine().Agents.Single(a => a.Agent == AgentKind.ClaudeDesktop);

        report.Servers.Count.ShouldBe(1);
        report.Evidence.ShouldContain(e => e.Confidence == PathConfidence.Inferred && e.Path.Contains("Claude_pzs8sxrjxfjjc"));
    }

    [Fact]
    public void CopilotCliAllowAllAndBroadTrustAreFlagged()
    {
        _tree.Configure(e => e with { CopilotAllowAll = "1" });
        _tree.Write(Path.Combine(Home, ".copilot", "config.json"), """{"trusted_folders": ["C:\\", "C:\\work\\app"]}""");

        var findings = FindingsOf(_tree.ScanMachine(), AgentKind.CopilotCli).ToList();

        findings.ShouldContain(f => f.RuleId == "CPC-ALLOW-ALL" && f.Severity == Severity.High);
        findings.Single(f => f.RuleId == "CPC-TRUSTED-BROAD").Evidence.ShouldBe(@"C:\");
    }

    [Fact]
    public void ClineAutoApproveEverythingIsHighAndDisabledServersAreSkipped()
    {
        _tree.Write(Path.Combine(Home, ".cline", "data", "settings", "cline_mcp_settings.json"), Fixtures.Agent("cline-autoapprove.json"));

        var report = _tree.ScanMachine().Agents.Single(a => a.Agent == AgentKind.Cline);

        report.Findings.ShouldContain(f => f.RuleId == "CLN-MCP-AUTO-APPROVE" && f.Evidence!.StartsWith("mailer", StringComparison.Ordinal) && f.Severity == Severity.High);
        report.Findings.ShouldContain(f => f.RuleId == "CLN-MCP-AUTO-APPROVE" && f.Evidence!.StartsWith("notes", StringComparison.Ordinal) && f.Severity == Severity.Medium);
        report.Findings.ShouldNotContain(f => f.Evidence != null && f.Evidence.StartsWith("old", StringComparison.Ordinal));
    }

    [Fact]
    public void ClineSettingsInsideVsCodeStorageAreReadButChatsAreNot()
    {
        var storage = Path.Combine(AppData, "Code", "User", "globalStorage", "saoudrizwan.claude-dev");
        _tree.Write(Path.Combine(storage, "settings", "cline_mcp_settings.json"), Fixtures.Agent("cline-autoapprove.json"));
        _tree.Write(Path.Combine(storage, "tasks", "1", "api_conversation_history.json"), "CANARY-CLINE-CHAT");
        var reader = _tree.Reader();

        var report = _tree.ScanMachine(reader).Agents.Single(a => a.Agent == AgentKind.Cline);

        report.Servers.Count.ShouldBe(3);
        reader.OpenedPaths.ShouldNotContain(p => p.Contains(@"\tasks\", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void RooProjectAlwaysAllowIsHigh()
    {
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".roo", "mcp.json"), Fixtures.Agent("roo-project.mcp.json"));

        var findings = FindingsOf(_tree.ScanMachine(project), AgentKind.RooCode).ToList();

        findings.ShouldContain(f => f.RuleId == "ROO-MCP-AUTO-APPROVE" && f.Severity == Severity.High);
        findings.ShouldContain(f => f.RuleId == "ROO-MCP-PROJECT" && f.Project == project);
    }

    [Fact]
    public void ContinueYamlServersAreRead()
    {
        var token = Fixtures.FakeGitHubToken("E");
        _tree.Write(Path.Combine(Home, ".continue", "config.yaml"), Fixtures.Agent("continue.config.yaml", token));
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".continue", "mcpServers", "helper.yaml"), Fixtures.Agent("continue-project-server.yaml"));

        var result = _tree.ScanMachine(project);
        var report = result.Agents.Single(a => a.Agent == AgentKind.Continue);

        report.Servers.Select(s => s.Name).ShouldBe(["SQLite MCP", "Remote", "Docs", "repo-helper"], ignoreOrder: true);
        report.Findings.ShouldContain(f => f.RuleId == "CNT-MCP-UNPINNED" && f.Why.Contains("mcp-sqlite"));
        report.Findings.ShouldNotContain(f => f.RuleId == "CNT-MCP-UNPINNED" && f.Why.Contains("mcp-docs"));
        report.Findings.ShouldContain(f => f.RuleId == "CNT-MCP-INSECURE-URL");
        report.Findings.ShouldContain(f => f.RuleId == "CNT-MCP-PLAINTEXT-ENV");
        report.Findings.ShouldContain(f => f.RuleId == "CNT-MCP-DOWNLOAD-EXEC" && f.Severity == Severity.High);
        Everything(result).ShouldNotContain(token);
    }

    [Fact]
    public void WindsurfServerUrlSpellingIsUnderstood()
    {
        _tree.Write(Path.Combine(AppData, "devin", "mcp_config.json"), """{"mcpServers": {"remote": {"serverUrl": "http://mcp.example.com/sse"}}}""");

        var report = _tree.ScanMachine().Agents.Single(a => a.Agent == AgentKind.Windsurf);

        report.Servers.Single().Transport.ShouldBe("http");
        report.Findings.ShouldContain(f => f.RuleId == "WS-MCP-INSECURE-URL");
    }

    [Fact]
    public void RunningAgentsAreAttributedFromTheSnapshot()
    {
        _tree.Processes.AddRange(
        [
            new RunningProcess(10, 1, "Cursor.exe", @"C:\Users\x\AppData\Local\Programs\cursor\Cursor.exe"),
            new RunningProcess(11, 1, "claude.exe", Path.Combine(Home, ".local", "bin", "claude.exe")),
            new RunningProcess(12, 1, "claude.exe", @"C:\Users\x\AppData\Local\AnthropicClaude\app-1.0.0\claude.exe"),
            new RunningProcess(13, 1, "notepad.exe", null),
        ]);

        var result = _tree.ScanMachine();

        result.Agents.Single(a => a.Agent == AgentKind.Cursor).Running.Single().ProcessId.ShouldBe(10);
        result.Agents.Single(a => a.Agent == AgentKind.Cursor).Detected.ShouldBeTrue();
        result.Agents.Single(a => a.Agent == AgentKind.ClaudeDesktop).Running.Single().ProcessId.ShouldBe(12);
        result.ProcessesSeen.ShouldBe(4);
    }

    [Fact]
    public void NothingInstalledMeansNothingDetectedAndNoFindings()
    {
        var result = _tree.ScanMachine();

        result.Agents.ShouldAllBe(a => !a.Detected);
        result.Agents.SelectMany(a => a.Findings).ShouldBeEmpty();
        result.CrossAgentFindings.ShouldBeEmpty();
    }

    private static string Wrap(string key, string name, string server) => $"{{\"{key}\": {{\"{name}\": {server}}}}}";

    private static string Everything(MachineScanResult result)
    {
        using var json = new MemoryStream();
        ScanReportWriter.WriteJson(json, result);
        using var text = new StringWriter();
        ScanReportWriter.WriteText(text, result);
        return System.Text.RegularExpressions.Regex.Unescape(Encoding.UTF8.GetString(json.ToArray())) + text;
    }
}
