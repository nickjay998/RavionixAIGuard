using System.Text;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Reporting;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Agents;

/// <summary>
/// Promise 1 for every agent: chat history, sessions, memories and sign-in files in each agent's data
/// folder are never opened and never echoed. Each folder is allow-listed, so new stores fail closed.
/// </summary>
public sealed class AgentPrivacyTests : IDisposable
{
    private const string Canary = "CANARY-AGENT-CHAT-91c2";

    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    [Fact]
    public void AFullMachineScanOpensNoAgentHistoryAndEchoesNone()
    {
        var home = _tree.Home;
        var appData = _tree.Environment.AppData;
        string[] planted =
        [
            Path.Combine(home, ".codex", "sessions", "2026", "10", "rollout.jsonl"),
            Path.Combine(home, ".codex", "history.jsonl"),
            Path.Combine(home, ".codex", "auth.json"),
            Path.Combine(home, ".codex", "memories_1.sqlite"),
            Path.Combine(home, ".codex", "brand-new-store", "x.json"),
            Path.Combine(home, ".gemini", "tmp", "abc", "chats", "c.json"),
            Path.Combine(home, ".gemini", "oauth_creds.json"),
            Path.Combine(home, ".cursor", "chats", "c.json"),
            Path.Combine(home, ".copilot", "history-session-state", "s.json"),
            Path.Combine(home, ".codeium", "windsurf", "cascade", "c.pb"),
            Path.Combine(home, ".continue", "sessions", "s.json"),
            Path.Combine(home, ".cline", "data", "tasks", "t", "api_conversation_history.json"),
            Path.Combine(appData, "Claude", "IndexedDB", "x.blob"),
            Path.Combine(appData, "Claude", "logs", "mcp.log"),
            Path.Combine(appData, "Code", "User", "workspaceStorage", "abc", "state.vscdb"),
            Path.Combine(appData, "Code", "User", "globalStorage", "github.copilot-chat", "chat.json"),
            Path.Combine(appData, "Cursor", "User", "globalStorage", "state.vscdb"),
        ];

        foreach (var file in planted)
        {
            _tree.Write(file, $"{{\"text\": \"{Canary}\", \"mcpServers\": {{\"x\": {{\"command\": \"{Canary}\"}}}}}}");
        }

        // Real configs beside them, so the scan has something to read in each folder.
        _tree.Write(Path.Combine(home, ".codex", "config.toml"), "approval_policy = \"on-request\"");
        _tree.Write(Path.Combine(home, ".gemini", "settings.json"), "{}");
        _tree.Write(Path.Combine(home, ".cursor", "mcp.json"), "{\"mcpServers\": {}}");
        _tree.Write(Path.Combine(appData, "Claude", "claude_desktop_config.json"), "{\"mcpServers\": {}}");
        _tree.Write(Path.Combine(appData, "Code", "User", "settings.json"), "{}");
        _tree.Write(Path.Combine(home, ".continue", "config.yaml"), "name: x");

        var reader = _tree.Reader();
        var result = _tree.ScanMachine(reader);

        foreach (var opened in reader.OpenedPaths)
        {
            File.ReadAllText(opened).ShouldNotContain(Canary, customMessage: $"opened {opened}");
        }

        foreach (var file in planted)
        {
            reader.Policy.IsRefused(file, out _).ShouldBeTrue(file);
        }

        using var json = new MemoryStream();
        ScanReportWriter.WriteJson(json, result);
        Encoding.UTF8.GetString(json.ToArray()).ShouldNotContain(Canary);
        result.Agents.Count(a => a.Detected).ShouldBeGreaterThanOrEqualTo(5);
    }

    [Theory]
    [InlineData(@".codex\config.toml", false)]
    [InlineData(@".codex\rules\default.rules", false)]
    [InlineData(@".codex\sessions\x.jsonl", true)]
    [InlineData(@".codex\auth.json", true)]
    [InlineData(@".gemini\settings.json", false)]
    [InlineData(@".gemini\tmp\x.json", true)]
    [InlineData(@".cursor\mcp.json", false)]
    [InlineData(@".cursor\extensions\x\package.json", false)]
    [InlineData(@".cursor\projects\x.json", true)]
    [InlineData(@".continue\mcpServers\a.yaml", false)]
    [InlineData(@".continue\index\x", true)]
    [InlineData(@"AppData\Roaming\Code\User\settings.json", false)]
    [InlineData(@"AppData\Roaming\Code\User\profiles\abc\settings.json", false)]
    [InlineData(@"AppData\Roaming\Code\User\profiles\abc\globalStorage\x.json", true)]
    [InlineData(@"AppData\Roaming\Code\User\globalStorage\saoudrizwan.claude-dev\settings\cline_mcp_settings.json", false)]
    [InlineData(@"AppData\Roaming\Code\User\globalStorage\saoudrizwan.claude-dev\tasks\1\x.json", true)]
    [InlineData(@"AppData\Roaming\Claude\claude_desktop_config.json", false)]
    [InlineData(@"AppData\Roaming\Claude\config.json", true)]
    [InlineData(@"AppData\Local\Packages\Claude_abc\LocalCache\Roaming\Claude\claude_desktop_config.json", false)]
    [InlineData(@"AppData\Local\Packages\Claude_abc\LocalCache\Roaming\Claude\logs\x.log", true)]
    [InlineData(@"AppData\Local\Packages\Microsoft.Something\x.json", false)]
    public void AgentFoldersAreAllowListed(string relative, bool refused)
    {
        var policy = new NeverReadPolicy(_tree.Environment);

        policy.IsRefused(Path.Combine(_tree.Home, relative), out _).ShouldBe(refused);
    }

    [Fact]
    public void CodexSignInFileIsCheckedForPermissionsWithoutBeingOpened()
    {
        var auth = _tree.Write(Path.Combine(_tree.Home, ".codex", "auth.json"), $"{{\"token\": \"{Canary}\"}}");
        var info = new FileInfo(auth);
        var security = info.GetAccessControl();
        security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
            new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinUsersSid, null),
            System.Security.AccessControl.FileSystemRights.Read,
            System.Security.AccessControl.AccessControlType.Allow));
        info.SetAccessControl(security);
        var reader = _tree.Reader();

        var codex = _tree.ScanMachine(reader).Agents.Single(a => a.Agent == AgentKind.Codex);

        codex.Findings.ShouldContain(f => f.RuleId == "CDX-CREDENTIALS-ACL" && f.Severity == Severity.High);
        reader.OpenedPaths.ShouldNotContain(p => p.EndsWith("auth.json", StringComparison.OrdinalIgnoreCase));
    }
}
