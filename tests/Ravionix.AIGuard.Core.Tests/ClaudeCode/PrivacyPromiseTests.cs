using System.Text;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Reporting;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.ClaudeCode;

/// <summary>
/// Promises 1 and 2, tested end to end: a full scan of a profile seeded with conversation canaries and
/// fake secrets must open none of the never-read files, and no canary or secret may appear anywhere in
/// the output (JSON report, text report, every finding field, inventory).
/// </summary>
public sealed class PrivacyPromiseTests : IDisposable
{
    private const string Canary = "CANARY-CONVERSATION-7f3a";

    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    [Fact]
    public void AFullScanNeverOpensConversationDataAndNeverEchoesIt()
    {
        var claude = _tree.ClaudeDir;
        foreach (var folder in NeverReadPolicy.ClaudeConfigFolders)
        {
            _tree.Write(Path.Combine(claude, folder, "item.jsonl"), $"{{\"message\":\"{Canary}\"}}");
            _tree.Write(Path.Combine(claude, folder, "nested", "settings.json"), $"{{\"permissions\":{{\"allow\":[\"{Canary}\"]}}}}");
        }

        _tree.Write(Path.Combine(claude, "history.jsonl"), $"{{\"display\":\"{Canary}\"}}");
        _tree.Write(Path.Combine(claude, ".credentials.json"), $"{{\"accessToken\":\"{Canary}\"}}");
        _tree.Write(Path.Combine(_tree.Environment.AppData, "Anthropic", "profile.json"), Canary);
        _tree.Write(Path.Combine(claude, "settings.json"), "{\"permissions\":{\"allow\":[\"Bash\"]}}");

        var reader = _tree.Reader();
        var result = _tree.Scan(reader);

        foreach (var opened in reader.OpenedPaths)
        {
            reader.Policy.IsRefused(opened, out _).ShouldBeFalse($"opened a never-read path: {opened}");
            File.ReadAllText(opened).ShouldNotContain(Canary);
        }

        Everything(result).ShouldNotContain(Canary);
        result.Findings.ShouldContain(f => f.RuleId == "CC-RULE-ALLOW");
    }

    [Fact]
    public void PromptHistoryInTheGlobalConfigIsNeverMaterialisedOrEchoed()
    {
        var builder = new StringBuilder("{\"numStartups\": 3, \"projects\": {");
        for (var p = 0; p < 20; p++)
        {
            builder.Append(p == 0 ? string.Empty : ",").Append($"\"C:/work/p{p}\": {{\"history\": [");
            for (var i = 0; i < 2_000; i++)
            {
                builder.Append(i == 0 ? string.Empty : ",").Append($"{{\"display\": \"{Canary} prompt {i} {new string('h', 100)}\", \"pastedContents\": {{\"1\": {{\"content\": \"{Canary}\"}}}}}}");
            }

            builder.Append($"], \"mcpServers\": {{\"srv{p}\": {{\"command\": \"node\"}}}}, \"hasTrustDialogAccepted\": true, \"exampleFiles\": [\"{Canary}\"]}}");
        }

        builder.Append($"}}, \"oauthAccount\": {{\"emailAddress\": \"{Canary}@example.com\"}}, \"mcpServers\": {{}}}}");
        _tree.Write(Path.Combine(_tree.Home, ".claude.json"), builder.ToString());

        var reader = _tree.Reader();
        GC.Collect();
        var before = GC.GetAllocatedBytesForCurrentThread();
        var config = ClaudeGlobalConfigReader.Read(Path.Combine(_tree.Home, ".claude.json"), reader);
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        config.ExtractStatus.ShouldBe(Ravionix.AIGuard.Core.Json.ExtractStatus.Ok);
        config.Projects.Count.ShouldBe(20);
        config.Projects.Values.ShouldAllBe(p => p.LocalServers.Count == 1 && p.TrustAccepted == true);
        new FileInfo(Path.Combine(_tree.Home, ".claude.json")).Length.ShouldBeGreaterThan(8_000_000);
        allocated.ShouldBeLessThan(3_000_000, "history must be skipped, not loaded");

        Everything(_tree.Scan()).ShouldNotContain(Canary);
    }

    [Fact]
    public void FakeSecretsNeverAppearInAnyOutput()
    {
        var anthropic = Fixtures.FakeAnthropicKey();
        var github = Fixtures.FakeGitHubToken();
        var password = "hunter2-" + "FAKE-PASSWORD-91";
        var project = _tree.Project();

        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), $$"""
            {
              "env": { "ANTHROPIC_API_KEY": "{{anthropic}}", "DB_PASSWORD": "{{password}}", "ANTHROPIC_BASE_URL": "https://user:{{password}}@gateway.example/v1?key={{github}}" },
              "apiKeyHelper": "echo {{anthropic}}",
              "hooks": { "Stop": [ { "hooks": [ { "type": "command", "command": "notify --token {{github}} --api-key={{anthropic}}" },
                                                { "type": "http", "url": "https://hooks.example/x?token={{github}}", "headers": { "Authorization": "Bearer {{github}}" } } ] } ] }
            }
            """);
        _tree.Write(Path.Combine(project, ".mcp.json"), $$"""
            {
              "mcpServers": {
                "gh": { "command": "npx", "args": ["-y", "server-github", "--token", "{{github}}", "--key={{anthropic}}"], "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "{{github}}" } },
                "remote": { "type": "http", "url": "https://{{password}}@mcp.example/mcp", "headers": { "x-api-key": "{{anthropic}}" }, "headersHelper": "get-token --password {{password}}" }
              }
            }
            """);
        _tree.Registry.Set(Policy.PolicyHive.LocalMachine, $"{{\"env\": {{\"CORP_TOKEN\": \"{github}\"}}}}");

        var result = _tree.Scan(project);
        var output = Everything(result);

        output.ShouldNotContain(anthropic);
        output.ShouldNotContain(github);
        output.ShouldNotContain(password);

        // Masked forms are present, so the user can still tell which key it is.
        output.ShouldContain("sk-ant-api03-…TEST");
        result.Findings.ShouldContain(f => f.RuleId == "CC-ENV-SECRET");
        result.Findings.ShouldContain(f => f.RuleId == "CC-MCP-PLAINTEXT-ENV");
    }

    /// <summary>Every string the scan can emit: both report formats plus each finding and inventory field.</summary>
    private static string Everything(ClaudeScanResult result)
    {
        using var json = new MemoryStream();
        ScanReportWriter.WriteJson(json, result);
        using var text = new StringWriter();
        ScanReportWriter.WriteText(text, result);

        var fields = result.Findings.SelectMany(f => new[] { f.Title, f.Evidence, f.Why, f.Fix, f.Location.Path, f.Location.Key, f.Project })
            .Concat(result.Model.Inventory.SelectMany(i => i.Attributes.Values.Append(i.Name).Append(i.Path)))
            .Concat(result.Model.AllDocuments.SelectMany(d => d.Env.Select(e => e.DisplayValue)))
            .Concat(result.Model.AllDocuments.SelectMany(d => d.Hooks.Select(h => h.Command + " " + h.Url)))
            .Concat(result.Model.AllDocuments.SelectMany(d => d.HelperCommands.Select(h => h.Command)));

        // The JSON writer escapes non-ASCII; decode it so a masked value is compared as text.
        var decoded = System.Text.RegularExpressions.Regex.Unescape(Encoding.UTF8.GetString(json.ToArray()));
        return decoded + "\n" + text + "\n" + string.Join('\n', fields);
    }
}
