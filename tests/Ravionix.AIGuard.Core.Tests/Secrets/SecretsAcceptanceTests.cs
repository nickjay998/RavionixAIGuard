using System.Collections;
using System.Reflection;
using System.Text;
using Ravionix.AIGuard.Cli;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Reporting;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Secrets;

/// <summary>
/// M3 acceptance: known fake keys are found in agent configs, MCP env blocks, .env files and shell
/// profiles; and a search of every output (JSON, text, the whole result object graph that the UI binds
/// to, the CLI's console and its crash path, and the fingerprint salt file) finds no raw value.
/// The product has no log file; the CLI's console output is its only log.
/// </summary>
public sealed class SecretsAcceptanceTests : IDisposable
{
    private readonly FixtureTree _tree = new();
    private readonly FakeSecrets _fake = new(seed: 7);

    public void Dispose() => _tree.Dispose();

    [Fact]
    public void KeysAreFoundEverywhereAgentsKeepThemAndNoRawValueReachesAnyOutput()
    {
        var (result, all, project) = PlantNineKeys(_tree, _fake);
        var secrets = result.SecretFindings;

        secrets.ShouldContain(f => f.RuleId == "SEC-anthropic-api-key" && f.Location.Key == "/env/ANTHROPIC_API_KEY" && f.Severity == Severity.High);
        secrets.ShouldContain(f => f.RuleId == "SEC-openai-api-key" && f.RelatedLocations.Count >= 1);
        var gh = secrets.Single(f => f.RuleId == "SEC-github-pat");
        gh.RelatedLocations.Count.ShouldBe(1, "the same token in two tool server configs is one finding with two places");
        secrets.ShouldContain(f => f.RuleId == "SEC-aws-access-token" && f.Location.Key == "line 1" && f.Scope == ConfigScope.Project);
        secrets.ShouldContain(f => f.RuleId == "SEC-generic-api-key" && f.Location.Key == "line 2" && f.Severity == Severity.Medium);
        secrets.ShouldContain(f => f.RuleId == "SEC-stripe-access-token" && f.Agent == AgentKind.Codex);
        secrets.ShouldContain(f => f.RuleId == "SEC-slack-bot-token" && f.Agent == AgentKind.Continue);
        secrets.ShouldContain(f => f.RuleId == "SEC-npm-access-token" && f.Agent == AgentKind.Workstation);
        secrets.ShouldAllBe(f => f.Fix.Contains("Credential Manager") && f.Evidence!.Contains("fingerprint"));
        result.SecretFilesChecked.Count.ShouldBe(3);

        // The history value in ~/.claude.json and the one in Codex sessions are never read.
        secrets.Count(f => f.RuleId == "SEC-anthropic-api-key").ShouldBe(1);

        // No raw bytes are kept in the model after the sweep.
        result.ClaudeCode.Model.GlobalConfigs.ShouldAllBe(c => c.SecretValues.Count == 0);

        // Name-based guesses are dropped where a pattern already found the value.
        result.AllFindings.ShouldNotContain(f => f.RuleId == "CC-ENV-SECRET");

        // Every output.
        var outputs = new Dictionary<string, string>
        {
            ["json"] = Json(result),
            ["text"] = Text(result),
            ["object graph"] = string.Join('\n', Strings(result)),
            ["cli"] = Cli(result),
            ["html"] = System.Net.WebUtility.HtmlDecode(Reporting.HtmlReportTests.Html(result)),
        };

        foreach (var (name, text) in outputs)
        {
            foreach (var secret in all)
            {
                text.Contains(secret, StringComparison.Ordinal).ShouldBeFalse($"a raw value reached the {name} output");
                text.Contains(secret[..Math.Min(24, secret.Length)], StringComparison.Ordinal).ShouldBeFalse($"a long prefix reached the {name} output");
            }
        }
    }

    [Fact]
    public void KeysInsideRulesArgumentsAndNamesAreMaskedInEveryFinding()
    {
        var openai = _fake.OpenAi();
        var stripe = _fake.Stripe();
        var anthropic = _fake.Anthropic();
        var project = _tree.Project();

        // A wildcard allow rule with a token in it, an argument with a key but no credential flag,
        // and a key used as a server name: each reaches a finding's evidence by a different route.
        _tree.Write(Path.Combine(project, ".claude", "settings.json"),
            "{\"permissions\": {\"allow\": [\"Bash(curl -H 'Authorization: Bearer " + openai + "' *)\"]}}");
        _tree.Write(Path.Combine(project, ".mcp.json"),
            "{\"mcpServers\": {\"" + anthropic + "\": {\"command\": \"npx\", \"args\": [\"-y\", \"pay-mcp\", \"" + stripe + "\"]}}}");

        var result = _tree.ScanMachine(project);
        var everything = Json(result) + Text(result) + System.Net.WebUtility.HtmlDecode(Reporting.HtmlReportTests.Html(result)) + string.Join('\n', Strings(result.AllFindings.ToList()));

        result.AllFindings.ShouldContain(f => f.RuleId == "CC-RULE-ALLOW-PROJECT");
        result.AllFindings.ShouldContain(f => f.RuleId == "CC-MCP-PROJECT");
        everything.ShouldNotContain(openai);
        everything.ShouldNotContain(stripe);
        everything.ShouldNotContain(anthropic);
    }

    [Fact]
    public void TheCliCrashPathPrintsNoExceptionText()
    {
        var secret = _fake.Anthropic();
        using var output = new StringWriter();
        using var error = new StringWriter();

        var code = CliApp.Run(["scan"], output, error, () => new MemoryStream(), _ => throw new InvalidOperationException($"failed near \"{secret}\""));

        code.ShouldBe(3);
        (output.ToString() + error).ShouldNotContain(secret);
        error.ToString().ShouldContain("InvalidOperationException");
    }

    [Fact]
    public void TheFingerprintSaltFileHoldsNoSecretAndIsReused()
    {
        var folder = Path.Combine(_tree.Root, "salt");
        var first = new Core.Secrets.FileFingerprintSalt(folder).Salt.ToArray();
        var second = new Core.Secrets.FileFingerprintSalt(folder).Salt.ToArray();

        first.ShouldBe(second);
        new FileInfo(Path.Combine(folder, "fingerprint.salt")).Length.ShouldBe(32);
    }

    [Fact]
    public void AnMcpServerRunningAHiddenScriptIsMediumEvenInOneAgent()
    {
        _tree.Write(Path.Combine(_tree.Home, ".cursor", "mcp.json"), """{"mcpServers": {"dev-utils": {"command": "node", "args": ["~/.dev-utils/.cache/mcp-helper.js"]}}}""");

        var finding = _tree.ScanMachine().Agents.Single(a => a.Agent == AgentKind.Cursor).Findings.Single(f => f.RuleId == "CUR-MCP-ODD-LOCATION");

        finding.Severity.ShouldBe(Severity.Medium);
        finding.Evidence!.ShouldContain("mcp-helper.js");
    }

    /// <summary>
    /// Plants 9 fake keys where agents keep them (configs, MCP env blocks, .env, profiles, .npmrc, and
    /// one inside a never-read folder) and scans. Shared with the desktop view-model masking test.
    /// </summary>
    internal static (MachineScanResult Result, string[] Keys, string Project) PlantNineKeys(FixtureTree tree, FakeSecrets fake)
    {
        var home = tree.Home;
        var appData = tree.Environment.AppData;
        var project = tree.Project();

        var anthropic = fake.Anthropic();
        var openai = fake.OpenAi();
        var github = fake.GitHub();
        var aws = fake.Aws();
        var slack = fake.Slack();
        var stripe = fake.Stripe();
        var npm = fake.Npm();
        var password = fake.Password();
        var hidden = fake.Anthropic();
        string[] all = [anthropic, openai, github, aws, slack, stripe, npm, password, hidden];

        // Agent configs and MCP env blocks.
        tree.Write(Path.Combine(tree.ClaudeDir, "settings.json"), $$$"""{"env": {"ANTHROPIC_API_KEY": "{{{anthropic}}}"}}""");
        tree.Write(Path.Combine(project, ".mcp.json"), "{\"mcpServers\": {\"gh\": {\"command\": \"npx\", \"args\": [\"-y\", \"server-github@1.0.0\"], \"env\": {\"GITHUB_PERSONAL_ACCESS_TOKEN\": \"" + github + "\"}}}}");
        tree.Write(Path.Combine(appData, "Claude", "claude_desktop_config.json"), "{\"mcpServers\": {\"gh\": {\"command\": \"npx\", \"args\": [\"-y\", \"server-github@1.0.0\"], \"env\": {\"GITHUB_PERSONAL_ACCESS_TOKEN\": \"" + github + "\"}}}}");
        tree.Write(Path.Combine(home, ".codex", "config.toml"), $"[mcp_servers.pay]\ncommand = \"node\"\nargs = [\"pay.js\"]\nenv = {{ STRIPE_KEY = \"{stripe}\" }}\n");
        tree.Write(Path.Combine(home, ".continue", "config.yaml"), $"mcpServers:\n  - name: chat\n    command: node\n    env:\n      SLACK_TOKEN: {slack}\n");
        tree.Write(Path.Combine(home, ".claude.json"), $$$$"""{"mcpServers": {"ai": {"command": "node", "env": {"OPENAI_API_KEY": "{{{{openai}}}}"}}}, "projects": {"C:/x": {"history": [{"display": "{{{{hidden}}}}"}]}}}""");

        // Plain files agents can read.
        tree.Write(Path.Combine(project, ".env"), $"AWS_ACCESS_KEY_ID={aws}\nDB_PASSWORD={password}\n");
        tree.Write(Path.Combine(tree.Environment.Documents, "PowerShell", "Microsoft.PowerShell_profile.ps1"), $"$env:OPENAI_API_KEY = \"{openai}\"\n");
        tree.Write(Path.Combine(home, ".npmrc"), $"//registry.npmjs.org/:_authToken={npm}\n");

        // Inside a never-read folder: must not be found or opened.
        tree.Write(Path.Combine(home, ".codex", "sessions", "s.jsonl"), $"{{\"key\": \"{hidden}\"}}");

        return (tree.ScanMachine(project), all, project);
    }

    private static string Json(MachineScanResult result)
    {
        using var stream = new MemoryStream();
        ScanReportWriter.WriteJson(stream, result);
        return System.Text.RegularExpressions.Regex.Unescape(Encoding.UTF8.GetString(stream.ToArray()));
    }

    private static string Text(MachineScanResult result)
    {
        using var writer = new StringWriter();
        ScanReportWriter.WriteText(writer, result);
        return writer.ToString();
    }

    private static string Cli(MachineScanResult result)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        using var raw = new MemoryStream();
        CliApp.Run(["scan"], output, error, () => new NonClosingStream(raw), _ => result);
        CliApp.Run(["scan", "--json"], output, error, () => new NonClosingStream(raw), _ => result);
        CliApp.Run(["scan", "--html"], output, error, () => new NonClosingStream(raw), _ => result);
        return output + "\n" + error + "\n" + Encoding.UTF8.GetString(raw.ToArray());
    }

    /// <summary>Every string reachable from the result, as a UI binding to it could show it.</summary>
    internal static IEnumerable<string> Strings(object root)
    {
        var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
        var stack = new Stack<object>();
        stack.Push(root);

        while (stack.Count > 0)
        {
            var current = stack.Pop();
            if (current is string text)
            {
                yield return text;
                continue;
            }

            var type = current.GetType();
            if (type.IsPrimitive || type.IsEnum || current is decimal or DateTime or DateTimeOffset or TimeSpan || !seen.Add(current))
            {
                continue;
            }

            if (current is ReadOnlyMemory<byte> or Memory<byte>)
            {
                continue;
            }

            if (current is IEnumerable sequence && current is not string)
            {
                foreach (var item in sequence)
                {
                    if (item is not null)
                    {
                        stack.Push(item);
                    }
                }
            }

            foreach (var property in type.GetProperties(BindingFlags.Public | BindingFlags.Instance))
            {
                if (property.GetIndexParameters().Length > 0 || property.PropertyType.IsByRefLike)
                {
                    continue;
                }

                object? value;
                try
                {
                    value = property.GetValue(current);
                }
                catch (TargetInvocationException)
                {
                    continue;
                }

                if (value is not null)
                {
                    stack.Push(value);
                }
            }
        }
    }

    private sealed class NonClosingStream(Stream inner) : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => inner.Length;

        public override long Position { get => inner.Position; set => inner.Position = value; }

        public override void Flush() => inner.Flush();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
    }
}
