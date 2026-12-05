using System.Text;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Agents;

/// <summary>
/// F8 step 3: OpenClaw, LM Studio and JetBrains AI, and the catch-all list of other AI tools. Key meanings from
/// docs.openclaw.ai, cited in docs/design-note.md §29.
/// </summary>
public sealed class NewAgentsTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private string OpenClaw => Path.Combine(_tree.Home, ".openclaw");

    private AgentCard Card(AgentKind agent)
    {
        _tree.InstallProgram(agent);
        return AgentLevels.Build(_tree.ScanMachine()).Cards.Single(c => c.Agent == agent);
    }

    private void Config(string json) => _tree.Write(Path.Combine(OpenClaw, "openclaw.json"), json);

    private const string Coding = "\"tools\": {\"profile\": \"coding\", \"exec\": {\"security\": \"allowlist\", \"ask\": \"on-miss\"}}";

    [Fact]
    public void OpenGroupsWhileItCanRunCommandsIsFullControl()
    {
        Config("{\"gateway\": {\"mode\": \"local\", \"bind\": \"loopback\", \"auth\": {\"mode\": \"token\"}}, " + Coding + ", "
            + "\"channels\": {\"whatsapp\": {\"enabled\": true, \"dmPolicy\": \"disabled\", \"groupPolicy\": \"open\", \"groups\": {\"a\": {}, \"b\": {}}}, "
            + "\"telegram\": {\"enabled\": true, \"dmPolicy\": \"allowlist\", \"allowFrom\": [\"1\"], \"groupPolicy\": \"allowlist\"}}, "
            + "\"agents\": {\"defaults\": {\"workspace\": \"C:/claw/work\"}}}");

        var card = Card(AgentKind.OpenClaw);

        card.Level.ShouldBe(AgentLevel.FullControl);
        card.Why.ShouldBe("Anyone in the WhatsApp groups it's in can message it (2 groups set up). It can run commands from an approved list without asking, and asks you for others.");
        card.Chips.ShouldContain(new AgentChip("Run commands: approved list, asks for others", AgentLevel.ALotOfFreedom));
        card.Chips.ShouldContain(new AgentChip("Who can message it: anyone", AgentLevel.FullControl));
        card.Chips.ShouldContain(new AgentChip("Gateway: this PC only", AgentLevel.AsksFirst));
        card.Note.ShouldBe("Works in C:/claw/work");
        var finding = _tree.ScanMachine().Agents.Single(a => a.Agent == AgentKind.OpenClaw).Findings.Single(f => f.RuleId == "OPENCLAW-CHANNEL-OPEN");
        finding.Severity.ShouldBe(Severity.High);
        finding.Title.ShouldBe("Anyone can message OpenClaw on WhatsApp");
    }

    [Fact]
    public void AnApprovedCommandListWithOnlyApprovedSendersIsALotOfFreedom()
    {
        Config("{" + Coding + ", \"channels\": {\"telegram\": {\"dmPolicy\": \"allowlist\", \"allowFrom\": [\"1\"]}}}");

        var card = Card(AgentKind.OpenClaw);

        card.Level.ShouldBe(AgentLevel.ALotOfFreedom);
        card.Why.ShouldBe("It can run commands from an approved list without asking, and asks you for others. Only senders you approved can message it.");
    }

    [Fact]
    public void ChatOnlyIsSomeFreedomEvenWithOpenGroups()
    {
        Config("{\"tools\": {\"profile\": \"messaging\"}, \"channels\": {\"whatsapp\": {\"groupPolicy\": \"open\"}}}");

        var card = Card(AgentKind.OpenClaw);

        card.Level.ShouldBe(AgentLevel.SomeFreedom);
        card.Why.ShouldBe("Anyone in the WhatsApp groups it's in can message it. It has no command tools, so they can only chat.");
        _tree.ScanMachine().Agents.Single(a => a.Agent == AgentKind.OpenClaw).Findings.Single(f => f.RuleId == "OPENCLAW-CHANNEL-OPEN").Severity.ShouldBe(Severity.Medium);
    }

    [Theory]
    [InlineData(null, null, null, "full")]
    [InlineData(null, "allowlist", "on-miss", "ask")]
    [InlineData(null, "allowlist", "off", "allowlist")]
    [InlineData(null, "full", "always", "always")]
    [InlineData(null, "deny", null, "deny")]
    [InlineData("auto", "full", "off", "auto")]
    public void TheExecModeFollowsTheDocumentedSettingsAndDefaults(string? mode, string? security, string? ask, string expected) =>
        OpenClawScanner.ExecMode(mode, security, ask).ShouldBe(expected);

    [Fact]
    public void AnyCommandWithoutAskingIsFullControlWithItsOwnFinding()
    {
        Config("{\"tools\": {\"profile\": \"full\"}}");

        var card = Card(AgentKind.OpenClaw);

        card.Level.ShouldBe(AgentLevel.FullControl);
        card.Why.ShouldBe("It can run any command without asking.");
        _tree.ScanMachine().Agents.Single(a => a.Agent == AgentKind.OpenClaw).Findings.ShouldContain(f => f.RuleId == "OPENCLAW-EXEC-FULL" && f.Severity == Severity.High);
    }

    [Theory]
    [InlineData("{\"bind\": \"lan\", \"auth\": {\"mode\": \"none\"}}", Severity.High)]
    [InlineData("{\"bind\": \"lan\", \"auth\": {\"mode\": \"token\"}}", Severity.Medium)]
    [InlineData("{\"bind\": \"loopback\", \"auth\": {\"mode\": \"token\"}, \"tailscale\": {\"mode\": \"funnel\"}}", Severity.High)]
    public void AGatewayReachableBeyondThisPcIsReported(string gateway, Severity severity)
    {
        Config("{\"gateway\": " + gateway + ", \"tools\": {\"profile\": \"messaging\"}}");

        var finding = _tree.ScanMachine().Agents.Single(a => a.Agent == AgentKind.OpenClaw).Findings.Single(f => f.RuleId == "OPENCLAW-GATEWAY-EXPOSED");

        finding.Severity.ShouldBe(severity);
    }

    [Fact]
    public void ItsOwnTokensAreInfoAndItsChatsAndCredentialsAreNeverOpened()
    {
        var token = new FakeSecrets(9).Slack();
        Config("{\"gateway\": {\"auth\": {\"mode\": \"token\", \"token\": \"" + token + "\"}}, \"tools\": {\"profile\": \"messaging\"}}");
        var transcript = _tree.Write(Path.Combine(OpenClaw, "agents", "main", "sessions", "s1.jsonl"), "{\"text\": \"private chat\"}");
        var credential = _tree.Write(Path.Combine(OpenClaw, "credentials", "telegram-pairing.json"), "{}");
        var database = _tree.Write(Path.Combine(OpenClaw, "state", "openclaw.sqlite"), "x");
        var reader = _tree.Reader();

        var result = _tree.ScanMachine(reader);

        var secret = result.SecretFindings.Single(f => f.Agent == AgentKind.OpenClaw);
        secret.Severity.ShouldBe(Severity.Info);
        secret.Title.ShouldBe("A sign-in token is stored in the app's own settings");
        reader.OpenedPaths.ShouldNotContain(transcript);
        reader.OpenedPaths.ShouldNotContain(credential);
        reader.OpenedPaths.ShouldNotContain(database);
        result.Agents.Single(a => a.Agent == AgentKind.OpenClaw).Findings.ShouldContain(f => f.RuleId == "OPENCLAW-EXEC-APPROVALS-DB");
    }

    [Fact]
    public void TheScheduledTaskSaysWhenItStarts()
    {
        var windows = _tree.Dir("Windows");
        _tree.Configure(e => e with { WindowsDirectory = windows });
        var task = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
            + "<Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers><Settings><Enabled>true</Enabled></Settings>"
            + "<Actions><Exec><Command>wscript.exe</Command><Arguments>gateway.vbs</Arguments></Exec></Actions></Task>";
        _tree.WriteBytes(Path.Combine(windows, "System32", "Tasks", OpenClawScanner.TaskName), [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes(task)]);
        Config("{\"tools\": {\"profile\": \"messaging\"}}");

        var card = Card(AgentKind.OpenClaw);

        card.Chips.ShouldContain(new AgentChip("Starts on its own when you sign in", AgentLevel.CantTell));
        _tree.ScanMachine().Agents.Single(a => a.Agent == AgentKind.OpenClaw).Findings.Single(f => f.RuleId == "OPENCLAW-AUTOSTART").Severity.ShouldBe(Severity.Info);
    }

    [Fact]
    public void AHostileTaskFileWithADtdIsIgnored()
    {
        var bytes = Encoding.UTF8.GetBytes("<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///c:/windows/win.ini\">]><Task><Triggers><LogonTrigger/></Triggers></Task>");

        OpenClawScanner.TaskTriggers(bytes).ShouldBeNull();
    }

    [Theory]
    [InlineData("{\"mcpServers\": {}}", "{\"chat\": {\"neverAskForToolConfirmation\": true}}", AgentLevel.AsksFirst, "It has no tool servers, so it can only chat.")]
    [InlineData("{\"mcpServers\": {\"fs\": {\"command\": \"node\", \"args\": [\"fs.js\"]}}}", "{\"chat\": {\"neverAskForToolConfirmation\": true}}", AgentLevel.FullControl, "It runs its tool servers' tools without asking.")]
    [InlineData("{\"mcpServers\": {\"fs\": {\"command\": \"node\", \"args\": [\"fs.js\"]}}}", "{\"chat\": {\"skipToolConfirmationPatterns\": [\"read_*\"]}}", AgentLevel.SomeFreedom, "It runs some tools without asking, and asks before the rest.")]
    [InlineData("{\"mcpServers\": {\"fs\": {\"command\": \"node\", \"args\": [\"fs.js\"]}}}", "{}", AgentLevel.AsksFirst, "It asks before each tool runs.")]
    public void LmStudioIsLevelledByItsToolServersAndConfirmation(string mcp, string settings, AgentLevel level, string why)
    {
        _tree.Write(Path.Combine(_tree.Home, ".lmstudio", "mcp.json"), mcp);
        _tree.Write(Path.Combine(_tree.Home, ".lmstudio", "settings.json"), settings);
        var conversation = _tree.Write(Path.Combine(_tree.Home, ".lmstudio", "conversations", "c.json"), "{}");
        var reader = _tree.Reader();

        _tree.InstallProgram(AgentKind.LmStudio);
        var card = AgentLevels.Build(_tree.ScanMachine(reader)).Cards.Single(c => c.Agent == AgentKind.LmStudio);

        card.Level.ShouldBe(level);
        card.Why.ShouldBe(why);
        reader.OpenedPaths.ShouldNotContain(conversation);
    }

    [Fact]
    public void AJetBrainsIdeWithoutAiPluginsIsCantTellAndSaysWhy()
    {
        _tree.Dir(Path.Combine(_tree.Environment.AppData, "JetBrains", "PyCharm2025.3", "options"));
        var exe = _tree.Write(Path.Combine(_tree.Environment.ProgramFiles, "JetBrains", "PyCharm 2025.3", "bin", "pycharm64.exe"), string.Empty);
        _tree.Write(Path.Combine(_tree.Environment.ProgramFiles, "JetBrains", "PyCharm 2025.3", "bin", "jetbrains_client64.exe"), string.Empty);

        _tree.ScanMachine().Installs.Single(i => i.Agent == AgentKind.JetBrains).Path.ShouldBe(exe, "the IDE's own launcher, not a helper");
        var card = AgentLevels.Build(_tree.ScanMachine()).Cards.Single(c => c.Agent == AgentKind.JetBrains);

        card.Level.ShouldBe(AgentLevel.CantTell);
        card.Chips.ShouldContain(new AgentChip("AI Assistant: not installed", AgentLevel.CantTell));
        card.Why.ShouldStartWith("No AI Assistant or Junie plugin was found");

        _tree.Dir(Path.Combine(_tree.Environment.AppData, "JetBrains", "PyCharm2025.3", "plugins", "ml-llm"));
        AgentLevels.Build(_tree.ScanMachine()).Cards.Single(c => c.Agent == AgentKind.JetBrains).Chips.ShouldContain(new AgentChip("AI Assistant: installed", AgentLevel.CantTell));
    }

    [Fact]
    public void OtherAiToolsAreFoundByTheirMarkersAndTheRestAreListedAsNotFound()
    {
        var ollama = _tree.Write(Path.Combine(_tree.Environment.LocalAppData, "Programs", "Ollama", "ollama.exe"), string.Empty);
        _tree.Dir(Path.Combine(_tree.Home, ".vscode", "extensions", "tabnine.tabnine-vscode-3.300.0"));

        var view = AgentLevels.Build(_tree.ScanMachine());

        view.OtherTools.Select(t => t.Name).ShouldBe(["Ollama", "Tabnine"]);
        view.OtherTools[0].Path.ShouldBe(ollama);
        view.NotFound.ShouldNotContain("Ollama");
        view.NotFound.ShouldContain("Aider");
    }
}
