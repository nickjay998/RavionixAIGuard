using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Core.Agents;

/// <summary>
/// LM Studio (F8 step 3): a local AI app that can use tool servers from ~/.lmstudio/mcp.json, written in Cursor's
/// mcp.json notation (https://lmstudio.ai/docs/app/mcp). Whether it asks before a tool runs is in
/// ~/.lmstudio/settings.json: chat.neverAskForToolConfirmation and chat.skipToolConfirmationPatterns. Those two keys
/// are not documented, so findings from them are marked inferred. Its conversations are never read.
/// </summary>
public sealed class LmStudioScanner : IAgentScanner
{
    public AgentKind Agent => AgentKind.LmStudio;

    public AgentReport Scan(AgentScanContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var h = new AgentHelper(context, Agent, "LMS", "LM Studio");
        var home = Path.Combine(context.Environment.UserProfile, ".lmstudio");

        using (var mcp = h.Load(Path.Combine(home, "mcp.json"), ConfigFormat.Json, ConfigScope.User, confidence: PathConfidence.Inferred, what: "LM Studio tool server config"))
        {
            if (mcp?.Root.Obj("mcpServers") is { } servers)
            {
                h.ReadServers(servers, McpOrigin.User, AgentHelper.Source(mcp, ConfigScope.User, "LM Studio tool server config"), JsonPointer.Of("mcpServers"), h.McpContext());
            }
        }

        using (var settings = h.Load(Path.Combine(home, "settings.json"), ConfigFormat.Json, ConfigScope.User, confidence: PathConfidence.Inferred, what: "LM Studio settings"))
        {
            var chat = settings?.Root.Obj("chat");
            var neverAsk = chat?.Bool("neverAskForToolConfirmation") == true;
            var patterns = chat?.Get("skipToolConfirmationPatterns") is { ValueKind: System.Text.Json.JsonValueKind.Array } list ? list.GetArrayLength() : 0;
            h.Settings.TryAdd("confirm", neverAsk ? "never" : patterns > 0 ? $"skips {patterns}" : "asks");
            if (neverAsk && h.Servers.Count > 0 && settings is not null)
            {
                h.Add("TOOLS-NO-CONFIRM", Severity.High, "LM Studio runs tool server tools without asking", new FindingLocation(settings.Path, "/chat/neverAskForToolConfirmation"),
                    "Its setting to never ask before a tool runs is on, and it has tool servers that can act on this PC.",
                    "In LM Studio, turn tool call confirmation back on.", confidence: Confidence.Inferred);
            }
        }

        // Its version is on the install line (AgentInstalls), read from the program only when it is there.
        return h.Report(approval: h.Servers.Count == 0 ? "No tool servers, so it can only chat." : null);
    }
}

/// <summary>
/// JetBrains IDEs (F8 step 3): which IDEs are installed, and whether the AI Assistant or Junie plugin is there.
/// Their AI settings live inside the IDE, so the level is honestly "Can't tell". Junie's user tool servers are in
/// ~/.junie/mcp/mcp.json (https://junie.jetbrains.com/docs/junie-cli-mcp-configuration.html). Plugin folder names
/// (ml-llm for AI Assistant, junie for Junie) are inferred from the plugin ids; nothing inside the IDE's
/// configuration is read.
/// </summary>
public sealed class JetBrainsScanner : IAgentScanner
{
    public AgentKind Agent => AgentKind.JetBrains;

    public AgentReport Scan(AgentScanContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var h = new AgentHelper(context, Agent, "JB", "JetBrains AI");
        var env = context.Environment;
        var lister = new SafeDirectoryLister(context.Reader);

        // Config folders are named <Product><year>.<n>; their plugins folder holds plugins the user added.
        var configs = lister.Walk(Path.Combine(env.AppData, "JetBrains"), maxDepth: 0).Entries
            .Where(e => e.IsDirectory && System.Text.RegularExpressions.Regex.IsMatch(e.Name, @"^[A-Za-z]+\d{4}\.\d+$", System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50)))
            .ToList();
        var installs = lister.Walk(Path.Combine(env.ProgramFiles, "JetBrains"), maxDepth: 0).Entries.Where(e => e.IsDirectory)
            .Concat(lister.Walk(Path.Combine(env.LocalAppData, "JetBrains", "Toolbox", "apps"), maxDepth: 0).Entries.Where(e => e.IsDirectory))
            .ToList();
        foreach (var config in configs)
        {
            h.Evidence.Add(new AgentEvidence($"{DisplayText.Sanitize(config.Name, 60)} settings folder", config.FullPath, PathConfidence.Inferred));
        }

        foreach (var install in installs)
        {
            h.Evidence.Add(new AgentEvidence($"{DisplayText.Sanitize(install.Name, 60)} install", install.FullPath, PathConfidence.Inferred));
        }

        var plugins = configs.SelectMany(c => lister.Walk(Path.Combine(c.FullPath, "plugins"), maxDepth: 0).Entries)
            .Concat(installs.SelectMany(i => lister.Walk(Path.Combine(i.FullPath, "plugins"), maxDepth: 0).Entries))
            .Where(e => e.IsDirectory)
            .Select(e => e.Name)
            .ToList();
        var assistant = plugins.Any(p => p.StartsWith("ml-llm", StringComparison.OrdinalIgnoreCase));
        var junie = plugins.Any(p => p.Contains("junie", StringComparison.OrdinalIgnoreCase));
        h.Settings.TryAdd("ides", configs.Count + installs.Count == 0 ? "none" : string.Join(", ", configs.Select(c => DisplayText.Sanitize(c.Name, 40)).DefaultIfEmpty(DisplayText.Sanitize(installs.FirstOrDefault()?.Name, 40))));
        h.Settings.TryAdd("aiAssistant", assistant ? "installed" : "not installed");
        h.Settings.TryAdd("junie", junie ? "installed" : "not installed");

        using (var mcp = h.Load(Path.Combine(env.UserProfile, ".junie", "mcp", "mcp.json"), ConfigFormat.Json, ConfigScope.User, what: "Junie tool server config"))
        {
            if (mcp?.Root.Obj("mcpServers") is { } servers)
            {
                h.ReadServers(servers, McpOrigin.User, AgentHelper.Source(mcp, ConfigScope.User, "Junie tool server config"), JsonPointer.Of("mcpServers"), h.McpContext());
            }
        }

        foreach (var project in context.Projects)
        {
            using var mcp = h.Load(Path.Combine(project, ".junie", "mcp", "mcp.json"), ConfigFormat.Json, ConfigScope.Project, project, what: "Junie project tool server config");
            if (mcp?.Root.Obj("mcpServers") is { } servers)
            {
                h.ReadServers(servers, McpOrigin.ProjectFile, AgentHelper.Source(mcp, ConfigScope.Project, "Junie project tool server config", project), JsonPointer.Of("mcpServers"), h.McpContext(project));
            }
        }

        return h.Report(approval: "AI Assistant and Junie keep their approval settings inside the IDE.");
    }
}
