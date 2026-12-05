using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;
using Ravionix.AIGuard.Core.Policy;

namespace Ravionix.AIGuard.Core.Agents;

/// <summary>
/// Claude Desktop: MCP servers in claude_desktop_config.json, Desktop Extensions, and the enterprise
/// policy that can turn local MCP and extensions off.
/// Sources (checked 2026-10-08): https://modelcontextprotocol.io/docs/develop/connect-local-servers,
/// https://support.claude.com/en/articles/12622667-enterprise-configuration-for-claude-desktop.
/// The Store (MSIX) location comes from GitHub issues only, so it is marked inferred.
/// </summary>
public sealed class ClaudeDesktopScanner : IAgentScanner
{
    public const string PolicyKey = @"SOFTWARE\Policies\Claude";

    public AgentKind Agent => AgentKind.ClaudeDesktop;

    public AgentReport Scan(AgentScanContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var h = new AgentHelper(context, Agent, "CD", "Claude Desktop");
        var env = context.Environment;

        var configs = new List<(string Path, PathConfidence Confidence)>
        {
            (Path.Combine(env.AppData, "Claude", "claude_desktop_config.json"), PathConfidence.Documented),
        };

        var packages = new SafeDirectoryLister(context.Reader).Walk(Path.Combine(env.LocalAppData, "Packages"), maxDepth: 0);
        configs.AddRange(packages.Entries
            .Where(e => e.IsDirectory && e.Name.StartsWith("Claude_", StringComparison.OrdinalIgnoreCase))
            .Select(e => (Path.Combine(e.FullPath, "LocalCache", "Roaming", "Claude", "claude_desktop_config.json"), PathConfidence.Inferred)));

        foreach (var (path, confidence) in configs)
        {
            using var config = h.Load(path, ConfigFormat.Json, ConfigScope.User, confidence: confidence, what: "Claude Desktop config");
            if (config?.Root.Obj("mcpServers") is { } servers)
            {
                h.ReadServers(servers, McpOrigin.User, AgentHelper.Source(config, ConfigScope.User, "Claude Desktop config"), JsonPointer.Of("mcpServers"), h.McpContext());
            }
        }

        h.Present(Path.Combine(env.LocalAppData, "AnthropicClaude"), "Claude Desktop install", PathConfidence.Inferred, directory: true);

        // Desktop Extensions: listed by folder name only. Their install path is not documented.
        var extensions = new SafeDirectoryLister(context.Reader).Walk(Path.Combine(env.AppData, "Claude", "Claude Extensions"), maxDepth: 0);
        foreach (var extension in extensions.Entries.Where(e => e.IsDirectory))
        {
            h.Add("EXTENSION", Severity.Info, "Desktop Extension installed", new FindingLocation(extension.FullPath),
                "Desktop Extensions bundle a tool server that Claude Desktop runs with your rights, and directory extensions update themselves by default.",
                "Remove extensions you do not use.", DisplayText.Sanitize(extension.Name, 128), Confidence.Inferred, ConfigScope.User);
        }

        Policy(context, h);

        return h.Report(approval: h.Servers.Count > 0 ? $"{(h.Servers.Count == 1 ? "1 tool server" : $"{h.Servers.Count} tool servers")}; each tool asks unless you chose \"always allow\"." : null);
    }

    private static void Policy(AgentScanContext context, AgentHelper h)
    {
        foreach (var hive in new[] { PolicyHive.LocalMachine, PolicyHive.CurrentUser })
        {
            foreach (var (name, meaning) in new[]
            {
                ("isLocalDevMcpEnabled", "local tool servers"),
                ("isDesktopExtensionEnabled", "Desktop Extensions"),
                ("isDesktopExtensionDirectoryEnabled", "the extension directory"),
            })
            {
                var value = context.Registry.ReadDword(hive, PolicyKey, name);
                if (value.Status != PolicyValueStatus.Ok)
                {
                    continue;
                }

                var off = value.Value == "0";
                h.Add(off ? "POLICY-OFF" : "POLICY-ON", off ? Severity.Ok : Severity.Info,
                    off ? $"Policy turns off {meaning}" : $"Policy explicitly allows {meaning}",
                    new FindingLocation(value.DisplayPath, name),
                    off ? $"An administrator policy blocks {meaning} in Claude Desktop." : $"An administrator policy allows {meaning}; that is also the default.",
                    off ? "Nothing to do." : "If your organisation does not need it, set the value to 0.",
                    $"{name} = {value.Value}", scope: ConfigScope.Managed);
            }
        }
    }
}
