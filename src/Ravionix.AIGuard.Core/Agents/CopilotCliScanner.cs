using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Core.Agents;

/// <summary>
/// GitHub Copilot CLI: MCP servers in ~/.copilot/mcp-config.json (moved by COPILOT_HOME), trusted
/// folders in config.json, and the COPILOT_ALLOW_ALL switch. Sources (checked 2026-10-08):
/// https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference,
/// https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference.
/// The config.json key names are inferred.
/// </summary>
public sealed class CopilotCliScanner : IAgentScanner
{
    public AgentKind Agent => AgentKind.CopilotCli;

    public AgentReport Scan(AgentScanContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var h = new AgentHelper(context, Agent, "CPC", "Copilot CLI");
        var home = context.Environment.CopilotHome;

        using (var mcp = h.Load(Path.Combine(home, "mcp-config.json"), ConfigFormat.Json, ConfigScope.User, what: "Copilot CLI tool server config"))
        {
            if (mcp?.Root.Obj("mcpServers") is { } servers)
            {
                h.ReadServers(servers, McpOrigin.User, AgentHelper.Source(mcp, ConfigScope.User, "Copilot CLI tool server config"), JsonPointer.Of("mcpServers"), h.McpContext());
            }
        }

        using (var config = h.Load(Path.Combine(home, "config.json"), ConfigFormat.Jsonc, ConfigScope.User, what: "Copilot CLI config"))
        {
            if (config is not null)
            {
                foreach (var (folder, index) in config.Root.Strings("trusted_folders", context.Reader.Limits.MaxListItems))
                {
                    var trimmed = folder.Trim().TrimEnd('\\', '/');
                    var broad = trimmed.Length <= 2 || string.Equals(trimmed, context.Environment.UserProfile.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
                    if (!broad)
                    {
                        continue;
                    }

                    h.Add("TRUSTED-BROAD", Severity.Medium, "Copilot CLI trusts a whole drive or your profile",
                        new FindingLocation(config.Path, JsonPointer.Of("trusted_folders", index)),
                        "Copilot CLI treats files under a trusted folder as safe to read and change. Trusting a drive or your whole profile includes every project and key file in it.",
                        "Trust individual project folders instead.", DisplayText.Sanitize(folder, 256), Confidence.Inferred, ConfigScope.User);
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(context.Environment.CopilotAllowAll) && context.Environment.CopilotAllowAll is not ("0" or "false" or "False"))
        {
            h.Add("ALLOW-ALL", Severity.High, "Copilot CLI runs every tool without asking",
                new FindingLocation("Environment variable", "COPILOT_ALLOW_ALL"),
                "This environment variable is the same as --allow-all-tools: every tool, including shell commands, runs without asking, in every session.",
                "Remove the environment variable (System Properties > Environment Variables).",
                "COPILOT_ALLOW_ALL is set", Confidence.Certain, ConfigScope.User,
                guard: new GuardHint(GuardKind.RemoveEntry, "Remove the COPILOT_ALLOW_ALL environment variable"));
        }

        return h.Report(approval: "Copilot CLI asks before each tool unless started with --allow-all-tools or COPILOT_ALLOW_ALL.");
    }
}
