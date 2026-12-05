using Ravionix.AIGuard.Core.AddOns;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Risk;

namespace Ravionix.AIGuard.Core.Views;

/// <summary>
/// One add-on on the Add-ons tab: what it is, where it comes from and whether it is on. A finding belongs
/// to it when the finding's file is the add-on's file (and, with a key, at or under that key), or lies
/// inside the add-on's folder.
/// </summary>
public sealed record AddOnEntry(AgentKind Agent, string AgentName, string Type, string Name, string Source, string Status, bool IsOn, string Path, string? Key, bool IsFolder)
{
    public bool Covers(FindingLocation location)
    {
        ArgumentNullException.ThrowIfNull(location);

        var path = location.Path.TrimEnd('\\', '/');
        var own = Path.TrimEnd('\\', '/');
        if (IsFolder)
        {
            return string.Equals(path, own, StringComparison.OrdinalIgnoreCase)
                || path.StartsWith(own + "\\", StringComparison.OrdinalIgnoreCase)
                || path.StartsWith(own + "/", StringComparison.OrdinalIgnoreCase);
        }

        return string.Equals(path, own, StringComparison.OrdinalIgnoreCase)
            && (Key is null || (location.Key is { } key && (key == Key || key.StartsWith(Key + "/", StringComparison.Ordinal))));
    }

    /// <summary>The report items about this add-on.</summary>
    public IReadOnlyList<RiskItem> Findings(IEnumerable<RiskItem> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        return [.. items.Where(i => i.Sources.Any(s => Covers(s.Location)))];
    }
}

/// <summary>
/// The Add-ons tab (M6e F5): plugins, skills, sub-agents, commands, MCP servers, hooks and editor
/// extensions, grouped by agent with Claude Code first. Built only from what the scan already read.
/// Hook commands were masked by the parser; every name is sanitised.
/// </summary>
public static class AddOnInventory
{
    private const int MaxEntries = 2_000;

    /// <summary>The order types are listed in under each agent: what can do the most first.</summary>
    private static readonly string[] TypeOrder = ["Plugin", "Tool server", "Extension", "Skill", "Sub-agent", "Command", "Automatic programs"];

    public static IReadOnlyList<AddOnEntry> Build(MachineScanResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        var model = result.ClaudeCode.Model;
        var chain = model.AppliedChain.ToList();
        var entries = new List<AddOnEntry>();

        foreach (var plugin in model.Inventory.Where(i => i.Kind == InventoryKind.Plugin))
        {
            var on = ClaudeScanModel.PluginEnabled(plugin.Name, chain) != false;
            var version = plugin.Attributes.TryGetValue("version", out var v) ? $" {v}" : string.Empty;
            entries.Add(Claude("Plugin", plugin.Name + version, "Installed for you", on ? "On" : "Off (turned off in your settings)", on, plugin.Path, null, folder: true));
        }

        foreach (var item in model.Inventory.Where(i => i.Kind is InventoryKind.Skill or InventoryKind.SubAgent or InventoryKind.Command))
        {
            var type = item.Kind switch { InventoryKind.Skill => "Skill", InventoryKind.SubAgent => "Sub-agent", _ => "Command" };
            var path = item.Kind == InventoryKind.Skill ? System.IO.Path.GetDirectoryName(item.Path) ?? item.Path : item.Path;
            var origin = ItemOrigin.Of(path);
            var source = item.Scope switch
            {
                ConfigScope.Plugin => origin.Kind == OriginKind.Plugin ? $"From the {origin.Name} plugin" : "From a plugin",
                ConfigScope.Project or ConfigScope.Local => $"Project {item.Project}",
                _ => "Your own",
            };
            var on = item.Scope != ConfigScope.Plugin || origin.PluginId is not { } id || ClaudeScanModel.PluginEnabled(id, chain) != false;
            entries.Add(Claude(type, item.Name, source, on ? "On" : "Off (its plugin is off)", on, path, null, folder: item.Kind == InventoryKind.Skill));
        }

        foreach (var server in Servers(model))
        {
            var (status, on) = ServerStatus(server, model, chain);
            entries.Add(new AddOnEntry(AgentKind.ClaudeCode, "Claude Code", "Tool server", Clean(server.Name), ServerSource(server), status, on, server.Source.Path, Prefixed(server.Source, server.Key), IsFolder: false));
        }

        var hooks = chain.SelectMany(d => d.Hooks)
            .Concat(model.Projects.SelectMany(p => p.Documents).SelectMany(d => d.Hooks))
            .Concat(model.PluginHooks);
        // One row per file that defines hooks: a plugin often runs the same script on many events.
        var allHooksOff = chain.Any(d => d.DisableAllHooks?.Value == true);
        foreach (var file in hooks.GroupBy(h => h.Source.Path, StringComparer.OrdinalIgnoreCase))
        {
            var source = file.First().Source;
            var fromOffPlugin = ClaudeScanModel.IsFromDisabledPlugin(source, chain);
            var on = !allHooksOff && !fromOffPlugin;
            var events = file.Select(h => h.Event).Distinct(StringComparer.Ordinal).ToList();
            var owner = source.PluginId is { } plugin ? plugin.Split('@')[0] + " plugin" : System.IO.Path.GetFileName(source.Path);
            // F8.1: plain words; the event names are in the details.
            var name = file.Count() == 1 ? $"{owner}: 1 program that starts on its own" : $"{owner}: {file.Count()} programs that start on their own";
            entries.Add(Claude("Automatic programs", name, source.PluginId is { } pid ? $"From the {pid} plugin" : Label(source), on ? "On" : fromOffPlugin ? "Off (its plugin is off)" : "Off (automatic programs are turned off)", on, source.Path, Prefixed(source, "/hooks"), folder: false));
        }

        foreach (var report in result.Agents.Where(a => a.Agent != AgentKind.ClaudeCode))
        {
            foreach (var server in report.Servers)
            {
                entries.Add(new AddOnEntry(report.Agent, report.Name, "Tool server", Clean(server.Name), Label(server.Source), server.Disabled ? "Off" : "On", !server.Disabled, server.Source.Path, Prefixed(server.Source, server.Key), IsFolder: false));
            }
        }

        foreach (var extension in result.AddOns.Where(a => a.Kind == AddOnKind.Extension && ItemOrigin.Of(a.Path).Kind == OriginKind.Extension))
        {
            var origin = ItemOrigin.Of(extension.Path);
            var editor = origin.Editor ?? AgentName(result, extension.Agent);
            entries.Add(new AddOnEntry(extension.Agent, editor, "Extension", Clean(extension.Name), $"Installed in {editor}", "Installed", true, extension.Path, null, IsFolder: true));
        }

        return [.. entries
            .Take(MaxEntries)
            .OrderBy(e => e.Agent == AgentKind.ClaudeCode ? 0 : 1)
            .ThenBy(e => e.AgentName, StringComparer.Ordinal)
            .ThenBy(e => Array.IndexOf(TypeOrder, e.Type))
            .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)];
    }

    private static AddOnEntry Claude(string type, string name, string source, string status, bool on, string path, string? key, bool folder) =>
        new(AgentKind.ClaudeCode, "Claude Code", type, Clean(name), Clean(source), status, on, path, key, folder);

    private static IEnumerable<McpServer> Servers(ClaudeScanModel model) =>
        model.ManagedServers.Concat(model.UserServers).Concat(model.PluginServers)
            .Concat(model.Projects.SelectMany(p => p.McpFileServers.Concat(p.LocalServers)))
            .DistinctBy(s => s.Location.ToString(), StringComparer.OrdinalIgnoreCase);

    private static (string Status, bool On) ServerStatus(McpServer server, ClaudeScanModel model, List<ClaudeSettingsDocument> chain)
    {
        if (server.Disabled)
        {
            return ("Off", false);
        }

        if (ClaudeScanModel.IsFromDisabledPlugin(server.Source, chain))
        {
            return ("Off (its plugin is off)", false);
        }

        if (server.Origin != McpOrigin.ProjectFile)
        {
            return ("On", true);
        }

        var project = model.Projects.FirstOrDefault(p => p.McpFileServers.Contains(server));
        var docs = project is null ? chain : [.. project.Documents, .. chain];
        if (docs.Any(d => d.DisabledMcpjsonServers.Any(s => s.Value == server.Name)))
        {
            return ("Off (turned off for this project)", false);
        }

        return docs.Any(d => d.EnableAllProjectMcpServers?.Value == true || d.EnabledMcpjsonServers.Any(s => s.Value == server.Name))
            ? ("On (approved)", true)
            : ("Asks before it starts", true);
    }

    private static string ServerSource(McpServer server) => server.Origin switch
    {
        McpOrigin.Managed => "Set by your administrator",
        McpOrigin.User => "Your own (~/.claude.json)",
        McpOrigin.Local => $"Your own, for {Clean(server.Source.Project ?? "one project")} (~/.claude.json)",
        McpOrigin.ProjectFile => $"Project file {Clean(server.Source.Path)}",
        _ => server.Source.PluginId is { } id ? $"From the {Clean(id)} plugin" : Label(server.Source),
    };

    private static string Label(SettingsSource source) => Clean($"{source.Label}: {source.Path}");

    private static string? Prefixed(SettingsSource source, string key) => source.KeyPrefix is null ? key : source.KeyPrefix + key;

    private static string AgentName(MachineScanResult result, AgentKind agent) =>
        result.Agents.FirstOrDefault(a => a.Agent == agent)?.Name ?? agent.ToString();

    private static string Clean(string text) => DisplayText.Sanitize(text, 200);
}
