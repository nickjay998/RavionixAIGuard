using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;

namespace Ravionix.AIGuard.Core.Agents;

/// <summary>
/// OpenClaw (F8 step 3): a multi-channel AI gateway that people can message on WhatsApp, Telegram and other
/// apps, and that can run commands on this PC. Read-only: openclaw.json (JSON5, read leniently), the legacy
/// exec-approvals.json, the Windows scheduled task file that starts it, and folder names. Never its
/// credentials, identity, sessions, state database or logs (never-read list). Every key used is from
/// https://docs.openclaw.ai (cited per key in docs/design-note.md §29):
/// gateway.bind / auth.mode / tailscale.mode (/gateway/config-gateway); tools.profile (/gateway/config-tools/tool-policy);
/// tools.exec.mode / security / ask (/tools/permission-modes, /tools/exec-approvals);
/// channels.&lt;provider&gt;.dmPolicy / groupPolicy (/gateway/config-channels/shared-policies);
/// agents.defaults.workspace (/gateway/config-agents); the "OpenClaw Gateway" task (/platforms/windows).
/// </summary>
public sealed class OpenClawScanner : IAgentScanner
{
    /// <summary>The scheduled task <c>openclaw gateway install</c> creates (docs: "schtasks /end /tn \"OpenClaw Gateway\"").</summary>
    public const string TaskName = "OpenClaw Gateway";

    private static readonly Dictionary<string, string> ChannelNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["whatsapp"] = "WhatsApp",
        ["telegram"] = "Telegram",
        ["discord"] = "Discord",
        ["slack"] = "Slack",
        ["signal"] = "Signal",
        ["imessage"] = "iMessage",
        ["instagram"] = "Instagram",
        ["msteams"] = "Microsoft Teams",
        ["matrix"] = "Matrix",
        ["mattermost"] = "Mattermost",
        ["googlechat"] = "Google Chat",
        ["line"] = "LINE",
    };

    /// <summary>Tool profiles that include group:runtime (exec, process, code_execution).</summary>
    private static readonly HashSet<string> ExecProfiles = new(StringComparer.OrdinalIgnoreCase) { "coding", "full" };

    private static readonly string[] ExecToolNames = ["exec", "bash", "process", "group:runtime", "code_execution"];

    public AgentKind Agent => AgentKind.OpenClaw;

    public AgentReport Scan(AgentScanContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var h = new AgentHelper(context, Agent, "OPENCLAW", "OpenClaw");
        var env = context.Environment;
        var state = env.OpenClawStateDir;
        var configPath = Path.Combine(state, "openclaw.json");

        using (var config = h.Load(configPath, ConfigFormat.Jsonc, ConfigScope.User, what: "OpenClaw settings"))
        {
            // The app's own tokens (a channel's botToken, the gateway token) live here by design (Advisor F8 step 3).
            for (var i = 0; i < h.Secrets.Count; i++)
            {
                if (string.Equals(h.Secrets[i].Location.Path, config?.Path ?? configPath, StringComparison.OrdinalIgnoreCase))
                {
                    h.Secrets[i] = h.Secrets[i] with { OwnSettings = true };
                }
            }

            if (config is not null)
            {
                Evaluate(h, config);
            }
        }

        Approvals(h, state);
        Autostart(h, env, context.Reader);
        Extensions(h, state, context.Reader);

        var version = h.ReadVersion(Path.Combine(env.AppData, "npm", "node_modules", "openclaw", "package.json"));
        return h.Report(version, h.Settings.GetValueOrDefault("exec.text") is { } exec ? $"OpenClaw {exec}." : null);
    }

    private static void Evaluate(AgentHelper h, LoadedConfig config)
    {
        var root = config.Root;
        var source = new FindingLocation(config.Path);

        // Gateway: who can reach it on the network.
        var gateway = root.Obj("gateway");
        var bind = gateway?.Str("bind") ?? "loopback";
        var auth = gateway?.Obj("auth")?.Str("mode");
        var tailscale = gateway?.Obj("tailscale")?.Str("mode") ?? "off";
        h.Settings.TryAdd("gateway.bind", DisplayText.Sanitize(bind, 20));
        h.Settings.TryAdd("gateway.auth", DisplayText.Sanitize(auth ?? "not set", 20));
        h.Settings.TryAdd("gateway.tailscale", DisplayText.Sanitize(tailscale, 20));
        var beyond = bind is not "loopback";
        var funnel = string.Equals(tailscale, "funnel", StringComparison.OrdinalIgnoreCase);
        var serve = string.Equals(tailscale, "serve", StringComparison.OrdinalIgnoreCase);
        if (beyond || funnel || serve)
        {
            var noAuth = string.Equals(auth, "none", StringComparison.OrdinalIgnoreCase);
            h.Add("GATEWAY-EXPOSED", noAuth || funnel ? Severity.High : Severity.Medium,
                funnel ? "OpenClaw's gateway can be reached from the internet" : "OpenClaw's gateway can be reached from other devices",
                source with { Key = beyond ? "/gateway/bind" : "/gateway/tailscale/mode" },
                (funnel ? "Tailscale Funnel publishes the gateway on the public internet." : beyond ? $"The gateway listens beyond this PC (bind: {DisplayText.Sanitize(bind, 20)})." : "Tailscale Serve shares the gateway with your tailnet.")
                    + (noAuth ? " It has no sign-in, so anyone who can reach it can use it." : " It asks for its token or password."),
                "Set gateway.bind to \"loopback\" and tailscale.mode to \"off\" unless you need to reach it from elsewhere, and keep its auth on.",
                $"bind {DisplayText.Sanitize(bind, 20)}, tailscale {DisplayText.Sanitize(tailscale, 20)}, auth {DisplayText.Sanitize(auth ?? "not set", 20)}");
        }

        // Command tools: whether it has them, and how it approves them.
        var tools = root.Obj("tools");
        var profile = tools?.Str("profile");
        var denied = tools?.Strings("deny", 200).Select(s => s.Value).Any(t => ExecToolNames.Contains(t, StringComparer.OrdinalIgnoreCase)) == true;
        var hasExec = !denied && (profile is null || ExecProfiles.Contains(profile));
        h.Settings.TryAdd("tools.profile", DisplayText.Sanitize(profile ?? "not set (no filtering)", 40));

        var exec = tools?.Obj("exec");
        var mode = hasExec ? ExecMode(exec?.Str("mode"), exec?.Str("security"), exec?.Str("ask")) : "off";
        h.Settings.TryAdd("exec", mode);
        h.Settings.TryAdd("exec.text", ExecText(mode));
        if (mode == "full")
        {
            h.Add("EXEC-FULL", Severity.High, "OpenClaw runs any command without asking", source with { Key = "/tools/exec" },
                "Its command tool needs no approved-list match and does not ask, so whoever can message it can have it run anything on this PC.",
                "Set tools.exec.mode to \"ask\" or \"allowlist\", or remove command tools with a tool profile such as \"messaging\".",
                $"profile {DisplayText.Sanitize(profile ?? "not set", 20)}, exec {mode}");
        }

        // Channels: who can message it.
        var channels = root.Obj("channels");
        var defaultGroup = channels?.Obj("defaults")?.Str("groupPolicy");
        var who = new List<string>();
        var summary = new List<string>();
        if (channels is { } list)
        {
            foreach (var channel in list.EnumerateObject().Where(c => c.Name != "defaults" && c.Value.ValueKind == JsonValueKind.Object))
            {
                if (channel.Value.Bool("enabled") == false)
                {
                    continue;
                }

                var name = ChannelNames.TryGetValue(channel.Name, out var known) ? known : DisplayText.Sanitize(channel.Name, 30);
                var dm = channel.Value.Str("dmPolicy") ?? "pairing";
                var group = channel.Value.Str("groupPolicy") ?? defaultGroup ?? "allowlist";
                var senders = channel.Value.Get("allowFrom") is { ValueKind: JsonValueKind.Array } from ? from.GetArrayLength() : 0;
                var groups = channel.Value.Get("groups") switch
                {
                    { ValueKind: JsonValueKind.Object } g => g.EnumerateObject().Count(),
                    { ValueKind: JsonValueKind.Array } g => g.GetArrayLength(),
                    _ => 0,
                };

                summary.Add($"{name}: messages {Dm(dm, senders)}, groups {Group(group, groups)}");
                var openDm = string.Equals(dm, "open", StringComparison.OrdinalIgnoreCase);
                var openGroup = string.Equals(group, "open", StringComparison.OrdinalIgnoreCase);
                if (!openDm && !openGroup)
                {
                    continue;
                }

                var reach = openGroup && openDm ? $"Anyone can message it on {name}, directly or in its groups"
                    : openGroup ? $"Anyone in the {name} groups it's in can message it{(groups > 0 ? $" ({groups} group{(groups == 1 ? string.Empty : "s")} set up)" : string.Empty)}"
                    : $"Anyone can message it directly on {name}";
                who.Add(reach);
                h.Add("CHANNEL-OPEN", hasExec && mode is not ("off" or "deny") ? Severity.High : Severity.Medium, $"Anyone can message OpenClaw on {name}",
                    source with { Key = $"/channels/{channel.Name}/{(openGroup ? "groupPolicy" : "dmPolicy")}" },
                    $"{reach}. " + (hasExec && mode is not ("off" or "deny") ? $"OpenClaw also {ExecText(mode)}, so someone you don't know can ask it to run commands on this PC." : "It has no command tools, so they can only chat with it."),
                    openGroup ? "Set groupPolicy to \"allowlist\" and list only the groups you mean." : "Set dmPolicy to \"pairing\" or \"allowlist\".",
                    $"dmPolicy {DisplayText.Sanitize(dm, 20)}, groupPolicy {DisplayText.Sanitize(group, 20)}");
            }
        }

        h.Settings.TryAdd("channels", summary.Count == 0 ? "none set up" : string.Join("; ", summary));
        if (who.Count > 0)
        {
            h.Settings.TryAdd("who", string.Join("; ", who));
        }

        if (root.Obj("agents")?.Obj("defaults")?.Str("workspace") is { } workspace)
        {
            h.Settings.TryAdd("workspace", DisplayText.Sanitize(workspace, 260));
        }

        var plugins = root.Obj("plugins")?.Strings("allow", 200).Count() ?? 0;
        h.Settings.TryAdd("plugins", plugins.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    /// <summary>
    /// tools.exec.mode is the current setting (deny, allowlist, ask, auto, full); the legacy security/ask pair maps
    /// onto it. Unset, the documented defaults are security "full" and ask "off" on a gateway host.
    /// </summary>
    internal static string ExecMode(string? mode, string? security, string? ask)
    {
        if (mode is "deny" or "allowlist" or "ask" or "auto" or "full")
        {
            return mode;
        }

        var sec = security ?? "full";
        var prompt = ask ?? "off";
        return sec switch
        {
            "deny" => "deny",
            "allowlist" => prompt switch { "on-miss" => "ask", "always" => "always", _ => "allowlist" },
            _ => prompt == "always" ? "always" : "full",
        };
    }

    internal static string ExecText(string mode) => mode switch
    {
        "off" => "has no command tools",
        "deny" => "has its command tool turned off",
        "allowlist" => "can run commands from an approved list without asking, and refuses the rest",
        "ask" => "can run commands from an approved list without asking, and asks you for others",
        "auto" => "can run commands from an approved list, and an automatic reviewer decides the rest",
        "always" => "asks you before every command",
        _ => "can run any command without asking",
    };

    private static string Dm(string policy, int senders) => policy switch
    {
        "open" => "from anyone",
        "allowlist" => senders == 1 ? "from 1 approved sender" : $"from {senders} approved senders",
        "disabled" => "turned off",
        _ => "from people you approve with a pairing code",
    };

    private static string Group(string policy, int groups) => policy switch
    {
        "open" => groups > 0 ? $"open ({groups} set up)" : "open",
        "disabled" => "turned off",
        _ => groups switch { 0 => "none approved", 1 => "only 1 approved group", _ => $"only {groups} approved groups" },
    };

    /// <summary>
    /// The legacy exec-approvals.json is read for its defaults only. Current versions keep approvals in the state
    /// database, which is never read; the docs say approvals can only tighten the config, never loosen it.
    /// </summary>
    private static void Approvals(AgentHelper h, string state)
    {
        using (var legacy = h.Load(Path.Combine(state, "exec-approvals.json"), ConfigFormat.Json, ConfigScope.User, what: "OpenClaw command approvals (legacy file)"))
        {
            if (legacy?.Root.Obj("defaults") is { } defaults)
            {
                h.Settings.TryAdd("approvals.defaults", $"security {DisplayText.Sanitize(defaults.Str("security") ?? "not set", 20)}, ask {DisplayText.Sanitize(defaults.Str("ask") ?? "not set", 20)}");
            }
        }

        var database = Path.Combine(state, "state", "openclaw.sqlite");
        if (h.Context.Reader.Resolve(database, ignoreNeverRead: true).Failure is null)
        {
            h.Add("EXEC-APPROVALS-DB", Severity.Info, "Some of OpenClaw's command approvals are kept where we don't look", new FindingLocation(database),
                "Newer OpenClaw versions keep the approved-command list in a database, which may also hold conversations, so it is never opened. Approvals there can only make it stricter than its settings, not looser.",
                "Run openclaw approvals list (or check the app) to see the approved commands.");
        }
    }

    /// <summary>
    /// Starts on its own: the scheduled task's own file in the Tasks folder (its owner may read it; XML, read as
    /// data with no DTDs or external entities), or a Startup-folder entry, the documented fallback.
    /// </summary>
    private static void Autostart(AgentHelper h, ScanEnvironment env, SafeFileReader reader)
    {
        var task = Path.Combine(env.WindowsDirectory, "System32", "Tasks", TaskName);
        var read = reader.ReadAll(task, 64 * 1024);
        string? how = null;
        if (read.IsOk && TaskTriggers(read.Content) is { } triggers)
        {
            how = triggers.Enabled ? triggers.Text : null;
        }

        var startup = Path.Combine(env.AppData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup");
        var entry = new SafeDirectoryLister(reader).Walk(startup, maxDepth: 0).Entries.FirstOrDefault(e => !e.IsDirectory && e.Name.Contains("openclaw", StringComparison.OrdinalIgnoreCase));
        how ??= entry is null ? null : "when you sign in";
        if (how is null)
        {
            return;
        }

        h.Settings.TryAdd("autostart", how);
        h.Add("AUTOSTART", Severity.Info, "OpenClaw starts on its own", new FindingLocation(read.IsOk ? task : entry!.FullPath),
            $"Its gateway starts {how}, in the background, so it is reachable on its channels whenever this PC is on.",
            "Nothing to change if you want it running. To stop it, run openclaw gateway uninstall.",
            read.IsOk ? $"Scheduled task \"{TaskName}\"" : "Startup folder entry");
    }

    internal static (bool Enabled, string Text)? TaskTriggers(ReadOnlyMemory<byte> bytes)
    {
        try
        {
            var text = Encoding.Unicode.GetPreamble().AsSpan().SequenceEqual(bytes.Span[..Math.Min(2, bytes.Length)])
                ? Encoding.Unicode.GetString(bytes.Span[2..])
                : Encoding.UTF8.GetString(bytes.Span).TrimStart('﻿');
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 256 * 1024 };
            using var stringReader = new StringReader(text);
            using var xml = XmlReader.Create(stringReader, settings);
            var doc = XDocument.Load(xml);
            var ns = doc.Root?.Name.Namespace ?? XNamespace.None;
            var enabled = !string.Equals(doc.Root?.Element(ns + "Settings")?.Element(ns + "Enabled")?.Value, "false", StringComparison.OrdinalIgnoreCase);
            var triggers = doc.Root?.Element(ns + "Triggers")?.Elements().Select(e => e.Name.LocalName).ToList() ?? [];
            var logon = triggers.Contains("LogonTrigger");
            var boot = triggers.Contains("BootTrigger");
            var when = logon && boot ? "when this PC starts and when you sign in" : boot ? "when this PC starts" : logon ? "when you sign in" : triggers.Count > 0 ? "on a schedule" : null;
            return when is null ? null : (enabled, when);
        }
        catch (XmlException)
        {
            return null;
        }
    }

    private static void Extensions(AgentHelper h, string state, SafeFileReader reader)
    {
        var extensions = new SafeDirectoryLister(reader).Walk(Path.Combine(state, "extensions"), maxDepth: 0).Entries.Where(e => e.IsDirectory).ToList();
        if (extensions.Count > 0)
        {
            h.Settings.TryAdd("extensions", string.Join(", ", extensions.Select(e => DisplayText.Sanitize(e.Name, 40))));
        }
    }
}
