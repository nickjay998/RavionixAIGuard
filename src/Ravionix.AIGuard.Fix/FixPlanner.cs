using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Risk;

namespace Ravionix.AIGuard.Fix;

/// <summary>
/// Decides whether a report item gets a one-click fix and builds it. Only the A-list of design note
/// section 22, and only in the files Claude Code honours the key from:
/// <list type="bullet">
/// <item>A1 <c>CC-MODE-BYPASS</c>: permissions.defaultMode "bypassPermissions" to "default", user settings only.</item>
/// <item>A2 <c>CC-SKIP-DANGER-PROMPT</c>: skipDangerousModePermissionPrompt true to false, user or local settings.</item>
/// <item>A3 <c>CC-HOOK-PLUGIN</c>: the plugin off in the user settings (true to false, or a new "id": false when
/// it is on by default); <c>CC-PLUGIN-ENABLED-PROJECT</c>: off for this user in the project's existing
/// settings.local.json (F2).</item>
/// <item>A4 <c>CC-MCP-PROJECT</c>, <c>CC-MCP-PROJECT-AUTO</c>: the server's name added to disabledMcpjsonServers in
/// the project's existing settings.local.json (F2).</item>
/// </list>
/// The hardening profile (B, F2) is not tied to an item: see <see cref="Hardening"/>. Everything else gets no button. The planner reads nothing from disk; the writer checks the file again.
/// </summary>
public static partial class FixPlanner
{
    public const string RestartNote = "Claude Code sessions that are already open may keep the old setting until you restart them.";

    private static readonly DiagnosticKind[] Blocking = [DiagnosticKind.DuplicateKey, DiagnosticKind.Truncated, DiagnosticKind.InvisibleCharacters, DiagnosticKind.WrongType];

    /// <summary>The rules that can get a one-click fix. Items with any other rule have no fix section.</summary>
    public static IReadOnlySet<string> Rules { get; } = new HashSet<string>(["CC-MODE-BYPASS", "CC-SKIP-DANGER-PROMPT", "CC-HOOK-PLUGIN", "CC-PLUGIN-ENABLED-PROJECT", "CC-MCP-PROJECT", "CC-MCP-PROJECT-AUTO", "CC-RULE-ALLOW-PROJECT", "CC-HOOK-PROJECT", "CC-HOOK-SESSIONSTART-PROJECT", "CC-HOOK-DOWNLOAD-EXEC", .. Core.Secrets.ReadableSecrets.DenyFixRules], StringComparer.Ordinal);

    public static FixOffer? For(RiskItem item, ClaudeScanModel model)
    {
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(model);

        var paths = item.Sources.Select(s => s.Location.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var offer = item.RuleId switch
        {
            "CC-MODE-BYPASS" => Bypass(model, paths),
            "CC-SKIP-DANGER-PROMPT" => SkipPrompt(model, paths),
            "CC-HOOK-PLUGIN" => PluginOff(model, paths),
            "CC-PLUGIN-ENABLED-PROJECT" => ProjectPluginOff(model, item),
            "CC-MCP-PROJECT" or "CC-MCP-PROJECT-AUTO" => McpServerOff(model, item),
            "CC-RULE-ALLOW-PROJECT" => AllowRemoval(model, item),
            _ when ProjectHookRules.Contains(item.RuleId) && item.Project is not null => HookRemoval(model, item),
            _ when Core.Secrets.ReadableSecrets.DenyFixRules.Contains(item.RuleId) && item.Severity > Severity.Info => DenyRead(model, item),
            _ when item.RuleId.StartsWith("SEC-", StringComparison.Ordinal) && item.Sources.Any(s => s.Location.Key?.StartsWith("/permissions/", StringComparison.Ordinal) == true) => TokenRemoval(model, item),
            _ => null,
        };

        // Values are never secrets, but a hostile plugin id could be shaped like one; then there is no fix.
        if (offer?.Plan is { } plan && FixSecrets.AnyIn([plan.KeyPath, plan.OldJson, plan.NewJson, .. plan.Inserts.SelectMany(i => new[] { i.KeyPath, i.ValueJson })]))
        {
            return FixOffer.No("This setting's name looks like it holds a key, so the app will not copy it into its undo list. Change it by hand.");
        }

        return offer;
    }

    private static FixOffer Bypass(ClaudeScanModel model, HashSet<string> paths)
    {
        var doc = model.User;
        if (doc?.DefaultMode is not { Value: "bypassPermissions" } mode || !paths.Contains(doc.Source.Path))
        {
            return FromManaged(model, paths)
                ?? FixOffer.No("Only your own settings file (~/.claude/settings.json) gets a one-click fix for this. Change this file by hand.");
        }

        return Usable(doc) ?? new FixOffer(new FixPlan
        {
            RuleId = "CC-MODE-BYPASS",
            Title = "Make Claude Code ask first again",
            FilePath = doc.Source.Path,
            Scope = doc.Source.Scope,
            KeyPath = mode.Key,
            SettingName = "permissions.defaultMode",
            OldJson = "\"bypassPermissions\"",
            NewJson = "\"default\"",
            ExpectedSha256 = doc.Source.ContentSha256!,
            Notes =
            [
                "Claude Code will ask before running commands and editing files again.",
                "Starting Claude Code with --permission-mode bypassPermissions or --dangerously-skip-permissions still skips the prompts for that one session.",
                RestartNote,
            ],
        }, null);
    }

    private static FixOffer SkipPrompt(ClaudeScanModel model, HashSet<string> paths)
    {
        var candidates = LocalDocuments(model).Prepend(model.User).OfType<ClaudeSettingsDocument>().ToList();
        var doc = candidates.FirstOrDefault(d => d.SkipDangerousModePermissionPrompt?.Value == true && paths.Contains(d.Source.Path));
        if (doc is null)
        {
            if (FromManaged(model, paths) is { } managed)
            {
                return managed;
            }

            return model.Projects.Any(p => p.Shared is { } shared && paths.Contains(shared.Source.Path))
                ? FixOffer.No("Claude Code ignores this setting in a project's shared .claude/settings.json, so it has no effect there. Remove the line by hand.")
                : FixOffer.No("This file does not get a one-click fix. Change it by hand.");
        }

        var setting = doc.SkipDangerousModePermissionPrompt!;
        var others = model.UserChain.Concat(LocalDocuments(model))
            .Where(d => !ReferenceEquals(d, doc) && d.SkipDangerousModePermissionPrompt?.Value == true)
            .Select(d => $"Another file still sets it to true, so the warning stays off until that changes too: {d.Source.Path}");

        return Usable(doc) ?? new FixOffer(new FixPlan
        {
            RuleId = "CC-SKIP-DANGER-PROMPT",
            Title = "Bring back Claude Code's safety warning",
            FilePath = doc.Source.Path,
            Scope = doc.Source.Scope,
            KeyPath = setting.Key,
            SettingName = "skipDangerousModePermissionPrompt",
            OldJson = "true",
            NewJson = "false",
            ExpectedSha256 = doc.Source.ContentSha256!,
            Notes =
            [
                .. others,
                "Claude Code writes true here again if you accept the bypass-mode warning and ask not to see it again.",
                RestartNote,
            ],
        }, null);
    }

    private static FixOffer PluginOff(ClaudeScanModel model, HashSet<string> paths)
    {
        var ids = model.PluginHooks
            .Where(h => paths.Contains(h.Source.Path))
            .Select(h => h.Source.PluginId)
            .OfType<string>()
            .Distinct(StringComparer.Ordinal)
            .ToList();

        if (ids.Count != 1)
        {
            return FixOffer.No("The plugin could not be identified from this finding. Turn it off in Claude Code with /plugin.");
        }

        var id = ids[0];
        if (ManagedPlugin(model, id) is { } managed)
        {
            return managed;
        }

        var user = model.User;
        if (user is null)
        {
            return FixOffer.No("You have no Claude Code settings file (~/.claude/settings.json) for the app to add to. Turn the plugin off in Claude Code with /plugin.");
        }

        var stillOn = model.Projects
            .Where(p => !p.IsUserHome && p.Documents.Any(d => d.EnabledPlugins.Any(e => string.Equals(e.Value, id, StringComparison.Ordinal))))
            .Select(p => $"It stays on in {p.Root}, because that project's settings turn it on.");

        List<string> notes =
        [
            "The plugin stays installed. It turns off in every project unless a project's own settings turn it on.",
            .. stillOn,
            .. SyncedNote(id),
            "Open Claude Code sessions keep the plugin until you run /reload-plugins or restart them.",
        ];

        var entry = user.EnabledPlugins.FirstOrDefault(p => string.Equals(p.Value, id, StringComparison.Ordinal));
        if (entry is not null)
        {
            return Usable(user) ?? new FixOffer(new FixPlan
            {
                RuleId = "CC-HOOK-PLUGIN",
                Title = $"Turn off the plugin {id}",
                FilePath = user.Source.Path,
                Scope = user.Source.Scope,
                KeyPath = entry.Key,
                SettingName = $"enabledPlugins[\"{id}\"]",
                OldJson = "true",
                NewJson = "false",
                ExpectedSha256 = user.Source.ContentSha256!,
                Notes = notes,
            }, null);
        }

        // Not listed anywhere the user controls (on by default, or synced): add "id": false to the user's own file,
        // which outranks the plugin's default (https://code.claude.com/docs/en/plugins/loading).
        return Usable(user) ?? new FixOffer(PluginInsert("CC-HOOK-PLUGIN", user, id, notes), null);
    }

    /// <summary>
    /// A3 for a project that turns a plugin on (F2): turn it off for this user only, in the project's
    /// .claude/settings.local.json, which outranks the shared file. That is what Claude Code's own
    /// "Disable for me" does (https://code.claude.com/docs/en/discover-plugins). The shared file is never changed,
    /// and a missing local file is never created (Claude Code git-ignores it when it creates it; we would not).
    /// </summary>
    private static FixOffer ProjectPluginOff(ClaudeScanModel model, RiskItem item)
    {
        var source = item.Sources.FirstOrDefault(s => s.Location.Key is not null && s.Location.Key.StartsWith("/enabledPlugins/", StringComparison.Ordinal));
        var segments = source?.Location.Key is { } key ? JsonValueLocator.Segments(key) : null;
        var project = source is null ? null : model.Projects.FirstOrDefault(p => !p.IsUserHome && p.Documents.Any(d => string.Equals(d.Source.Path, source.Location.Path, StringComparison.OrdinalIgnoreCase)));
        if (segments is not { Count: 2 } || project is null)
        {
            return FixOffer.No("The plugin could not be identified from this finding. Turn it off in Claude Code with /plugin.");
        }

        var id = segments[1];
        if (ManagedPlugin(model, id) is { } managed)
        {
            return managed;
        }

        List<string> notes =
        [
            "Only you are affected, and only in this project. The shared .claude/settings.json is not changed.",
            .. SyncedNote(id),
            "Open Claude Code sessions keep the plugin until you run /reload-plugins or restart them.",
        ];

        var local = project.Local;
        if (local is not null && string.Equals(local.Source.Path, source!.Location.Path, StringComparison.OrdinalIgnoreCase))
        {
            var entry = local.EnabledPlugins.First(p => string.Equals(p.Value, id, StringComparison.Ordinal));
            return Usable(local) ?? new FixOffer(new FixPlan
            {
                RuleId = item.RuleId,
                Title = $"Turn off the plugin {id} for you in this project",
                FilePath = local.Source.Path,
                Scope = local.Source.Scope,
                KeyPath = entry.Key,
                SettingName = $"enabledPlugins[\"{id}\"]",
                OldJson = "true",
                NewJson = "false",
                ExpectedSha256 = local.Source.ContentSha256!,
                Notes = notes,
            }, null);
        }

        if (local is null)
        {
            return FixOffer.No("This project has no .claude/settings.local.json for the app to add to. In Claude Code, run /plugin, choose Uninstall on this plugin and press y (\"Disable for me\"): Claude Code creates that file and keeps it out of git.");
        }

        if (local.DisabledPlugins.Any(p => string.Equals(p.Value, id, StringComparison.Ordinal)))
        {
            return FixOffer.No("It is already turned off for you in this project's .claude/settings.local.json.");
        }

        if (local.EnabledPlugins.Any(p => string.Equals(p.Value, id, StringComparison.Ordinal)))
        {
            return FixOffer.No("This project's .claude/settings.local.json also turns it on. Use the fix on that file's finding.");
        }

        return Usable(local) ?? new FixOffer(PluginInsert(item.RuleId, local, id, notes) with { Title = $"Turn off the plugin {id} for you in this project" }, null);
    }

    /// <summary>
    /// A4 (F2): keep one server from a project's .mcp.json from loading for this user, by adding its name to
    /// disabledMcpjsonServers in the project's existing .claude/settings.local.json. Claude Code rejects a
    /// server listed there "in every permission mode" (https://code.claude.com/docs/en/mcp). The shared .mcp.json
    /// is not changed, and a missing local file is never created.
    /// </summary>
    private static FixOffer McpServerOff(ClaudeScanModel model, RiskItem item)
    {
        var source = item.Sources.FirstOrDefault(s =>
            s.Location.Path.EndsWith(".mcp.json", StringComparison.OrdinalIgnoreCase)
            && s.Location.Key is not null && s.Location.Key.StartsWith("/mcpServers/", StringComparison.Ordinal));
        var segments = source?.Location.Key is { } key ? JsonValueLocator.Segments(key) : null;
        var project = source is null ? null : model.Projects.FirstOrDefault(p => !p.IsUserHome && p.McpFileServers.Any(s => string.Equals(s.Source.Path, source.Location.Path, StringComparison.OrdinalIgnoreCase)));
        if (segments is not { Count: 2 } || project is null)
        {
            return FixOffer.No("Only a server in a project's .mcp.json gets a one-click fix. Turn this one off in Claude Code with /mcp.");
        }

        var name = segments[1];
        var local = project.Local;
        if (local is null)
        {
            return FixOffer.No("This project has no .claude/settings.local.json for the app to add to. Turn the server off in Claude Code with /mcp, which keeps its configuration.");
        }

        if (local.DisabledMcpjsonServers.Any(s => string.Equals(s.Value, name, StringComparison.Ordinal)))
        {
            return FixOffer.No("It is already turned off for you in this project's .claude/settings.local.json.");
        }

        return Usable(local) ?? new FixOffer(new FixPlan
        {
            RuleId = item.RuleId,
            Title = $"Stop the project's tool server \"{name}\" loading for you",
            FilePath = local.Source.Path,
            Scope = local.Source.Scope,
            KeyPath = "/disabledMcpjsonServers",
            SettingName = "disabledMcpjsonServers",
            Inserts = [new FixInsert(InsertKind.Item, "/disabledMcpjsonServers", JsonInserter.Quote(name), $"disabledMcpjsonServers: {JsonInserter.Quote(name)}")],
            ExpectedSha256 = local.Source.ContentSha256!,
            Notes =
            [
                "Claude Code will not start this server for you in this project, in any permission mode. The shared .mcp.json is not changed.",
                RestartNote,
            ],
        }, null);
    }

    /// <summary>
    /// F13: a deny rule so Claude Code's file tools can't open a credential file or an SSH key, added to the user's
    /// own ~/.claude/settings.json like the hardening profile. The secret file itself is never touched; undo removes
    /// exactly the added line. https://code.claude.com/docs/en/permissions (Read rules).
    /// </summary>
    private static FixOffer DenyRead(ClaudeScanModel model, RiskItem item)
    {
        var user = model.User;
        if (user is null)
        {
            return FixOffer.No("You have no Claude Code settings file (~/.claude/settings.json) for the app to add the rule to. Add it by hand.");
        }

        if (Usable(user) is { } unusable)
        {
            return unusable;
        }

        var path = item.Sources[0].Location.Path;
        if (Core.Secrets.ClaudeReadRules.Blocking(model.AppliedChain.SelectMany(d => d.Rules), path, model.Environment) is { } already)
        {
            return FixOffer.No($"Claude Code is already blocked from reading this file by {already.Text}.");
        }

        var rule = Core.Secrets.ReadableSecrets.DenyRuleFor(item.RuleId, path, model.Environment);
        return new FixOffer(new FixPlan
        {
            RuleId = item.RuleId,
            Title = "Stop Claude Code reading this file",
            FilePath = user.Source.Path,
            Scope = user.Source.Scope,
            KeyPath = "/permissions/deny",
            SettingName = "permissions.deny",
            Inserts = [new FixInsert(InsertKind.Item, "/permissions/deny", JsonInserter.Quote(rule), $"permissions.deny: {JsonInserter.Quote(rule)}")],
            ExpectedSha256 = user.Source.ContentSha256!,
            Notes =
            [
                "Claude Code's file tools won't open it, in every project. The file itself is not changed.",
                "Other AI agents are not affected, and a shell command can still read it unless you also use Claude Code's sandbox.",
                RestartNote,
            ],
        }, null);
    }

    /// <summary>The deny rules the hardening profile adds (https://code.claude.com/docs/en/permissions, checked 2026-10-10).</summary>
    public static IReadOnlyList<string> HardeningDenyRules { get; } = ["Read(~/.ssh/**)", "Read(~/.aws/**)", "Read(//**/.env)"];

    /// <summary>
    /// B, the hardening profile (F2): opt-in, additive lines in the user's own ~/.claude/settings.json only.
    /// Nothing already in the file changes; a line that is already there is skipped. Undo removes exactly what
    /// was added. disableAutoMode stays out until the docs agree where it lives (design note section 22).
    /// </summary>
    public static FixOffer Hardening(ClaudeScanModel model, bool blockSkillShell)
    {
        ArgumentNullException.ThrowIfNull(model);

        var user = model.User;
        if (user is null)
        {
            return FixOffer.No("You have no Claude Code settings file (~/.claude/settings.json) for the app to add to.");
        }

        if (Usable(user) is { } unusable)
        {
            return unusable;
        }

        var inserts = new List<FixInsert>();
        var notes = new List<string>();

        if (user.DisableBypassPermissionsMode is null)
        {
            inserts.Add(new FixInsert(InsertKind.Member, "/permissions/disableBypassPermissionsMode", "\"disable\"", "permissions.disableBypassPermissionsMode: \"disable\"  (Claude Code will not enter bypass mode)"));
        }
        else if (user.DisableBypassPermissionsMode.Value != "disable")
        {
            notes.Add("Your file already has permissions.disableBypassPermissionsMode with another value; it is left as it is.");
        }

        foreach (var rule in HardeningDenyRules.Where(r => !user.Rules.Any(x => x.List == RuleList.Deny && string.Equals(x.Text, r, StringComparison.Ordinal))))
        {
            inserts.Add(new FixInsert(InsertKind.Item, "/permissions/deny", JsonInserter.Quote(rule), $"permissions.deny: {JsonInserter.Quote(rule)}"));
        }

        if (blockSkillShell)
        {
            if (user.DisableSkillShellExecution is null)
            {
                inserts.Add(new FixInsert(InsertKind.Member, "/disableSkillShellExecution", "true", "disableSkillShellExecution: true  (skills and custom commands cannot run inline shell)"));
            }
            else if (user.DisableSkillShellExecution.Value != true)
            {
                notes.Add("Your file already has disableSkillShellExecution set to false; it is left as it is.");
            }
        }

        if (inserts.Count == 0)
        {
            return FixOffer.No("Your settings already have every line of the hardening profile.");
        }

        notes.Add("Deny rules win over allow rules from any settings file, so these also cover projects that allow more.");
        notes.Add("Deny rules stop Claude's file tools; a shell command can still read these files unless you also use Claude Code's sandbox.");
        notes.Add(RestartNote);

        return new FixOffer(new FixPlan
        {
            RuleId = "HARDENING",
            Title = "Harden your Claude Code settings",
            FilePath = user.Source.Path,
            Scope = user.Source.Scope,
            KeyPath = inserts[0].KeyPath,
            SettingName = "hardening profile",
            Inserts = inserts,
            ExpectedSha256 = user.Source.ContentSha256!,
            Notes = notes,
        }, null);
    }

    private static FixPlan PluginInsert(string ruleId, ClaudeSettingsDocument doc, string id, IReadOnlyList<string> notes) => new()
    {
        RuleId = ruleId,
        Title = $"Turn off the plugin {id}",
        FilePath = doc.Source.Path,
        Scope = doc.Source.Scope,
        KeyPath = Core.Json.JsonPointer.Of("enabledPlugins", id),
        SettingName = $"enabledPlugins[\"{id}\"]",
        Inserts = [new FixInsert(InsertKind.Member, Core.Json.JsonPointer.Of("enabledPlugins", id), "false", $"enabledPlugins: {JsonInserter.Quote(id)}: false")],
        ExpectedSha256 = doc.Source.ContentSha256!,
        Notes = notes,
    };

    private static FixOffer? ManagedPlugin(ClaudeScanModel model, string id) =>
        model.Managed.Concat(model.UserPolicyApplied ? [model.UserPolicy!] : []).Any(d => Lists(d, id))
            ? FixOffer.No("Your organisation's managed settings control this plugin, so it can't be turned off here.")
            : null;

    /// <summary>A plugin the organisation marks as required on claude.ai loads whatever the settings say; that is not visible offline.</summary>
    private static IEnumerable<string> SyncedNote(string id) =>
        id.EndsWith("@synced", StringComparison.Ordinal)
            ? ["If your organisation marks this plugin as required on claude.ai, Claude Code keeps it on whatever this file says."]
            : [];

    /// <summary>Why a settings document cannot be edited safely, or null when it can.</summary>
    private static FixOffer? Usable(ClaudeSettingsDocument doc)
    {
        if (doc.Source.ContentSha256 is null)
        {
            return FixOffer.No("The scan did not record this file's contents, so the app cannot tell whether it changed. Change it by hand.");
        }

        if (doc.Source.Lenient)
        {
            return FixOffer.No("The file has comments or trailing commas, which Claude Code rejects. Fix the file by hand first.");
        }

        var problem = doc.Diagnostics.FirstOrDefault(d => Blocking.Contains(d.Kind));
        return problem is null ? null : FixOffer.No(problem.Kind switch
        {
            DiagnosticKind.DuplicateKey => "A setting appears more than once in this file, so it is unclear which copy Claude Code uses. The app will not edit it; change it by hand.",
            DiagnosticKind.InvisibleCharacters => "The file holds invisible characters, so the app will not edit it. Check it by hand.",
            _ => "Part of this file could not be read cleanly, so the app will not edit it. Change it by hand.",
        });
    }

    private static FixOffer? FromManaged(ClaudeScanModel model, HashSet<string> paths) =>
        model.Managed.Concat(model.UserPolicy is null ? [] : [model.UserPolicy]).Any(d => paths.Contains(d.Source.Path))
            ? FixOffer.No("Your organisation sets this, so only your administrator can change it.")
            : null;

    private static IEnumerable<ClaudeSettingsDocument> LocalDocuments(ClaudeScanModel model) =>
        model.Projects.Where(p => !p.IsUserHome).Select(p => p.Local).OfType<ClaudeSettingsDocument>();

    private static bool Lists(ClaudeSettingsDocument doc, string id) =>
        doc.EnabledPlugins.Concat(doc.DisabledPlugins).Any(p => string.Equals(p.Value, id, StringComparison.Ordinal));
}
