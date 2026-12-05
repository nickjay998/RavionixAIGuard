using System.Text.Json;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Core.ClaudeCode;

/// <summary>
/// Reads one Claude Code settings object (a settings file, a managed file or the registry JSON) into a
/// <see cref="ClaudeSettingsDocument"/>.
/// <para>
/// Hostile-input rules: nothing is bound by reflection; every value is type-checked and a wrong type
/// becomes a diagnostic, not an exception; lists are capped; duplicate keys are reported and all
/// occurrences are read, so a value hidden behind a later duplicate is never missed (fail-safe); and
/// unknown keys are reported rather than ignored, because a new key may be a new permission.
/// Schema: https://code.claude.com/docs/en/settings, /permissions, /hooks (checked 2026-10-08).
/// </para>
/// </summary>
public static class ClaudeSettingsParser
{
    /// <summary>Top-level keys from the settings reference. Unknown keys are reported as Info.</summary>
    private static readonly HashSet<string> KnownTopLevel = new(StringComparer.Ordinal)
    {
        "$schema", "apiKeyHelper", "autoUpdatesChannel", "awsAuthRefresh", "awsCredentialExport", "cleanupPeriodDays",
        "companyAnnouncements", "env", "forceLoginMethod", "forceLoginOrgUUID", "hooks", "includeCoAuthoredBy",
        "includeGitInstructions", "model", "otelHeadersHelper", "outputStyle", "permissions", "statusLine",
        "enableAllProjectMcpServers", "enabledMcpjsonServers", "disabledMcpjsonServers", "allowedMcpServers",
        "deniedMcpServers", "allowManagedMcpServersOnly", "allowManagedHooksOnly", "allowManagedPermissionRulesOnly",
        "disableAllHooks", "sandbox", "enabledPlugins", "extraKnownMarketplaces", "strictKnownMarketplaces",
        "skipDangerousModePermissionPrompt", "spinnerTipsEnabled", "alwaysThinkingEnabled", "fallbackModel",
        "modelPicker", "availableModels", "modelSettings", "minimumVersion", "theme", "language", "effortLevel",
        "attribution", "respectGitignore", "showTurnDuration", "autoMemoryEnabled", "plansDirectory",
        "feedbackSurveyRate", "voiceEnabled", "prefersReducedMotion", "subagentStatusLine", "fileSuggestion",
        "spinnerVerbs", "terminalProgressBarEnabled", "autoUpdates", "outputStyles", "teammateMode",
        "disableSkillShellExecution", "disableAutoMode", "managedSourcesBehavior", "wslInheritsWindowsSettings",
    };

    /// <summary>
    /// F27d: the two managed-settings control keys. Every other key is a policy key, and a managed source with none of
    /// them is passed over (code.claude.com/docs/en/managed-settings, checked 2026-10-29).
    /// </summary>
    private static readonly string[] ControlKeys = ["managedSourcesBehavior", "wslInheritsWindowsSettings"];

    private static readonly HashSet<string> KnownPermissionKeys = new(StringComparer.Ordinal)
    {
        "allow", "ask", "deny", "defaultMode", "additionalDirectories", "disableBypassPermissionsMode", "disableAutoMode",
    };

    /// <summary>Settings keys whose value is a command Claude Code runs.</summary>
    private static readonly string[] HelperCommandKeys = ["apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"];

    /// <summary>Hook events from the hooks reference. Others are reported, since a new event may run at a new moment.</summary>
    public static readonly IReadOnlySet<string> KnownHookEvents = new HashSet<string>(StringComparer.Ordinal)
    {
        "SessionStart", "Setup", "UserPromptSubmit", "UserPromptExpansion", "PreToolUse", "PermissionRequest",
        "PermissionDenied", "PostToolUse", "PostToolUseFailure", "PostToolBatch", "Notification", "MessageDisplay",
        "SubagentStart", "SubagentStop", "TaskCreated", "TaskCompleted", "Stop", "StopFailure", "TeammateIdle",
        "InstructionsLoaded", "ConfigChange", "CwdChanged", "DirectoryAdded", "FileChanged", "WorktreeCreate",
        "WorktreeRemove", "PreCompact", "PostCompact", "PreModelSwitch", "PostModelSwitch", "Elicitation",
        "ElicitationResult", "SessionEnd",
    };

    public static ClaudeSettingsDocument Parse(JsonElement root, SettingsSource source, int maxListItems)
    {
        ArgumentNullException.ThrowIfNull(source);

        var doc = new ClaudeSettingsDocument(source);
        if (root.ValueKind != JsonValueKind.Object)
        {
            doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, string.Empty, "The settings are not a JSON object."));
            return doc;
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var property in root.EnumerateObject())
        {
            var name = property.Name;
            var keyPath = JsonPointer.Of(name);
            var value = property.Value;

            if (value.ValueKind != JsonValueKind.Null && !ControlKeys.Contains(name, StringComparer.Ordinal))
            {
                doc.HasPolicyKey = true;
            }

            if (!seen.Add(name))
            {
                doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.DuplicateKey, keyPath, "This key appears more than once. Every copy was read; Claude Code uses the last."));
            }

            switch (name)
            {
                case "permissions":
                    ParsePermissions(doc, value, keyPath, maxListItems);
                    break;
                case "hooks":
                    ParseHooks(doc, value, keyPath, maxListItems);
                    break;
                case "env":
                    ParseEnv(doc.Env, doc.Diagnostics, value, source, keyPath, maxListItems);
                    break;
                case "statusLine":
                    if (value.ValueKind == JsonValueKind.Object && value.TryGetProperty("command", out var statusCommand))
                    {
                        AddHelper(doc, "statusLine.command", statusCommand, JsonPointer.Append(keyPath, "command"));
                    }

                    break;
                case "disableAllHooks":
                    doc.DisableAllHooks = Bool(doc, value, keyPath) ?? doc.DisableAllHooks;
                    break;
                case "allowManagedHooksOnly":
                    doc.AllowManagedHooksOnly = Bool(doc, value, keyPath) ?? doc.AllowManagedHooksOnly;
                    break;
                case "allowManagedPermissionRulesOnly":
                    doc.AllowManagedPermissionRulesOnly = Bool(doc, value, keyPath) ?? doc.AllowManagedPermissionRulesOnly;
                    break;
                case "allowManagedMcpServersOnly":
                    doc.AllowManagedMcpServersOnly = Bool(doc, value, keyPath) ?? doc.AllowManagedMcpServersOnly;
                    break;
                case "enableAllProjectMcpServers":
                    doc.EnableAllProjectMcpServers = Bool(doc, value, keyPath) ?? doc.EnableAllProjectMcpServers;
                    break;
                case "disableAutoMode":
                    // The settings-reference index lists it top-level; the permissions page shows it under
                    // "permissions" (both checked 2026-10-10). Either place counts, fail-safe (F3).
                    doc.DisableAutoMode = String(doc, value, keyPath) ?? doc.DisableAutoMode;
                    break;
                case "managedSourcesBehavior":
                    doc.ManagedSourcesBehavior = String(doc, value, keyPath) ?? doc.ManagedSourcesBehavior;
                    break;
                case "disableSkillShellExecution":
                    doc.DisableSkillShellExecution = Bool(doc, value, keyPath) ?? doc.DisableSkillShellExecution;
                    break;
                case "skipDangerousModePermissionPrompt":
                    doc.SkipDangerousModePermissionPrompt = Bool(doc, value, keyPath) ?? doc.SkipDangerousModePermissionPrompt;
                    break;
                case "enabledMcpjsonServers":
                    StringList(doc, value, keyPath, doc.EnabledMcpjsonServers, maxListItems);
                    break;
                case "disabledMcpjsonServers":
                    StringList(doc, value, keyPath, doc.DisabledMcpjsonServers, maxListItems);
                    break;
                case "enabledPlugins":
                    ParseEnabledPlugins(doc, value, keyPath, maxListItems);
                    break;
                case "extraKnownMarketplaces":
                    if (value.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var marketplace in value.EnumerateObject().Take(maxListItems))
                        {
                            doc.ExtraKnownMarketplaces.Add(new Located<string>(DisplayText.Sanitize(marketplace.Name, 128), source, JsonPointer.Append(keyPath, marketplace.Name)));
                        }
                    }

                    break;
                case "sandbox":
                    if (value.ValueKind == JsonValueKind.Object && value.TryGetProperty("enabled", out var enabled))
                    {
                        doc.SandboxEnabled = Bool(doc, enabled, JsonPointer.Append(keyPath, "enabled"));
                    }

                    break;
                default:
                    if (Array.IndexOf(HelperCommandKeys, name) >= 0)
                    {
                        AddHelper(doc, name, value, keyPath);
                    }
                    else if (!KnownTopLevel.Contains(name))
                    {
                        doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.UnknownKey, keyPath, DisplayText.Sanitize(name, 128)));
                    }

                    break;
            }
        }

        var budget = MaxNestedDuplicates;
        NestedDuplicates(root, string.Empty, doc.Diagnostics, depth: 0, ref budget);
        return doc;
    }

    /// <summary>At most this many nested duplicate keys are reported per file.</summary>
    private const int MaxNestedDuplicates = 100;

    /// <summary>
    /// Duplicate names inside nested objects ("permissions", "hooks", "env", "enabledPlugins" and the rest).
    /// The top level is checked above; this finds the same trick one level down, such as two
    /// "defaultMode" keys inside "permissions" (design note section 7, "Deceiving the verdict"; F2).
    /// </summary>
    private static void NestedDuplicates(JsonElement element, string keyPath, List<ParseDiagnostic> diagnostics, int depth, ref int budget)
    {
        if (depth > 64 || budget <= 0)
        {
            return;
        }

        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                var seen = new HashSet<string>(StringComparer.Ordinal);
                foreach (var property in element.EnumerateObject())
                {
                    var path = JsonPointer.Append(keyPath, property.Name);
                    if (depth > 0 && !seen.Add(property.Name))
                    {
                        if (--budget < 0)
                        {
                            return;
                        }

                        diagnostics.Add(new ParseDiagnostic(DiagnosticKind.DuplicateKey, path, "This key appears more than once in the same object. Every copy was read; Claude Code uses the last."));
                    }

                    NestedDuplicates(property.Value, path, diagnostics, depth + 1, ref budget);
                }

                break;
            case JsonValueKind.Array:
                var index = 0;
                foreach (var item in element.EnumerateArray())
                {
                    NestedDuplicates(item, JsonPointer.Append(keyPath, index.ToString(System.Globalization.CultureInfo.InvariantCulture)), diagnostics, depth + 1, ref budget);
                    index++;
                }

                break;
        }
    }

    /// <summary>Parses an <c>env</c> object. Shared with the MCP parser. Values are masked here and never kept.</summary>
    internal static void ParseEnv(List<EnvEntry> target, List<ParseDiagnostic> diagnostics, JsonElement value, SettingsSource source, string keyPath, int maxListItems)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, keyPath, "Expected an object of environment variables."));
            return;
        }

        var count = 0;
        foreach (var variable in value.EnumerateObject())
        {
            if (++count > maxListItems)
            {
                diagnostics.Add(new ParseDiagnostic(DiagnosticKind.Truncated, keyPath, $"More than {maxListItems} variables; the rest were not read."));
                break;
            }

            var itemPointer = JsonPointer.Append(keyPath, variable.Name);
            var name = DisplayText.Sanitize(variable.Name, 128);

            string? raw = variable.Value.ValueKind switch
            {
                JsonValueKind.String => variable.Value.GetString(),
                JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => variable.Value.GetRawText(),
                _ => null,
            };

            if (raw is null)
            {
                diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, itemPointer, "Expected a string value."));
                continue;
            }

            var isReference = SecretMasker.IsPureVariableReference(raw);
            var display = SecretMasker.MaskEnvValue(variable.Name, raw);

            // Kept only for names whose value is the finding and is not a secret, with URL credentials masked.
            string? inspectable = !isReference && SecretMasker.IsShowableEnvName(variable.Name) ? display : null;

            target.Add(new EnvEntry(name, display, isReference, raw.Length == 0, inspectable, source, itemPointer));
        }
    }

    private static void ParsePermissions(ClaudeSettingsDocument doc, JsonElement value, string keyPath, int maxListItems)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, keyPath, "Expected an object."));
            return;
        }

        foreach (var property in value.EnumerateObject())
        {
            var p = JsonPointer.Append(keyPath, property.Name);
            switch (property.Name)
            {
                case "allow":
                    Rules(doc, property.Value, p, RuleList.Allow, maxListItems);
                    break;
                case "ask":
                    Rules(doc, property.Value, p, RuleList.Ask, maxListItems);
                    break;
                case "deny":
                    Rules(doc, property.Value, p, RuleList.Deny, maxListItems);
                    break;
                case "defaultMode":
                    doc.DefaultMode = String(doc, property.Value, p) ?? doc.DefaultMode;
                    break;
                case "disableBypassPermissionsMode":
                    doc.DisableBypassPermissionsMode = String(doc, property.Value, p) ?? doc.DisableBypassPermissionsMode;
                    break;
                case "disableAutoMode":
                    doc.DisableAutoMode = String(doc, property.Value, p) ?? doc.DisableAutoMode;
                    break;
                case "additionalDirectories":
                    StringList(doc, property.Value, p, doc.AdditionalDirectories, maxListItems);
                    break;
                default:
                    if (!KnownPermissionKeys.Contains(property.Name))
                    {
                        doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.UnknownKey, p, DisplayText.Sanitize(property.Name, 128)));
                    }

                    break;
            }
        }
    }

    private static void Rules(ClaudeSettingsDocument doc, JsonElement value, string keyPath, RuleList list, int maxListItems)
    {
        var items = new List<Located<string>>();
        StringList(doc, value, keyPath, items, maxListItems, sanitize: false);

        foreach (var item in items)
        {
            if (DisplayText.ContainsInvisible(item.Value))
            {
                doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.InvisibleCharacters, item.Key, "This permission rule contains invisible characters."));
            }

            // Rules can carry tokens ("Bash(curl -H 'Authorization: Bearer ...')"); mask them like commands.
            doc.Rules.Add(new PermissionRule(DisplayText.Sanitize(MaskRule(item.Value), 1024), list, doc.Source, item.Key));
        }
    }

    /// <summary>Masks the specifier of a rule (the part in parentheses) as command text, keeping the tool name.</summary>
    internal static string MaskRule(string rule)
    {
        var open = rule.IndexOf('(', StringComparison.Ordinal);
        if (open < 0 || !rule.EndsWith(')'))
        {
            return rule;
        }

        var specifier = rule[(open + 1)..^1];
        var masked = SecretMasker.MaskCommandText(specifier);

        // MaskCommandText collapses runs of spaces; keep the original when nothing was masked, so
        // "Bash(npm run *)" stays byte-for-byte what the user wrote.
        return string.Equals(masked, string.Join(' ', specifier.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)), StringComparison.Ordinal)
            ? rule
            : rule[..(open + 1)] + masked + ")";
    }

    private static void ParseHooks(ClaudeSettingsDocument doc, JsonElement value, string keyPath, int maxListItems)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, keyPath, "Expected an object of hook events."));
            return;
        }

        var total = 0;

        foreach (var evt in value.EnumerateObject())
        {
            var eventPointer = JsonPointer.Append(keyPath, evt.Name);
            var eventName = DisplayText.Sanitize(evt.Name, 128);

            if (evt.Value.ValueKind != JsonValueKind.Array)
            {
                doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, eventPointer, "Expected a list of matcher groups."));
                continue;
            }

            var groupIndex = -1;
            foreach (var group in evt.Value.EnumerateArray())
            {
                groupIndex++;
                var groupPointer = JsonPointer.Append(eventPointer, groupIndex);

                if (group.ValueKind != JsonValueKind.Object)
                {
                    doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, groupPointer, "Expected a matcher group object."));
                    continue;
                }

                string? matcher = null;
                if (group.TryGetProperty("matcher", out var m) && m.ValueKind == JsonValueKind.String)
                {
                    matcher = DisplayText.Sanitize(m.GetString(), 256);
                }

                if (!group.TryGetProperty("hooks", out var handlers) || handlers.ValueKind != JsonValueKind.Array)
                {
                    doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, groupPointer, "Expected a \"hooks\" list."));
                    continue;
                }

                var handlerIndex = -1;
                foreach (var handler in handlers.EnumerateArray())
                {
                    handlerIndex++;
                    if (++total > maxListItems)
                    {
                        doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.Truncated, keyPath, $"More than {maxListItems} hooks; the rest were not read."));
                        return;
                    }

                    var handlerPointer = JsonPointer.Append(groupPointer, "hooks", handlerIndex);
                    if (handler.ValueKind != JsonValueKind.Object)
                    {
                        doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, handlerPointer, "Expected a hook object."));
                        continue;
                    }

                    var parsed = ParseHandler(handler, eventName, matcher, doc.Source, handlerPointer, out var invisible);
                    if (invisible)
                    {
                        doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.InvisibleCharacters, handlerPointer, "This hook contains invisible characters."));
                    }

                    doc.Hooks.Add(parsed);
                }
            }
        }
    }

    /// <summary>Parses one hook handler. Shared with plugin hooks.json and agent frontmatter callers.</summary>
    internal static HookHandler ParseHandler(JsonElement handler, string eventName, string? matcher, SettingsSource source, string keyPath, out bool invisible)
    {
        var type = handler.TryGetProperty("type", out var t) && t.ValueKind == JsonValueKind.String
            ? DisplayText.Sanitize(t.GetString(), 32)
            : "command";

        string? command = null;
        invisible = false;

        if (handler.TryGetProperty("command", out var c) && c.ValueKind == JsonValueKind.String)
        {
            var raw = c.GetString() ?? string.Empty;
            invisible |= DisplayText.ContainsInvisible(raw);

            // Hooks can also take an args list; fold it into the displayed command line.
            if (handler.TryGetProperty("args", out var args) && args.ValueKind == JsonValueKind.Array)
            {
                raw += " " + string.Join(' ', args.EnumerateArray().Where(a => a.ValueKind == JsonValueKind.String).Select(a => a.GetString()));
            }

            command = DisplayText.Sanitize(SecretMasker.MaskCommandText(raw), 1024);
        }

        string? url = null;
        if (handler.TryGetProperty("url", out var u) && u.ValueKind == JsonValueKind.String)
        {
            url = DisplayText.Sanitize(SecretMasker.MaskUrlCredentials(u.GetString() ?? string.Empty), 512);
        }

        var headerNames = new List<string>();
        if (handler.TryGetProperty("headers", out var headers) && headers.ValueKind == JsonValueKind.Object)
        {
            headerNames.AddRange(headers.EnumerateObject().Take(64).Select(h => DisplayText.Sanitize(h.Name, 128)));
        }

        var server = handler.TryGetProperty("server", out var s) && s.ValueKind == JsonValueKind.String ? DisplayText.Sanitize(s.GetString(), 128) : null;
        var tool = handler.TryGetProperty("tool", out var tl) && tl.ValueKind == JsonValueKind.String ? DisplayText.Sanitize(tl.GetString(), 128) : null;
        var hasPrompt = handler.TryGetProperty("prompt", out var pr) && pr.ValueKind == JsonValueKind.String;

        return new HookHandler(eventName, matcher, type, command, url, headerNames, server, tool, hasPrompt, source, keyPath);
    }

    private static void ParseEnabledPlugins(ClaudeSettingsDocument doc, JsonElement value, string keyPath, int maxListItems)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, keyPath, "Expected an object of plugin names."));
            return;
        }

        foreach (var plugin in value.EnumerateObject().Take(maxListItems))
        {
            var located = new Located<string>(DisplayText.Sanitize(plugin.Name, 256), doc.Source, JsonPointer.Append(keyPath, plugin.Name));
            if (plugin.Value.ValueKind == JsonValueKind.True)
            {
                doc.EnabledPlugins.Add(located);
            }
            else if (plugin.Value.ValueKind == JsonValueKind.False)
            {
                doc.DisabledPlugins.Add(located);
            }
        }
    }

    private static void AddHelper(ClaudeSettingsDocument doc, string key, JsonElement value, string keyPath)
    {
        if (value.ValueKind != JsonValueKind.String)
        {
            doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, keyPath, "Expected a command string."));
            return;
        }

        var raw = value.GetString() ?? string.Empty;
        if (DisplayText.ContainsInvisible(raw))
        {
            doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.InvisibleCharacters, keyPath, "This command contains invisible characters."));
        }

        doc.HelperCommands.Add(new HelperCommand(key, DisplayText.Sanitize(SecretMasker.MaskCommandText(raw), 1024), doc.Source, keyPath));
    }

    private static Located<bool>? Bool(ClaudeSettingsDocument doc, JsonElement value, string keyPath)
    {
        if (value.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            return new Located<bool>(value.ValueKind == JsonValueKind.True, doc.Source, keyPath);
        }

        doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, keyPath, "Expected true or false."));
        return null;
    }

    private static Located<string>? String(ClaudeSettingsDocument doc, JsonElement value, string keyPath)
    {
        if (value.ValueKind == JsonValueKind.String)
        {
            return new Located<string>(DisplayText.Sanitize(value.GetString(), 256), doc.Source, keyPath);
        }

        doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, keyPath, "Expected a string."));
        return null;
    }

    private static void StringList(ClaudeSettingsDocument doc, JsonElement value, string keyPath, List<Located<string>> target, int maxListItems, bool sanitize = true)
    {
        if (value.ValueKind != JsonValueKind.Array)
        {
            doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, keyPath, "Expected a list."));
            return;
        }

        var index = -1;
        foreach (var item in value.EnumerateArray())
        {
            index++;
            if (index >= maxListItems)
            {
                doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.Truncated, keyPath, $"More than {maxListItems} entries; the rest were not read."));
                break;
            }

            var itemPointer = JsonPointer.Append(keyPath, index);
            if (item.ValueKind != JsonValueKind.String)
            {
                doc.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, itemPointer, "Expected a string."));
                continue;
            }

            var text = item.GetString() ?? string.Empty;
            target.Add(new Located<string>(sanitize ? DisplayText.Sanitize(text, 1024) : text, doc.Source, itemPointer));
        }
    }
}
