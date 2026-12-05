using System.Reflection;
using System.Text.Json;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Secrets;

namespace Ravionix.AIGuard.Core.Risk;

/// <summary>
/// Numbered steps the user carries out by hand, and an optional line to copy (a setting name, a command or
/// <c>${VAR}</c>). Built only from the masked report item, so it never holds a full secret.
/// </summary>
public sealed record GuidedFix(string Kind, IReadOnlyList<string> Steps, string? CopyText)
{
    /// <summary>The steps as one numbered block of text.</summary>
    public string Text => string.Join("\n", Steps.Select((s, i) => $"{i + 1}. {s}"));
}

/// <summary>
/// Guided fixes for every finding (M6d F3; design note section 22, part C). The wording is data
/// (Risk/guided-fixes.json): each rule id, or the part after an agent prefix, maps to a kind, and each kind
/// is a list of step templates. Two choices depend on where the item was found rather than on its rule:
/// anything in ~/.claude.json is never edited by hand-editing advice (it can hold past prompts), so MCP
/// servers and secrets there get Claude Code's own commands instead. Steps that differ by source (a plugin,
/// a skill, an editor extension, a .mcp.json) pick one line from 'choices', so a guide never lists every
/// case (F4; <see cref="ItemOrigin"/>). Every guide ends with "Scan again".
/// Nothing here writes, opens or starts anything; web addresses are plain text.
/// </summary>
public static class GuidedFixes
{
    public const string RescanStep = "Scan again to confirm the finding is gone.";

    private static readonly Lazy<Catalog> Data = new(Load);

    /// <summary>Every rule id or suffix the catalog knows, for the coverage test.</summary>
    public static IReadOnlyCollection<string> Keys => [.. Data.Value.Rules.Keys];

    /// <summary>The guided fix for a report item. Every item gets one.</summary>
    public static GuidedFix For(RiskItem item)
    {
        ArgumentNullException.ThrowIfNull(item);

        var catalog = Data.Value;
        var source = item.Sources.FirstOrDefault(s => string.Equals(s.Location.Path, item.CopyPath, StringComparison.OrdinalIgnoreCase)) ?? (item.Sources.Count > 0 ? item.Sources[0] : null);
        var key = source?.Location.Key;
        var kind = KindOf(item.RuleId) ?? "edit-setting";

        // ~/.claude.json: Claude Code's own commands only (design note section 6).
        if (IsGlobalConfig(item.CopyPath))
        {
            if (kind is "secret")
            {
                kind = "global-config-secret";
            }
            else if (key is not null && key.Contains("/mcpServers/", StringComparison.Ordinal))
            {
                kind = "global-config-mcp";
            }
            else if (kind is "edit-setting" or "file-problem")
            {
                kind = "global-config-rule";
            }
        }

        var template = catalog.Kinds[kind];
        var values = Values(item, key, catalog);
        var steps = template.Steps
            .Select(s => Fill(Choose(s, item, catalog), values))
            .Where(s => s.Length > 0)
            .Append(RescanStep)
            .ToList();

        return new GuidedFix(kind, steps, template.Copy is null ? null : Fill(template.Copy, values) is { Length: > 0 } copy ? copy : null);
    }

    /// <summary>The kind for a rule id: exact, then the "SEC-" family, then the part after an agent prefix.</summary>
    public static string? KindOf(string ruleId)
    {
        ArgumentNullException.ThrowIfNull(ruleId);

        var rules = Data.Value.Rules;
        if (rules.TryGetValue(ruleId, out var exact))
        {
            return exact;
        }

        if (ruleId.StartsWith("SEC-", StringComparison.Ordinal))
        {
            return rules["SEC-*"];
        }

        var dash = ruleId.IndexOf('-', StringComparison.Ordinal);
        return dash > 0 && rules.TryGetValue(ruleId[(dash + 1)..], out var suffix) ? suffix : null;
    }

    private static bool IsGlobalConfig(string path) =>
        string.Equals(Path.GetFileName(path), ".claude.json", StringComparison.OrdinalIgnoreCase);

    private static Dictionary<string, string> Values(RiskItem item, string? key, Catalog catalog)
    {
        var segments = key is { Length: > 1 } && key[0] == '/' ? key[1..].Split('/').Select(Unescape).ToList() : [];
        var name = segments.Count > 0 ? DisplayText.Sanitize(segments[^1], 128) : "the server";
        var local = segments.Count > 1 && segments[0] == "projects";
        var secretRule = item.RuleId.StartsWith("SEC-", StringComparison.Ordinal) ? item.RuleId[4..] : null;
        var vendor = secretRule?.Split('-')[0];
        var origin = ItemOrigin.Of(item.CopyPath);

        return new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["{file}"] = item.CopyPath,
            ["{setting}"] = segments.Count > 0 ? DisplayText.Sanitize(string.Join('.', segments), 256) : "the line shown under Where",
            ["{fix}"] = item.WhatYouCanDo,
            ["{found}"] = item.WhatWeFound,
            ["{name}"] = name,
            ["{scope}"] = local ? "local" : "user",
            ["{projectNote}"] = local ? $" (run it from the project folder {DisplayText.Sanitize(segments[1], 256)})" : string.Empty,
            ["{provider}"] = secretRule is null ? "the service the key belongs to" : SecretDetector.Provider(secretRule) + "'s website",
            ["{keypage}"] = vendor is not null && catalog.KeyPages.TryGetValue(vendor, out var page) ? page : "the page where you created the key",
            ["{var}"] = segments.Count > 0 && IsVariableName(segments[^1]) ? segments[^1] : "API_KEY",
            ["{plugin}"] = origin.Kind == OriginKind.Plugin ? origin.Name : "the plugin",
            ["{pluginId}"] = origin.PluginId ?? "<name>@<marketplace>",
            ["{addon}"] = origin.Name,
            ["{root}"] = origin.Root,
            ["{editor}"] = origin.Editor ?? "the editor",
        };
    }

    /// <summary>Replaces each choice placeholder with the line for this item's source; "other" when no line fits.</summary>
    private static string Choose(string template, RiskItem item, Catalog catalog)
    {
        var origin = ItemOrigin.Of(item.CopyPath);
        var text = template;
        foreach (var (placeholder, lines) in catalog.Choices)
        {
            if (!text.Contains(placeholder, StringComparison.Ordinal))
            {
                continue;
            }

            var source = placeholder == "{secretRef}"
                ? (string.Equals(Path.GetFileName(item.CopyPath), ".mcp.json", StringComparison.OrdinalIgnoreCase) ? "mcp" : "other")
                : origin.Kind.ToString().ToLowerInvariant();
            text = text.Replace(placeholder, lines.TryGetValue(source, out var line) ? line : lines["other"], StringComparison.Ordinal);
        }

        return text;
    }

    private static string Fill(string template, Dictionary<string, string> values)
    {
        var text = template;
        foreach (var (placeholder, value) in values)
        {
            text = text.Replace(placeholder, value, StringComparison.Ordinal);
        }

        return text.Trim();
    }

    private static bool IsVariableName(string text) =>
        text.Length is > 0 and <= 64 && (char.IsAsciiLetterUpper(text[0]) || text[0] == '_') && text.All(c => char.IsAsciiLetterUpper(c) || char.IsAsciiDigit(c) || c == '_');

    private static string Unescape(string segment) =>
        segment.Replace("~1", "/", StringComparison.Ordinal).Replace("~0", "~", StringComparison.Ordinal);

    private sealed record Kind(IReadOnlyList<string> Steps, string? Copy);

    private sealed record Catalog(
        IReadOnlyDictionary<string, Kind> Kinds,
        IReadOnlyDictionary<string, string> Rules,
        IReadOnlyDictionary<string, string> KeyPages,
        IReadOnlyDictionary<string, IReadOnlyDictionary<string, string>> Choices);

    private static Catalog Load()
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("Ravionix.AIGuard.Core.Risk.guided-fixes.json")
            ?? throw new InvalidOperationException("The guided fixes are missing from the build.");
        using var json = JsonDocument.Parse(stream);
        var root = json.RootElement;

        var kinds = root.GetProperty("kinds").EnumerateObject().ToDictionary(
            k => k.Name,
            k => new Kind(
                k.Value.GetProperty("steps").EnumerateArray().Select(s => s.GetString()!).ToList(),
                k.Value.GetProperty("copy").ValueKind == JsonValueKind.String ? k.Value.GetProperty("copy").GetString() : null),
            StringComparer.Ordinal);

        var rules = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var group in root.GetProperty("rules").EnumerateObject())
        {
            if (!kinds.ContainsKey(group.Name))
            {
                throw new InvalidOperationException($"guided-fixes.json maps rules to an unknown kind: {group.Name}");
            }

            foreach (var rule in group.Value.EnumerateArray())
            {
                if (!rules.TryAdd(rule.GetString()!, group.Name))
                {
                    throw new InvalidOperationException($"guided-fixes.json lists a rule twice: {rule.GetString()}");
                }
            }
        }

        var pages = root.GetProperty("keyPages").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!, StringComparer.Ordinal);
        var choices = root.GetProperty("choices").EnumerateObject().ToDictionary(
            c => c.Name,
            c => (IReadOnlyDictionary<string, string>)c.Value.EnumerateObject().ToDictionary(l => l.Name, l => l.Value.GetString()!, StringComparer.Ordinal),
            StringComparer.Ordinal);
        if (choices.Values.Any(c => !c.ContainsKey("other")))
        {
            throw new InvalidOperationException("Every choice in guided-fixes.json needs an \"other\" line.");
        }

        return new Catalog(kinds, rules, pages, choices);
    }
}
