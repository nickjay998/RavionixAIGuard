using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using Ravionix.AIGuard.Core.Findings;

namespace Ravionix.AIGuard.Core.AddOns;

/// <summary>A text rule for add-on content: what it looks for, how much it matters, and where the idea came from.</summary>
/// <param name="NotQuoted">Skip a match inside quotes: a quoted example ("Ignore previous instructions") is not an instruction.</param>
public sealed record AddOnRule(string Id, string Title, Severity Severity, Confidence Confidence, Regex Regex, string Why, string Fix, string Source, bool NotQuoted = false);

/// <summary>
/// The add-on text rules, loaded from the embedded, versioned pack (AddOns/addon-rules.json). Adding a
/// rule is a data change. Every regex is non-backtracking with a timeout, like the secret rules.
/// </summary>
public sealed class AddOnRulePack
{
    public static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(500);

    private static readonly Memory.ResettableLazy<AddOnRulePack> EmbeddedPack = Memory.RuleCaches.Lazy(() => Load(
        Assembly.GetExecutingAssembly().GetManifestResourceStream("Ravionix.AIGuard.Core.AddOns.addon-rules.json")
        ?? throw new InvalidOperationException("The embedded add-on rule pack is missing.")));

    private AddOnRulePack(string id, string version, IReadOnlyList<AddOnRule> rules)
    {
        Id = id;
        Version = version;
        Rules = rules;
    }

    public static AddOnRulePack Embedded => EmbeddedPack.Value;

    public string Id { get; }

    public string Version { get; }

    public IReadOnlyList<AddOnRule> Rules { get; }

    public static AddOnRulePack Load(Stream json)
    {
        ArgumentNullException.ThrowIfNull(json);
        using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 16 });
        var root = document.RootElement;

        var rules = root.GetProperty("rules").EnumerateArray().Select(r => new AddOnRule(
            r.GetProperty("id").GetString()!,
            r.GetProperty("title").GetString()!,
            Enum.Parse<Severity>(r.GetProperty("severity").GetString()!),
            Enum.Parse<Confidence>(r.GetProperty("confidence").GetString()!),
            new Regex(r.GetProperty("regex").GetString()!, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant, MatchTimeout),
            r.GetProperty("why").GetString()!,
            r.GetProperty("fix").GetString()!,
            r.GetProperty("source").GetString()!,
            r.TryGetProperty("notQuoted", out var quoted) && quoted.ValueKind == JsonValueKind.True)).ToList();

        return new AddOnRulePack(root.GetProperty("id").GetString()!, root.GetProperty("version").GetString()!, rules);
    }
}
