using System.Text.Json;
using System.Text.RegularExpressions;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Fix;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Architecture;

/// <summary>
/// M6d F3: every rule the product can raise has guided steps (and the one-click fixes have them too, for the
/// command line and the reports). Rule ids are collected from the code itself: string literals shaped like
/// rule ids, the add-on rule pack ("ADD-" + id) and the secret rule pack ("SEC-" + id). A new rule without
/// guided steps fails here; so does a catalog entry no rule uses any more.
/// </summary>
public sealed partial class GuidedCoverageTests
{
    /// <summary>Literals shaped like rule ids that are not rule ids.</summary>
    private static readonly HashSet<string> NotRuleIds = new(StringComparer.Ordinal)
    {
        "SEC-*",

        // F27b: these name the Fix plans that add and remove Live mode watch's hook (like HARDENING), not findings.
        "LIVE-MODE-ON", "LIVE-MODE-OFF", "LIVE-MODE-REPOINT",
    };

    /// <summary>
    /// Literals shaped like rule ids anywhere in shipping code, plus every capitalised literal passed to a
    /// finding helper (<c>h.Add("NOTIFY", Severity...)</c>), whose one-word ids get an agent prefix at run time.
    /// </summary>
    private static List<string> Literals() => Repo.SourceFiles("src")
        .Where(f => f.EndsWith(".cs", StringComparison.OrdinalIgnoreCase))
        .Select(File.ReadAllText)
        .SelectMany(text => RuleLiteral().Matches(text).Select(m => m.Groups["id"].Value)
            .Concat(HelperCall().Matches(text).SelectMany(call => HelperId().Matches(call.Groups["head"].Value).Select(m => m.Groups["id"].Value))))
        .Where(id => !NotRuleIds.Contains(id))
        .Distinct(StringComparer.Ordinal)
        .Order(StringComparer.Ordinal)
        .ToList();

    private static List<string> PackIds(string relative, string prefix)
    {
        using var json = JsonDocument.Parse(File.ReadAllText(Repo.At(["src", "Ravionix.AIGuard.Core", .. relative.Split('/')])));
        var rules = json.RootElement.ValueKind == JsonValueKind.Array ? json.RootElement : json.RootElement.GetProperty("rules");
        return rules.EnumerateArray().Select(r => prefix + r.GetProperty("id").GetString()).Distinct(StringComparer.Ordinal).ToList();
    }

    /// <summary>A literal is covered when the catalog knows it, or knows a prefixed rule ending in it ("HIDDEN-BIDI" is raised as "ADD-HIDDEN-BIDI").</summary>
    private static bool Covered(string literal) =>
        GuidedFixes.KindOf(literal) is not null || GuidedFixes.Keys.Any(k => k.EndsWith("-" + literal, StringComparison.Ordinal));

    [Fact]
    public void EveryRuleIdInTheCodeHasGuidedSteps()
    {
        var literals = Literals();
        literals.Count.ShouldBeGreaterThan(100, "the scan found the rule ids");

        literals.Where(l => !Covered(l)).ShouldBeEmpty();
    }

    [Fact]
    public void EveryAddOnRuleAndEverySecretRuleHasGuidedSteps()
    {
        PackIds("AddOns/addon-rules.json", "ADD-").Where(id => GuidedFixes.KindOf(id) is null).ShouldBeEmpty();

        var secrets = PackIds("Secrets/gitleaks-rules.json", "SEC-");
        secrets.Count.ShouldBeGreaterThan(100);
        secrets.ShouldAllBe(id => GuidedFixes.KindOf(id) == "secret");
    }

    [Fact]
    public void TheCoverageCheckSeesOneWordAndLongPrefixIds()
    {
        var literals = Literals();
        literals.ShouldContain("NOTIFY");
        literals.ShouldContain("APPROVAL-MODE");
        literals.ShouldContain("CC-HOOK-SESSIONSTART-PROJECT");
    }

    [Fact]
    public void EveryFindingOfAFullScanResolvesToAKind()
    {
        using var tree = new Support.FixtureTree();
        var (result, _, _) = Secrets.SecretsAcceptanceTests.PlantNineKeys(tree, new Support.FakeSecrets(5));

        result.AllFindings.Select(f => f.RuleId).Distinct().Where(id => GuidedFixes.KindOf(id) is null).ShouldBeEmpty();
    }

    [Fact]
    public void EveryOneClickFixAlsoHasStepsForTheCommandLineAndReports()
    {
        FixPlanner.Rules.Where(r => GuidedFixes.KindOf(r) is null).ShouldBeEmpty();
    }

    [Fact]
    public void EveryCatalogEntryIsARuleTheCodeCanRaise()
    {
        var literals = Literals();
        var known = literals.Concat(PackIds("AddOns/addon-rules.json", "ADD-")).Append("SEC-*").ToHashSet(StringComparer.Ordinal);

        GuidedFixes.Keys
            .Where(k => !known.Contains(k) && !literals.Any(l => k.EndsWith("-" + l, StringComparison.Ordinal)))
            .ShouldBeEmpty();
    }

    [GeneratedRegex("\"(?<id>[A-Z][A-Z0-9]*(-[A-Z0-9]+)+)\"", RegexOptions.CultureInvariant)]
    private static partial Regex RuleLiteral();

    [GeneratedRegex(@"\.Add\((?<head>[^;]*?)Severity\.", RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex HelperCall();

    [GeneratedRegex("\"(?<id>[A-Z][A-Z0-9-]*)\"", RegexOptions.CultureInvariant)]
    private static partial Regex HelperId();
}
