using System.Text.RegularExpressions;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Architecture;

/// <summary>
/// Core runs with full culture data inside the desktop app. A case-insensitive regex follows the current
/// culture unless told otherwise, so under tr-TR "(?i)iex" stopped matching "IEX" (found by the culture
/// test run, M6c). Every regex in shipping code must therefore be CultureInvariant.
/// </summary>
public sealed partial class CultureSafetyTests
{
    [Fact]
    public void EveryRegexInShippingCodeIsCultureInvariant()
    {
        var offenders = Repo.SourceFiles("src")
            .SelectMany(file => Declaration().Matches(File.ReadAllText(file)).Select(m => (file, m.Value)))
            .Where(d => !d.Value.Contains("CultureInvariant", StringComparison.Ordinal) && !d.Value.Contains(" Options,", StringComparison.Ordinal))
            .Select(d => $"{Path.GetFileName(d.file)}: {d.Value[..Math.Min(90, d.Value.Length)]}")
            .ToList();

        offenders.ShouldBeEmpty();
    }

    [Fact]
    public void SharedRegexOptionsAreCultureInvariant()
    {
        Core.Secrets.SecretRulePack.Options.HasFlag(RegexOptions.CultureInvariant).ShouldBeTrue();
    }

    /// <summary>A GeneratedRegex attribute or a new Regex(...) call, up to the end of its line.</summary>
    [GeneratedRegex(@"(\[GeneratedRegex\(|new Regex\()[^\r\n]*", RegexOptions.CultureInvariant)]
    private static partial Regex Declaration();
}
