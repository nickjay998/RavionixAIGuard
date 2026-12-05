using Ravionix.AIGuard.Core.Secrets;

namespace Ravionix.AIGuard.Fix;

/// <summary>
/// Hard rule 2 for the undo journal: nothing that looks like a key is ever stored. Every value a fix
/// would keep goes through the same detector the scan uses, and a hit means no fix.
/// </summary>
internal static class FixSecrets
{
    private static readonly Core.Memory.ResettableLazy<SecretDetector> Detector = Core.Memory.RuleCaches.Lazy(() => new SecretDetector(SecretRulePack.Embedded, FixedFingerprintSalt.Random()));

    public static bool AnyIn(params string[] values) => values.Any(v => !string.IsNullOrEmpty(v) && (Hit(v) || Hit(Spaced(v))));

    private static bool Hit(string text) => Detector.Value.Scan(text).Count > 0;

    /// <summary>
    /// The value with punctuation turned into spaces. Provider patterns expect a key to end at a quote or a
    /// space, so a key wrapped as <c>Read(key)</c> or <c>"key"</c> must also be seen on its own (F2).
    /// </summary>
    private static string Spaced(string text) => string.Create(text.Length, text, static (span, source) =>
    {
        for (var i = 0; i < source.Length; i++)
        {
            var c = source[i];
            span[i] = char.IsAsciiLetterOrDigit(c) || c is '_' or '-' ? c : ' ';
        }
    });
}
