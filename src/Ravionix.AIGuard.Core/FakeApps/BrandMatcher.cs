using System.Globalization;
using System.Text;

namespace Ravionix.AIGuard.Core.FakeApps;

/// <summary>How a name lays claim to an AI brand.</summary>
public enum ClaimKind
{
    /// <summary>The name is the product's own name ("Claude", "Claude Desktop").</summary>
    ExactName = 0,

    /// <summary>The name contains a distinctive brand word ("Claude Helper Pro").</summary>
    Keyword = 1,
}

/// <summary>A name that claims an AI brand. <see cref="Lookalike"/> means it only does so after confusable characters are folded.</summary>
public sealed record BrandClaim(AiVendor Vendor, ClaimKind Kind, bool Lookalike);

/// <summary>
/// Decides whether a program, shortcut or package name claims an AI brand, including through
/// lookalike characters ("CIaude" with a capital I, Cyrillic "Сlaude", "C1aude", "Claudе" with a
/// Cyrillic e). Names are folded to a skeleton in the style of Unicode TR39: full-width forms to ASCII,
/// case folding, confusable letters and digits mapped to one representative, separators dropped. The
/// product runs with invariant globalization, where string.Normalize does not fold non-ASCII, so the
/// full-width fold is explicit. Both the name and
/// the brand go through the same fold, so the comparison is symmetric.
/// </summary>
public sealed class BrandMatcher(AiVendorPack pack)
{
    /// <summary>Confusables seen in brand-impersonation names. Values are lower-case Latin.</summary>
    private static readonly Dictionary<char, char> Confusables = new()
    {
        // Cyrillic
        ['а'] = 'a',
        ['в'] = 'b',
        ['е'] = 'e',
        ['ё'] = 'e',
        ['к'] = 'k',
        ['м'] = 'm',
        ['н'] = 'h',
        ['о'] = 'o',
        ['р'] = 'p',
        ['с'] = 'c',
        ['т'] = 't',
        ['у'] = 'y',
        ['х'] = 'x',
        ['і'] = 'l',
        ['ї'] = 'l',
        ['ј'] = 'j',
        ['ѕ'] = 's',
        ['һ'] = 'h',
        ['ԁ'] = 'd',
        ['ӏ'] = 'l',
        ['ɡ'] = 'g',
        ['ԛ'] = 'q',
        ['ԝ'] = 'w',

        // Greek
        ['α'] = 'a',
        ['β'] = 'b',
        ['ε'] = 'e',
        ['ι'] = 'l',
        ['κ'] = 'k',
        ['ν'] = 'v',
        ['ο'] = 'o',
        ['ρ'] = 'p',
        ['τ'] = 't',
        ['υ'] = 'u',
        ['χ'] = 'x',
        ['γ'] = 'y',

        // Latin lookalikes and digits
        ['ı'] = 'l',
        ['ł'] = 'l',
        ['ℓ'] = 'l',
        ['|'] = 'l',
        ['!'] = 'l',
        ['1'] = 'l',
        ['i'] = 'l',
        ['l'] = 'l',
        ['0'] = 'o',
        ['$'] = 's',
        ['@'] = 'a',
    };

    private readonly AiVendorPack _pack = pack ?? throw new ArgumentNullException(nameof(pack));

    /// <summary>The comparison skeleton of a name.</summary>
    public static string Skeleton(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        var folded = new StringBuilder(name.Length);
        foreach (var c in Fold(name))
        {
            if (Confusables.TryGetValue(c, out var mapped))
            {
                folded.Append(mapped);
            }
            else if (char.IsLetterOrDigit(c) && CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.Format)
            {
                folded.Append(c);
            }
        }

        return folded.Replace("rn", "m").Replace("vv", "w").ToString();
    }

    /// <summary>The plain comparison form: full-width folded, lower case, letters and digits only. No confusable folding.</summary>
    public static string Plain(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return new string(Fold(name).Where(char.IsLetterOrDigit).ToArray());
    }

    /// <summary>Full-width ASCII (U+FF01-U+FF5E) to ASCII, then lower case.</summary>
    private static string Fold(string name) =>
        new string(name.Select(c => c is >= '！' and <= '～' ? (char)(c - 0xFEE0) : c).ToArray()).ToLowerInvariant();

    /// <summary>The brand a name claims, if any. Exact product names win over keywords.</summary>
    public BrandClaim? Claim(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        var plain = Plain(name);
        var skeleton = Skeleton(name);
        if (skeleton.Length == 0)
        {
            return null;
        }

        foreach (var vendor in _pack.Vendors)
        {
            foreach (var product in vendor.Names)
            {
                if (skeleton == Skeleton(product))
                {
                    return new BrandClaim(vendor, ClaimKind.ExactName, plain != Plain(product));
                }
            }
        }

        foreach (var vendor in _pack.Vendors)
        {
            foreach (var keyword in vendor.Keywords)
            {
                if (skeleton.Contains(Skeleton(keyword), StringComparison.Ordinal))
                {
                    return new BrandClaim(vendor, ClaimKind.Keyword, !plain.Contains(Plain(keyword), StringComparison.Ordinal));
                }
            }
        }

        return null;
    }
}
