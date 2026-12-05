namespace Ravionix.AIGuard.Core;

/// <summary>
/// The user-visible product name, in one place. Window titles, the CLI banner, report headers and the
/// HTML export all read it from here, so a rename (for example to "RAVIONIX Guard") is one edit.
/// Repository, namespace and assembly names are deliberately not tied to it.
/// Architecture/ProductNameTests fails if the name is written out anywhere else in src/.
/// </summary>
public static class Product
{
    public const string DisplayName = "RAVIONIX AI Guard";

    public const string Tagline = "See what your AI agents can do, and what they're doing.";
}
