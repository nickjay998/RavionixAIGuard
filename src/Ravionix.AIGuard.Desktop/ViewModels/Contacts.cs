using Ravionix.AIGuard.Core;

namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>
/// F22a (owner): where the legal pages are and who to write to, from ravionix.com (none invented). Shown as plain text
/// in the terms and on the Protection page: opening a browser or mail app would mean starting a program, which AI Guard
/// never does. A contact line changes nothing the user agreed to, so the terms' version is not raised for it.
/// </summary>
public static class Contacts
{
    public const string PrivacyPolicy = "Privacy policy: ravionix.com/legal/privacy · privacy@ravionix.com";

    public const string Terms = "Terms: ravionix.com/legal/terms · legal@ravionix.com";

    public const string Help = "Help: hello@ravionix.com";

    public const string Security = "Security reports: security@ravionix.com";

    public static string Maker => $"{Product.DisplayName} is a free, open-source project by Nick J.";

    public static IReadOnlyList<string> Lines { get; } = [PrivacyPolicy, Terms, Help, Security, Maker];
}
