using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Views;

namespace Ravionix.AIGuard.Core.Watch;

/// <summary>
/// F10: one notification for one check. A single settings save that raised three things is one alert, titled by
/// the most serious and listing the rest. Nothing in it is unmasked, and it never carries a way to change
/// anything by itself: its actions only open the window, and the window's preview, as everywhere else.
/// </summary>
public sealed record WatchAlert(string Title, string Why, DateTimeOffset At, IReadOnlyList<RiskRise> Rises)
{
    /// <summary>The longest text a notification line gets; the window has the rest.</summary>
    public const int MaxLine = 200;

    /// <summary>"Also: …", when the save raised more than one thing.</summary>
    public string? More => Rises.Count switch
    {
        <= 1 => null,
        2 => $"Also: {Rises[1].Title}",
        _ => $"Also: {Rises[1].Title}, and {Rises.Count - 2} more",
    };

    /// <summary>The first rise names the fix the alert can offer, when there is one.</summary>
    public RiskRise Main => Rises[0];

    /// <summary>
    /// The alert for these rises, after the user's choices: nothing while watching is paused, and nothing about a
    /// thing the user said not to mention again. Null when nothing is left to say.
    /// </summary>
    public static WatchAlert? For(IReadOnlyList<RiskRise> rises, WatchChoices choices, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(rises);
        ArgumentNullException.ThrowIfNull(choices);
        if (!choices.On || choices.PausedUntil is { } until && until > now)
        {
            return null;
        }

        var told = rises.Where(r => !choices.Muted.Contains(r.Key)).ToList();
        if (told.Count == 0)
        {
            return null;
        }

        static string Line(string text) => DisplayText.Sanitize(PermissionText.Mask(text, out _), MaxLine);
        var main = told[0];
        return new WatchAlert(Line(main.Title), Line(main.Why), now, [.. told.Select(r => r with { Title = Line(r.Title), Why = Line(r.Why) })]);
    }
}

/// <summary>
/// What the user chose for Watch mode: on or off, paused until when, and the things not to mention again (by
/// <see cref="RiskRise.Key"/>). The Desktop keeps it in watch-settings.json; the alerts only read it.
/// </summary>
public sealed record WatchChoices(bool On, DateTimeOffset? PausedUntil, IReadOnlySet<string> Muted)
{
    public static WatchChoices Off { get; } = new(false, null, new HashSet<string>(StringComparer.Ordinal));
}
