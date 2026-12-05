using Ravionix.AIGuard.Core.Views;
using Ravionix.AIGuard.Core.Watch;

namespace Ravionix.AIGuard.Desktop.Robot;

/// <summary>F21c: how the desktop robot tells you about a Watch alert (Protection page, "Robot style").</summary>
public enum RobotStyle
{
    /// <summary>A bubble asking "Keep this change?": Yes, keep it / No, undo it / Ignore.</summary>
    Ask,

    /// <summary>A bubble saying what changed: Got it / Ignore.</summary>
    Tell,

    /// <summary>No bubble: the robot turns red, and pointing at it shows the text.</summary>
    ColourOnly,
}

/// <summary>F21c: how much an alert matters, from the freedom it gives an agent.</summary>
public enum AlertTier
{
    /// <summary>Full control or a lot of freedom: the robot turns red and (if chosen) plays a sound.</summary>
    Serious,

    /// <summary>Some freedom: a bubble only; no sound, no red.</summary>
    CheckSoon,

    /// <summary>Asks first or can't tell: listed with Watch's alerts only.</summary>
    GoodToKnow,
}

/// <summary>What a bubble button does. None of them changes anything by itself (F21c, the same rules as Watch's).</summary>
public enum RobotAnswer
{
    /// <summary>"Yes, keep it": Watch's Keep, which asks Windows Hello first; then logged in History.</summary>
    Keep,

    /// <summary>"No, undo it": only opens the usual fix preview in AI Guard, which asks again before anything changes.</summary>
    Undo,

    /// <summary>"See details" when there is no fix to preview: opens the alert in AI Guard.</summary>
    Details,

    /// <summary>"Ignore": Watch's "don't tell me about this again" list (Windows Hello first).</summary>
    Ignore,

    /// <summary>"Got it": the alert is acknowledged and logged in History; nothing else happens.</summary>
    GotIt,

    /// <summary>F25c2: "Scan" on a USB offer: a one-off Custom scan of that drive, read only.</summary>
    ScanUsb,

    /// <summary>F25c2: "Not now" on a USB offer: logged in History; nothing else happens.</summary>
    NotNow,

    /// <summary>F27c: "Ask me first in this session" on a Live mode watch alert: Claude asks before each action there.</summary>
    AskFirstHere,
}

/// <param name="Primary">F21c.1: the button the bubble leads with (the safer choice), in the accent style; the keyboard
/// starts there.</param>
public sealed record RobotButton(string Label, RobotAnswer Answer, bool Primary = false)
{
    /// <summary>F18: a list row is read out by its words.</summary>
    public override string ToString() => Label;
}

/// <summary>
/// F21c: what the robot shows for one alert: its words, whether there is a bubble, whether it turns red and plays a
/// sound, whether the bubble stays until answered, and its buttons. Null: nothing to show (History only).
/// </summary>
public sealed record RobotNotice(string Title, string Text, AlertTier Tier, bool ShowBubble, bool TurnRed, bool PlaySound, bool StaysUntilAnswered, IReadOnlyList<RobotButton> Buttons)
{
    /// <summary>The bubble's words for a screen reader and for pointing at a robot with no bubble.</summary>
    public string Spoken => $"{Title}. {Text}";

    /// <summary>F28: the full folders a Live mode bubble shortens, for its tooltip; empty when nothing is shortened.</summary>
    public string Detail { get; init; } = string.Empty;
}

public static class RobotNotices
{
    /// <summary>How long a bubble that isn't asking anything stays before it hides by itself.</summary>
    public static readonly TimeSpan InfoFor = TimeSpan.FromSeconds(15);

    public static AlertTier TierOf(WatchAlert alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        var top = alert.Rises.Select(r => r.Level).DefaultIfEmpty(AgentLevel.CantTell).Max(Rank);
        return top >= Rank(AgentLevel.ALotOfFreedom) ? AlertTier.Serious : top == Rank(AgentLevel.SomeFreedom) ? AlertTier.CheckSoon : AlertTier.GoodToKnow;

        static int Rank(AgentLevel level) => level switch
        {
            AgentLevel.FullControl => 4,
            AgentLevel.ALotOfFreedom => 3,
            AgentLevel.SomeFreedom => 2,
            AgentLevel.AsksFirst => 1,
            _ => 0,
        };
    }

    /// <summary>
    /// F27: a Live mode watch alert (a Claude Code session switched to auto or bypass) is a real risk alert, told
    /// whatever the robot style: the robot turns red, the sound plays when chosen, and the bubble says what happened,
    /// with Got it. F27c: with "Tell me", also "Ask me first in this session" (with "Ask me first" every such session
    /// already asks).
    /// </summary>
    /// <remarks>F28: the folder sits on its own line, shortened in the middle, so it is never broken mid-path.</remarks>
    public static RobotNotice ForLiveMode(WatchAlert alert, bool sound, bool offerAskHere = false, Func<string, (string Short, string Full)>? folder = null)
    {
        ArgumentNullException.ThrowIfNull(alert);
        IReadOnlyList<RobotButton> buttons = offerAskHere
            ? [new RobotButton("Got it", RobotAnswer.GotIt), new RobotButton("Ask me first in this session", RobotAnswer.AskFirstHere, Primary: true)]
            : [new RobotButton("Got it", RobotAnswer.GotIt, Primary: true)];
        var text = alert.Why;
        var detail = string.Empty;
        if (folder is not null && alert.Main.Folder is { Length: > 0 } where)
        {
            var (shortText, full) = folder(where);
            text = alert.Main.RuleId == LiveModeTracker.BypassRule
                ? $"Bypass permissions mode is on in:\n{shortText}\nClaude Code runs every action, including commands and file changes, without asking you first."
                : $"Auto mode is on in:\n{shortText}\nClaude Code decides for itself which actions are safe and runs them without asking you first.";
            detail = full;
        }

        return new RobotNotice(alert.Title, text, AlertTier.Serious, ShowBubble: true, TurnRed: true, sound, StaysUntilAnswered: offerAskHere, buttons) { Detail = detail };
    }

    /// <summary>F28: at most this many sessions are named in one bubble; the rest are counted.</summary>
    public const int SessionsNamed = 3;

    /// <summary>
    /// F28 (owner): more than one Claude Code session in auto or bypass at once. The bubble says how many and names each
    /// folder (three, then "+N more"), so no session seems missed. "See the sessions" opens the Protection page, where
    /// each one is listed with its own "Ask me first in this session".
    /// </summary>
    public static RobotNotice ForLiveSessions(IReadOnlyList<LiveSession> sessions, bool sound, Func<string, (string Short, string Full)> folder)
    {
        ArgumentNullException.ThrowIfNull(sessions);
        ArgumentNullException.ThrowIfNull(folder);
        string Line(LiveSession s) => $"• {(s.Folder is { } f ? folder(f).Short : "a session")} ({(s.Mode == "bypassPermissions" ? "bypass" : "auto")})";
        var lines = sessions.Take(SessionsNamed).Select(Line).ToList();
        if (sessions.Count > SessionsNamed)
        {
            lines.Add($"+{sessions.Count - SessionsNamed} more");
        }

        var text = string.Join("\n", lines) + "\nEach one runs actions without asking you first.";
        var detail = string.Join("\n", sessions.Select(s => s.Folder is { } f ? folder(f).Full : "a session"));
        return new RobotNotice($"{sessions.Count} Claude Code sessions are acting without asking you", text, AlertTier.Serious, ShowBubble: true, TurnRed: true, sound, StaysUntilAnswered: false,
            [new RobotButton("Got it", RobotAnswer.GotIt), new RobotButton("See the sessions", RobotAnswer.Details, Primary: true)])
        {
            Detail = detail,
        };
    }

    /// <summary>F27c: the hashed session a Live mode watch alert is about ("live|session|mode").</summary>
    public static string? LiveModeSession(WatchAlert alert) => LiveModeSession(alert?.Main.Key);

    public static string? LiveModeSession(string? key) =>
        key?.Split('|') is ["live", var session, _] ? session : null;

    public static bool IsLiveMode(WatchAlert alert) =>
        alert?.Main.RuleId is LiveModeTracker.AutoRule or LiveModeTracker.BypassRule;

    /// <summary>
    /// F25c2: a USB offer is a question, not a risk alert: a neutral bubble that stays until answered, never red, never a
    /// sound. "Scan" or "Not now"; a drive that is only locked gets "Got it".
    /// </summary>
    public static RobotNotice ForUsb(Watch.UsbOffer offer)
    {
        ArgumentNullException.ThrowIfNull(offer);
        IReadOnlyList<RobotButton> buttons = offer.CanScan
            ? [new("Scan", RobotAnswer.ScanUsb, Primary: true), new("Not now", RobotAnswer.NotNow)]
            : [new("Got it", RobotAnswer.GotIt, Primary: true)];
        return new RobotNotice(offer.Title, offer.Text, AlertTier.GoodToKnow, ShowBubble: true, TurnRed: false, PlaySound: false, StaysUntilAnswered: true, buttons);
    }

    /// <param name="hasFix">The alert has a fix whose preview "No, undo it" can open; otherwise it offers "See details".</param>
    public static RobotNotice? For(WatchAlert alert, RobotStyle style, bool sound, bool hasFix)
    {
        ArgumentNullException.ThrowIfNull(alert);
        var tier = TierOf(alert);
        if (tier == AlertTier.GoodToKnow)
        {
            return null;
        }

        var ignore = new RobotButton("Ignore", RobotAnswer.Ignore);
        var tell = new[] { new RobotButton("Got it", RobotAnswer.GotIt, Primary: true), ignore };
        if (tier == AlertTier.CheckSoon)
        {
            // Bubble only: no sound, no red. With "Colour only" there is no bubble, so pointing at the robot tells.
            return new RobotNotice(alert.Title, alert.Why, tier, style != RobotStyle.ColourOnly, TurnRed: false, PlaySound: false, StaysUntilAnswered: false, style == RobotStyle.ColourOnly ? [] : tell);
        }

        return style switch
        {
            RobotStyle.Ask => new RobotNotice(alert.Title, $"{alert.Why} Keep this change?", tier, ShowBubble: true, TurnRed: true, sound, StaysUntilAnswered: true,
                [new("Yes, keep it", RobotAnswer.Keep), hasFix ? new("No, undo it", RobotAnswer.Undo, Primary: true) : new("See details", RobotAnswer.Details, Primary: true), ignore]),
            RobotStyle.Tell => new RobotNotice(alert.Title, alert.Why, tier, ShowBubble: true, TurnRed: true, sound, StaysUntilAnswered: false, tell),
            _ => new RobotNotice(alert.Title, alert.Why, tier, ShowBubble: false, TurnRed: true, sound, StaysUntilAnswered: false, []),
        };
    }
}
