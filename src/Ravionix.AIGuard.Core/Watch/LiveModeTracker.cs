using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Views;

namespace Ravionix.AIGuard.Core.Watch;

/// <summary>
/// F27: Live mode watch. Keeps the last mode each Claude Code session reported through the hook helper, and raises one
/// alert when a session switches to <c>auto</c> or <c>bypassPermissions</c> (Shift+Tab, the desktop app's mode picker or a
/// launch flag). Back to a mode that asks, then to a risky one again, alerts again. Messages are untrusted: an unknown
/// mode or event is ignored, the folder is shown only as sanitised text, and the worst a fake message can do is raise a
/// false alert.
/// </summary>
/// <remarks>
/// F28: it also remembers, in memory only, each session's folder, when it switched to a risky mode and when it was
/// last heard from, so the robot and the Protection page can say which sessions are acting without asking right now.
/// <paramref name="folderText"/> turns the (folded, sanitised) folder into the words shown; by default the text itself.
/// </remarks>
public sealed class LiveModeTracker(Func<string, string>? folderText = null)
{
    /// <summary>F28: a session not heard from for this long is no longer listed as acting without asking (it has likely ended).</summary>
    public static readonly TimeSpan QuietFor = TimeSpan.FromHours(2);

    private readonly Dictionary<string, LiveSession> _sessions = new(StringComparer.Ordinal);

    public const string AutoRule = "CC-LIVE-MODE-AUTO";

    public const string BypassRule = "CC-LIVE-MODE-BYPASS";

    /// <summary>Sessions remembered at most; the oldest is forgotten first.</summary>
    public const int MaxSessions = 256;

    private static readonly HashSet<string> KnownModes = new(StringComparer.Ordinal) { "default", "plan", "acceptEdits", "auto", "dontAsk", "bypassPermissions" };

    private static readonly HashSet<string> KnownEvents = new(StringComparer.Ordinal) { "UserPromptSubmit", "PreToolUse", "PostToolUse", "PermissionRequest", "SessionStart" };

    private readonly Dictionary<string, string> _modes = new(StringComparer.Ordinal);
    private readonly Queue<string> _order = new();

    /// <summary>F28 review: Live mode watch was turned off, so a session still in auto or bypass is news when it is turned on again.</summary>
    public void Forget()
    {
        _modes.Clear();
        _order.Clear();
        _sessions.Clear();
    }

    /// <summary>The mode a session last reported, or null (F27c answers "ask" from it).</summary>
    public string? ModeOf(string session) => _modes.GetValueOrDefault(session);

    /// <summary>
    /// A message from the helper. One alert per session per change into <c>auto</c> or <c>bypassPermissions</c> (not one
    /// per tool call); a change back to a mode that asks gives only a line for History (Advisor).
    /// </summary>
    public LiveModeChange? Observe(LiveModeMessage message, DateTimeOffset at)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (!KnownEvents.Contains(message.Event) || message.Mode is not { } mode || !KnownModes.Contains(mode)
            || message.Session is not { Length: 16 } session || !session.All(char.IsAsciiHexDigitUpper))
        {
            return null;
        }

        var before = _modes.GetValueOrDefault(session);
        if (before is null)
        {
            _order.Enqueue(session);
            if (_order.Count > MaxSessions)
            {
                var forgotten = _order.Dequeue();
                _modes.Remove(forgotten);
                _sessions.Remove(forgotten);
            }
        }

        _modes[session] = mode;
        var folder = message.Folder is { Length: > 0 } f ? DisplayText.Sanitize(f, 200) : null;
        var since = before == mode && _sessions.TryGetValue(session, out var known) ? known.Since : at;
        _sessions[session] = new LiveSession(session, folder, mode, since, at);
        if (before == mode)
        {
            return null;
        }

        if (IsRisky(mode))
        {
            return new LiveModeChange(Alert(mode, message, at), null);
        }

        return before is not null && IsRisky(before)
            ? new LiveModeChange(null, $"Claude Code asks first again {Where(message)} ({Named(mode)})")
            : null;
    }

    /// <summary>F28: the sessions in auto or bypass now (heard from in the last <see cref="QuietFor"/>), most recent switch first.</summary>
    public IReadOnlyList<LiveSession> Active(DateTimeOffset now) =>
        [.. _sessions.Values.Where(s => IsRisky(s.Mode) && now - s.LastSeen < QuietFor).OrderByDescending(s => s.Since)];

    /// <summary>F28: the folder as the user reads it ("your user folder (C:\Users\…)"), or null.</summary>
    public string? FolderText(string? folder) => folder is null ? null : folderText?.Invoke(folder) ?? folder;

    private string Where(LiveModeMessage message) =>
        message.Folder is { Length: > 0 } f ? $"in {FolderText(DisplayText.Sanitize(f, 200))}" : "in a session";

    private static string Named(string mode) => mode switch
    {
        "plan" => "plan mode",
        "acceptEdits" => "accepts edits only",
        "dontAsk" => "don't ask mode",
        _ => "asks before acting",
    };

    public static bool IsRisky(string mode) => mode is "auto" or "bypassPermissions";

    private WatchAlert Alert(string mode, LiveModeMessage message, DateTimeOffset at)
    {
        var folder = message.Folder is { Length: > 0 } f ? DisplayText.Sanitize(f, 200) : null;
        var where = Where(message);
        var bypass = mode == "bypassPermissions";
        var title = "Claude Code is acting without asking you";
        var why = bypass
            ? $"Bypass permissions mode was switched on {where}. Claude Code now runs every action, including commands and file changes, without asking you first."
            : $"Auto mode was switched on {where}. Claude Code now decides for itself which actions are safe and runs them without asking you first.";
        var rise = new RiskRise($"live|{message.Session}|{mode}", title, why, bypass ? AgentLevel.FullControl : AgentLevel.ALotOfFreedom, folder, bypass ? BypassRule : AutoRule);
        return new WatchAlert(title, why, at, [rise]);
    }
}

/// <summary>F28: one session as last heard from: its hashed id, its folder (sanitised, as sent), its mode, since when, and when last heard.</summary>
public sealed record LiveSession(string Session, string? Folder, string Mode, DateTimeOffset Since, DateTimeOffset LastSeen);

/// <summary>What a mode message changed: an alert (into auto or bypass), or a History line (back to a mode that asks).</summary>
public sealed record LiveModeChange(WatchAlert? Alert, string? Cleared);
