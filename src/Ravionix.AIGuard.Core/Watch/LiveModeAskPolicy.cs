using System.Collections.Concurrent;

namespace Ravionix.AIGuard.Core.Watch;

/// <summary>
/// F27c: whether AI Guard answers a PreToolUse with "ask": the session reports auto or bypassPermissions in that very
/// message, and either Live mode watch is set to "Ask me first" or the user chose "Ask me first in this session" for
/// it. Read on the pipe's thread, changed on the window's, so it is thread-safe. Never anything but ask or nothing.
/// </summary>
public sealed class LiveModeAskPolicy
{
    private readonly ConcurrentDictionary<string, bool> _sessions = new(StringComparer.Ordinal);
    private volatile bool _askFirst;

    /// <summary>Live mode watch is set to "Ask me first": every session in auto or bypass asks.</summary>
    public bool AskFirst
    {
        get => _askFirst;
        set => _askFirst = value;
    }

    /// <summary>"Ask me first in this session" from an alert: that session asks until AI Guard restarts.</summary>
    public void AskInSession(string session)
    {
        ArgumentNullException.ThrowIfNull(session);
        _sessions[session] = true;
    }

    public bool AsksIn(string session) => _sessions.ContainsKey(session);

    public bool ShouldAsk(LiveModeMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        return message.Event == "PreToolUse" && message.Mode is { } mode && LiveModeTracker.IsRisky(mode)
            && (_askFirst || (message.Session is { } session && _sessions.ContainsKey(session)));
    }
}
