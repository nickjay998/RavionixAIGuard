using Ravionix.AIGuard.Core.Watch;
using Ravionix.AIGuard.Desktop.ViewModels;

namespace Ravionix.AIGuard.Desktop.Robot;

/// <summary>F21c: where Watch's alerts go when the desktop robot is on screen (instead of a Windows notification).</summary>
public interface IRobotAlerts
{
    /// <summary>The robot is on screen now; when it isn't, alerts are Windows notifications, so nothing is missed.</summary>
    bool Showing { get; }

    void Notify(WatchAlert alert, WatchAlertViewModel shown);
}

/// <summary>F21c: what shows the bubble (the robot window; a fake in tests).</summary>
public interface IRobotSurface
{
    void ShowNotice(RobotNotice notice, Action<RobotAnswer> answered);

    void HideNotice();
}

/// <summary>
/// F21c: one alert, from the robot. It builds the notice from Watch's style and sound choices, plays the Windows sound for
/// a serious alert when chosen, and carries out the answer with Watch's own actions only: Keep and Ignore ask Windows
/// Hello as they do in the window; "No, undo it" only opens the fix preview; "Got it" and a kept change are logged in
/// History. Nothing is ever changed from the bubble.
/// </summary>
/// <param name="askInSession">F27c: "Ask me first in this session" on a Live mode watch alert (null: the button isn't offered).</param>
/// <param name="liveSessions">F28: the Claude Code sessions in auto or bypass now, from the tracker's memory (null: one at a time).</param>
/// <param name="folder">F28: a session folder's short words and full path (null: the alert's own words).</param>
public sealed class RobotAlerts(WatchViewModel watch, IRobotSurface surface, Action playSound, Action<string>? askInSession = null,
    Func<IReadOnlyList<LiveSession>>? liveSessions = null, Func<string, (string Short, string Full)>? folder = null) : IRobotAlerts
{
    /// <summary>F23 gate: desktop alerts from the robot need the licence to include them, asked each time; when not,
    /// alerts are Windows notifications as when the robot is hidden.</summary>
    public bool Showing => watch.RobotShowing && watch.License.Allows(AIGuard.Protection.Feature.RobotDesktopAlerts);

    public void Notify(WatchAlert alert, WatchAlertViewModel shown)
    {
        ArgumentNullException.ThrowIfNull(alert);
        ArgumentNullException.ThrowIfNull(shown);
        var sessions = RobotNotices.IsLiveMode(alert) ? liveSessions?.Invoke() ?? [] : [];
        var many = sessions.Count > 1 && folder is not null;
        var notice = many
            ? RobotNotices.ForLiveSessions(sessions, watch.RobotSound, folder!)
            : RobotNotices.IsLiveMode(alert)
            ? RobotNotices.ForLiveMode(alert, watch.RobotSound, offerAskHere: askInSession is not null && watch.LiveMode == Watch.LiveModeWatch.TellMe && RobotNotices.LiveModeSession(alert) is not null, folder)
            : RobotNotices.For(alert, watch.RobotStyle, watch.RobotSound, shown.HasFix);
        if (notice is null)
        {
            return; // Good to know: listed with Watch's alerts (History), nothing more.
        }

        if (notice.PlaySound)
        {
            playSound();
        }

        surface.ShowNotice(notice, answer => _ = AnswerAsync(answer, shown, many));
    }

    /// <summary>F25c2: a USB offer from the robot: a neutral bubble, no sound, nothing counted as an alert.</summary>
    public void Offer(Watch.UsbOffer offer, Action<Watch.UsbAnswer> answered)
    {
        ArgumentNullException.ThrowIfNull(offer);
        ArgumentNullException.ThrowIfNull(answered);
        surface.ShowNotice(RobotNotices.ForUsb(offer), answer =>
        {
            surface.HideNotice();
            answered(answer switch
            {
                RobotAnswer.ScanUsb => Watch.UsbAnswer.Scan,
                RobotAnswer.NotNow => Watch.UsbAnswer.NotNow,
                _ => Watch.UsbAnswer.GotIt,
            });
        });
    }

    /// <summary>Carries out a bubble answer; the bubble goes, and the robot calms, once the alert is answered.</summary>
    /// <param name="forAll">F28: this bubble named several sessions, so its answer is for all of them.</param>
    public async Task AnswerAsync(RobotAnswer answer, WatchAlertViewModel shown, bool forAll = false)
    {
        ArgumentNullException.ThrowIfNull(shown);
        surface.HideNotice();
        switch (answer)
        {
            case RobotAnswer.Keep:
                if (await watch.KeepAsync(shown))
                {
                    watch.LogAnswer($"Kept: {shown.Title}");
                }

                break;
            case RobotAnswer.Undo:
                watch.Acknowledge(shown);
                shown.FixCommand?.Execute(null);
                break;
            case RobotAnswer.Details:
                AcknowledgeAll(shown, forAll);
                shown.SeeDetailsCommand.Execute(null);
                break;
            case RobotAnswer.Ignore:
                shown.MuteCommand.Execute(null);
                break;
            case RobotAnswer.GotIt:
                AcknowledgeAll(shown, forAll);
                watch.LogAnswer($"Got it: {shown.Title}");
                break;
            case RobotAnswer.AskFirstHere when askInSession is not null && RobotNotices.LiveModeSession(shown.Key) is { } session:
                watch.Acknowledge(shown);
                askInSession(session);
                watch.LogAnswer($"Ask me first in this session: {shown.Title}");
                break;
        }
    }

    /// <summary>F28: a bubble about several sessions answers for all of them.</summary>
    private void AcknowledgeAll(WatchAlertViewModel shown, bool forAll)
    {
        watch.Acknowledge(shown);
        foreach (var other in forAll ? watch.Alerts.Where(a => RobotNotices.LiveModeSession(a.Key) is not null && !a.Acknowledged).ToList() : [])
        {
            watch.Acknowledge(other);
        }
    }
}
