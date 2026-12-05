using System.Globalization;
using Ravionix.AIGuard.Core.Projects;

namespace Ravionix.AIGuard.Desktop.Watch;

/// <summary>F28: how often a scheduled scan runs.</summary>
public enum ScheduleEvery
{
    Off,
    Day,
    Week,
}

/// <summary>
/// F28: "Scan on a schedule": off, every day or one day a week, at a local time, Quick or Full. Kept in the signed
/// settings file. <see cref="LastRun"/> is when the last scheduled scan started, or the last scan that covered it
/// finished; null until the schedule has a starting point.
/// </summary>
public sealed record ScanSchedule
{
    public ScheduleEvery Every { get; init; } = ScheduleEvery.Day;

    public DayOfWeek Day { get; init; } = DayOfWeek.Monday;

    public TimeOnly Time { get; init; } = new(12, 0);

    public ScanType Type { get; init; } = ScanType.Quick;

    public DateTimeOffset? LastRun { get; init; }

    public static ScanSchedule Default { get; } = new();

    /// <summary>
    /// The change from this schedule to <paramref name="next"/> makes AI Guard less watchful (Windows Hello first):
    /// turning it off, or every day to once a week. Full to Quick, another day or another time is not.
    /// </summary>
    public bool IsNarrowedBy(ScanSchedule next)
    {
        ArgumentNullException.ThrowIfNull(next);
        return (Every != ScheduleEvery.Off && next.Every == ScheduleEvery.Off)
            || (Every == ScheduleEvery.Day && next.Every == ScheduleEvery.Week);
    }
}

/// <summary>
/// F28: when scheduled scans are due, in the user's local time (a daylight-saving change moves nothing: 12:00 stays
/// 12:00 on the clock). Pure: the app's one-minute timer asks it; it starts nothing itself. A slot missed while the PC
/// was off, asleep or AI Guard wasn't running runs once at the next check, however many were missed.
/// </summary>
public static class SchedulePlanner
{
    /// <summary>A slot found later than this after its time is said to be missed ("Missed scan at 12:00").</summary>
    public static readonly TimeSpan MissedAfter = TimeSpan.FromMinutes(5);

    /// <summary>How long a skipped slot waits before it is tried again.</summary>
    public static readonly TimeSpan RetryAfter = TimeSpan.FromMinutes(30);

    /// <summary>The latest slot at or before <paramref name="now"/>, or null when the schedule is off.</summary>
    public static DateTimeOffset? Last(ScanSchedule schedule, DateTimeOffset now, TimeZoneInfo zone)
    {
        ArgumentNullException.ThrowIfNull(schedule);
        ArgumentNullException.ThrowIfNull(zone);
        if (schedule.Every == ScheduleEvery.Off)
        {
            return null;
        }

        var today = DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(now, zone).DateTime);
        for (var back = 0; back <= 8; back++)
        {
            var day = today.AddDays(-back);
            if (Runs(schedule, day) && Slot(day, schedule.Time, zone) is var slot && slot <= now)
            {
                return slot;
            }
        }

        return null;
    }

    /// <summary>The first slot after <paramref name="now"/>, or null when the schedule is off.</summary>
    public static DateTimeOffset? Next(ScanSchedule schedule, DateTimeOffset now, TimeZoneInfo zone)
    {
        ArgumentNullException.ThrowIfNull(schedule);
        ArgumentNullException.ThrowIfNull(zone);
        if (schedule.Every == ScheduleEvery.Off)
        {
            return null;
        }

        var today = DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(now, zone).DateTime);
        for (var ahead = 0; ahead <= 8; ahead++)
        {
            var day = today.AddDays(ahead);
            if (Runs(schedule, day) && Slot(day, schedule.Time, zone) is var slot && slot > now)
            {
                return slot;
            }
        }

        return null;
    }

    /// <summary>The slot due now (the latest one, after the last run), or null. Never more than one, however many were missed.</summary>
    public static DateTimeOffset? Due(ScanSchedule schedule, DateTimeOffset now, TimeZoneInfo zone)
    {
        ArgumentNullException.ThrowIfNull(schedule);
        return schedule.LastRun is { } last && Last(schedule, now, zone) is { } slot && slot > last ? slot : null;
    }

    /// <summary>"today 12:00 PM", "tomorrow 12:00 PM" or "Monday 12:00 PM", in local time.</summary>
    public static string When(DateTimeOffset at, DateTimeOffset now, TimeZoneInfo zone)
    {
        ArgumentNullException.ThrowIfNull(zone);
        var local = TimeZoneInfo.ConvertTime(at, zone);
        var today = TimeZoneInfo.ConvertTime(now, zone).Date;
        var day = local.Date == today ? "today"
            : local.Date == today.AddDays(1) ? "tomorrow"
            : local.ToString("dddd", CultureInfo.CurrentCulture);
        return $"{day} {local.ToString("t", CultureInfo.CurrentCulture)}";
    }

    private static bool Runs(ScanSchedule schedule, DateOnly day) => schedule.Every == ScheduleEvery.Day || day.DayOfWeek == schedule.Day;

    /// <summary>
    /// The moment a local date and time happens. A time skipped by the clock going forward runs as soon as the clock is
    /// past it; a time that happens twice when the clock goes back runs the first time.
    /// </summary>
    private static DateTimeOffset Slot(DateOnly day, TimeOnly time, TimeZoneInfo zone)
    {
        var local = day.ToDateTime(time, DateTimeKind.Unspecified);
        while (zone.IsInvalidTime(local))
        {
            local = local.AddMinutes(30);
        }

        var offset = zone.IsAmbiguousTime(local) ? zone.GetAmbiguousTimeOffsets(local).Max() : zone.GetUtcOffset(local);
        return new DateTimeOffset(local, offset);
    }
}

/// <summary>What the schedule says to do at one check.</summary>
public enum ScheduleStep
{
    Nothing,
    Run,
    Skip,
}

/// <summary>
/// F28: the schedule as the running app checks it each minute. A due slot runs, or waits
/// <see cref="SchedulePlanner.RetryAfter"/> while a scan is already running or the PC is saving its battery. Nothing
/// starts here: <see cref="Check"/> says what to do and the window does it. Kept only in memory, apart from
/// <see cref="ScanSchedule.LastRun"/>, which the caller saves.
/// </summary>
public sealed class ScheduledScans(Func<ScanSchedule> schedule, Action<ScanSchedule> save, TimeProvider time)
{
    private DateTimeOffset? _retryAt;

    /// <summary>When a skipped slot is tried again, or null.</summary>
    public DateTimeOffset? RetryAt => _retryAt;

    /// <summary>
    /// What to do now. The first check of a schedule with no starting point only sets one (no scan). A run is saved as
    /// the last run before it starts, so a scan that is cancelled or fails is not tried again until the next slot.
    /// </summary>
    /// <param name="asking">A window or Windows Hello is waiting for the user's answer.</param>
    public (ScheduleStep Step, DateTimeOffset? Slot, bool Missed, string Text) Check(bool busy, bool savingBattery, bool asking = false)
    {
        var plan = schedule();
        var now = time.GetUtcNow();
        if (plan.Every == ScheduleEvery.Off)
        {
            _retryAt = null;
            return (ScheduleStep.Nothing, null, false, string.Empty);
        }

        if (plan.LastRun is null)
        {
            save(plan with { LastRun = now });
            return (ScheduleStep.Nothing, null, false, string.Empty);
        }

        if (SchedulePlanner.Due(plan, now, time.LocalTimeZone) is not { } slot || (_retryAt is { } wait && now < wait))
        {
            return (ScheduleStep.Nothing, null, false, string.Empty);
        }

        var at = TimeZoneInfo.ConvertTime(slot, time.LocalTimeZone).ToString("t", CultureInfo.CurrentCulture);
        if (busy || asking || savingBattery)
        {
            _retryAt = now + SchedulePlanner.RetryAfter;
            var why = busy ? "a scan was already running" : asking ? "AI Guard was waiting for your answer" : "the PC is saving its battery";
            return (ScheduleStep.Skip, slot, false, $"Scheduled scan at {at} waited because {why}. It tries again in 30 minutes.");
        }

        _retryAt = null;
        save(plan with { LastRun = now });
        var missed = now - slot > SchedulePlanner.MissedAfter;
        return (ScheduleStep.Run, slot, missed, missed ? $"Missed scan at {at}, scanning now." : $"Scheduled scan at {at}.");
    }

    /// <summary>A scan of the schedule's type, or a Full one for a Quick schedule, finished: it counts as the slot's run.</summary>
    public void Covered(ScanType type)
    {
        var plan = schedule();
        if (plan.Every != ScheduleEvery.Off && (type == plan.Type || type == ScanType.Full))
        {
            _retryAt = null;
            save(plan with { LastRun = time.GetUtcNow() });
        }
    }
}
