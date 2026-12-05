namespace Ravionix.AIGuard.Desktop.Robot;

/// <summary>F21: how the robot companion looks. Each mood is a set of pre-rendered frames (Assets/Robot).</summary>
public enum RobotMood
{
    /// <summary>Watch is off.</summary>
    Sleep,

    /// <summary>Watch is on and nothing needs you: the shield in its right hand.</summary>
    Calm,

    /// <summary>A scan is running.</summary>
    Scan,

    /// <summary>A scan just finished with nothing serious.</summary>
    Happy,

    /// <summary>Something serious is open, or Watch has an alert: red eyes, a soft red tint, the "!" held up.</summary>
    Alert,
}

/// <summary>
/// F21: the robot's mood from what the app already knows (no new reads). A scan in progress shows first; then anything
/// serious, so an alert is never hidden by Watch being off; then Watch off; then a clean scan just finished; else calm.
/// </summary>
public static class RobotMoods
{
    /// <summary>How long the robot stays happy after a clean scan.</summary>
    public static readonly TimeSpan HappyFor = TimeSpan.FromSeconds(30);

    public static RobotMood For(bool scanning, bool seriousOpen, bool watchAlert, bool watchOn, bool justCleanScan) =>
        scanning ? RobotMood.Scan
        : seriousOpen || watchAlert ? RobotMood.Alert
        : !watchOn ? RobotMood.Sleep
        : justCleanScan ? RobotMood.Happy
        : RobotMood.Calm;

    /// <summary>The frames of one loop: 24 at 12 per second, played forward then back so the loop joins up.</summary>
    public const int Frames = 24;

    public const int FramesPerSecond = 12;

    /// <summary>The frame shown at a step of the forward-and-back loop (0, 1, … 23, 22, … 1, 0, 1, …).</summary>
    public static int FrameAt(long step)
    {
        var period = (2 * Frames) - 2;
        var at = (int)(step % period);
        return at < Frames ? at : period - at;
    }

    /// <summary>The resource name of a frame, as rendered by tools/robot-render.</summary>
    public static string FrameName(RobotMood mood, int frame) => $"{mood.ToString().ToLowerInvariant()}-{frame:00}.png";

    /// <summary>F21b: a frame's path under Assets/Robot: the right-framed set at the top, the left-framed one in Left/.</summary>
    public static string FramePath(RobotSide side, RobotMood mood, int frame) => (side == RobotSide.Left ? "Left/" : string.Empty) + FrameName(mood, frame);
}

/// <summary>F21b: the screen edge the desktop robot docks to. The frames are framed for it, so it holds the shield and
/// the "!" in its right hand on either side.</summary>
public enum RobotSide
{
    Right,
    Left,
}

/// <summary>F21b: the desktop robot's size.</summary>
public enum RobotSize
{
    Small,
    Medium,
}

/// <summary>F21b: where the desktop robot sits: flush with the bottom corner of the work area, above the taskbar.</summary>
public static class RobotPlacement
{
    /// <summary>The window's size in device-independent pixels (the frames are 255 x 240, a 17:16 ratio).</summary>
    public static System.Windows.Size SizeOf(RobotSize size) => size == RobotSize.Medium ? new(221, 208) : new(170, 160);

    /// <summary>Top-left of the window in the work area (the primary monitor's, without the taskbar).</summary>
    public static System.Windows.Point For(System.Windows.Rect workArea, RobotSize size, RobotSide side)
    {
        var s = SizeOf(size);
        var left = side == RobotSide.Left ? workArea.Left : workArea.Right - s.Width;
        return new(left, workArea.Bottom - s.Height);
    }

    /// <summary>When "Hide until tomorrow" ends: 8 in the morning the next day, local time.</summary>
    public static DateTimeOffset Tomorrow(DateTimeOffset now, TimeZoneInfo zone)
    {
        ArgumentNullException.ThrowIfNull(zone);
        var local = TimeZoneInfo.ConvertTime(now, zone);
        var morning = new DateTime(local.Year, local.Month, local.Day, 8, 0, 0, DateTimeKind.Unspecified).AddDays(1);
        return new DateTimeOffset(morning, zone.GetUtcOffset(morning));
    }
}
