using System.Globalization;
using System.IO;
using System.Text.Json;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Views;
using Ravionix.AIGuard.Core.Watch;

namespace Ravionix.AIGuard.Desktop.Watch;

/// <summary>
/// F10: the user's Watch choices, in %LOCALAPPDATA%\RavionixAIGuard\watch-settings.json: Watch on or off, paused until
/// when, the things not to mention again (their key and masked title), whether the tray has been explained, and what
/// the user set for "Start with Windows". The file is ours, but read as hostile input: size-capped, strictly typed,
/// and a damaged file reads as the defaults (Watch off). It never holds a path's contents or a secret. F11: it also
/// keeps the less safe actions that were blocked because the user did not confirm it was them, and it is signed: a
/// file changed outside the app is reported, and its pause and "don't tell me again" list are not trusted.
/// </summary>
public sealed class WatchSettingsStore(string path, SafeFileReader reader, Protection.Signer? signer = null) : ViewModels.IWatchSettings
{
    private const int MaxBlocked = 50;

    public const string FileName = "watch-settings.json";

    /// <summary>The limit every settings file has (<see cref="ReadLimits.MaxConfigBytes"/>): 500 keeps need more than 128 KB.</summary>
    private const int MaxBytes = 1024 * 1024;

    private const int MaxMuted = 500;

    /// <summary>The most keeps. A keep is never dropped to make room: the next one is refused.</summary>
    public const int MaxKept = MaxMuted;

    /// <summary>The most places one keep remembers. A finding in more can't be kept: a keep is always complete.</summary>
    public const int MaxKeptPlaces = 500;

    /// <summary>A new keep is refused past this, so keeps alone can't fill the file and refuse every other change.</summary>
    public const int MaxBytesForKeeping = 768 * 1024;

    /// <summary>
    /// The most prints all keeps hold: about 580 KB as written, indented. With 500 keeps' paths and titles that can come
    /// close to <see cref="MaxBytes"/>, which <see cref="Save"/> checks for itself.
    /// </summary>
    public const int MaxKeptPrints = 20_000;

    public string Path { get; } = path;

    public static WatchSettingsStore ForUser(ScanEnvironment environment, SafeFileReader reader)
    {
        ArgumentNullException.ThrowIfNull(environment);
        return new WatchSettingsStore(System.IO.Path.Combine(environment.LocalAppData, "RavionixAIGuard", FileName), reader);
    }

    public WatchSettings Load()
    {
        var check = signer?.Verify(Path, []);
        var settings = LoadUnchecked();
        if (check?.State == Protection.IntegrityState.Changed)
        {
            // Changed outside the app: what could quiet AI Guard (a pause, things not mentioned again, folders and drives
            // left out of scans) is dropped.
            return settings with { PausedUntil = null, Muted = [], Kept = [], Schedule = settings.Schedule with { Every = ScanSchedule.Default.Every, LastRun = null }, Search = SearchSettings.Default, ChangedOutsideAt = check.ChangedAt ?? DateTimeOffset.MinValue };
        }

        if (check?.State == Protection.IntegrityState.NotYetSigned && File.Exists(Path))
        {
            signer!.Sign(Path, [], []);
        }

        return settings;
    }

    private WatchSettings LoadUnchecked()
    {
        var read = reader.ReadAll(Path, MaxBytes);
        if (!read.IsOk)
        {
            return WatchSettings.Default;
        }

        using var parsed = JsonInput.ParseObject(read.Content, maxDepth: 6);
        if (parsed.Status != JsonParseStatus.Ok)
        {
            return WatchSettings.Default;
        }

        var root = parsed.Document!.RootElement;
        bool Flag(string name) => root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;
        DateTimeOffset? paused = root.TryGetProperty("pausedUntil", out var p) && p.ValueKind == JsonValueKind.String
            && DateTimeOffset.TryParse(p.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var until) ? until : null;
        var muted = new List<MutedItem>();
        if (root.TryGetProperty("muted", out var list) && list.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in list.EnumerateArray().Take(MaxMuted))
            {
                if (item.ValueKind == JsonValueKind.Object
                    && item.TryGetProperty("key", out var key) && key.ValueKind == JsonValueKind.String
                    && item.TryGetProperty("title", out var title) && title.ValueKind == JsonValueKind.String)
                {
                    muted.Add(new MutedItem(key.GetString()!, PermissionText.Mask(title.GetString()!, out _)));
                }
            }
        }

        var blocked = new List<BlockedItem>();
        if (root.TryGetProperty("blocked", out var b) && b.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in b.EnumerateArray().TakeLast(MaxBlocked))
            {
                if (item.ValueKind == JsonValueKind.Object
                    && item.TryGetProperty("at", out var at) && at.ValueKind == JsonValueKind.String
                    && DateTimeOffset.TryParse(at.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var when)
                    && item.TryGetProperty("what", out var what) && what.ValueKind == JsonValueKind.String)
                {
                    blocked.Add(new BlockedItem(when, PermissionText.Mask(what.GetString()!, out _)));
                }
            }
        }

        // F21: the robot in the app is on unless the user turned it off.
        var robotInApp = !root.TryGetProperty("robotInApp", out var robot) || robot.ValueKind != JsonValueKind.False;
        // F21b: the desktop robot is on unless turned off; its size, side and hide time, read strictly.
        var robotOnDesktop = !root.TryGetProperty("robotOnDesktop", out var desk) || desk.ValueKind != JsonValueKind.False;
        T Choice<T>(string name, T fallback)
            where T : struct, Enum =>
            root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String && Enum.TryParse<T>(v.GetString(), ignoreCase: false, out var parsed) && Enum.IsDefined(parsed) ? parsed : fallback;
        DateTimeOffset? hidden = root.TryGetProperty("robotHiddenUntil", out var h) && h.ValueKind == JsonValueKind.String
            && DateTimeOffset.TryParse(h.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var hiddenUntil) ? hiddenUntil : null;
        // F21c: alerts answered from the robot's bubble, for History; read like the blocked list.
        var answered = new List<BlockedItem>();
        if (root.TryGetProperty("answered", out var ans) && ans.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in ans.EnumerateArray().TakeLast(MaxBlocked))
            {
                if (item.ValueKind == JsonValueKind.Object
                    && item.TryGetProperty("at", out var at) && at.ValueKind == JsonValueKind.String
                    && DateTimeOffset.TryParse(at.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var when)
                    && item.TryGetProperty("what", out var what) && what.ValueKind == JsonValueKind.String)
                {
                    answered.Add(new BlockedItem(when, PermissionText.Mask(what.GetString()!, out _)));
                }
            }
        }

        // F28: things kept on purpose, read strictly; each is tied to its evidence by a fingerprint.
        var kept = new List<KeptItem>();
        if (root.TryGetProperty("kept", out var keptList) && keptList.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in keptList.EnumerateArray().TakeLast(MaxMuted))
            {
                if (item.ValueKind == JsonValueKind.Object
                    && item.TryGetProperty("rule", out var rule) && rule.ValueKind == JsonValueKind.String
                    && item.TryGetProperty("path", out var keptPath) && keptPath.ValueKind == JsonValueKind.String
                    && item.TryGetProperty("title", out var keptTitle) && keptTitle.ValueKind == JsonValueKind.String
                    && item.TryGetProperty("at", out var keptAt) && keptAt.ValueKind == JsonValueKind.String
                    && DateTimeOffset.TryParse(keptAt.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var keptWhen)
                    && item.TryGetProperty("level", out var level) && level.ValueKind == JsonValueKind.String
                    && Enum.TryParse<Core.Findings.Severity>(level.GetString(), ignoreCase: false, out var keptLevel) && Enum.IsDefined(keptLevel)
                    && item.TryGetProperty("places", out var places) && places.ValueKind == JsonValueKind.Array)
                {
                    // A keep is whole or it isn't one: anything less could hold for a finding it never saw.
                    List<string> prints = [.. places.EnumerateArray().Where(p => p.ValueKind == JsonValueKind.String).Select(p => p.GetString()!)];
                    List<string> files = item.TryGetProperty("files", out var keptFiles) && keptFiles.ValueKind == JsonValueKind.Array
                        ? [.. keptFiles.EnumerateArray().Where(f => f.ValueKind == JsonValueKind.String).Select(f => f.GetString()!)]
                        : [];
                    if (prints.Count > 0 && prints.Count == places.GetArrayLength() && prints.Count <= MaxKeptPlaces && files.Count <= MaxKeptPlaces)
                    {
                        kept.Add(new KeptItem(rule.GetString()!, keptPath.GetString()!, PermissionText.Mask(keptTitle.GetString()!, out _), keptWhen, keptLevel, prints) { Files = files });
                    }
                }
            }
        }

        return new WatchSettings(Flag("on"), paused, muted, Flag("trayExplained"), Flag("startWithWindows"))
        {
            Kept = kept,
            Schedule = root.TryGetProperty("schedule", out var schedule) && schedule.ValueKind == JsonValueKind.Object ? ReadSchedule(schedule) : ScanSchedule.Default,
            Blocked = blocked,
            Answered = answered,
            RobotStyle = Choice("robotStyle", Robot.RobotStyle.Ask),
            RobotSound = !root.TryGetProperty("robotSound", out var snd) || snd.ValueKind != JsonValueKind.False,
            ShowRobotInApp = robotInApp,
            RobotOnDesktop = robotOnDesktop,
            RobotSize = Choice("robotSize", Robot.RobotSize.Small),
            RobotSide = Choice("robotSide", Robot.RobotSide.Right),
            LiveMode = Choice("liveMode", LiveModeWatch.Off),
            ModeLockWatched = Flag("modeLockWatched"),
            RobotHiddenUntil = hidden,
            Search = root.TryGetProperty("search", out var search) && search.ValueKind == JsonValueKind.Object ? ReadSearch(search) : SearchSettings.Default,
        };
    }

    /// <summary>F28: "Scan on a schedule", read strictly; anything odd reads as the default (every day, Quick, 12:00).</summary>
    private static ScanSchedule ReadSchedule(JsonElement schedule)
    {
        T Choice<T>(string name, T fallback)
            where T : struct, Enum =>
            schedule.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String && Enum.TryParse<T>(v.GetString(), ignoreCase: false, out var parsed) && Enum.IsDefined(parsed) ? parsed : fallback;
        var minutes = schedule.TryGetProperty("minutes", out var m) && m.ValueKind == JsonValueKind.Number && m.TryGetInt32(out var value) && value is >= 0 and < 24 * 60
            ? value : ScanSchedule.Default.Time.Hour * 60;
        DateTimeOffset? last = schedule.TryGetProperty("lastRun", out var l) && l.ValueKind == JsonValueKind.String
            && DateTimeOffset.TryParse(l.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at) ? at : null;
        var type = Choice("type", ScanType.Quick);
        return new ScanSchedule
        {
            Every = Choice("every", ScheduleEvery.Day),
            Day = Choice("day", DayOfWeek.Monday),
            Time = new TimeOnly(minutes / 60, minutes % 60),
            Type = type == ScanType.Full ? ScanType.Full : ScanType.Quick,
            LastRun = last,
        };
    }

    /// <summary>F25: "Where to search", read strictly. Only full paths are kept, at most <see cref="SearchSettings.MaxPaths"/> of each.</summary>
    private static SearchSettings ReadSearch(JsonElement search)
    {
        List<string>? Paths(string name) =>
            search.TryGetProperty(name, out var list) && list.ValueKind == JsonValueKind.Array
                ? [.. list.EnumerateArray()
                    .Where(p => p.ValueKind == JsonValueKind.String)
                    .Select(p => p.GetString()!)
                    .Where(SearchSettings.IsUsablePath)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Take(SearchSettings.MaxPaths)]
                : null;
        T Choice<T>(string name, T fallback)
            where T : struct, Enum =>
            search.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String && Enum.TryParse<T>(v.GetString(), ignoreCase: false, out var parsed) && Enum.IsDefined(parsed) ? parsed : fallback;

        var type = Choice("type", ScanType.Quick);
        return new SearchSettings
        {
            // A Custom scan's picks are for that scan only, so the next start offers Quick.
            Type = type == ScanType.Custom ? ScanType.Quick : type,
            Drives = Paths("drives"),
            SkipFolders = Paths("skip") ?? [],
            Cloud = Choice("cloud", CloudFolderMode.Skip),
            PauseOnBattery = search.TryGetProperty("pauseOnBattery", out var battery) && battery.ValueKind == JsonValueKind.True,
            OfferUsb = search.TryGetProperty("offerUsb", out var usb) && usb.ValueKind == JsonValueKind.True,
            LastQuick = Seconds("lastQuickSeconds"),
            LastFull = Seconds("lastFullSeconds"),
        };

        TimeSpan? Seconds(string name) =>
            search.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetDouble(out var s)
                && s >= 0 && s <= SearchSettings.MaxKeptDuration.TotalSeconds ? TimeSpan.FromSeconds(s) : null;
    }

    /// <summary>
    /// F28 review: writes the settings, or returns false and leaves the file as it is when they wouldn't fit: a file over
    /// <see cref="MaxBytes"/> loads as defaults, with Watch off and every keep gone.
    /// </summary>
    public bool Save(WatchSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var content = Serialized(settings);
        if (content.Length > MaxBytes)
        {
            return false;
        }

        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path)!);

        // Whole, to a temp file, then moved over the old one, so a crash never leaves half a file.
        var temp = Path + ".tmp";
        File.WriteAllBytes(temp, content);
        File.Move(temp, Path, overwrite: true);
        signer?.Sign(Path, [], []);
        return true;
    }

    /// <summary>F28 review: how large these settings would be on disk.</summary>
    public long SizeOf(WatchSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return Serialized(settings).Length;
    }

    private static byte[] Serialized(WatchSettings settings)
    {
        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            json.WriteStartObject();
            json.WriteNumber("version", 1);
            json.WriteBoolean("on", settings.On);
            if (settings.PausedUntil is { } until)
            {
                json.WriteString("pausedUntil", until.ToString("O", CultureInfo.InvariantCulture));
            }

            json.WriteStartArray("muted");
            foreach (var item in settings.Muted.Take(MaxMuted))
            {
                json.WriteStartObject();
                json.WriteString("key", item.Key);
                json.WriteString("title", PermissionText.Mask(item.Title, out _));
                json.WriteEndObject();
            }

            json.WriteEndArray();
            json.WriteBoolean("trayExplained", settings.TrayExplained);
            json.WriteBoolean("startWithWindows", settings.StartWithWindows);
            json.WriteStartArray("blocked");
            foreach (var item in settings.Blocked.TakeLast(MaxBlocked))
            {
                json.WriteStartObject();
                json.WriteString("at", item.At.ToString("O", CultureInfo.InvariantCulture));
                json.WriteString("what", PermissionText.Mask(item.What, out _));
                json.WriteEndObject();
            }

            json.WriteEndArray();
            json.WriteBoolean("robotInApp", settings.ShowRobotInApp);
            json.WriteBoolean("robotOnDesktop", settings.RobotOnDesktop);
            json.WriteString("robotSize", settings.RobotSize.ToString());
            json.WriteString("robotSide", settings.RobotSide.ToString());
            if (settings.RobotHiddenUntil is { } robotHidden)
            {
                json.WriteString("robotHiddenUntil", robotHidden.ToString("O", CultureInfo.InvariantCulture));
            }

            json.WriteString("robotStyle", settings.RobotStyle.ToString());
            json.WriteBoolean("robotSound", settings.RobotSound);
            json.WriteString("liveMode", settings.LiveMode.ToString());
            json.WriteBoolean("modeLockWatched", settings.ModeLockWatched);
            json.WriteStartArray("answered");
            foreach (var item in settings.Answered.TakeLast(MaxBlocked))
            {
                json.WriteStartObject();
                json.WriteString("at", item.At.ToString("O", CultureInfo.InvariantCulture));
                json.WriteString("what", PermissionText.Mask(item.What, out _));
                json.WriteEndObject();
            }

            json.WriteEndArray();

            // F28: kept on purpose (masked title, the level, the prints of each place's masked evidence) and the schedule.
            json.WriteStartArray("kept");
            foreach (var item in settings.Kept)
            {
                json.WriteStartObject();
                json.WriteString("rule", item.RuleId);
                json.WriteString("path", item.Path);
                json.WriteString("title", PermissionText.Mask(item.Title, out _));
                json.WriteString("at", item.At.ToString("O", CultureInfo.InvariantCulture));
                json.WriteString("level", item.Level.ToString());
                json.WriteStartArray("places");
                foreach (var place in item.Places)
                {
                    json.WriteStringValue(place);
                }

                json.WriteEndArray();
                json.WriteStartArray("files");
                foreach (var file in item.Files)
                {
                    json.WriteStringValue(file);
                }

                json.WriteEndArray();
                json.WriteEndObject();
            }

            json.WriteEndArray();
            json.WriteStartObject("schedule");
            json.WriteString("every", settings.Schedule.Every.ToString());
            json.WriteString("day", settings.Schedule.Day.ToString());
            json.WriteNumber("minutes", (settings.Schedule.Time.Hour * 60) + settings.Schedule.Time.Minute);
            json.WriteString("type", settings.Schedule.Type.ToString());
            if (settings.Schedule.LastRun is { } lastRun)
            {
                json.WriteString("lastRun", lastRun.ToString("O", CultureInfo.InvariantCulture));
            }

            json.WriteEndObject();

            // F25: "Where to search". Drives is left out while it is the default (fixed drives), so new drives are included.
            json.WriteStartObject("search");
            json.WriteString("type", settings.Search.Type.ToString());
            if (settings.Search.Drives is { } drives)
            {
                json.WriteStartArray("drives");
                foreach (var drive in drives.Where(SearchSettings.IsUsablePath).Take(SearchSettings.MaxPaths))
                {
                    json.WriteStringValue(drive);
                }

                json.WriteEndArray();
            }

            json.WriteStartArray("skip");
            foreach (var folder in settings.Search.SkipFolders.Where(SearchSettings.IsUsablePath).Take(SearchSettings.MaxPaths))
            {
                json.WriteStringValue(folder);
            }

            json.WriteEndArray();
            json.WriteString("cloud", settings.Search.Cloud.ToString());
            json.WriteBoolean("pauseOnBattery", settings.Search.PauseOnBattery);
            json.WriteBoolean("offerUsb", settings.Search.OfferUsb);
            foreach (var (name, value) in new[] { ("lastQuickSeconds", settings.Search.LastQuick), ("lastFullSeconds", settings.Search.LastFull) })
            {
                if (value is { } took && took <= SearchSettings.MaxKeptDuration)
                {
                    json.WriteNumber(name, Math.Round(took.TotalSeconds, 1));
                }
            }

            json.WriteEndObject();
            json.WriteEndObject();
        }

        return buffer.ToArray();
    }
}

/// <summary>The Watch choices as kept on disk.</summary>
public sealed record WatchSettings(bool On, DateTimeOffset? PausedUntil, IReadOnlyList<MutedItem> Muted, bool TrayExplained, bool StartWithWindows)
{
    /// <summary>F11: less safe actions that were not confirmed, newest last ("Blocked: not confirmed" on History).</summary>
    public IReadOnlyList<BlockedItem> Blocked { get; init; } = [];

    /// <summary>F21: the robot companion in the left menu (off shows a plain shield).</summary>
    public bool ShowRobotInApp { get; init; } = true;

    /// <summary>F21b: the robot on the desktop while Watch is on (off: Watch's alerts are Windows notifications).</summary>
    public bool RobotOnDesktop { get; init; } = true;

    public Robot.RobotSize RobotSize { get; init; } = Robot.RobotSize.Small;

    public Robot.RobotSide RobotSide { get; init; } = Robot.RobotSide.Right;

    /// <summary>F21b: "Hide for 1 hour" or "Hide until tomorrow"; the robot comes back by itself, silently.</summary>
    public DateTimeOffset? RobotHiddenUntil { get; init; }

    /// <summary>F21c: how the robot tells about an alert: Ask me, Just tell me, or Colour only.</summary>
    public Robot.RobotStyle RobotStyle { get; init; } = Robot.RobotStyle.Ask;

    /// <summary>F21c: the Windows sound when the robot turns red (a serious alert).</summary>
    public bool RobotSound { get; init; } = true;

    /// <summary>F27: Live mode watch for Claude Code: Off (default), Tell me, or (F27c) Ask me first.</summary>
    public LiveModeWatch LiveMode { get; init; } = LiveModeWatch.Off;

    /// <summary>F27d: "Watch the lock": the mode lock no longer being in force is a finding Watch alerts on.</summary>
    public bool ModeLockWatched { get; init; }

    /// <summary>F21c: alerts answered from the robot's bubble ("Got it", "Kept"), newest last, for History.</summary>
    public IReadOnlyList<BlockedItem> Answered { get; init; } = [];

    /// <summary>F25: the scan type to offer and "Where to search".</summary>
    public SearchSettings Search { get; init; } = SearchSettings.Default;

    /// <summary>F28: findings the user kept on purpose (after Windows Hello); dropped when the file was changed outside the app.</summary>
    public IReadOnlyList<KeptItem> Kept { get; init; } = [];

    /// <summary>F28: "Scan on a schedule"; every day, Quick, at 12:00 unless the user chose otherwise.</summary>
    public ScanSchedule Schedule { get; init; } = ScanSchedule.Default;

    /// <summary>F11: set when the file was changed outside the app (not saved); its pause and muted list were dropped.</summary>
    public DateTimeOffset? ChangedOutsideAt { get; init; }

    public static WatchSettings Default { get; } = new(false, null, [], false, false);

    public WatchChoices Choices => new(On, PausedUntil, Muted.Select(m => m.Key).ToHashSet(StringComparer.Ordinal));
}

/// <summary>
/// F25: the scan type to offer next (Quick or Full; a Custom scan's picks are not kept) and "Where to search": the drives
/// a Full scan searches (null: the fixed drives, including ones added later), folders never entered, and what to do with
/// cloud folders. Kept in the signed settings file; a file changed outside the app falls back to these defaults.
/// </summary>
public sealed record SearchSettings
{
    public const int MaxPaths = 64;

    public ScanType Type { get; init; } = ScanType.Quick;

    public IReadOnlyList<string>? Drives { get; init; }

    public IReadOnlyList<string> SkipFolders { get; init; } = [];

    public CloudFolderMode Cloud { get; init; } = CloudFolderMode.Skip;

    /// <summary>F25c: "Pause scans on battery" (off by default): the drive search waits while the PC is on battery.</summary>
    public bool PauseOnBattery { get; init; }

    /// <summary>F25c2: "Offer to scan USB drives when they're plugged in" (off by default). Only ever an offer.</summary>
    public bool OfferUsb { get; init; }

    /// <summary>F25c: how long the last finished Quick scan took, for the estimate under Start. Null before one finishes.</summary>
    public TimeSpan? LastQuick { get; init; }

    /// <summary>F25c: the same for the last finished Full scan.</summary>
    public TimeSpan? LastFull { get; init; }

    public static SearchSettings Default { get; } = new();

    /// <summary>The longest time kept for an estimate; anything longer in the file is ignored.</summary>
    public static readonly TimeSpan MaxKeptDuration = TimeSpan.FromHours(6);

    /// <summary>A full path of sensible length; anything else in the file is ignored.</summary>
    public static bool IsUsablePath(string path) =>
        !string.IsNullOrWhiteSpace(path) && path.Length <= 1024 && Path.IsPathFullyQualified(path) && !path.Any(char.IsControl);

    /// <summary>This scan's scope: the saved settings, with a Custom scan's own drives and folders.</summary>
    public ScanScope Scope(ScanType type, IReadOnlyList<string>? customDrives = null, IReadOnlyList<string>? customFolders = null) => new()
    {
        Type = type,
        Drives = type == ScanType.Custom ? customDrives ?? [] : Drives,
        Folders = type == ScanType.Custom ? customFolders ?? [] : [],
        SkipFolders = SkipFolders,
        Cloud = Cloud,
    };
}

/// <summary>F27: Live mode watch for Claude Code (the Protection page).</summary>
public enum LiveModeWatch
{
    /// <summary>No hook; the same as before F27.</summary>
    Off,

    /// <summary>An alert when a Claude Code session switches to auto or bypass permissions mode.</summary>
    TellMe,

    /// <summary>F27c: the same, and Claude Code asks before each action while a session is in one of those modes.</summary>
    AskFirst,
}

/// <summary>A less safe action that was blocked because the user did not confirm it was them (F11).</summary>
public sealed record BlockedItem(DateTimeOffset At, string What);

/// <summary>
/// F28: a finding kept on purpose: its rule, its file, its masked title, when, its level and a print of each place it
/// was seen (<see cref="Core.Risk.RiskEngine.KeepCover"/>), always all of them. It holds while a finding of the rule is at
/// no higher a level and every place is one of these: seeing fewer of them changes nothing; a new place or a changed line
/// ends it.
/// </summary>
public sealed record KeptItem(string RuleId, string Path, string Title, DateTimeOffset At, Core.Findings.Severity Level, IReadOnlyList<string> Places)
{
    /// <summary>F28 review: a print of each file it is about (<see cref="Core.Risk.RiskEngine.KeepFiles"/>): it ends only when all were read.</summary>
    public IReadOnlyList<string> Files { get; init; } = [];

    public bool Holds(string ruleId, Core.Findings.Severity level, IReadOnlyList<string> places)
    {
        ArgumentNullException.ThrowIfNull(places);
        return RuleId == ruleId && level <= Level && places.All(Places.Contains);
    }
}

/// <summary>Something the user asked not to hear about again: its key, and its title for the list in the window.</summary>
public sealed record MutedItem(string Key, string Title);
