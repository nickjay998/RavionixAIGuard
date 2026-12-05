using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Desktop.Protection;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Desktop.Watch;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F28 (Advisor, owner): scheduled scans. Every day, Quick, at 12:00 unless chosen otherwise, for new installs and for an
/// existing settings file alike. They run only inside the running app, from its minute timer: no Windows task, no new
/// process, no wake timer. A slot missed while the PC was off runs once at the next check, however many were missed.
/// A slot waits 30 minutes while a scan runs or the PC saves its battery. Turning it off, or every day to once a week,
/// asks Windows Hello. Times are local and survive a daylight-saving change.
/// </summary>
public sealed class ScheduleTests : IDisposable
{
    private static readonly TimeZoneInfo London = TimeZoneInfo.FindSystemTimeZoneById("GMT Standard Time");

    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private static DateTimeOffset Local(int year, int month, int day, int hour, int minute = 0) =>
        new(new DateTime(year, month, day, hour, minute, 0), London.GetUtcOffset(new DateTime(year, month, day, hour, minute, 0)));

    [Fact]
    public void TheDefaultIsEveryDayQuickAtNoonForANewInstallAndForAnOlderSettingsFile()
    {
        WatchSettings.Default.Schedule.ShouldBe(new ScanSchedule { Every = ScheduleEvery.Day, Type = ScanType.Quick, Time = new TimeOnly(12, 0) });

        var path = Path.Combine(_tree.Home, "watch-settings.json");
        File.WriteAllText(path, "{\"version\": 1, \"on\": true}");
        var store = new WatchSettingsStore(path, new SafeFileReader(new NeverReadPolicy(_tree.Environment), ReadLimits.Default));
        store.Load().Schedule.Every.ShouldBe(ScheduleEvery.Day, "the owner's file has no schedule yet");
    }

    [Fact]
    public void TheScheduleIsKeptAndReadStrictly()
    {
        var path = Path.Combine(_tree.Home, "watch-settings.json");
        var store = new WatchSettingsStore(path, new SafeFileReader(new NeverReadPolicy(_tree.Environment), ReadLimits.Default));
        var schedule = new ScanSchedule { Every = ScheduleEvery.Week, Day = DayOfWeek.Friday, Time = new TimeOnly(18, 30), Type = ScanType.Full, LastRun = DateTimeOffset.UnixEpoch };
        store.Save(WatchSettings.Default with { Schedule = schedule });
        store.Load().Schedule.ShouldBe(schedule);

        File.WriteAllText(path, "{\"schedule\": {\"every\": \"Hourly\", \"minutes\": 99999, \"type\": \"Custom\", \"day\": 9}}");
        store.Load().Schedule.ShouldBe(ScanSchedule.Default, "anything odd reads as the default");
    }

    [Fact]
    public void AScheduleChangedOutsideTheAppCannotTurnScansOff()
    {
        var path = Path.Combine(_tree.Home, "watch-settings.json");
        var reader = new SafeFileReader(new NeverReadPolicy(_tree.Environment), ReadLimits.Default);
        var signer = new Signer(new FixedKey(), reader);
        var store = new WatchSettingsStore(path, reader, signer);
        store.Save(WatchSettings.Default);
        File.WriteAllText(path, File.ReadAllText(path).Replace("\"every\": \"Day\"", "\"every\": \"Off\"", StringComparison.Ordinal));

        store.Load().Schedule.Every.ShouldBe(ScheduleEvery.Day);
    }

    [Fact]
    public void ALastRunForgedIntoTheFutureCannotQuietScheduledScans()
    {
        var path = Path.Combine(_tree.Home, "watch-settings.json");
        var reader = new SafeFileReader(new NeverReadPolicy(_tree.Environment), ReadLimits.Default);
        var store = new WatchSettingsStore(path, reader, new Signer(new FixedKey(), reader));
        store.Save(WatchSettings.Default with { Schedule = ScanSchedule.Default with { LastRun = new DateTimeOffset(2026, 10, 13, 12, 0, 0, TimeSpan.Zero) } });
        File.WriteAllText(path, File.ReadAllText(path).Replace("2026-10-13", "2099-10-13", StringComparison.Ordinal));

        store.Load().Schedule.LastRun.ShouldBeNull("the next check sets a new starting point");
    }

    [Fact]
    public void NextAndLastFollowTheLocalClockAcrossTheAutumnChange()
    {
        // The clocks in London go back at 02:00 on 25 October 2026; 12:00 stays 12:00 on the clock.
        var daily = ScanSchedule.Default;
        var before = SchedulePlanner.Next(daily, Local(2026, 10, 24, 13), London)!.Value;
        TimeZoneInfo.ConvertTime(before, London).Hour.ShouldBe(12);
        before.Offset.ShouldBe(TimeSpan.Zero, "25 October noon is GMT");
        SchedulePlanner.Last(daily, Local(2026, 10, 25, 11), London)!.Value.Offset.ShouldBe(TimeSpan.FromHours(1), "24 October noon was BST");
    }

    [Fact]
    public void ATimeTheClockSkipsRunsWhenTheClockIsPastItAndATimeThatHappensTwiceRunsOnce()
    {
        // 29 March 2026: 01:00 GMT becomes 02:00 BST, so 01:30 never happens.
        var night = ScanSchedule.Default with { Time = new TimeOnly(1, 30) };
        var spring = SchedulePlanner.Next(night, Local(2026, 3, 28, 23), London)!.Value;
        TimeZoneInfo.ConvertTime(spring, London).ShouldBe(new DateTimeOffset(2026, 3, 29, 2, 0, 0, TimeSpan.FromHours(1)));

        // 25 October 2026: 01:30 happens twice; the first time (BST) is the slot.
        var autumn = SchedulePlanner.Next(night, Local(2026, 10, 24, 23), London)!.Value;
        autumn.Offset.ShouldBe(TimeSpan.FromHours(1));
        autumn.UtcDateTime.ShouldBe(new DateTime(2026, 10, 25, 0, 30, 0, DateTimeKind.Utc));
    }

    [Fact]
    public void AWeekOffGivesOneCatchUpNotSeven()
    {
        var clock = new Clock(Local(2026, 10, 12, 11)) { Zone = London };
        var schedule = ScanSchedule.Default with { LastRun = Local(2026, 10, 5, 12, 1) };
        var runs = new ScheduledScans(() => schedule, s => schedule = s, clock);

        var (step, slot, missed, text) = runs.Check(busy: false, savingBattery: false);

        step.ShouldBe(ScheduleStep.Run);
        slot.ShouldBe(Local(2026, 10, 11, 12));
        missed.ShouldBeTrue();
        text.ShouldStartWith("Missed scan at ");
        runs.Check(busy: false, savingBattery: false).Step.ShouldBe(ScheduleStep.Nothing, "at most one catch-up");
    }

    [Fact]
    public void TheFirstCheckOnlySetsAStartingPointAndAWeeklyScheduleRunsOnItsDay()
    {
        var clock = new Clock(Local(2026, 10, 13, 9)) { Zone = London }; // a Tuesday
        var schedule = ScanSchedule.Default with { Every = ScheduleEvery.Week, Day = DayOfWeek.Wednesday };
        var runs = new ScheduledScans(() => schedule, s => schedule = s, clock);

        runs.Check(false, false).Step.ShouldBe(ScheduleStep.Nothing);
        schedule.LastRun.ShouldBe(clock.Now, "a starting point, no scan");
        clock.Now = Local(2026, 10, 13, 12, 1);
        runs.Check(false, false).Step.ShouldBe(ScheduleStep.Nothing, "Tuesday is not the day");
        clock.Now = Local(2026, 10, 14, 12, 1);
        var due = runs.Check(false, false);
        due.Step.ShouldBe(ScheduleStep.Run);
        due.Missed.ShouldBeFalse();
    }

    [Fact]
    public void ASlotWaitsThirtyMinutesWhileAScanRunsOrTheBatteryIsSaved()
    {
        var clock = new Clock(Local(2026, 10, 14, 12, 1)) { Zone = London };
        var schedule = ScanSchedule.Default with { LastRun = Local(2026, 10, 13, 12, 1) };
        var runs = new ScheduledScans(() => schedule, s => schedule = s, clock);

        var busy = runs.Check(busy: true, savingBattery: false);
        busy.Step.ShouldBe(ScheduleStep.Skip);
        busy.Text.ShouldContain("a scan was already running");
        runs.RetryAt.ShouldBe(clock.Now + TimeSpan.FromMinutes(30));
        clock.Now += TimeSpan.FromMinutes(10);
        runs.Check(false, false).Step.ShouldBe(ScheduleStep.Nothing, "still waiting");
        clock.Now += TimeSpan.FromMinutes(20);
        runs.Check(false, savingBattery: true).Text.ShouldContain("saving its battery");
        clock.Now += TimeSpan.FromMinutes(30);
        runs.Check(false, false).Step.ShouldBe(ScheduleStep.Run);
    }

    [Fact]
    public void AFullScanCoversAQuickSlotButAQuickScanDoesNotCoverAFullOne()
    {
        var clock = new Clock(Local(2026, 10, 14, 12, 30)) { Zone = London };
        var schedule = ScanSchedule.Default with { Type = ScanType.Full, LastRun = Local(2026, 10, 13, 12, 1) };
        var runs = new ScheduledScans(() => schedule, s => schedule = s, clock);

        runs.Covered(ScanType.Quick);
        runs.Check(false, false).Step.ShouldBe(ScheduleStep.Run);

        schedule = schedule with { Type = ScanType.Quick, LastRun = Local(2026, 10, 13, 12, 1) };
        runs.Covered(ScanType.Full);
        runs.Check(false, false).Step.ShouldBe(ScheduleStep.Nothing);
    }

    [Fact]
    public async Task OffAndDailyToWeeklyAskWindowsHelloAndOtherChangesDont()
    {
        var check = new Check { Answer = CheckOutcome.NotConfirmed };
        var watch = new WatchViewModel(new MemoryWatchSettings(), TimeProvider.System, check: check);

        (await watch.SetScheduleAsync(watch.Schedule with { Every = ScheduleEvery.Week })).ShouldBeFalse();
        watch.Schedule.Every.ShouldBe(ScheduleEvery.Day, "a no leaves it as it was");
        (await watch.SetScheduleAsync(watch.Schedule with { Every = ScheduleEvery.Off })).ShouldBeFalse();
        check.Reasons.ShouldBe(["Confirm it's you to scan once a week instead of every day", "Confirm it's you to turn scheduled scans off"]);

        (await watch.SetScheduleAsync(watch.Schedule with { Type = ScanType.Full })).ShouldBeTrue();
        (await watch.SetScheduleAsync(watch.Schedule with { Type = ScanType.Quick })).ShouldBeTrue("Full to Quick isn't narrowing");
        (await watch.SetScheduleAsync(watch.Schedule with { Time = new TimeOnly(9, 0) })).ShouldBeTrue();
        check.Reasons.Count.ShouldBe(2);

        check.Answer = CheckOutcome.Confirmed;
        watch.ScheduleWeekly = true;
        await Task.Yield();
        watch.Schedule.Every.ShouldBe(ScheduleEvery.Week);
        (await watch.SetScheduleAsync(watch.Schedule with { Every = ScheduleEvery.Day })).ShouldBeTrue();
        check.Reasons.Count.ShouldBe(3, "back to every day is more watchful");
    }

    [Fact]
    public void TheNextScanIsSaidInLocalTime()
    {
        var clock = new Clock(Local(2026, 10, 14, 9)) { Zone = London };
        var watch = new WatchViewModel(new MemoryWatchSettings(), clock);
        watch.NextScheduledText.ShouldStartWith("Next scheduled scan: today ");
        watch.NextScheduledText.ShouldEndWith("(Quick)");

        clock.Now = Local(2026, 10, 14, 13);
        watch.NextScheduledText.ShouldStartWith("Next scheduled scan: tomorrow ");
    }

    [Fact]
    public async Task ADueScanRunsQuietlyFromTheWindowAndBatterySavingMakesItWait()
    {
        var clock = new Clock(Local(2026, 10, 14, 12, 1)) { Zone = London };
        var settings = new MemoryWatchSettings();
        settings.Save(WatchSettings.Default with { Schedule = ScanSchedule.Default with { LastRun = Local(2026, 10, 13, 12, 1) } });
        var power = new Power { Saver = true };
        var scanner = new CountingScanner(_tree);
        var vm = new MainViewModel(scanner, new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), clock, watch: new WatchViewModel(settings, clock), power: power);

        await vm.CheckScheduleAsync(inFront: false);
        scanner.Scopes.ShouldBeEmpty();
        vm.Status.ShouldContain("tries again in 30 minutes");
        vm.Watch.NextScheduledText.ShouldContain("today", customMessage: "the retry is the next one");

        power.Saver = false;
        clock.Now += TimeSpan.FromMinutes(31);
        await vm.CheckScheduleAsync(inFront: false);
        scanner.Scopes.ShouldHaveSingleItem().Type.ShouldBe(ScanType.Quick);
        vm.IsScanViewOpen.ShouldBeFalse("not in front: no full-screen view");
        vm.Status.ShouldStartWith("Missed scan at ");
        settings.Load().Schedule.LastRun.ShouldBe(clock.Now);
    }

    [Fact]
    public async Task AQuietScanThatStopsIsNotReportedAsFinished()
    {
        var clock = new Clock(Local(2026, 10, 14, 12, 1)) { Zone = London };
        var settings = new MemoryWatchSettings();
        settings.Save(WatchSettings.Default with { Schedule = ScanSchedule.Default with { LastRun = Local(2026, 10, 13, 12, 1) } });
        var scanner = new CountingScanner(_tree);
        var vm = new MainViewModel(scanner, new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), clock, watch: new WatchViewModel(settings, clock));
        await vm.CheckScheduleAsync(inFront: false);
        vm.HasResult.ShouldBeTrue();

        scanner.Stop = true;
        clock.Now += TimeSpan.FromDays(1);
        await vm.CheckScheduleAsync(inFront: false);

        vm.Status.ShouldStartWith("The scan stopped unexpectedly");
        vm.HasResult.ShouldBeTrue("a quiet scan keeps the last results");
    }

    internal sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;

        public TimeZoneInfo Zone { get; init; } = TimeZoneInfo.Utc;

        public override DateTimeOffset GetUtcNow() => Now;

        public override TimeZoneInfo LocalTimeZone => Zone;
    }

    private sealed class Power : IPowerSource
    {
        public bool OnBattery => false;

        public bool Saver { get; set; }

        public bool SaverOn => Saver;

        public event EventHandler? Changed
        {
            add { }
            remove { }
        }
    }

    private sealed class CountingScanner(FixtureTree tree) : IScanService
    {
        public List<ScanScope> Scopes { get; } = [];

        public bool Stop { get; set; }

        public ScanEnvironment Environment => tree.Environment;

        public MachineScanResult Scan(CancellationToken cancellationToken) => tree.ScanMachine();

        public MachineScanResult Scan(ScanScope scope, ScanPause? pause, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
        {
            Scopes.Add(scope);
            return Stop ? throw new InvalidOperationException("fake failure") : tree.ScanMachine();
        }
    }

    private sealed class Check : IUserCheck
    {
        public CheckOutcome Answer { get; set; } = CheckOutcome.Confirmed;

        public List<string> Reasons { get; } = [];

        public Task<CheckOutcome> ConfirmAsync(string reason)
        {
            Reasons.Add(reason);
            return Task.FromResult(Answer);
        }

        public Task<string> StatusAsync() => Task.FromResult("test");
    }

    private sealed class FixedKey : IIntegrityKey
    {
        private readonly byte[] _key = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];

        public byte[] Key() => _key;
    }

    private sealed class NoClipboard : IClipboardService
    {
        public void SetText(string text)
        {
        }
    }

    private sealed class NoSave : ISaveFileService
    {
        public string? AskForHtmlPath(string suggestedFileName) => null;
    }

    private sealed class NoWriter : IReportFileWriter
    {
        public void Write(string path, string text)
        {
        }
    }

    private sealed class NoOpener : IFileLocationOpener
    {
        public (bool Opened, string? Reason) TryOpen(string path) => (false, null);
    }
}
