using System.Text;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Reporting;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Projects;

/// <summary>
/// F25c: scans on slow PCs. The scan and its drive search run on AI Guard's own dedicated threads at below-normal
/// processor priority (F25d: never Windows' background mode, which starves disk reads); a cancel still wins. "Pause scans on battery" holds the search between folders,
/// and paused time never counts against the time limits.
/// </summary>
public sealed class SlowPcTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    [Fact]
    public void ScanWorkRunsOnDedicatedBelowNormalThreads()
    {
        var seen = new List<(bool Pool, ThreadPriority Priority)>();

        ScanThreads.RunAll(
            [.. Enumerable.Range(0, 3).Select(_ => (Action)(() =>
            {
                lock (seen)
                {
                    seen.Add((Thread.CurrentThread.IsThreadPoolThread, Thread.CurrentThread.Priority));
                }
            }))],
            "test");

        seen.Count.ShouldBe(3);
        seen.ShouldAllBe(s => !s.Pool && s.Priority == ThreadPriority.BelowNormal);
    }

    [Fact]
    public void AFailureOnAScanThreadIsRethrownToTheCallerAndACancelWins()
    {
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();

        Should.Throw<InvalidOperationException>(() => ScanThreads.RunAll([() => throw new InvalidOperationException("x")], "test"));
        Should.Throw<OperationCanceledException>(() => ScanThreads.RunAll(
            [() => throw new InvalidOperationException("caused by the cancel"), () => cancel.Token.ThrowIfCancellationRequested()],
            "test"));
    }

    [Fact]
    public void TheFolderSearchOnItsOwnThreadsFindsTheSame()
    {
        var c = _tree.Drive("driveC");
        var d = _tree.Drive("driveD");
        _tree.Write(Path.Combine(c, "A", ".claude", "settings.json"), "{}");
        _tree.Write(Path.Combine(d, "B", ".mcp.json"), "{}");

        var pool = ProjectFinder.Search(_tree.Environment, _tree.Reader(), new ProjectSearchOptions(), TimeProvider.System, null, default);
        var own = ProjectFinder.Search(_tree.Environment, _tree.Reader(), new ProjectSearchOptions { OwnThreads = true }, TimeProvider.System, null, default);

        own.Projects.Select(p => p.Root).ShouldBe(pool.Projects.Select(p => p.Root));
        own.Projects.Count.ShouldBe(2);
    }

    /// <summary>
    /// F25d (live bug on the owner's PC): Windows' background mode lowers disk priority too, and with other programs using
    /// the disk a scan read about one small file every 7 seconds and sat on one stage for minutes. Scans lower only their
    /// processor priority; no code may ask for background mode again.
    /// </summary>
    [Fact]
    public void ScansNeverUseWindowsBackgroundMode()
    {
        foreach (var file in Architecture.Repo.SourceFiles("src", "Ravionix.AIGuard.Native").Concat(Architecture.Repo.SourceFiles("src", "Ravionix.AIGuard.Desktop")).Concat(Architecture.Repo.SourceFiles("src", "Ravionix.AIGuard.Core")))
        {
            var text = File.ReadAllText(file);
            text.ShouldNotContain("THREAD_MODE_BACKGROUND", customMessage: file);
            text.ShouldNotContain("PROCESS_MODE_BACKGROUND", customMessage: file);
            text.ShouldNotContain("SetThreadPriority", customMessage: file);
            text.ShouldNotContain("SetPriorityClass", customMessage: file);
        }

        File.ReadAllText(Architecture.Repo.At("src", "Ravionix.AIGuard.Native", "NativeMethods.txt")).ShouldNotContain("SetThreadPriority");
    }

    [Fact]
    public void APausedSearchWaitsAndPausedTimeNeverCountsAgainstTheTimeLimit()
    {
        var d = _tree.Drive("driveD");
        _tree.Write(Path.Combine(d, "P", ".claude", "settings.json"), "{}");
        var time = new ManualTime();
        using var pause = new ScanPause(time);
        pause.Pause();

        ProjectSearchResult? result = null;
        var search = new Thread(() => result = ProjectFinder.Search(_tree.Environment, _tree.Reader(), new ProjectSearchOptions { MaxTimePerDrive = TimeSpan.FromMinutes(1), Pause = pause }, time, null, default));
        search.Start();

        search.Join(TimeSpan.FromMilliseconds(300)).ShouldBeFalse("the search waits while paused");
        time.Advance(TimeSpan.FromMinutes(10));
        pause.Resume();
        search.Join(TimeSpan.FromSeconds(30)).ShouldBeTrue();

        pause.PausedFor.ShouldBe(TimeSpan.FromMinutes(10));
        result.ShouldNotBeNull();
        result.Drives.Single().StoppedEarly.ShouldBeNull("ten minutes paused is not ten minutes searching");
        result.Projects.ShouldHaveSingleItem();
    }

    [Fact]
    public void ACancelEndsAPausedSearch()
    {
        _tree.Write(Path.Combine(_tree.Drive("driveD"), "P", ".mcp.json"), "{}");
        using var pause = new ScanPause(TimeProvider.System);
        using var cancel = new CancellationTokenSource();
        pause.Pause();
        Exception? thrown = null;
        var search = new Thread(() =>
        {
            try
            {
                ProjectFinder.Search(_tree.Environment, _tree.Reader(), new ProjectSearchOptions { Pause = pause }, TimeProvider.System, null, cancel.Token);
            }
#pragma warning disable CA1031 // The test inspects what was thrown.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                thrown = ex;
            }
        });
        search.Start();

        cancel.Cancel();

        search.Join(TimeSpan.FromSeconds(30)).ShouldBeTrue();
        thrown.ShouldBeAssignableTo<OperationCanceledException>();
    }

    [Fact]
    public void TheReportSaysHowLongTheScanWasPaused()
    {
        var result = _tree.ScanMachineWithScope(ScanScope.Quick);
        result = result with { Scope = result.Scope with { Duration = TimeSpan.FromMinutes(5), PausedFor = TimeSpan.FromMinutes(3) } };

        var text = new StringWriter();
        ScanReportWriter.WriteText(text, result);
        using var json = new MemoryStream();
        ScanReportWriter.WriteJson(json, result);
        var html = new StringWriter();
        HtmlReportWriter.Write(html, result, DateTimeOffset.UnixEpoch);

        result.Scope.TookText.ShouldBe("took 5 min 00 s, paused 3 min 00 s on battery");
        foreach (var report in new[] { text.ToString(), html.ToString() })
        {
            report.ShouldContain("paused 3 min 00 s on battery");
        }

        Encoding.UTF8.GetString(json.ToArray()).ShouldContain("\"pausedOnBatterySeconds\": 180");
    }

    /// <summary>A clock that moves only when told.</summary>
    private sealed class ManualTime : TimeProvider
    {
        private long _ticks;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Interlocked.Read(ref _ticks);

        public override DateTimeOffset GetUtcNow() => new DateTimeOffset(2026, 10, 29, 12, 0, 0, TimeSpan.Zero).AddTicks(Interlocked.Read(ref _ticks));

        public void Advance(TimeSpan by) => Interlocked.Add(ref _ticks, by.Ticks);
    }
}
