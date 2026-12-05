using System.Globalization;
using System.Text.RegularExpressions;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Tests.Architecture;
using Ravionix.AIGuard.Desktop.ViewModels;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F17: the full-screen scan view. Rows in the scan's real order; each row's words are truthful ("Nothing found",
/// "3 to check", "12 folders", "Stopped early", "Skipped", "Cancelled", never a bare "Done") and final once shown; the
/// ring fills by stages ended; the feed shows masked titles only, newest first; the screen reader hears it at most every
/// few seconds; and at the end the counters are the results' own totals. Also the rating colours' contrast.
/// </summary>
public sealed class ScanScreenTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 10, 27, 12, 0, 0, TimeSpan.Zero);

    private readonly Clock _clock = new(T0);

    private readonly Support.FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private ScanScreenViewModel Model() => new(_clock);

    private static ScanProgress Run(ScanStage stage) => new("…") { Stage = stage, State = StageState.Running };

    private static ScanProgress End(ScanStage stage, int count, StageState state = StageState.Done) => new("Done") { Stage = stage, State = state, Count = count };

    private static ScanProgress Found(ScanStage stage, string title, Severity severity = Severity.High) => new(title) { Stage = stage, Found = new FoundItem(title, severity) };

    [Fact]
    public void TheRowsAreTheRealStagesInTheOrderTheScanRunsThem()
    {
        Model().Stages.Select(s => s.Stage).ShouldBe(Enum.GetValues<ScanStage>());
        Model().Stages.ShouldAllBe(s => s.State == StageRowState.Waiting && s.Result == string.Empty);
    }

    [Theory]
    [InlineData(ScanStage.ProjectFolders, 12, StageState.Done, "12 folders")]
    [InlineData(ScanStage.ProjectFolders, 1, StageState.Done, "1 folder")]
    [InlineData(ScanStage.ProjectFolders, 0, StageState.Done, "No folders found")]
    [InlineData(ScanStage.ClaudeCode, 3, StageState.Done, "3 to check")]
    [InlineData(ScanStage.ClaudeCode, 0, StageState.Done, "Nothing found")]
    [InlineData(ScanStage.AddOns, 2, StageState.StoppedEarly, "Stopped early · 2 to check")]
    [InlineData(ScanStage.AddOns, 0, StageState.StoppedEarly, "Stopped early")]
    [InlineData(ScanStage.FakeApps, 0, StageState.Skipped, "Skipped")]
    public void ARowSaysTruthfullyHowItsStageEnded(ScanStage stage, int count, StageState state, string words)
    {
        var model = Model();
        model.Apply(Run(stage));
        model.Apply(End(stage, count, state));

        var row = model.Stages.Single(s => s.Stage == stage);
        row.Result.ShouldBe(words);
        row.Result.ShouldNotBe("Done");
        row.IsFinal.ShouldBeTrue();
    }

    [Fact]
    public void ACountShownAsFinalNeverChanges()
    {
        var model = Model();
        model.Apply(Run(ScanStage.ClaudeCode));
        model.Apply(Found(ScanStage.ClaudeCode, "Claude Code can run any command without asking"));
        model.Apply(End(ScanStage.ClaudeCode, 1));

        model.Apply(End(ScanStage.ClaudeCode, 5));
        model.Apply(Run(ScanStage.ClaudeCode));
        model.Apply(Found(ScanStage.ClaudeCode, "Late"));

        var row = model.Stages.Single(s => s.Stage == ScanStage.ClaudeCode);
        row.Result.ShouldBe("1 to check");
        row.State.ShouldBe(StageRowState.Done);
        model.High.ShouldBe(1, "nothing is added to a stage that has ended");
    }

    [Fact]
    public void CancelMarksTheRunningStageAndLeavesTheRestWaiting()
    {
        var model = Model();
        model.Apply(Run(ScanStage.ProjectFolders));
        model.Apply(End(ScanStage.ProjectFolders, 4));
        model.Apply(Run(ScanStage.ClaudeCode));

        model.Cancelled();

        model.Stages[0].Result.ShouldBe("4 folders", "an ended stage keeps its words");
        model.Stages[1].Result.ShouldBe("Cancelled");
        model.Stages.Skip(2).ShouldAllBe(s => s.State == StageRowState.Waiting);
        model.NowText.ShouldBe("Cancelled");
    }

    [Fact]
    public void TheRingFillsByStagesEndedNotByTime()
    {
        var model = Model();
        model.Fraction.ShouldBe(0);

        model.Apply(Run(ScanStage.ProjectFolders));
        model.Fraction.ShouldBe(0, "a running stage has not ended");
        model.Apply(End(ScanStage.ProjectFolders, 3));
        model.Apply(new ScanProgress("Skipped") { Stage = ScanStage.ClaudeCode, State = StageState.Skipped });

        model.Fraction.ShouldBe(2.0 / 9);
    }

    /// <summary>F19: findings count up the three counters and the running row ("2 so far") as they come.</summary>
    [Fact]
    public void FindingsCountUpTheCountersAndTheRunningRow()
    {
        var model = Model();
        model.Apply(Run(ScanStage.ClaudeCode));
        model.Apply(Found(ScanStage.ClaudeCode, "One", Severity.High));
        model.Apply(Found(ScanStage.ClaudeCode, "Two", Severity.Medium));

        (model.High, model.Medium, model.Info).ShouldBe((1, 1, 0));
        var row = model.Stages.Single(s => s.Stage == ScanStage.ClaudeCode);
        row.Result.ShouldBe("2 so far");
        row.AutomationName.ShouldBe("Checking Claude Code: running, 2 so far");

        model.Apply(Found(ScanStage.ClaudeCode, "Three", Severity.Info));
        model.Apply(End(ScanStage.ClaudeCode, 3));
        row.Result.ShouldBe("3 to check", "its final count replaces the running one");
    }

    /// <summary>F19: the screen reader hears checks that ended and the counters, never finding titles, at most every few seconds.</summary>
    [Fact]
    public void AScreenReaderHearsChecksAndCountersAtMostEveryFewSeconds()
    {
        var model = Model();
        model.Apply(Run(ScanStage.ClaudeCode));

        model.Apply(Found(ScanStage.ClaudeCode, "A secret title", Severity.High));
        model.LiveText.ShouldBe("1 serious, 0 to check soon, 0 good to know so far.");
        model.Apply(Found(ScanStage.ClaudeCode, "Another", Severity.Medium));
        model.Apply(End(ScanStage.ClaudeCode, 2));
        model.LiveText.ShouldBe("1 serious, 0 to check soon, 0 good to know so far.", "not again within a few seconds");

        _clock.Advance(ScanScreenViewModel.AnnounceEvery);
        model.Apply(Run(ScanStage.OtherApps));
        model.Apply(Found(ScanStage.OtherApps, "Third", Severity.Info));
        model.LiveText.ShouldBe("Checking Claude Code: 2 to check. 1 serious, 1 to check soon, 1 good to know so far.");
        model.LiveText.ShouldNotContain("title");
    }

    [Fact]
    public void TheEndShowsTheResultsOwnTotalsAndHowManyChecksRan()
    {
        var model = Model();
        foreach (var stage in Enum.GetValues<ScanStage>())
        {
            model.Apply(Run(stage));
            if (stage == ScanStage.ClaudeCode)
            {
                model.Apply(Found(stage, "Twice"));
                model.Apply(Found(stage, "Twice again"));
            }

            model.Apply(stage == ScanStage.FakeApps ? new ScanProgress("Skipped") { Stage = stage, State = StageState.Skipped } : End(stage, stage == ScanStage.ClaudeCode ? 2 : 0));
        }

        model.Apply(new ScanProgress("Scan complete") { Totals = new SeverityTotals(1, 0, 4) });
        model.Complete();

        (model.High, model.Medium, model.Info).ShouldBe((1, 0, 4), "duplicates merged, as on the results page");
        model.Title.ShouldBe("Scan finished", "one check was skipped");
        model.NowText.ShouldBe("8 of 9 checks done · 1 skipped");
        model.IsPartial.ShouldBeTrue();
        model.IsWorking.ShouldBeFalse();
        model.Fraction.ShouldBe(1);
    }

    /// <summary>F17.1 (Advisor): "Scan complete · 9 checks done" only when every check ran to the end.</summary>
    [Theory]
    [InlineData(null, "Scan complete", "9 checks done", false)]
    [InlineData(StageState.StoppedEarly, "Scan finished", "8 of 9 checks done · 1 stopped early", true)]
    [InlineData(StageState.Skipped, "Scan finished", "8 of 9 checks done · 1 skipped", true)]
    public void TheEndSaysHonestlyHowManyChecksRanToTheEnd(StageState? last, string title, string line, bool partial)
    {
        var model = Model();
        foreach (var stage in Enum.GetValues<ScanStage>())
        {
            model.Apply(Run(stage));
            model.Apply(stage == ScanStage.ReadableKeys && last is { } state ? new ScanProgress("x") { Stage = stage, State = state, Count = 0 } : End(stage, 0));
        }

        model.Complete();

        model.Title.ShouldBe(title);
        model.NowText.ShouldBe(line);
        model.IsPartial.ShouldBe(partial);
        model.LiveText.ShouldStartWith($"{title}. {line}.");
    }

    [Fact]
    public void AScanThatEndsWithACheckStillRunningSaysSo()
    {
        var model = Model();
        model.Apply(Run(ScanStage.ProjectFolders));
        model.Apply(End(ScanStage.ProjectFolders, 2));
        model.Apply(Run(ScanStage.ClaudeCode));

        model.Complete();

        model.Title.ShouldBe("Scan finished");
        model.NowText.ShouldBe("1 of 9 checks done · 7 not run · 1 not finished");
    }

    [Fact]
    public void AToolIsListedOnce()
    {
        var model = Model();
        model.ToolsNote.ShouldBe("None yet");
        model.Apply(new ScanProgress("Found Cursor") { Tool = "Cursor" });
        model.Apply(new ScanProgress("Found Cursor") { Tool = "Cursor" });

        model.Tools.ShouldBe(["Cursor"]);
        model.ToolsNote.ShouldBeEmpty();
    }

    [Fact]
    public async Task AFinishedScanStaysOnScreenUntilSeeResults()
    {
        var vm = new MainViewModel(new OneScan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), _clock);

        await vm.ScanAsync();

        vm.IsScanning.ShouldBeFalse();
        vm.IsScanViewOpen.ShouldBeTrue();
        vm.ScanScreen.IsComplete.ShouldBeTrue();
        vm.SeeResultsCommand.Execute(null);
        vm.IsScanViewOpen.ShouldBeFalse();
    }

    /// <summary>
    /// F17.2 (owner: "after the scan it goes back to the main menu by itself"): a re-read while "Scan complete" is up (here
    /// a Watch notification's See details, which reads the settings again) refreshes the results behind the screen but
    /// never closes it, resets it or makes it look busy. Only See results leaves.
    /// </summary>
    [Fact]
    public async Task ARereadBehindScanCompleteNeverClosesIt()
    {
        var scans = new CountingScan(_tree);
        var vm = new MainViewModel(scans, new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), _clock);
        await vm.ScanAsync();
        var title = vm.ScanScreen.Title;
        var line = vm.ScanProgressText;
        var seenLive = false;
        vm.PropertyChanged += (_, e) => seenLive |= e.PropertyName == nameof(MainViewModel.IsScanLive) && vm.IsScanLive;

        await vm.OpenAlertAsync(new Core.Watch.RiskRise("agent|ClaudeCode", "Claude Code got more freedom", "Why", Core.Views.AgentLevel.FullControl, null, null), fix: false);

        scans.Rescans.ShouldBe(1, "the settings were read again");
        vm.IsScanViewOpen.ShouldBeTrue("a re-read behind Scan complete never closes it");
        vm.ScanScreen.IsComplete.ShouldBeTrue();
        vm.ScanScreen.Title.ShouldBe(title);
        vm.ScanProgressText.ShouldBe(line);
        seenLive.ShouldBeFalse("Cancel and the radar stay away during a re-read behind the finished screen");
        vm.HasResult.ShouldBeTrue("the results behind it were refreshed");

        vm.SeeResultsCommand.Execute(null);
        vm.IsScanViewOpen.ShouldBeFalse();
    }

    [Fact]
    public async Task AFreshScanStillStartsFromAnEmptyScreen()
    {
        var vm = new MainViewModel(new CountingScan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), _clock);
        await vm.ScanAsync();
        vm.SeeResultsCommand.Execute(null);

        var scan = vm.ScanAsync();
        vm.ScanScreen.IsComplete.ShouldBeFalse("a new scan the user starts begins again");
        vm.IsScanLive.ShouldBeTrue();
        await scan;
        vm.IsScanViewOpen.ShouldBeTrue();
    }

    /// <summary>
    /// F17 (owner chose C): pill text at least 4.5:1 on both ends of its gradient, and each ring at least 3:1 against
    /// the card, both the solid surface and the glass over the ground. The measured values are in the design note.
    /// </summary>
    [Theory]
    [InlineData("Urgent")]
    [InlineData("Check")]
    [InlineData("Clear")]
    public void TheRatingColoursAreReadable(string level)
    {
        var theme = File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "Theme.xaml"));
        var text = Solid(theme, $"Brush.Pill{level}Text");
        var cards = new[] { Solid(theme, "Brush.Surface"), Over(0x12 / 255.0, (1, 1, 1), Solid(theme, "Brush.Ground")) };

        foreach (var stop in Stops(theme, $"Brush.Pill{level}"))
        {
            Contrast(text, stop).ShouldBeGreaterThanOrEqualTo(4.5, $"{level} pill text on {stop}");
        }

        foreach (var stop in Stops(theme, $"Brush.Ring{level}"))
        {
            foreach (var card in cards)
            {
                Contrast(stop, card).ShouldBeGreaterThanOrEqualTo(3.0, $"{level} ring {stop} on {card}");
            }
        }
    }

    /// <summary>F17.1 (Advisor): the "Good to know" tag is held to the same 4.5:1 as the other pills (measured 7.43).</summary>
    [Fact]
    public void TheGoodToKnowTagIsReadable()
    {
        var theme = File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "Theme.xaml"));
        var fill = Regex.Match(theme, "<SolidColorBrush x:Key=\"Brush.BadgeNeutral\" Color=\"#([0-9A-F]{2})([0-9A-F]{6})\"");
        var tag = Over(int.Parse(fill.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture) / 255.0, Rgb(fill.Groups[2].Value), Solid(theme, "Brush.Surface"));

        Contrast(Solid(theme, "Brush.BadgeNeutralText"), tag).ShouldBeGreaterThanOrEqualTo(4.5);
    }

    [Fact]
    public void ActNowIsRoseToViolet()
    {
        var theme = File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "Theme.xaml"));

        Stops(theme, "Brush.PillUrgent").ShouldBe([Rgb("E11D48"), Rgb("C026D3")]);
        Stops(theme, "Brush.RingUrgent").ShouldBe([Rgb("F43F5E"), Rgb("D946EF")]);
        Solid(theme, "Brush.PillUrgentText").ShouldBe(Rgb("FFFFFF"));
    }

    [Fact]
    public void TheScanViewMovesOnlyWhileScanningAndAtMost30Fps()
    {
        var xaml = File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "MainWindow.xaml"));
        var code = File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "MainWindow.xaml.cs"));

        xaml.ShouldContain("<Storyboard Timeline.DesiredFrameRate=\"30\">");
        xaml.ShouldContain("<Condition Binding=\"{Binding Source={x:Static SystemParameters.ClientAreaAnimation}}\" Value=\"True\" />");
        xaml.ShouldContain("AutomationProperties.LiveSetting=\"Polite\"");
        Regex.Count(code, "SetDesiredFrameRate\\([a-z]+, 30\\)").ShouldBe(3);
        code.ShouldContain("var moving = on && SystemParameters.ClientAreaAnimation;");
    }

    public static double Contrast((double R, double G, double B) a, (double R, double G, double B) b)
    {
        var (la, lb) = (Luminance(a), Luminance(b));
        return (Math.Max(la, lb) + 0.05) / (Math.Min(la, lb) + 0.05);
    }

    private static double Luminance((double R, double G, double B) c)
    {
        static double Lin(double v) => v <= 0.03928 ? v / 12.92 : Math.Pow((v + 0.055) / 1.055, 2.4);
        return (0.2126 * Lin(c.R)) + (0.7152 * Lin(c.G)) + (0.0722 * Lin(c.B));
    }

    private static (double R, double G, double B) Over(double alpha, (double R, double G, double B) top, (double R, double G, double B) under) =>
        ((alpha * top.R) + ((1 - alpha) * under.R), (alpha * top.G) + ((1 - alpha) * under.G), (alpha * top.B) + ((1 - alpha) * under.B));

    private static (double R, double G, double B) Rgb(string hex) =>
        (int.Parse(hex[..2], NumberStyles.HexNumber, CultureInfo.InvariantCulture) / 255.0,
         int.Parse(hex[2..4], NumberStyles.HexNumber, CultureInfo.InvariantCulture) / 255.0,
         int.Parse(hex[4..6], NumberStyles.HexNumber, CultureInfo.InvariantCulture) / 255.0);

    private static (double R, double G, double B) Solid(string theme, string key) =>
        Rgb(Regex.Match(theme, $"<SolidColorBrush x:Key=\"{Regex.Escape(key)}\" Color=\"#([0-9A-F]{{6}})\"").Groups[1].Value);

    private static List<(double R, double G, double B)> Stops(string theme, string key)
    {
        var block = Regex.Match(theme, $"<LinearGradientBrush x:Key=\"{Regex.Escape(key)}\".*?</LinearGradientBrush>", RegexOptions.Singleline).Value;
        return [.. Regex.Matches(block, "Color=\"#([0-9A-F]{6})\"").Select(m => Rgb(m.Groups[1].Value))];
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;
    }

    private sealed class CountingScan(Support.FixtureTree tree) : IScanService
    {
        public int Rescans { get; private set; }

        public Core.IO.ScanEnvironment Environment => tree.Environment;

        public Core.Agents.MachineScanResult Scan(CancellationToken cancellationToken) => tree.ScanMachine(tree.Reader());

        public Core.Agents.MachineScanResult Rescan(Core.Projects.ProjectSearchResult search, IProgress<Core.Projects.ScanProgress>? progress, CancellationToken cancellationToken)
        {
            Rescans++;
            progress?.Report(new Core.Projects.ScanProgress("Reading again…") { Stage = Core.Projects.ScanStage.ClaudeCode, State = Core.Projects.StageState.Running });
            return tree.ScanMachine(tree.Reader());
        }
    }

    private sealed class OneScan(Support.FixtureTree tree) : IScanService
    {
        public Core.IO.ScanEnvironment Environment => tree.Environment;

        public Core.Agents.MachineScanResult Scan(CancellationToken cancellationToken) => tree.ScanMachine(tree.Reader());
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
