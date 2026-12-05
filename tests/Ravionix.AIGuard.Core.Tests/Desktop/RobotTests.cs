using System.Buffers.Binary;
using System.Text.Json;
using Ravionix.AIGuard.Core.Tests.Architecture;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Protection;
using Ravionix.AIGuard.Desktop.Protection;
using Ravionix.AIGuard.Desktop.Robot;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Desktop.Watch;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F21a: the robot companion in the left menu. Its mood comes only from what the app already knows; it plays shipped,
/// pre-rendered frames (no web engine, no three.js at run time) and stands still without animations; the frames stay
/// within their size budget; the tool that renders them stays out of the app; and "show the robot in the app" is kept
/// with Watch's signed choices.
/// </summary>
public sealed class RobotTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 10, 27, 18, 0, 0, TimeSpan.Zero);

    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private static string Frames => Repo.At("src", "Ravionix.AIGuard.Desktop", "Assets", "Robot");

    [Theory]
    [InlineData(true, true, true, false, false, RobotMood.Scan)]
    [InlineData(false, true, false, true, false, RobotMood.Alert)]
    [InlineData(false, false, true, true, false, RobotMood.Alert)]
    [InlineData(false, true, false, false, false, RobotMood.Alert)]
    [InlineData(false, false, false, false, true, RobotMood.Sleep)]
    [InlineData(false, false, false, true, true, RobotMood.Happy)]
    [InlineData(false, false, false, true, false, RobotMood.Calm)]
    public void TheMoodFollowsWhatTheAppKnows(bool scanning, bool serious, bool watchAlert, bool watchOn, bool cleanScan, RobotMood mood)
    {
        RobotMoods.For(scanning, serious, watchAlert, watchOn, cleanScan).ShouldBe(mood);
    }

    [Fact]
    public void TheLoopPlaysForwardThenBack()
    {
        Enumerable.Range(0, 50).Select(i => RobotMoods.FrameAt(i)).ShouldBe(
            [.. Enumerable.Range(0, 24), .. Enumerable.Range(1, 22).Reverse(), 0, 1, 2, 3]);
    }

    [Theory]
    [InlineData(true, true, false, true)]
    [InlineData(true, false, false, false)]
    [InlineData(true, true, true, false)]
    [InlineData(false, true, false, false)]
    public void ItMovesOnlyOnScreenWithAnimationsOnAndNotInHighContrast(bool visible, bool animations, bool highContrast, bool moves)
    {
        RobotView.Moves(visible, animations, highContrast).ShouldBe(moves);
    }

    [Fact]
    public void EveryMoodHasItsFramesWithinTheSizeBudget()
    {
        var files = Directory.GetFiles(Frames, "*.png", SearchOption.AllDirectories);
        var expected = Enum.GetValues<RobotSide>().SelectMany(side => Enum.GetValues<RobotMood>().SelectMany(m => Enumerable.Range(0, RobotMoods.Frames)
            .Select(i => RobotMoods.FramePath(side, m, i)))).Order(StringComparer.Ordinal).ToList();

        files.Select(f => Path.GetRelativePath(Frames, f).Replace(Path.DirectorySeparatorChar, '/')).Order(StringComparer.Ordinal).ShouldBe(expected);
        files.Sum(f => new FileInfo(f).Length).ShouldBeLessThan(4718592L, "both sides' frames stay under 4.5 MB in all (F21b)");
        foreach (var file in files)
        {
            // PNG width and height: bytes 16-23 of the IHDR chunk.
            var head = File.ReadAllBytes(file).AsSpan(0, 24);
            BinaryPrimitives.ReadInt32BigEndian(head[16..20]).ShouldBe(255, file);
            BinaryPrimitives.ReadInt32BigEndian(head[20..24]).ShouldBe(240, file);
        }
    }

    [Fact]
    public void TheFramesShipAndTheRendererDoesNot()
    {
        var csproj = File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "Ravionix.AIGuard.Desktop.csproj"));
        csproj.ShouldContain("<Resource Include=\"Assets\\Robot\\*.png\" />");
        csproj.ShouldContain("<Resource Include=\"Assets\\Robot\\Left\\*.png\" />");
        csproj.ShouldNotContain("operator.png");
        File.Exists(Repo.At("src", "Ravionix.AIGuard.Desktop", "Assets", "operator.png")).ShouldBeFalse("the robot replaced the operator art");

        // No code, project item or packaging step refers to the renderer (a comment saying where the frames come from may).
        foreach (var file in Repo.SourceFiles("src"))
        {
            System.Text.RegularExpressions.Regex.IsMatch(File.ReadAllText(file), "\"[^\"\n]*robot-render").ShouldBeFalse($"{file}: no string refers to the renderer");
        }

        csproj.ShouldNotContain("tools\\");
        foreach (var file in Directory.GetFiles(Repo.At("build"), "*.*", SearchOption.AllDirectories).Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)))
        {
            File.ReadAllText(file).ShouldNotContain("robot-render", customMessage: $"{file}: the package never takes anything from the renderer");
        }

        File.ReadAllText(Repo.At("RavionixAIGuard.slnx")).ShouldNotContain("tools/");
        File.ReadAllText(Repo.At(".gitignore")).ShouldContain("tools/robot-render/node_modules/");
    }

    [Fact]
    public void TheRendererIsPinnedOfflineAndUsesTheInstalledBrowser()
    {
        using var package = JsonDocument.Parse(File.ReadAllText(Repo.At("tools", "robot-render", "package.json")));
        var deps = package.RootElement.GetProperty("dependencies").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!);
        deps.Keys.Order().ShouldBe(["puppeteer-core", "three"]);
        deps["three"].ShouldBe("0.160.0");
        deps.Values.ShouldAllBe(v => char.IsDigit(v[0]), "exact versions only");
        File.Exists(Repo.At("tools", "robot-render", "package-lock.json")).ShouldBeTrue();

        var render = File.ReadAllText(Repo.At("tools", "robot-render", "render.mjs"));
        render.ShouldContain("request.url().startsWith('file://') ? request.continue() : request.abort()");
        render.ShouldContain("from 'puppeteer-core'");
        var page = File.ReadAllText(Repo.At("tools", "robot-render", "render.html"));
        page.ShouldContain("\"three\": \"./node_modules/three/build/three.module.js\"");
        page.ShouldNotContain("cdn.");
        page.ShouldNotContain("https://");
    }

    [Fact]
    public void TheRobotSettingIsKeptWithWatchsSignedChoices()
    {
        var path = Path.Combine(_tree.Root, "watch-settings.json");
        var watch = new WatchViewModel(new WatchSettingsStore(path, _tree.Reader(), Signer()), new Clock(T0));
        watch.ShowRobotInApp.ShouldBeTrue("on unless turned off");

        watch.ShowRobotInApp = false;

        var again = new WatchViewModel(new WatchSettingsStore(path, _tree.Reader(), Signer()), new Clock(T0));
        again.ShowRobotInApp.ShouldBeFalse("it survives a restart");
        again.HideRobotInApp.ShouldBeTrue();
        again.ChangedOutsideAt.ShouldBeNull();

        File.WriteAllText(path, File.ReadAllText(path).Replace("\"robotInApp\": false", "\"robotInApp\": true", StringComparison.Ordinal));
        var tampered = new WatchViewModel(new WatchSettingsStore(path, _tree.Reader(), Signer()), new Clock(T0));
        tampered.ChangedOutsideAt.ShouldNotBeNull("a changed file is reported like the other F11 records");
    }

    [Fact]
    public async Task TheWindowsRobotFollowsWatchScansAndFindings()
    {
        var clock = new Clock(T0);
        var vm = new MainViewModel(new TreeScan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), clock);
        vm.RobotMood.ShouldBe(RobotMood.Sleep, "Watch is off");

        vm.Watch.On = true;
        vm.RobotMood.ShouldBe(RobotMood.Calm);

        await vm.ScanAsync();
        vm.RobotMood.ShouldBe(RobotMood.Happy, "a clean scan");
        clock.Advance(RobotMoods.HappyFor);
        vm.RobotMood.ShouldBe(RobotMood.Calm, "happy for half a minute");

        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}");
        await vm.ScanAsync();
        vm.RobotMood.ShouldBe(RobotMood.Alert, "something serious is open");
    }

    /// <summary>F21b: docked flush with the bottom corner of the work area (above the taskbar), on the chosen side.</summary>
    [Theory]
    [InlineData(RobotSize.Small, RobotSide.Right, 1750, 880)]
    [InlineData(RobotSize.Small, RobotSide.Left, 0, 880)]
    [InlineData(RobotSize.Medium, RobotSide.Right, 1699, 832)]
    [InlineData(RobotSize.Medium, RobotSide.Left, 0, 832)]
    public void TheDesktopRobotDocksToItsCorner(RobotSize size, RobotSide side, double left, double top)
    {
        var at = RobotPlacement.For(new System.Windows.Rect(0, 0, 1920, 1040), size, side);

        (at.X, at.Y).ShouldBe((left, top));
        RobotPlacement.SizeOf(RobotSize.Small).ShouldBe(new System.Windows.Size(170, 160));
    }

    [Fact]
    public void HideUntilTomorrowEndsAtEightTheNextMorning()
    {
        var zone = TimeZoneInfo.CreateCustomTimeZone("Test", TimeSpan.FromHours(-4), "Test", "Test");
        var evening = new DateTimeOffset(2026, 10, 27, 23, 30, 0, TimeSpan.FromHours(-4));

        RobotPlacement.Tomorrow(evening, zone).ShouldBe(new DateTimeOffset(2026, 10, 28, 8, 0, 0, TimeSpan.FromHours(-4)));
    }

    /// <summary>F21b: every robot choice is kept with Watch's signed choices and survives a restart.</summary>
    [Fact]
    public void TheDesktopRobotsChoicesSurviveARestart()
    {
        var path = Path.Combine(_tree.Root, "watch-settings.json");
        var watch = new WatchViewModel(new WatchSettingsStore(path, _tree.Reader(), Signer()), new Clock(T0)) { On = true };
        (watch.RobotOnDesktop, watch.RobotSmall, watch.RobotOnRight, watch.RobotShowing).ShouldBe((true, true, true, true), "on, small, right, by default");

        watch.RobotMedium = true;
        watch.RobotOnLeft = true;
        watch.RobotOnDesktop = false;

        var again = new WatchViewModel(new WatchSettingsStore(path, _tree.Reader(), Signer()), new Clock(T0));
        (again.RobotOnDesktop, again.RobotSize, again.RobotSide).ShouldBe((false, RobotSize.Medium, RobotSide.Left));
        again.ChangedOutsideAt.ShouldBeNull();
        again.On = true;
        again.RobotShowing.ShouldBeFalse("turned off");
    }

    /// <summary>F21b: hidden for an hour, the robot comes back by itself when the hour is up; off or hidden, it isn't showing.</summary>
    [Fact]
    public void AHiddenRobotComesBackByItself()
    {
        var clock = new Clock(T0);
        var watch = new WatchViewModel(new WatchSettingsStore(Path.Combine(_tree.Root, "w.json"), _tree.Reader(), Signer()), clock) { On = true };
        var changes = 0;
        watch.RobotChanged += (_, _) => changes++;

        watch.HideRobot(TimeSpan.FromHours(1));
        watch.RobotShowing.ShouldBeFalse();
        clock.Advance(TimeSpan.FromMinutes(59));
        watch.CheckRobotHidden();
        watch.RobotShowing.ShouldBeFalse("not yet");

        clock.Advance(TimeSpan.FromMinutes(1));
        watch.RobotShowing.ShouldBeTrue();
        watch.CheckRobotHidden();
        watch.RobotHiddenUntil.ShouldBeNull("the hide time is cleared");
        changes.ShouldBe(2, "hidden, then back");

        watch.On = false;
        watch.RobotShowing.ShouldBeFalse("only while Watch is on");
    }

    [Fact]
    public void ATamperedRobotChoiceIsReportedLikeOtherRecords()
    {
        var path = Path.Combine(_tree.Root, "watch-settings.json");
        var watch = new WatchViewModel(new WatchSettingsStore(path, _tree.Reader(), Signer()), new Clock(T0)) { On = true };
        watch.HideRobot(TimeSpan.FromHours(1));
        File.WriteAllText(path, File.ReadAllText(path).Replace("\"robotSide\": \"Right\"", "\"robotSide\": \"Left\"", StringComparison.Ordinal));

        new WatchViewModel(new WatchSettingsStore(path, _tree.Reader(), Signer()), new Clock(T0)).ChangedOutsideAt.ShouldNotBeNull();
    }

    [Theory]
    [InlineData("\"robotSize\": \"Huge\"")]
    [InlineData("\"robotSize\": 7")]
    [InlineData("\"robotSide\": \"Up\"")]
    [InlineData("\"robotHiddenUntil\": \"soon\"")]
    public void ADamagedRobotChoiceFallsBackToTheDefault(string bad)
    {
        var path = Path.Combine(_tree.Root, "bad.json");
        _tree.Write(path, "{\"on\": true, " + bad + "}");

        var watch = new WatchViewModel(new WatchSettingsStore(path, _tree.Reader()), new Clock(T0));
        (watch.RobotSize, watch.RobotSide, watch.RobotHiddenUntil).ShouldBe((RobotSize.Small, RobotSide.Right, (DateTimeOffset?)null));
    }

    /// <summary>F21b (Advisor-approved): the app manifest is DPI only, and runs as the user; nothing in it elevates.</summary>
    [Fact]
    public void TheAppManifestIsDpiOnlyAndAsInvoker()
    {
        var manifest = System.Xml.Linq.XDocument.Load(Repo.At("src", "Ravionix.AIGuard.Desktop", "app.manifest"));
        var names = manifest.Descendants().Select(e => e.Name.LocalName).ToList();

        names.ShouldBe(["assembly", "assemblyIdentity", "trustInfo", "security", "requestedPrivileges", "requestedExecutionLevel", "application", "windowsSettings", "dpiAware", "dpiAwareness"]);
        var level = manifest.Descendants().Single(e => e.Name.LocalName == "requestedExecutionLevel");
        ((string?)level.Attribute("level")).ShouldBe("asInvoker");
        ((string?)level.Attribute("uiAccess")).ShouldBe("false");
        manifest.Descendants().Single(e => e.Name.LocalName == "dpiAwareness").Value.ShouldBe("PerMonitorV2, PerMonitor");
        File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "Ravionix.AIGuard.Desktop.csproj")).ShouldContain("<ApplicationManifest>app.manifest</ApplicationManifest>");
    }

    private Signer Signer() => new(new FixedKey(), _tree.Reader());

    private sealed class FixedKey : IIntegrityKey
    {
        private readonly byte[] _key = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];

        public byte[] Key() => _key;
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;
    }

    private sealed class TreeScan(FixtureTree tree) : IScanService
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
