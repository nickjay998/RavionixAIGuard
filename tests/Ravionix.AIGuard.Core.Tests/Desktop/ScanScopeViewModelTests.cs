using System.Text;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Reporting;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Desktop;
using Ravionix.AIGuard.Desktop.Protection;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Desktop.Watch;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F25b: the scan type and "Where to search" in the app. The choice is saved in the signed settings file (a file changed
/// outside the app falls back to the defaults); a Custom scan with nothing picked can't start and says why; a re-read
/// after a fix keeps the last scan's scope; the results and the saved report say what the scan covered, with the
/// profile folder folded; and a sync root's Id never goes past the reader.
/// </summary>
public sealed class ScanScopeViewModelTests : IDisposable
{
    private static readonly ScanDrive[] TwoDrives =
    [
        new(@"C:\", DriveKind.Fixed, "Windows"),
        new(@"E:\", DriveKind.Removable, "USB"),
    ];

    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private string SettingsPath => Path.Combine(_tree.Environment.LocalAppData, "RavionixAIGuard", WatchSettingsStore.FileName);

    private WatchSettingsStore Store() => new(SettingsPath, _tree.Reader(), new Signer(new FixedKey(), _tree.Reader()));

    [Fact]
    public void WhereToSearchIsSavedAndReadBackAndACustomScanIsNotKept()
    {
        var store = Store();
        var search = new SearchSettings { Type = ScanType.Full, Drives = [@"C:\", @"E:\"], SkipFolders = [@"C:\Private"], Cloud = CloudFolderMode.LocalOnly };
        store.Save(WatchSettings.Default with { Search = search });

        var read = Store().Load().Search;

        read.Type.ShouldBe(ScanType.Full);
        read.Drives.ShouldBe([@"C:\", @"E:\"]);
        read.SkipFolders.ShouldBe([@"C:\Private"]);
        read.Cloud.ShouldBe(CloudFolderMode.LocalOnly);

        store.Save(WatchSettings.Default with { Search = search with { Type = ScanType.Custom, Drives = null } });
        Store().Load().Search.Type.ShouldBe(ScanType.Quick, "a Custom scan's picks are for that scan only");
        Store().Load().Search.Drives.ShouldBeNull("the default (fixed drives) is not written down, so a new drive is included");
    }

    [Fact]
    public void AHostileSearchSectionIsReadStrictly()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(SettingsPath)!);
        var many = string.Join(", ", Enumerable.Range(0, 200).Select(i => $"\"D:\\\\f{i}\""));
        File.WriteAllText(SettingsPath, "{\"search\": {\"type\": \"Everything\", \"drives\": [\"relative\", 7, \"C:\\\\\", \"C:\\\\bad\\u0007\"], \"skip\": [" + many + "], \"cloud\": \"Download\"}}");

        var read = new WatchSettingsStore(SettingsPath, _tree.Reader()).Load().Search;

        read.Type.ShouldBe(ScanType.Quick);
        read.Drives.ShouldBe([@"C:\"]);
        read.SkipFolders.Count.ShouldBe(SearchSettings.MaxPaths);
        read.Cloud.ShouldBe(CloudFolderMode.Skip);
    }

    [Fact]
    public void ASettingsFileChangedOutsideTheAppLosesItsSkippedFoldersAndDrives()
    {
        Store().Save(WatchSettings.Default with { Search = new SearchSettings { Drives = [@"E:\"], SkipFolders = [@"C:\Work"] } });
        File.WriteAllText(SettingsPath, File.ReadAllText(SettingsPath).Replace("\"on\": false", "\"on\": true", StringComparison.Ordinal));

        var read = Store().Load();

        read.ChangedOutsideAt.ShouldNotBeNull();
        read.Search.ShouldBe(SearchSettings.Default, "a folder or drive left out of scans could hide something, so it is not trusted");
    }

    [Fact]
    public void ACustomScanWithNothingPickedCannotStartAndSaysWhy()
    {
        var (vm, _) = Model();
        vm.Scope.ShowDrives(TwoDrives);

        vm.Scope.ShowWhereToSearch.ShouldBeTrue();
        vm.Scope.IsCustom = true;

        vm.Scope.ShowWhereToSearch.ShouldBeFalse("a Custom scan shows only its own ticks, never the Full scan settings beside them");
        vm.ScanCommand.CanExecute(null).ShouldBeFalse();
        vm.Scope.CannotStartText.ShouldBe("Pick at least one drive or folder for a Custom scan.");

        vm.Scope.CustomDrives[1].IsTicked = true;

        vm.ScanCommand.CanExecute(null).ShouldBeTrue();
        vm.Scope.CannotStartText.ShouldBeEmpty();
        vm.Scope.Current().ShouldSatisfyAllConditions(
            s => s.Type.ShouldBe(ScanType.Custom),
            s => s.Drives.ShouldBe([@"E:\"]));
    }

    [Fact]
    public void TickingDrivesSavesWhereToSearchAndKeepsAnUnpluggedDrive()
    {
        var settings = new MemoryWatchSettings();
        var watch = new WatchViewModel(settings, TimeProvider.System);
        var scope = new ScanScopeViewModel(() => watch.Search, watch.SaveSearch, () => TwoDrives);
        scope.ShowDrives(TwoDrives);

        scope.Drives.Select(d => d.IsTicked).ShouldBe([true, false], "only drives in this PC are on by default");
        scope.Drives[1].IsTicked = true;
        settings.Load().Search.Drives.ShouldBe([@"C:\", @"E:\"]);

        // E: is unplugged and D: is new: E: stays ticked for when it is back.
        scope.ShowDrives([new(@"C:\", DriveKind.Fixed), new(@"D:\", DriveKind.Fixed)]);
        scope.Drives.Select(d => d.IsTicked).ShouldBe([true, false], "the saved list says which drives are on");
        scope.Drives[1].IsTicked = true;
        settings.Load().Search.Drives.ShouldBe([@"E:\", @"C:\", @"D:\"]);

        scope.CloudLocalOnly = true;
        settings.Load().Search.Cloud.ShouldBe(CloudFolderMode.LocalOnly);
        scope.IsFull = true;
        settings.Load().Search.Type.ShouldBe(ScanType.Full);
    }

    [Fact]
    public async Task CoveringLessAsksTheUserToConfirmAndANoChangesNothing()
    {
        var settings = new MemoryWatchSettings();
        settings.Save(WatchSettings.Default with { Search = new SearchSettings { Cloud = CloudFolderMode.LocalOnly } });
        var watch = new WatchViewModel(settings, TimeProvider.System);
        var gate = new Gate { Answer = false };
        var picker = new Picker(@"C:\Private");
        var scope = new ScanScopeViewModel(() => watch.Search, watch.SaveSearch, () => TwoDrives, picker, gate.AskAsync);
        scope.ShowDrives(TwoDrives);

        // Not confirmed: the drive is ticked again, the folder is not added, cloud folders stay checked; nothing saved.
        scope.Drives[0].IsTicked = false;
        await scope.AddSkipFolderAsync();
        scope.CloudSkip = true;

        gate.Reasons.ShouldBe(["stop searching C:  Windows in Full scans", @"leave C:\Private out of scans", "skip cloud folders in scans"]);
        scope.Drives[0].IsTicked.ShouldBeTrue();
        scope.SkipFolders.ShouldBeEmpty();
        scope.CloudLocalOnly.ShouldBeTrue();
        settings.Load().Search.ShouldBe(new SearchSettings { Cloud = CloudFolderMode.LocalOnly });

        // Confirmed: each one is saved.
        gate.Answer = true;
        scope.Drives[0].IsTicked = false;
        await scope.AddSkipFolderAsync();
        scope.CloudSkip = true;

        var saved = settings.Load().Search;
        saved.Drives.ShouldBeEmpty();
        saved.SkipFolders.ShouldBe([@"C:\Private"]);
        saved.Cloud.ShouldBe(CloudFolderMode.Skip);
    }

    [Fact]
    public void CoveringMoreAndACustomScanNeverAsk()
    {
        var settings = new MemoryWatchSettings();
        settings.Save(WatchSettings.Default with { Search = new SearchSettings { Drives = [], SkipFolders = [@"C:\Private"] } });
        var watch = new WatchViewModel(settings, TimeProvider.System);
        var gate = new Gate { Answer = false };
        var scope = new ScanScopeViewModel(() => watch.Search, watch.SaveSearch, () => TwoDrives, new Picker(@"D:\Work"), gate.AskAsync);
        scope.ShowDrives(TwoDrives);

        scope.Drives[0].IsTicked = true;
        scope.Drives[1].IsTicked = true;
        scope.Drives[1].IsTicked = false; // a USB drive, not one in the PC
        scope.SkipFolders[0].RemoveCommand.Execute(null);
        scope.CloudLocalOnly = true;
        scope.IsCustom = true;
        scope.CustomDrives[0].IsTicked = true;
        scope.CustomDrives[0].IsTicked = false;
        scope.AddCustomFolderCommand.Execute(null);

        gate.Reasons.ShouldBeEmpty();
        var saved = settings.Load().Search;
        saved.Drives.ShouldBeNull("C: alone is the default, which is not written down");
        saved.SkipFolders.ShouldBeEmpty();
        saved.Cloud.ShouldBe(CloudFolderMode.LocalOnly);
        scope.CustomFolders.ShouldHaveSingleItem().Path.ShouldBe(@"D:\Work");
    }

    [Fact]
    public void ADriveThatIsLockedOrNotRespondingCannotBeTickedAndSaysWhy()
    {
        var (vm, _) = Model();
        vm.Scope.ShowDrives([new(@"F:\", DriveKind.Removable, Ready: false), new(@"Z:\", DriveKind.Network, Ready: false, Responding: false)]);

        vm.Scope.Drives.Select(d => (d.CanTick, d.Note)).ShouldBe([(false, "Locked or not ready"), (false, "Not responding")]);
        vm.Scope.Drives[1].AccessibleName.ShouldContain("Not responding");
    }

    [Fact]
    public async Task AScanUsesTheChosenScopeAndAReReadAfterAFixKeepsIt()
    {
        var (vm, scanner) = Model();
        vm.Scope.IsQuick = true;

        await vm.ScanAsync();

        scanner.Scopes.ShouldHaveSingleItem().Type.ShouldBe(ScanType.Quick);
        vm.HasCoverage.ShouldBeTrue();
        vm.WasQuickScan.ShouldBeTrue();
        vm.CoverageTitle.ShouldStartWith("Quick scan · ");
        vm.LastScanText.ShouldStartWith("Quick scan today, ", customMessage: "every tab's header says which scan it was");
        vm.CoverageSearched.ShouldStartWith("Searched: Your AI tools' own settings; ");
        vm.CoverageLeft.ShouldHaveSingleItem().ShouldStartWith("Your drives: A Quick scan checks");

        // "Run a Full scan" after a Quick scan.
        vm.FullScanCommand.Execute(null);
        await WaitUntil(() => scanner.Scopes.Count == 2 && !vm.IsScanning);
        scanner.Scopes[1].Type.ShouldBe(ScanType.Full);
        vm.WasQuickScan.ShouldBeFalse();
        vm.Scope.Type.ShouldBe(ScanType.Full, "the type shown is the one that ran");

        // Picking Quick again and then re-reading (here: coming back from the tray) still re-reads the Full scan's folders.
        vm.Scope.IsQuick = true;
        vm.ReleaseForTray();
        await vm.RestoreFromTrayAsync();
        scanner.Rescans.ShouldHaveSingleItem().Type.ShouldBe(ScanType.Full);
        vm.HasCoverage.ShouldBeTrue("the re-read still says what was covered");
    }

    [Fact]
    public async Task TheResultsAndTheSavedReportShowTheProfileFolderFolded()
    {
        var skip = Path.Combine(_tree.Home, "Private");
        var (vm, _) = Model(new SearchSettings { Type = ScanType.Full, SkipFolders = [skip] });
        var drive = _tree.Drive("driveD");
        _tree.Configure(e => e with { Drives = [new ScanDrive(drive, DriveKind.Fixed)] });

        await vm.ScanAsync();

        vm.CoverageLeft.ShouldContain($"{ExportPaths.Token}\\Private: You chose to skip this folder.");
        vm.CoverageLeft.ShouldAllBe(l => !l.Contains(_tree.Home, StringComparison.OrdinalIgnoreCase));

        var result = _tree.ScanMachineWithScope(ScanScope.Full with { SkipFolders = [skip] });
        using var json = new MemoryStream();
        ScanReportWriter.WriteJson(json, result);
        var text = new StringWriter();
        ScanReportWriter.WriteText(text, result);
        var html = new StringWriter();
        HtmlReportWriter.Write(html, result, DateTimeOffset.UnixEpoch);
        foreach (var report in new[] { Encoding.UTF8.GetString(json.ToArray()), text.ToString(), html.ToString() })
        {
            report.ShouldContain(ExportPaths.Token);
            report.ShouldContain("You chose to skip this folder.");
            report.ShouldNotContain(_tree.Home, Case.Insensitive);
        }

        text.ToString().ShouldContain("Full scan, started ");
        html.ToString().ShouldContain("What this scan covered");
        Encoding.UTF8.GetString(json.ToArray()).ShouldContain("\"type\": \"Full\"");
    }

    [Fact]
    public void ASyncRootsIdAccountAndEmailNeverReachTheScanOrItsReport()
    {
        const string id = "OneDrive!S-1-5-21-1111111111-2222222222-3333333333-1001!Personal|fake.person@example.invalid";
        var cloud = _tree.Dir("Dropbox");
        var roots = SyncRoots.Paths([new SyncRoots.Facts(cloud, id), new SyncRoots.Facts("relative", id), new SyncRoots.Facts(null, id)]);

        roots.ShouldBe([cloud]);
        _tree.Configure(e => e with { CloudRoots = [.. roots], Drives = [new ScanDrive(_tree.Root, DriveKind.Fixed)] });
        var result = _tree.ScanMachineWithScope(ScanScope.Full);
        result.Scope.Left.ShouldContain(l => l.What == cloud);

        using var json = new MemoryStream();
        ScanReportWriter.WriteJson(json, result);
        var html = new StringWriter();
        HtmlReportWriter.Write(html, result, DateTimeOffset.UnixEpoch);
        foreach (var report in new[] { Encoding.UTF8.GetString(json.ToArray()), html.ToString() })
        {
            report.ShouldNotContain("S-1-5-21");
            report.ShouldNotContain("example.invalid");
            report.ShouldNotContain("OneDrive!");
        }
    }

    [Fact]
    public async Task TheScanScreenSaysWhatTheFirstStepDoesAndWhyAScanAtStartRuns()
    {
        var (vm, _) = Model();
        Core.Projects.ScanStage first = Core.Projects.ScanStage.ProjectFolders;

        await vm.ScanAtStartAsync();

        var row = vm.ScanScreen.Stages.Single(s => s.Stage == first);
        row.Title.ShouldBe("Known project folders");
        row.Detail.ShouldBe("Project folders your AI tools record", "a Quick scan searches no drive, so it must not say it does");
        vm.ScanScreen.Reason.ShouldBe("Watch is on, so AI Guard checks your PC when it starts.");

        vm.Scope.IsFull = true;
        vm.SeeResultsCommand.Execute(null);
        await vm.ScanAsync();

        row = vm.ScanScreen.Stages.Single(s => s.Stage == first);
        row.Detail.ShouldBe("Searching the drives ticked in Where to search");
        vm.ScanScreen.HasReason.ShouldBeFalse("a scan the user started needs no reason");
    }

    [Fact]
    public async Task OnBatteryAFullScanPausesUntilPluggedInOrTheUserCarriesOn()
    {
        var power = new FakePower { OnBattery = true };
        var (vm, scanner) = Model(new SearchSettings { Type = ScanType.Full, PauseOnBattery = true }, power);

        var scan = vm.ScanAsync();
        await WaitUntil(() => vm.IsPausedOnBattery);
        vm.ContinueOnBatteryCommand.CanExecute(null).ShouldBeTrue();

        // Plugged in: it carries on by itself.
        power.Set(onBattery: false);
        await scan;
        vm.IsPausedOnBattery.ShouldBeFalse();
        vm.HasCoverage.ShouldBeTrue();

        // On battery again: "Carry on now" lets this scan run, and unplugging later doesn't stop it.
        power.Set(onBattery: true);
        scan = vm.ScanAsync();
        await WaitUntil(() => vm.IsPausedOnBattery);
        vm.ContinueOnBatteryCommand.Execute(null);
        await scan;
        vm.IsPausedOnBattery.ShouldBeFalse();
        scanner.Pauses.Count.ShouldBe(2);
        scanner.Pauses.ShouldAllBe(p => p != null);
    }

    [Fact]
    public async Task AQuickScanOrTheSettingOffNeverPauses()
    {
        var power = new FakePower { OnBattery = true };
        var (vm, scanner) = Model(new SearchSettings { Type = ScanType.Quick, PauseOnBattery = true }, power);
        await vm.ScanAsync();

        var (off, offScanner) = Model(new SearchSettings { Type = ScanType.Full }, power);
        await off.ScanAsync();

        scanner.Pauses.ShouldBe([null], "a Quick scan searches no drive");
        offScanner.Pauses.ShouldBe([null]);
    }

    [Fact]
    public async Task TheEstimateIsTheLastFinishedScanOfThatTypeOnThisPc()
    {
        var (vm, _) = Model();
        vm.Scope.StartLine.ShouldNotContain("Last time", customMessage: "no estimate before a scan has finished");

        await vm.ScanAsync();

        vm.Scope.Estimate.ShouldNotBeNull();
        vm.Scope.StartLine.ShouldContain("Last time it took ");
        vm.Scope.IsFull = true;
        vm.Scope.StartLine.ShouldNotContain("Last time", customMessage: "a Full scan has not run yet");
        vm.Scope.IsCustom = true;
        vm.Scope.Estimate.ShouldBeNull();

        // Paused time is left out of the estimate.
        vm.Scope.Finished(new ScanScopeReport(ScanType.Full, DateTimeOffset.UnixEpoch, TimeSpan.FromMinutes(5), [], []) { PausedFor = TimeSpan.FromMinutes(4) });
        vm.Scope.IsFull = true;
        vm.Scope.Estimate.ShouldBe(TimeSpan.FromMinutes(1));
        vm.Scope.StartLine.ShouldEndWith("Last time it took 1 min 00 s.");
    }

    [Fact]
    public void PauseOnBatteryAndTheEstimatesAreSavedAndReadStrictly()
    {
        Store().Save(WatchSettings.Default with { Search = new SearchSettings { PauseOnBattery = true, LastQuick = TimeSpan.FromSeconds(12.26), LastFull = TimeSpan.FromMinutes(3) } });

        var read = Store().Load().Search;
        read.PauseOnBattery.ShouldBeTrue();
        read.LastQuick.ShouldBe(TimeSpan.FromSeconds(12.3));
        read.LastFull.ShouldBe(TimeSpan.FromMinutes(3));

        File.WriteAllText(SettingsPath, "{\"search\": {\"pauseOnBattery\": \"yes\", \"lastQuickSeconds\": -4, \"lastFullSeconds\": 99999999}}");
        var hostile = new WatchSettingsStore(SettingsPath, _tree.Reader()).Load().Search;
        hostile.PauseOnBattery.ShouldBeFalse();
        hostile.LastQuick.ShouldBeNull();
        hostile.LastFull.ShouldBeNull();
    }

    private static async Task WaitUntil(Func<bool> done)
    {
        for (var i = 0; i < 500 && !done(); i++)
        {
            await Task.Delay(10);
        }

        done().ShouldBeTrue();
    }

    private (MainViewModel Vm, ScopeScanner Scanner) Model(SearchSettings? search = null, IPowerSource? power = null)
    {
        var settings = new MemoryWatchSettings();
        settings.Save(WatchSettings.Default with { Search = search ?? SearchSettings.Default });
        var scanner = new ScopeScanner(_tree);
        var vm = new MainViewModel(scanner, new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System, watch: new WatchViewModel(settings, TimeProvider.System), power: power);
        return (vm, scanner);
    }

    /// <summary>Scans the fixture tree with the scope it is given, and remembers each scope.</summary>
    private sealed class ScopeScanner(FixtureTree tree) : IScanService
    {
        public List<ScanScope> Scopes { get; } = [];

        public List<ScanScope> Rescans { get; } = [];

        public List<ScanPause?> Pauses { get; } = [];

        public ScanEnvironment Environment => tree.Environment;

        public MachineScanResult Scan(CancellationToken cancellationToken) => tree.ScanMachine();

        public MachineScanResult Scan(ScanScope scope, ScanPause? pause, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
        {
            Scopes.Add(scope);
            Pauses.Add(pause);
            pause?.WaitWhilePaused(cancellationToken);
            return tree.ScanMachineWithScope(scope);
        }

        public MachineScanResult Rescan(ScanScope scope, ProjectSearchResult search, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
        {
            Rescans.Add(scope);
            return tree.ScanMachineWithScope(scope);
        }

        public IReadOnlyList<ScanDrive> Drives() => TwoDrives;
    }

    /// <summary>A power source the test plugs in and unplugs.</summary>
    private sealed class FakePower : IPowerSource
    {
        public bool OnBattery { get; set; }

        public event EventHandler? Changed;

        public void Set(bool onBattery)
        {
            OnBattery = onBattery;
            Changed?.Invoke(this, EventArgs.Empty);
        }
    }

    /// <summary>The confirm-it's-you check, answering as told and remembering what it was asked.</summary>
    private sealed class Gate
    {
        public bool Answer { get; set; }

        public List<string> Reasons { get; } = [];

        public Task<bool> AskAsync(string reason)
        {
            Reasons.Add(reason);
            return Task.FromResult(Answer);
        }
    }

    private sealed class Picker(string folder) : IFolderPicker
    {
        public string? AskForFolder(string title) => folder;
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
