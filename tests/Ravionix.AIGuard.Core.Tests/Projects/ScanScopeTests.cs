using System.Text;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Reporting;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;
using Xunit.Abstractions;

namespace Ravionix.AIGuard.Core.Tests.Projects;

/// <summary>
/// F25: Quick, Full and Custom scans. Where a scan searches, what it leaves out and says so, that a cloud folder set
/// to Skip is never listed, and that a Quick scan reads only the project paths the AI tools record.
/// </summary>
public sealed class ScanScopeTests(ITestOutputHelper output) : IDisposable
{
    private const string Canary = "CANARY-SCOPE-HISTORY-5e1f";

    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    [Theory]
    [InlineData(DriveType.Fixed, "NTFS", "Data", DriveKind.Fixed)]
    [InlineData(DriveType.Removable, "FAT32", "USB", DriveKind.Removable)]
    [InlineData(DriveType.Network, "NTFS", null, DriveKind.Network)]
    [InlineData(DriveType.CDRom, "UDF", "Disc", DriveKind.Optical)]
    [InlineData(DriveType.Ram, "NTFS", null, DriveKind.Other)]
    [InlineData(DriveType.Fixed, "FAT32", "Google Drive", DriveKind.Cloud)]
    [InlineData(DriveType.Fixed, "GoogleDriveFS", null, DriveKind.Cloud)]
    public void DrivesAreClassifiedAndOnlyFixedOnesAreOnByDefault(DriveType type, string format, string? label, DriveKind kind)
    {
        var drive = new ScanDrive(@"G:\", ScanDrive.Classify(type, format, label));

        drive.Kind.ShouldBe(kind);
        drive.OnByDefault.ShouldBe(kind == DriveKind.Fixed);
    }

    [Fact]
    public void AFullScanSearchesTheFixedDrivesAndNamesEveryOtherDriveWithItsReason()
    {
        ScanDrive[] drives =
        [
            new(@"C:\", DriveKind.Fixed),
            new(@"D:\", DriveKind.Fixed, "Data"),
            new(@"E:\", DriveKind.Removable, "USB"),
            new(@"G:\", DriveKind.Cloud, "Google Drive"),
            new(@"Z:\", DriveKind.Network),
            new(@"F:\", DriveKind.Fixed, Ready: false),
        ];

        var plan = ScanScope.Full.Plan(drives);

        plan.Roots.ShouldBe([@"C:\", @"D:\"]);
        plan.Left.Select(l => l.What).ShouldBe([@"E: (USB)", @"G: (Google Drive)", "Z:", "F:"]);
        plan.Left.Single(l => l.What == "Z:").Why.ShouldContain("Network drives are off");
        plan.Left.Single(l => l.What == "F:").Why.ShouldContain("locked");
    }

    [Fact]
    public void ATickedCloudDriveIsSearchedOnlyWhenCloudFoldersAreSetToCheckWhatIsOnThisPc()
    {
        ScanDrive[] drives = [new(@"C:\", DriveKind.Fixed), new(@"G:\", DriveKind.Cloud, "Google Drive")];
        var scope = ScanScope.Full with { Drives = [@"C:\", @"G:\"] };

        scope.Plan(drives).Roots.ShouldBe([@"C:\"]);
        scope.Plan(drives).Left.ShouldHaveSingleItem().Why.ShouldContain("set to Skip");
        (scope with { Cloud = CloudFolderMode.LocalOnly }).Plan(drives).Roots.ShouldBe([@"C:\", @"G:\"]);
    }

    [Fact]
    public void AnUnpluggedDriveThatWasTickedIsNamedAsNotConnected()
    {
        var plan = (ScanScope.Full with { Drives = [@"C:\", @"E:\"] }).Plan([new(@"C:\", DriveKind.Fixed)]);

        plan.Roots.ShouldBe([@"C:\"]);
        plan.Left.ShouldHaveSingleItem().ShouldBe(new NotSearched("E:", "The drive is not connected."));
    }

    [Fact]
    public void ACustomScanSearchesOnlyWhatWasPickedAndAFolderInsideAPickedDriveIsNotWalkedTwice()
    {
        ScanDrive[] drives = [new(@"C:\", DriveKind.Fixed), new(@"D:\", DriveKind.Fixed)];
        var scope = new ScanScope { Type = ScanType.Custom, Drives = [@"D:\"], Folders = [@"D:\Work", @"C:\Code", "relative"] };

        var plan = scope.Plan(drives);

        plan.Roots.ShouldBe([@"D:\", @"C:\Code"]);
        plan.Left.ShouldBeEmpty("a Custom scan names only what it was asked for");
        new ScanScope { Type = ScanType.Custom }.HasSomethingToSearch.ShouldBeFalse();
        scope.HasSomethingToSearch.ShouldBeTrue();
        ScanScope.Quick.HasSomethingToSearch.ShouldBeTrue();
    }

    [Fact]
    public void AQuickScanSearchesNoDriveAndSaysSo()
    {
        var plan = ScanScope.Quick.Plan([new(@"C:\", DriveKind.Fixed)]);

        plan.Roots.ShouldBeEmpty();
        plan.Left.ShouldHaveSingleItem().What.ShouldBe("Your drives");
    }

    [Fact]
    public void ASkippedFolderIsNeverEnteredAndIsNamed()
    {
        var d = _tree.Drive("driveD");
        _tree.Write(Path.Combine(d, "Work", "Keep", ".claude", "settings.json"), "{}");
        _tree.Write(Path.Combine(d, "Work", "Private", "P", ".claude", "settings.json"), "{}");
        var skip = Path.Combine(d, "Work", "Private");
        var lister = new GuardLister(skip);

        var result = ProjectFinder.Search(_tree.Environment, _tree.Reader(), new ProjectSearchOptions { SkipFolders = [skip] }, TimeProvider.System, null, lister, default);

        result.Projects.Select(p => p.Root).ShouldBe([Path.Combine(d, "Work", "Keep")]);
        lister.Refused.ShouldBe(0);
        (ScanScope.Full with { SkipFolders = [skip] }).Plan(_tree.Environment.SearchDrives).Left
            .ShouldContain(new NotSearched(skip, "You chose to skip this folder."));
    }

    [Fact]
    public void ACustomFolderKeepsItsRealDepthBelowTheDrive()
    {
        var d = _tree.Drive("driveE");
        _tree.Write(Path.Combine(d, "a", "b", "c", ".claude", "settings.json"), "{}");
        const int depth = 2; // a\b below the drive, as if the whole drive had been walked

        ProjectFinder.Search(_tree.Environment, _tree.Reader(), new ProjectSearchOptions { Roots = [Path.Combine(d, "a", "b")], MaxDepth = depth }, TimeProvider.System, null, default)
            .Projects.ShouldBeEmpty("c is one level deeper than the limit");
        ProjectFinder.Search(_tree.Environment, _tree.Reader(), new ProjectSearchOptions { Roots = [Path.Combine(d, "a", "b")], MaxDepth = depth + 1 }, TimeProvider.System, null, default)
            .Projects.ShouldHaveSingleItem();
    }

    [Fact]
    public void CloudFoldersSetToSkipAreNeverListedOrLookedAtAndAreNamed()
    {
        var d = _tree.Drive("driveD");
        var cloud = Path.Combine(d, "Users", "me", "OneDrive");
        _tree.Write(Path.Combine(cloud, "Proj", ".claude", "settings.json"), "{}");
        _tree.Write(Path.Combine(d, "Work", "Local", ".claude", "settings.json"), "{}");
        _tree.Configure(e => e with { CloudRoots = [cloud] });
        var lister = new GuardLister(cloud);

        var result = ProjectFinder.Search(_tree.Environment, _tree.Reader(), new ProjectSearchOptions { Cloud = CloudFolderMode.Skip }, TimeProvider.System, null, lister, default);

        lister.Refused.ShouldBe(0, "nothing inside a cloud folder set to Skip is listed or checked for a link");
        result.Projects.Select(p => p.Root).ShouldBe([Path.Combine(d, "Work", "Local")]);
        result.Drives.Single().CloudFolders.ShouldBe([cloud]);

        // A Custom folder inside the cloud folder is not walked either.
        var inside = ProjectFinder.Search(_tree.Environment, _tree.Reader(), new ProjectSearchOptions { Roots = [Path.Combine(cloud, "Proj")] }, TimeProvider.System, null, lister, default);
        inside.Projects.ShouldBeEmpty();
        lister.Refused.ShouldBe(0);
    }

    [Fact]
    public void CheckingWhatIsOnThisPcNeverListsAnOnlineOnlyFolderAndNamesIt()
    {
        var d = _tree.Drive("driveD");
        var cloud = Path.Combine(d, "OneDrive");
        var online = Path.Combine(cloud, "Online");
        _tree.Write(Path.Combine(cloud, "Here", ".claude", "settings.json"), "{}");
        _tree.Write(Path.Combine(online, "P", ".claude", "settings.json"), "{}");
        _tree.Configure(e => e with { CloudRoots = [cloud] });
        var lister = new GuardLister(online) { OnlineOnly = online };

        var result = ProjectFinder.Search(_tree.Environment, _tree.Reader(), new ProjectSearchOptions { Cloud = CloudFolderMode.LocalOnly }, TimeProvider.System, null, lister, default);

        lister.Refused.ShouldBe(0, "an online-only folder downloads when it is listed");
        result.Projects.Select(p => p.Root).ShouldBe([Path.Combine(cloud, "Here")]);
        result.Drives.Single().NotDownloaded.ShouldBe([online]);
    }

    [Fact]
    public void AQuickScanReadsOnlyTheProjectsTheToolsRecordAndNeverTheirHistory()
    {
        var recorded = _tree.Dir(Path.Combine("code", "Recorded"));
        var trusted = _tree.Dir(Path.Combine("code", "Trusted"));
        _tree.Write(Path.Combine(recorded, ".claude", "settings.json"), "{}");
        _tree.Write(
            Path.Combine(_tree.Home, ".claude.json"),
            "{\"projects\": {\"" + Json(recorded) + "\": {\"history\": [{\"display\": \"" + Canary + "\"}], \"allowedTools\": []}, \""
                + Json(Path.Combine(_tree.Root, "gone")) + "\": {}, \"C:\\\\\": {}}}");
        _tree.Write(Path.Combine(_tree.Home, ".codex", "config.toml"), $"[projects.'{trusted}']\ntrust_level = \"trusted\"\n");

        // A folder on a drive that only a drive search would find.
        var d = _tree.Drive("driveD");
        _tree.Write(Path.Combine(d, "Unrecorded", ".claude", "settings.json"), "{}");

        var result = new MachineScanner(_tree.Environment, _tree.Reader(), _tree.Registry, new FakeProcessSnapshot([]))
            .Scan(new MachineScanRequest { Scope = ScanScope.Quick });
        output.WriteLine($"Quick scan on the fixture: {result.Scope.Duration.TotalMilliseconds:N0} ms");

        result.ProjectSearch.Projects.Select(p => p.Root).ShouldBe([recorded, trusted]);
        result.ProjectSearch.Drives.ShouldBeEmpty("a Quick scan walks no drive");
        result.Scope.Type.ShouldBe(ScanType.Quick);
        result.Scope.Searched.ShouldBe(["Your AI tools' own settings", "2 project folders your AI tools record"]);
        result.Scope.Left.ShouldHaveSingleItem().What.ShouldBe("Your drives");

        // Nothing from a project's history reaches the results or any export.
        using var json = new MemoryStream();
        ScanReportWriter.WriteJson(json, result);
        var text = new StringWriter();
        ScanReportWriter.WriteText(text, result);
        var html = new StringWriter();
        HtmlReportWriter.Write(html, result, DateTimeOffset.UnixEpoch);
        Encoding.UTF8.GetString(json.ToArray()).ShouldNotContain(Canary);
        text.ToString().ShouldNotContain(Canary);
        html.ToString().ShouldNotContain(Canary);
        result.AllFindings.ShouldAllBe(f => !(f.Title + f.Evidence + f.Why + f.Location.Path).Contains(Canary, StringComparison.Ordinal));
    }

    [Fact]
    public void AFullScanReportsWhatItSearchedAndWhatItLeftOut()
    {
        var d = _tree.Drive("driveD");
        var cloud = Path.Combine(d, "OneDrive");
        _tree.Write(Path.Combine(cloud, "P", ".claude", "settings.json"), "{}");
        _tree.Write(Path.Combine(d, "Work", ".claude", "settings.json"), "{}");
        _tree.Configure(e => e with { CloudRoots = [cloud], Drives = [new ScanDrive(d, DriveKind.Fixed), new ScanDrive(@"Q:\", DriveKind.Removable, "USB")] });

        var result = new MachineScanner(_tree.Environment, _tree.Reader(), _tree.Registry, new FakeProcessSnapshot([]))
            .Scan(new MachineScanRequest { Scope = ScanScope.Full });
        var quick = new MachineScanner(_tree.Environment, _tree.Reader(), _tree.Registry, new FakeProcessSnapshot([]))
            .Scan(new MachineScanRequest { Scope = ScanScope.Quick });
        output.WriteLine($"Same tree: Full {result.Scope.Duration.TotalMilliseconds:N0} ms, Quick {quick.Scope.Duration.TotalMilliseconds:N0} ms");

        result.ProjectSearch.Projects.Select(p => p.Root).ShouldBe([Path.Combine(d, "Work")]);
        result.Scope.Type.ShouldBe(ScanType.Full);
        result.Scope.Searched.ShouldBe(["Your AI tools' own settings", Path.TrimEndingDirectorySeparator(d)]);
        result.Scope.Left.Select(l => l.What).ShouldBe(["Q: (USB)", cloud]);
        result.Scope.Duration.ShouldBeGreaterThanOrEqualTo(TimeSpan.Zero);
    }

    [Fact]
    public void RecordedNetworkDeviceAndCloudFoldersAreNamedAndNeverTouched()
    {
        var local = _tree.Dir(Path.Combine("code", "Local"));
        var cloud = _tree.Dir(Path.Combine("OneDrive"));
        var inCloud = _tree.Dir(Path.Combine("OneDrive", "Proj"));
        string[] network = [@"\\server\share\proj", @"\\?\UNC\server\share\other", "//server/share/slashed"];
        const string device = @"\\.\pipe\proj";
        var json = "{\"projects\": {" + string.Join(", ", new[] { local, inCloud, device }.Concat(network).Select(p => $"\"{Json(p)}\": {{}}")) + "}}";
        _tree.Write(Path.Combine(_tree.Home, ".claude.json"), json);
        _tree.Configure(e => e with { CloudRoots = [cloud] });
        var touched = new List<string>();
        string? Resolve(string path)
        {
            touched.Add(path);
            return Path.GetFullPath(path);
        }

        var skip = RecordedProjects.Find(_tree.Environment, _tree.Reader(), ScanScope.Quick, Resolve, default);

        touched.ShouldBe([local], "a network, device or cloud path is never resolved: that would open a connection or download it");
        skip.Search.Projects.Select(p => p.Root).ShouldBe([local]);
        skip.Left.Select(l => l.What).ShouldBe([inCloud, device, .. network], ignoreOrder: true);
        skip.Left.Single(l => l.What == network[0]).Why.ShouldContain("network folder");
        skip.Left.Single(l => l.What == device).Why.ShouldContain("device path");
        skip.Left.Single(l => l.What == inCloud).Why.ShouldContain("cloud folder");

        // Checking what is on this PC resolves the cloud project through the placeholder-safe reader as before.
        touched.Clear();
        RecordedProjects.Find(_tree.Environment, _tree.Reader(), ScanScope.Quick with { Cloud = CloudFolderMode.LocalOnly }, Resolve, default);
        touched.ShouldBe([local, inCloud], ignoreOrder: true);

        // With a network drive ticked in Where to search, network folders are searched; device paths never are.
        _tree.Configure(e => e with { Drives = [new ScanDrive(@"Z:\", DriveKind.Network)] });
        touched.Clear();
        RecordedProjects.Find(_tree.Environment, _tree.Reader(), ScanScope.Quick with { Drives = [@"Z:\"] }, _ => null, default)
            .Left.Select(l => l.What).ShouldBe([inCloud, device], ignoreOrder: true);
    }

    [Fact]
    public void ACustomNetworkFolderOrAFolderOnANetworkDriveIsLeftOutUnlessNetworkDrivesAreOn()
    {
        ScanDrive[] drives = [new(@"C:\", DriveKind.Fixed), new(@"Z:\", DriveKind.Network)];
        var scope = new ScanScope { Type = ScanType.Custom, Drives = [@"C:\"], Folders = [@"\\server\share", @"Z:\Work"] };

        var plan = scope.Plan(drives);

        plan.Roots.ShouldBe([@"C:\"]);
        plan.Left.Select(l => l.What).ShouldBe([@"\\server\share", @"Z:\Work"]);
        (scope with { Drives = [@"C:\", @"Z:\"] }).Plan(drives).Roots
            .ShouldBe([@"C:\", @"Z:\", @"\\server\share"], "with a network drive on, network folders are searched; Z:\\Work is inside Z:");
    }

    [Fact]
    public void ADriveThatDoesNotAnswerInTimeIsListedAsNotRespondingAndLeftOut()
    {
        using var asleep = new ManualResetEventSlim(false);
        var drives = ScanEnvironment.ReadDrives(
            [
                new(@"C:\", DriveType.Fixed, () => new ScanEnvironment.DriveDetails(true, "Windows", "NTFS")),
                new(@"Z:\", DriveType.Network, () =>
                {
                    asleep.Wait(TimeSpan.FromSeconds(30));
                    return new ScanEnvironment.DriveDetails(true, "Share", "NTFS");
                }),
                new(@"E:\", DriveType.Removable, () => throw new IOException("The device is not ready.")),
            ],
            TimeSpan.FromSeconds(2)); // the real limit: the quick drives answer well within it even on a busy test run
        asleep.Set();

        drives.ShouldBe(
        [
            new ScanDrive(@"C:\", DriveKind.Fixed, "Windows"),
            new ScanDrive(@"Z:\", DriveKind.Network, Ready: false, Responding: false),
            new ScanDrive(@"E:\", DriveKind.Removable, Ready: false),
        ]);
        (ScanScope.Full with { Drives = [@"C:\", @"Z:\"] }).Plan(drives).Left
            .ShouldContain(new NotSearched("Z:", "The drive did not respond, so it was left out."));
    }

    private static string Json(string path) => path.Replace("\\", "\\\\", StringComparison.Ordinal);

    /// <summary>The disk, except that it counts (and refuses) any listing or link check at or below <c>forbidden</c>.</summary>
    private sealed class GuardLister(string forbidden) : IFolderLister
    {
        public int Refused { get; private set; }

        /// <summary>A folder the listing reports as online-only (RECALL_ON_OPEN), as OneDrive does.</summary>
        public string? OnlineOnly { get; init; }

        public IEnumerable<FolderEntry> List(string folder)
        {
            if (CloudFiles.IsUnder(folder, [forbidden]))
            {
                Refused++;
                throw new InvalidOperationException("Listed a folder that must never be listed.");
            }

            return DiskFolderLister.Instance.List(folder).Select(e => string.Equals(e.FullName, OnlineOnly, StringComparison.OrdinalIgnoreCase)
                ? e with { Attributes = e.Attributes | CloudFiles.RecallOnOpen | FileAttributes.ReparsePoint }
                : e);
        }

        public bool IsPlaceholder(FolderEntry entry, IReadOnlyList<string> cloudRoots)
        {
            if (CloudFiles.IsUnder(entry.FullName, [forbidden]))
            {
                Refused++;
                throw new InvalidOperationException("Checked a link inside a folder that must never be looked at.");
            }

            return DiskFolderLister.Instance.IsPlaceholder(entry, cloudRoots);
        }

        public bool Exists(string folder) => DiskFolderLister.Instance.Exists(folder);
    }
}
