using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Projects;

/// <summary>
/// F25c2: scanning a USB drive. Its autorun.inf, shortcuts and programs are never opened or run: only listed, the way
/// every folder is. A drive pulled out during the search ends it cleanly and is named as not searched.
/// </summary>
public sealed class UsbDriveTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    [Fact]
    public void ADrivesAutorunShortcutsAndProgramsAreNeverOpened()
    {
        var usb = _tree.Dir("usbE");
        var autorun = _tree.Write(Path.Combine(usb, "autorun.inf"), "[autorun]\nopen=setup.exe\n");
        var setup = _tree.WriteBytes(Path.Combine(usb, "setup.exe"), [0x4D, 0x5A, 0, 0]);
        var shortcut = _tree.WriteBytes(Path.Combine(usb, "Open me.lnk"), [0x4C, 0, 0, 0]);
        var code = _tree.WriteBytes(Path.Combine(usb, "tools", "Code.exe"), [0x4D, 0x5A, 0, 0]);
        var settings = _tree.Write(Path.Combine(usb, "work", "app", ".claude", "settings.json"), "{}");
        _tree.Configure(e => e with { Drives = [new ScanDrive(usb, DriveKind.Removable, "USB STICK")] });
        var reader = _tree.Reader();

        var result = new MachineScanner(_tree.Environment, reader, _tree.Registry, new FakeProcessSnapshot([]))
            .Scan(new MachineScanRequest { Scope = new ScanScope { Type = ScanType.Custom, Drives = [usb] } });

        result.ProjectSearch.Projects.ShouldHaveSingleItem().Root.ShouldBe(Path.Combine(usb, "work", "app"));
        result.ProjectSearch.Programs.ShouldHaveSingleItem().Path.ShouldBe(code, "a program is known by its name from the listing");
        reader.OpenedPaths.ShouldContain(settings);
        foreach (var never in new[] { autorun, setup, shortcut, code })
        {
            reader.OpenedPaths.ShouldNotContain(never, customMessage: $"{Path.GetFileName(never)} must never be opened");
        }
    }

    [Fact]
    public void ADrivePulledOutDuringTheSearchEndsItCleanlyAndIsNamed()
    {
        var usb = _tree.Dir("usbF");
        _tree.Write(Path.Combine(usb, "a", ".mcp.json"), "{}");
        _tree.Write(Path.Combine(usb, "b", "deep", ".mcp.json"), "{}");
        _tree.Configure(e => e with { Drives = [new ScanDrive(usb, DriveKind.Removable, "USB STICK")] });
        var lister = new PulledOut(usb);

        var search = ProjectFinder.Search(_tree.Environment, _tree.Reader(), new ProjectSearchOptions { Roots = [usb] }, TimeProvider.System, null, lister, default);

        var drive = search.Drives.ShouldHaveSingleItem();
        drive.Removed.ShouldBeTrue();
        drive.StoppedEarly.ShouldBeNull("not a limit: the drive went away");
        lister.ListedAfterRemoval.ShouldBe(1, "the search ends at the first folder that fails once the drive is gone");

        var report = MachineScanner.ScopeReport(new ScanScope { Type = ScanType.Custom, Drives = [usb] }, new SearchPlan([usb], []), search, [], DateTimeOffset.UnixEpoch, TimeSpan.FromSeconds(3));
        report.Searched.ShouldBe(["Your AI tools' own settings"]);
        report.Left.ShouldHaveSingleItem().ShouldBe(new NotSearched(Path.TrimEndingDirectorySeparator(usb), "Removed during the scan, so only part of it was searched."));
    }

    /// <summary>Lists the drive's top folder, then behaves as if the drive was pulled out.</summary>
    private sealed class PulledOut(string root) : IFolderLister
    {
        private bool _gone;

        public int ListedAfterRemoval { get; private set; }

        public IEnumerable<FolderEntry> List(string folder)
        {
            if (_gone)
            {
                ListedAfterRemoval++;
                throw new IOException("The device is not ready.");
            }

            var entries = DiskFolderLister.Instance.List(folder).ToList();
            if (string.Equals(folder, Path.GetFullPath(root), StringComparison.OrdinalIgnoreCase))
            {
                _gone = true;
            }

            return entries;
        }

        public bool IsPlaceholder(FolderEntry entry, IReadOnlyList<string> cloudRoots) => false;

        public bool Exists(string folder) => !_gone && Directory.Exists(folder);
    }
}
