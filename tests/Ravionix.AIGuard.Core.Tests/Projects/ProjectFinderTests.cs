using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Projects;

/// <summary>
/// F8 step 2: the read-only search of the fixed drives for every folder set up for an agent. Never follows a
/// link, skips system and build folders, other users and AppData, and stops at its limits out loud.
/// </summary>
public sealed class ProjectFinderTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private ProjectSearchResult Search(ProjectSearchOptions? options = null, TimeProvider? time = null, IProgress<ScanProgress>? progress = null, CancellationToken token = default) =>
        ProjectFinder.Search(_tree.Environment, _tree.Reader(), options ?? new ProjectSearchOptions(), time ?? TimeProvider.System, progress, token);

    [Fact]
    public void FindsEveryFolderSetUpForAnAgentAndNothingElse()
    {
        var d = _tree.Drive("driveD");
        _tree.Write(Path.Combine(d, "Work", "Alpha", ".claude", "settings.json"), "{}");
        _tree.Write(Path.Combine(d, "Work", "Beta", ".claude", "settings.local.json"), "{}");
        _tree.Write(Path.Combine(d, "Work", "Gamma", ".mcp.json"), "{}");
        _tree.Write(Path.Combine(d, "Work", "Delta", ".vscode", "settings.json"), "{}");
        _tree.Write(Path.Combine(d, "Work", "Eps", ".codex", "config.toml"), "");
        _tree.Write(Path.Combine(d, "Work", "Zeta", ".gemini", "settings.json"), "{}");
        _tree.Dir(Path.Combine(d, "Work", "Empty", ".claude"));
        _tree.Write(Path.Combine(d, "Work", "Notes", "readme.md"), "x");

        var result = Search();

        result.Projects.Select(p => (Path.GetFileName(p.Root), p.Markers)).ShouldBe(
        [
            ("Alpha", ProjectMarkers.ClaudeSettings),
            ("Beta", ProjectMarkers.ClaudeLocalSettings),
            ("Delta", ProjectMarkers.VsCode),
            ("Eps", ProjectMarkers.Codex),
            ("Gamma", ProjectMarkers.McpJson),
            ("Zeta", ProjectMarkers.Gemini),
        ]);
        var drive = result.Drives.ShouldHaveSingleItem();
        drive.Folders.ShouldBe(6);
        drive.StoppedEarly.ShouldBeNull();
    }

    [Fact]
    public void SystemBuildAndPackageFoldersAndDotFoldersAreNeverEntered()
    {
        var d = _tree.Drive("driveC");
        foreach (var skipped in new[]
        {
            Path.Combine("Windows", "P"), Path.Combine("Program Files", "P"), Path.Combine("Program Files (x86)", "P"), Path.Combine("ProgramData", "P"),
            Path.Combine("$Recycle.Bin", "P"), Path.Combine("System Volume Information", "P"), Path.Combine("Work", "app", "node_modules", "pkg"),
            Path.Combine("Work", "app", "bin", "Debug"), Path.Combine("Work", "app", "obj", "x"), Path.Combine("Work", ".git", "P"), Path.Combine("Work", ".cache", "P"),
        })
        {
            _tree.Write(Path.Combine(d, skipped, ".claude", "settings.json"), "{}");
        }

        _tree.Write(Path.Combine(d, "Work", "app", ".claude", "settings.json"), "{}");

        Search().Projects.Select(p => p.Root).ShouldBe([Path.Combine(d, "Work", "app")]);
    }

    [Fact]
    public void OtherUsersProfilesAndAppDataAreSkippedAndTheHomeFolderCountsOnlyForItsLocalSettings()
    {
        // The tree root holds the profiles; walk it as a drive.
        _tree.Configure(e => e with { FixedDrives = [_tree.Root] });
        _tree.Write(Path.Combine(_tree.Root, "otheruser", "Code", "P", ".claude", "settings.json"), "{}");
        _tree.Write(Path.Combine(_tree.Home, "AppData", "Roaming", "X", ".claude", "settings.json"), "{}");
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{}");
        _tree.Write(Path.Combine(_tree.Home, "Code", "Mine", ".claude", "settings.json"), "{}");

        Search().Projects.Select(p => p.Root).ShouldBe([Path.Combine(_tree.Home, "Code", "Mine")], "the home folder's .claude is the user's own settings");

        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.local.json"), "{}");
        Search().Projects.Select(p => p.Root).ShouldContain(_tree.Home);
    }

    [Fact]
    public void FoldersBelowTheDepthLimitAreNotSearched()
    {
        var d = _tree.Drive("driveE");
        _tree.Write(Path.Combine(d, "a", "b", "c", ".claude", "settings.json"), "{}");

        Search(new ProjectSearchOptions { MaxDepth = 2 }).Projects.ShouldBeEmpty();
        Search(new ProjectSearchOptions { MaxDepth = 3 }).Projects.ShouldHaveSingleItem();
    }

    [Fact]
    public void ReachingTheEntryLimitStopsTheDriveAndSaysSo()
    {
        var d = _tree.Drive("driveD");
        for (var i = 0; i < 5; i++)
        {
            _tree.Write(Path.Combine(d, $"p{i}", ".claude", "settings.json"), "{}");
        }

        var drive = Search(new ProjectSearchOptions { MaxEntriesPerDrive = 3 }).Drives.ShouldHaveSingleItem();

        drive.StoppedEarly.ShouldBe("the limit on files and folders looked at");
        drive.Folders.ShouldBeLessThan(5);
    }

    [Fact]
    public void ReachingTheTimeLimitStopsTheDriveAndTheMachineScanSaysSo()
    {
        var d = _tree.Drive("driveD");
        _tree.Write(Path.Combine(d, "p", ".claude", "settings.json"), "{}");

        var drive = Search(new ProjectSearchOptions { MaxTimePerDrive = TimeSpan.FromSeconds(5) }, new SteppingTime()).Drives.ShouldHaveSingleItem();
        drive.StoppedEarly.ShouldBe("the time limit");

        var notes = _tree.ScanMachineFindingProjects(new ProjectSearchOptions { MaxEntriesPerDrive = 0 }).ScanNotes;
        var note = notes.ShouldHaveSingleItem();
        note.RuleId.ShouldBe("SCAN-FOLDER-SEARCH-STOPPED");
        note.Title.ShouldBe($"The folder search stopped early on {d}");
        note.Severity.ShouldBe(Severity.Info);
    }

    [Fact]
    public void AJunctionIsNeverFollowedAndAOneDriveFolderIsNamedAsNotSearched()
    {
        var d = _tree.Drive("driveD");
        var outside = _tree.Dir("outside");
        _tree.Write(Path.Combine(outside, "P", ".claude", "settings.json"), "{}");
        if (!Junction(Path.Combine(d, "Link"), outside) || !Junction(Path.Combine(d, "OneDrive"), outside))
        {
            return;
        }

        var result = Search();

        result.Projects.ShouldBeEmpty("nothing behind a junction is read");
        result.Drives.Single().CloudFolders.ShouldBe([Path.Combine(d, "OneDrive")]);

        var note = _tree.ScanMachineFindingProjects().ScanNotes.ShouldHaveSingleItem();
        note.RuleId.ShouldBe("SCAN-FOLDER-SEARCH-CLOUD");
        note.Why.ShouldContain("never touches the network");
    }

    [Fact]
    public void AgentProgramsOutsideTheUsualPlacesAreFoundByName()
    {
        var d = _tree.Drive("driveD");
        var claude = _tree.Write(Path.Combine(d, "Tools", "claude.exe"), string.Empty);
        var codex = _tree.Write(Path.Combine(d, "Tools", "codex.cmd"), string.Empty);
        _tree.Write(Path.Combine(d, "Tools", "notepad.exe"), string.Empty);

        Search().Programs.ShouldBe([new FoundProgram(AgentKind.ClaudeCode, claude), new FoundProgram(AgentKind.Codex, codex)]);
    }

    [Fact]
    public void AProgramFoundOnlyByTheSearchMakesTheAgentInstalledAndExtraCopiesAreListed()
    {
        var d = _tree.Drive("driveD");
        var first = _tree.Write(Path.Combine(d, "A", "codex.exe"), string.Empty);
        var second = _tree.Write(Path.Combine(d, "B", "codex.exe"), string.Empty);

        var install = _tree.ScanMachineFindingProjects().Installs.Single(i => i.Agent == AgentKind.Codex);

        install.State.ShouldBe(Core.Agents.InstallState.Installed);
        install.Path.ShouldBe(first);
        install.Detail.ShouldBe("Found by the folder search");
        install.AlsoAt.ShouldBe([second]);
    }

    [Fact]
    public void ProgressSaysWhereTheSearchIsAndHowManyFoldersItFound()
    {
        var d = _tree.Drive("driveD");
        _tree.Write(Path.Combine(d, "p", ".claude", "settings.json"), "{}");
        var lines = new List<string>();

        Search(progress: new Collect(lines));

        lines.ShouldNotBeEmpty();
        lines[0].ShouldStartWith("Searching ");
        lines[0].ShouldContain("driveD");
        lines[0].ShouldEndWith("project folders found");
    }

    [Fact]
    public void TheSearchStopsWhenCancelled()
    {
        _tree.Drive("driveD");
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();

        Should.Throw<OperationCanceledException>(() => Search(token: cancel.Token));
    }

    [Fact]
    public void ObviousBackupsAndCopiesOnAnotherDriveAreMarkedButProjectsFromOneTemplateAreNot()
    {
        FoundProject P(string root, string fingerprint = "F1") => new(root, ProjectMarkers.ClaudeSettings, fingerprint);

        var copies = ProjectFinder.Copies(
        [
            P(@"E:\AI-PROJECTS\Ravionix"),
            P(@"D:\AI-PROJECTS-backup\Ravionix"),
            P(@"D:\AI-PROJECTS-snapshots\2026-10-11\Ravionix"),
            P(@"E:\Work\Shop\app", "F2"),
            P(@"E:\Work\Blog\app", "F2"),
            P(@"F:\Mirror\Shop\app", "F2"),
            P(@"E:\Other\Ravionix", "F3"),
        ]);

        copies.ShouldBe(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [@"D:\AI-PROJECTS-backup\Ravionix"] = @"E:\AI-PROJECTS\Ravionix",
            [@"D:\AI-PROJECTS-snapshots\2026-10-11\Ravionix"] = @"E:\AI-PROJECTS\Ravionix",
            [@"F:\Mirror\Shop\app"] = @"E:\Work\Shop\app",
        }, ignoreOrder: true);
    }

    [Fact]
    public void AFolderFingerprintChangesWithItsSettingsAndIsEmptyWhenNothingCouldBeRead()
    {
        var d = _tree.Drive("driveD");
        _tree.Write(Path.Combine(d, "a", ".claude", "settings.json"), "{\"x\":1}");
        _tree.Write(Path.Combine(d, "b", ".claude", "settings.json"), "{\"x\":1}");
        _tree.Write(Path.Combine(d, "c", ".claude", "settings.json"), "{\"x\":2}");

        var prints = Search().Projects.Select(p => p.Fingerprint).ToList();

        prints[0].ShouldBe(prints[1]);
        prints[2].ShouldNotBe(prints[0]);
        prints.ShouldAllBe(p => p.Length == 32);
    }

    private static bool Junction(string link, string target)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        Directory.CreateDirectory(target);
        using var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe")
        {
            ArgumentList = { "/c", "mklink", "/J", link, target },
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        });
        process!.WaitForExit();
        return process.ExitCode == 0;
    }

    /// <summary>A clock that moves a minute every time it is read, so any time limit is reached at once.</summary>
    private sealed class SteppingTime : TimeProvider
    {
        private long _now;

        public override long GetTimestamp() => _now += TimestampFrequency * 60;
    }

    private sealed class Collect(List<string> lines) : IProgress<ScanProgress>
    {
        public void Report(ScanProgress value) => lines.Add(value.Text);
    }
}
