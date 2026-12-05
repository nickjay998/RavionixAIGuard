using System.Diagnostics;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.IO;

public sealed class SafeFileReaderTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    [Fact]
    public void ReadsASmallFileAndRecordsTheOpen()
    {
        var path = _tree.Write("home/.claude/settings.json", "{}");
        var reader = _tree.Reader();

        var result = reader.ReadAll(path, 1024);

        result.Status.ShouldBe(ReadStatus.Ok);
        result.Content.Length.ShouldBe(2);
        reader.OpenedPaths.ShouldContain(Path.GetFullPath(path));
    }

    [Fact]
    public void MissingFileIsNotFoundNotAFailure()
    {
        _tree.Reader().ReadAll(Path.Combine(_tree.Home, "nope.json"), 1024).Status.ShouldBe(ReadStatus.NotFound);
    }

    [Fact]
    public void AFileOverTheCapIsRefusedBeforeItIsOpened()
    {
        var path = _tree.Write("home/big.json", new string(' ', 5000));
        var reader = _tree.Reader();

        reader.ReadAll(path, 1000).Status.ShouldBe(ReadStatus.TooLarge);
        reader.OpenedPaths.ShouldBeEmpty();
    }

    [Fact]
    public void PrefixReadStopsAtTheCapAndSaysSo()
    {
        var path = _tree.Write("home/skill.md", new string('x', 5000));

        var result = _tree.Reader().ReadPrefix(path, 100);

        result.Status.ShouldBe(ReadStatus.Ok);
        result.Content.Length.ShouldBe(100);
        result.Truncated.ShouldBeTrue();
    }

    [Theory]
    [InlineData("history.jsonl")]
    [InlineData(".credentials.json")]
    [InlineData("projects/C--work/session.jsonl")]
    [InlineData("projects/C--work/session/subagents/a.jsonl")]
    [InlineData("file-history/s1/edit.txt")]
    [InlineData("shell-snapshots/snap.sh")]
    [InlineData("backups/.claude.json.backup")]
    [InlineData("paste-cache/p.txt")]
    [InlineData("todos/t.json")]
    public void NeverReadPathsAreRefusedAndNeverOpened(string relative)
    {
        var path = _tree.Write(Path.Combine("home", ".claude", relative), "CANARY-CONVERSATION");
        var reader = _tree.Reader();

        reader.ReadAll(path, 1024).Status.ShouldBe(ReadStatus.Refused);
        reader.ReadPrefix(path, 1024).Status.ShouldBe(ReadStatus.Refused);
        reader.OpenStream(path, 1024, out var streamed).ShouldBeNull();
        streamed.Status.ShouldBe(ReadStatus.Refused);

        reader.OpenedPaths.ShouldBeEmpty();
        reader.RefusedCount.ShouldBe(3);
    }

    [Theory]
    [InlineData(@"home\.CLAUDE\HISTORY.JSONL")]
    [InlineData(@"home\.claude\history.jsonl.")]
    [InlineData(@"home\.claude\projects.\x.jsonl")]
    [InlineData(@"home\.claude\skills\..\projects\x.jsonl")]
    [InlineData(@"home\.claude\history.jsonl:hidden")]
    [InlineData(@"home\.claude\history.jsonl::$DATA")]
    public void SpellingTricksDoNotGetPastTheNeverReadList(string relative)
    {
        _tree.Write(@"home\.claude\history.jsonl", "CANARY");
        _tree.Write(@"home\.claude\projects\x.jsonl", "CANARY");
        var reader = _tree.Reader();

        reader.ReadAll(Path.Combine(_tree.Root, relative), 1024).Status.ShouldBe(ReadStatus.Refused);
        reader.OpenedPaths.ShouldBeEmpty();
    }

    [Fact]
    public void AShortNameAliasIsExpandedBeforeTheCheck()
    {
        // "file-history" is longer than 8.3, so Windows gives it an alias such as FILE-H~1.
        var real = _tree.Write(@"home\.claude\file-history\s1\edit.txt", "CANARY");
        var reader = _tree.Reader();

        // 8.3 names exist only when the volume generates them; there is nothing to prove otherwise.
        var shortName = ShortName(Path.Combine(_tree.ClaudeDir, "file-history"));
        if (shortName is null)
        {
            return;
        }

        var viaAlias = Path.Combine(_tree.ClaudeDir, shortName, "s1", "edit.txt");
        File.ReadAllText(viaAlias).ShouldBe("CANARY", "the alias must really reach the file for this test to mean anything");

        reader.ReadAll(viaAlias, 1024).Status.ShouldBe(ReadStatus.Refused);
        File.Exists(real).ShouldBeTrue();
        reader.OpenedPaths.ShouldBeEmpty();
    }

    [Fact]
    public void NetworkPathsAreNeverOpened()
    {
        var reader = _tree.Reader();

        reader.ReadAll(@"\\attacker.example\share\settings.json", 1024).Status.ShouldBe(ReadStatus.Refused);
        reader.ReadAll(@"\\?\C:\Windows\win.ini", 1024).Status.ShouldBe(ReadStatus.Refused);
        reader.OpenedPaths.ShouldBeEmpty();
    }

    [Fact]
    public void AJunctionIsNeverFollowed()
    {
        var target = Path.Combine(_tree.Root, "outside");
        _tree.Write(Path.Combine("outside", "settings.json"), "{\"secret\": true}");
        var link = Path.Combine(_tree.Home, ".claude");

        if (!TryCreateJunction(link, target))
        {
            return;
        }

        var reader = _tree.Reader();
        reader.ReadAll(Path.Combine(link, "settings.json"), 1024).Status.ShouldBe(ReadStatus.ReparsePoint);
        reader.OpenedPaths.ShouldBeEmpty();

        var walk = new SafeDirectoryLister(reader).Walk(_tree.Home, maxDepth: 2);
        walk.Entries.ShouldNotContain(e => e.FullPath.StartsWith(link, StringComparison.OrdinalIgnoreCase));
        walk.Skipped.ShouldContain(s => s.Reason == ReadStatus.ReparsePoint && s.FullPath == link);
    }

    [Fact]
    public void TheListerSkipsNeverReadFoldersWithoutEnteringThem()
    {
        _tree.Write(@"home\.claude\projects\p\s.jsonl", "CANARY");
        _tree.Write(@"home\.claude\skills\a\SKILL.md", "---\nname: a\n---");

        var walk = new SafeDirectoryLister(_tree.Reader()).Walk(_tree.ClaudeDir, maxDepth: 3);

        walk.Entries.ShouldContain(e => e.Name == "SKILL.md");
        walk.Entries.ShouldNotContain(e => e.FullPath.Contains(@"\projects", StringComparison.OrdinalIgnoreCase));
        walk.Skipped.ShouldContain(s => s.Reason == ReadStatus.Refused);
    }

    [Fact]
    public void TheListerStopsAtTheEntryLimit()
    {
        for (var i = 0; i < 30; i++)
        {
            _tree.Write($@"home\many\f{i}.md", "x");
        }

        var reader = _tree.Reader(ReadLimits.Default with { MaxWalkEntries = 10 });
        var walk = new SafeDirectoryLister(reader).Walk(Path.Combine(_tree.Home, "many"), 0);

        walk.Truncated.ShouldBeTrue();
        walk.Entries.Count.ShouldBe(10);
    }

    [Fact]
    public void ALockedFileIsReportedNotThrown()
    {
        var path = _tree.Write("home/locked.json", "{}");
        using var hold = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        _tree.Reader().ReadAll(path, 1024).Status.ShouldBe(ReadStatus.Locked);
    }

    [Fact]
    public void ReadingNeverLocksTheUsersFile()
    {
        var path = _tree.Write("home/shared.json", "{}");
        using var agent = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);

        _tree.Reader().ReadAll(path, 1024).Status.ShouldBe(ReadStatus.Ok);
    }

    [Fact]
    public void CredentialsCanBeProbedForExistenceWithoutBeingOpened()
    {
        var path = _tree.Write(@"home\.claude\.credentials.json", "{\"token\":\"x\"}");
        var reader = _tree.Reader();

        reader.Probe(path, ignoreNeverRead: true).Status.ShouldBe(ReadStatus.Ok);
        reader.ReadAll(path, 1024).Status.ShouldBe(ReadStatus.Refused);
        reader.OpenedPaths.ShouldBeEmpty();
    }

    [Fact]
    public void ClaudeConfigDirOverrideMovesTheListAndKeepsTheDefault()
    {
        _tree.UseClaudeConfigDir("altclaude");
        var reader = _tree.Reader();

        reader.ReadAll(_tree.Write(@"altclaude\history.jsonl", "x"), 1024).Status.ShouldBe(ReadStatus.Refused);
        reader.ReadAll(_tree.Write(@"home\.claude\history.jsonl", "x"), 1024).Status.ShouldBe(ReadStatus.Refused);
    }

    [Fact]
    public void HeapSnapshotsAreRefusedAnywhere()
    {
        _tree.Reader().ReadAll(_tree.Write(@"home\Desktop\dump.heapsnapshot", "x"), 1024).Status.ShouldBe(ReadStatus.Refused);
    }

    private static bool TryCreateJunction(string link, string target) => Links.TryCreateJunction(link, target);

    private static string? ShortName(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        // cmd's own quoting, so Arguments rather than ArgumentList.
        using var process = Process.Start(new ProcessStartInfo("cmd.exe")
        {
            Arguments = $"/c for %I in (\"{path}\") do @echo %~snxI",
            RedirectStandardOutput = true,
            UseShellExecute = false,
        });
        var output = process!.StandardOutput.ReadToEnd().Trim();
        process.WaitForExit();
        return output.Contains('~', StringComparison.Ordinal) ? output : null;
    }
}
