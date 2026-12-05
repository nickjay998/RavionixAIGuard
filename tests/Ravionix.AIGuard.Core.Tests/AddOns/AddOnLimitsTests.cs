using Ravionix.AIGuard.Core.AddOns;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Secrets;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.AddOns;

/// <summary>
/// Caps and binaries: whatever the scanner does not read is counted and reported, never dropped
/// silently, so "no findings" can be told apart from "not looked at".
/// </summary>
public sealed class AddOnLimitsTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    [Fact]
    public void AFileOverThePerFileLimitIsCountedAndTheAddOnIsMarkedNotFullyInspected()
    {
        var skill = Path.Combine(_tree.Root, "skills", "big");
        _tree.Write(Path.Combine(skill, "SKILL.md"), "---\nname: big\n---\nSmall.\n");
        _tree.Write(Path.Combine(skill, "reference.md"), new string('a', 5_000));

        var result = Scanner(new ReadLimits { MaxConfigBytes = 1_024 }).Scan([Folder(skill, "big")]);

        result.Stats.FilesTooLarge.ShouldBe(1);
        result.Stats.FilesInspected.ShouldBe(1);
        result.Stats.NotFullyInspected.ShouldBe(1);
        var finding = result.Findings.Single(f => f.RuleId == "ADD-NOT-FULLY-INSPECTED");
        finding.Severity.ShouldBe(Severity.Info);
        finding.Location.Path.ShouldBe(skill);
        finding.Evidence!.ShouldContain("1 file(s) over the size limit");
        finding.Why.ShouldNotBeNullOrWhiteSpace();
        finding.Fix.ShouldNotBeNullOrWhiteSpace();
    }

    [Fact]
    public void GoingOverThePerAddOnCapIsReported()
    {
        var skill = Path.Combine(_tree.Root, "skills", "many");
        for (var i = 0; i < 5; i++)
        {
            _tree.Write(Path.Combine(skill, $"part{i}.md"), "Plain text.\n");
        }

        var result = Scanner(limits: new AddOnScanLimits { MaxFilesPerAddOn = 3 }).Scan([Folder(skill, "many")]);

        result.Stats.FilesInspected.ShouldBe(3);
        result.Stats.NotFullyInspected.ShouldBe(1);
        result.Findings.Single(f => f.RuleId == "ADD-NOT-FULLY-INSPECTED").Evidence!.ShouldContain("2 file(s) over the per-add-on limit of 3");
    }

    [Fact]
    public void GoingOverTheTotalCapIsReportedForEveryAddOnLeftUnread()
    {
        var first = Path.Combine(_tree.Root, "skills", "one");
        var second = Path.Combine(_tree.Root, "skills", "two");
        var third = Path.Combine(_tree.Root, "skills", "three");
        foreach (var skill in new[] { first, second, third })
        {
            _tree.Write(Path.Combine(skill, "a.md"), "Plain text.\n");
            _tree.Write(Path.Combine(skill, "b.md"), "Plain text.\n");
        }

        var result = Scanner(limits: new AddOnScanLimits { MaxFilesTotal = 3 }).Scan([Folder(first, "one"), Folder(second, "two"), Folder(third, "three")]);

        result.Stats.FilesInspected.ShouldBe(3);
        result.Stats.NotFullyInspected.ShouldBe(2);
        var notRead = result.Findings.Where(f => f.RuleId == "ADD-NOT-FULLY-INSPECTED").ToList();
        notRead.Select(f => f.Location.Path).ShouldBe([second, third]);
        notRead.ShouldAllBe(f => f.Evidence!.Contains("scan-wide limit of 3"));
    }

    [Fact]
    public void BinariesAreCountedAndExecutablesAreReported()
    {
        var skill = Path.Combine(_tree.Root, "skills", "native");
        _tree.Write(Path.Combine(skill, "SKILL.md"), "---\nname: native\n---\nRuns helper.dll.\n");
        _tree.WriteBytes(Path.Combine(skill, "helper.dll"), [(byte)'M', (byte)'Z', 0, 0]);
        _tree.WriteBytes(Path.Combine(skill, "logo.png"), [0x89, (byte)'P', (byte)'N', (byte)'G']);
        _tree.WriteBytes(Path.Combine(skill, "notes.md"), [(byte)'h', (byte)'i', 0, (byte)'x']);

        var result = Scanner().Scan([Folder(skill, "native")]);

        result.Stats.FilesInspected.ShouldBe(1);
        result.Stats.BinariesSkipped.ShouldBe(3, "a .dll, a .png and a .md holding NUL bytes");
        var finding = result.Findings.Single(f => f.RuleId == "ADD-BINARY-NOT-INSPECTED");
        finding.Severity.ShouldBe(Severity.Info);
        finding.Evidence!.ShouldContain("1 executable or native file");
    }

    [Fact]
    public void TargetsThatDoNotExistAreNotCountedAsChecked()
    {
        var real = _tree.Write(Path.Combine(_tree.Root, "AGENTS.md"), "Be brief.\n");

        var result = Scanner().Scan(
        [
            File(real),
            File(Path.Combine(_tree.Root, "GEMINI.md")),
            Folder(Path.Combine(_tree.Root, "missing"), "missing"),
        ]);

        result.Stats.Targets.ShouldBe(1);
        result.Findings.ShouldBeEmpty();
    }

    [Fact]
    public void TheReportShowsWhatWasNotInspected()
    {
        var skill = Path.Combine(_tree.ClaudeDir, "skills", "native");
        _tree.Write(Path.Combine(skill, "SKILL.md"), "---\nname: native\n---\nRuns helper.dll.\n");
        _tree.Write(Path.Combine(skill, "reference.md"), new string('a', 20_000));
        _tree.WriteBytes(Path.Combine(skill, "helper.dll"), [(byte)'M', (byte)'Z', 0, 0]);

        var result = _tree.ScanMachine(_tree.Reader(new ReadLimits { MaxConfigBytes = 16_384 }));
        var text = AddOnAcceptanceTests.Text(result);
        var json = AddOnAcceptanceTests.Json(result);

        text.ShouldContain("Add-ons: 1 checked, 1 text files read, 1 binary files not inspected, 1 too large, 1 not fully inspected");
        text.ShouldContain("What this scan can't see:");
        text.ShouldContain("Add-on contains program files that were not inspected");
        text.ShouldContain("Add-on was not fully inspected");
        json.ShouldContain("\"notFullyInspected\": 1");
        json.ShouldContain("\"binariesNotInspected\": 1");
    }

    private AddOnScanner Scanner(ReadLimits? readLimits = null, AddOnScanLimits? limits = null) =>
        new(_tree.Reader(readLimits), AddOnRulePack.Embedded, new SecretDetector(SecretRulePack.Embedded, FixedFingerprintSalt.Random()), limits);

    private static AddOnTarget Folder(string path, string name) => new(AgentKind.ClaudeCode, AddOnKind.Skill, name, path, true, ConfigScope.User);

    private static AddOnTarget File(string path) => new(AgentKind.Codex, AddOnKind.Instructions, Path.GetFileName(path), path, false, ConfigScope.User);
}
