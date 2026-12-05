using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Risk;

/// <summary>
/// F8.2a: copies fold into their original, a project folder's allow rules make one item per folder at the
/// severity of what they allow, secrets are named and weighed by where they sit, and OneDrive files that are not
/// on the PC are never opened.
/// </summary>
public sealed class FoldAndSeverityTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private string Folder(string root, string name, string file, string json)
    {
        var folder = Path.Combine(root, name);
        _tree.Write(Path.Combine(folder, ".claude", file), json);
        return folder;
    }

    [Fact]
    public void ABackupOnAnotherDriveFoldsIntoTheOriginalsItemAndCountsOnce()
    {
        _tree.InstallProgram(AgentKind.ClaudeCode);
        var e = _tree.Drive("E");
        var d = _tree.Drive("D");
        var original = Folder(Path.Combine(e, "AI-PROJECTS"), "ShopFront", "settings.local.json", "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        var backup = Folder(Path.Combine(d, "AI-PROJECTS-backup"), "ShopFront", "settings.local.json", "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");

        var report = RiskEngine.Build(_tree.ScanMachineFindingProjects());

        var item = report.Items.Single(i => i.RuleId == "CC-RULE-ALLOW-PROJECT");
        item.Title.ShouldBe("ShopFront lets Claude run any command without asking");
        item.Severity.ShouldBe(Severity.High);
        item.Project.ShouldBe(original);
        item.CopyFolders.ShouldBe([backup]);
        item.Sources.ShouldAllBe(s => s.Location.Path.StartsWith(original, StringComparison.OrdinalIgnoreCase));
        item.Background.ShouldNotBeNull().ShouldContain("Applies once you trust this folder in Claude Code.");
        report.RatingReason.ShouldStartWith("Act now: 1 serious finding:");
    }

    [Fact]
    public void ACopyWithDifferentSettingsIsNotFoldedButTheSameRuleInBothIsOneItem()
    {
        _tree.InstallProgram(AgentKind.ClaudeCode);
        var e = _tree.Drive("E");
        var d = _tree.Drive("D");
        Folder(Path.Combine(e, "AI"), "app", "settings.local.json", "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        Folder(Path.Combine(d, "AI-backup"), "app", "settings.local.json", "{\"permissions\": {\"allow\": [\"Bash(*)\", \"Bash(npm test)\"]}}");

        // Not a copy (its settings differ), so nothing is folded as one. F26: the same risky rule in both folders is one
        // item "in 2 folders" listing both, not two.
        var item = RiskEngine.Build(_tree.ScanMachineFindingProjects()).Items.Single(i => i.RuleId == "CC-RULE-ALLOW-PROJECT");
        item.CopyFolders.ShouldBeEmpty();
        item.Title.ShouldStartWith("2 projects let Claude");
        item.Sources.Select(s => s.Location.Path).ShouldContain(p => p.StartsWith(e, StringComparison.OrdinalIgnoreCase));
        item.Sources.Select(s => s.Location.Path).ShouldContain(p => p.StartsWith(d, StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("settings.local.json", "[\"Bash(*)\", \"Bash(npm test)\"]", Severity.High, "app lets Claude run any command without asking")]
    [InlineData("settings.local.json", "[\"Bash(npm install *)\", \"Bash(python -c *)\"]", Severity.Info, "app has commands you allowed when Claude asked")]
    [InlineData("settings.json", "[\"Bash(python -c *)\", \"Bash(npm test)\"]", Severity.Medium, "app lets Claude run some risky commands without asking")]
    [InlineData("settings.json", "[\"Edit\"]", Severity.Info, "app lets Claude run some commands without asking")]
    public void AProjectFoldersAllowRulesMakeOneItemAtTheSeverityOfWhatTheyAllow(string file, string allow, Severity severity, string title)
    {
        var app = _tree.Project("app");
        _tree.Write(Path.Combine(app, ".claude", file), "{\"permissions\": {\"allow\": " + allow + "}}");

        var item = RiskEngine.Build(_tree.ScanMachine(app)).Items.Single(i => i.RuleId == "CC-RULE-ALLOW-PROJECT");

        item.Severity.ShouldBe(severity);
        item.Title.ShouldBe(title);
    }

    [Fact]
    public void ATokenInsideAnApprovedCommandIsHighWithItsOwnWords()
    {
        var token = new FakeSecrets(3).GitHub();
        var app = _tree.Project("app");
        _tree.Write(Path.Combine(app, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(curl -H 'Authorization: token " + token + "' https://api.example.com/x)\"]}}");

        var item = RiskEngine.Build(_tree.ScanMachine(app)).Items.Single(i => i.RuleId.StartsWith("SEC-", StringComparison.Ordinal));

        item.Severity.ShouldBe(Severity.High);
        item.Title.ShouldBe("A password or token is saved inside a command you approved");
        item.WhyItMatters.ShouldStartWith("Claude Code keeps approved commands in plain text, so anyone or anything that reads this file gets the token.");
    }

    [Fact]
    public void SecretsInAProjectsEnvFileAreWeighedByWhatTheyAre()
    {
        var fakes = new FakeSecrets(5);
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{\"permissions\": {\"deny\": [\"Read(//**/.env)\"]}}");
        var app = _tree.Project("app");
        _tree.Write(Path.Combine(app, ".claude", "settings.json"), "{}");
        _tree.Write(Path.Combine(app, ".env"),
            $"CLERK_SECRET_KEY={fakes.StripeTest()}\nNEXT_PUBLIC_CLERK_PUBLISHABLE_KEY={fakes.Publishable()}\nANTHROPIC_API_KEY={fakes.Anthropic()}\n");
        _tree.Write(Path.Combine(app, ".env.production"), $"STRIPE_SECRET_KEY={fakes.Stripe()}\n");

        var items = RiskEngine.Build(_tree.ScanMachine(app)).Items.Where(i => i.RuleId.StartsWith("SEC-", StringComparison.Ordinal)).ToList();

        items.Count.ShouldBe(3, "the publishable key is public by design");
        items.ShouldAllBe(i => i.Title == "Secret key stored in a project file");
        items.Single(i => i.RuleId == "SEC-anthropic-api-key").Severity.ShouldBe(Severity.High, "a live production key");
        var clerk = items.Single(i => i.WhyItMatters.Contains("Clerk", StringComparison.Ordinal));
        clerk.Severity.ShouldBe(Severity.Medium);
        clerk.WhyItMatters.ShouldStartWith("A Clerk secret key (test mode) is written in plain text.");
        var stripe = items.Single(i => i.WhyItMatters.StartsWith("A Stripe secret key is", StringComparison.Ordinal));
        stripe.Severity.ShouldBe(Severity.High, "sk_live_");
        items.ShouldAllBe(i => i.WhyItMatters.Contains("Claude Code is blocked from reading it, but other tools may not be."));
    }

    [Fact]
    public void AnOfflineFileInOneDriveIsNeverOpenedAndItsProjectIsNamed()
    {
        var oneDrive = _tree.Drive("OneDrive");
        _tree.Configure(e => e with { CloudRoots = [oneDrive] });
        var project = Path.Combine(oneDrive, "Documents", "Site");
        var settings = _tree.Write(Path.Combine(project, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        File.SetAttributes(settings, File.GetAttributes(settings) | FileAttributes.Offline);
        try
        {
            var reader = _tree.Reader();
            var read = reader.ReadAll(settings, 4096);
            read.Status.ShouldBe(ReadStatus.NotDownloaded);
            reader.OpenedPaths.ShouldNotContain(settings, "the attribute is read from the listing; the file is never opened");

            var search = ProjectFinder.Search(_tree.Environment, reader, new ProjectSearchOptions { Cloud = CloudFolderMode.LocalOnly }, TimeProvider.System, null, CancellationToken.None);
            search.Projects.ShouldBeEmpty();
            search.Drives.Single().NotDownloaded.ShouldBe([project]);
            reader.OpenedPaths.ShouldNotContain(settings);

            var note = _tree.ScanMachineFindingProjects(new ProjectSearchOptions { Cloud = CloudFolderMode.LocalOnly }).ScanNotes.ShouldHaveSingleItem();
            note.Title.ShouldBe("In OneDrive, not downloaded, so not checked");
            note.Location.Path.ShouldBe(project);
        }
        finally
        {
            File.SetAttributes(settings, FileAttributes.Normal);
        }
    }

    [Fact]
    public void AnOfflineFolderInOneDriveIsNotListed()
    {
        var oneDrive = _tree.Drive("OneDrive");
        _tree.Configure(e => e with { CloudRoots = [oneDrive] });
        var folder = _tree.Dir(Path.Combine(oneDrive, "Archive"));
        _tree.Write(Path.Combine(folder, "p", ".claude", "settings.json"), "{}");
        var directory = new DirectoryInfo(folder);
        directory.Attributes |= FileAttributes.Offline;
        try
        {
            var search = ProjectFinder.Search(_tree.Environment, _tree.Reader(), new ProjectSearchOptions { Cloud = CloudFolderMode.LocalOnly }, TimeProvider.System, null, CancellationToken.None);

            search.Projects.ShouldBeEmpty("a folder that would download when listed is not listed");
            search.Drives.Single().NotDownloaded.ShouldBe([folder]);
        }
        finally
        {
            directory.Attributes &= ~FileAttributes.Offline;
        }
    }

    [Fact]
    public void AmongCopiesTheNewestNonBackupIsTheOriginal()
    {
        FoundProject P(string root, int day) => new(root, ProjectMarkers.ClaudeSettings, "F") { ChangedUtc = new DateTime(2026, 10, day, 0, 0, 0, DateTimeKind.Utc) };

        var copies = ProjectFinder.Copies(
        [
            P(@"D:\snapshots\2026-09-13\_archive-D\Seclum", 13),
            P(@"E:\AI-PROJECTS\_archive-D\Seclum", 19),
            P(@"D:\snapshots\2026-10-11\_archive-D\Seclum", 11),
        ]);

        copies.ShouldBe(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [@"D:\snapshots\2026-09-13\_archive-D\Seclum"] = @"E:\AI-PROJECTS\_archive-D\Seclum",
            [@"D:\snapshots\2026-10-11\_archive-D\Seclum"] = @"E:\AI-PROJECTS\_archive-D\Seclum",
        }, ignoreOrder: true);
    }
}
