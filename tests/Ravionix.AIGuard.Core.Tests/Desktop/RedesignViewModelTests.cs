using System.Globalization;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Core.Tests.Secrets;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Desktop;
using Ravionix.AIGuard.Desktop.ViewModels;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// M6f F6, the "Option B" window: a start screen until the first scan, an Overview with the count to check,
/// four tiles and "Fix N now" (one preview per fix, never a batch), a Findings list with filters and search,
/// and a History tab for undo. Times are local. Driven without a window, against a fixture machine.
/// </summary>
public sealed class RedesignViewModelTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 10, 19, 18, 0, 0, TimeSpan.Zero);
    private static readonly TimeZoneInfo Plus2 = TimeZoneInfo.CreateCustomTimeZone("Test+2", TimeSpan.FromHours(2), "Test+2", "Test+2");

    private static readonly string[] TwoPlugins = ["fmt", "lint"];

    private readonly FixtureTree _tree = new();
    private readonly Previews _confirm = new();
    private readonly Opener _opener = new();

    /// <summary>Claude Code is installed in every test here, so its settings count (F8).</summary>
    public RedesignViewModelTests() => _tree.InstallProgram(AgentKind.ClaudeCode);

    public void Dispose() => _tree.Dispose();

    private string UserSettings => Path.Combine(_tree.ClaudeDir, "settings.json");

    private MainViewModel Model(Func<MachineScanResult>? scan = null) => new(
        new Scan(_tree, scan), new NoClipboard(), new NoSave(), new NoWriter(), _opener, new LocalTime(Now, Plus2),
        new SettingsFixService(_tree.Environment, TimeProvider.System), _confirm);

    private void InstallPlugin(string id = "helper@market")
    {
        var name = id.Split('@')[0];
        var install = Path.Combine(_tree.ClaudeDir, "plugins", "cache", "market", name, "1.0.0");
        _tree.Write(Path.Combine(_tree.ClaudeDir, "plugins", "installed_plugins.json"),
            $"{{\"version\":2,\"plugins\":{{\"{id}\":[{{\"scope\":\"user\",\"installPath\":{System.Text.Json.JsonSerializer.Serialize(install)},\"version\":\"1.0.0\"}}]}}}}");
        _tree.Write(Path.Combine(install, "hooks", "hooks.json"), "{\"hooks\":{\"PostToolUse\":[{\"matcher\":\"Edit\",\"hooks\":[{\"type\":\"command\",\"command\":\"${CLAUDE_PLUGIN_ROOT}/fmt.sh\"}]}]}}");
    }

    [Fact]
    public void BeforeTheFirstScanOnlyTheStartScreenShowsAndNothingRepeatsNotScanned()
    {
        var vm = Model();

        vm.HasResult.ShouldBeFalse();
        vm.Status.ShouldBeEmpty("the start screen says what to do; no status line repeats it");
        vm.NeverLooksAtText.ShouldBe($"What {Product.DisplayName} never looks at");
        vm.Tiles.ShouldBeEmpty();
        vm.FixAllCommand.CanExecute(null).ShouldBeFalse();

        vm.ShowCannotSeeCommand.Execute(null);
        vm.IsCannotSeeOpen.ShouldBeTrue("what the scan can't see is reachable before a scan");
        vm.CannotSee.ShouldNotBeEmpty();
        vm.CloseCannotSeeCommand.Execute(null);
        vm.IsCannotSeeOpen.ShouldBeFalse();
    }

    [Fact]
    public async Task TheOverviewCountsWhatToCheckAndSaysWhenInLocalTime()
    {
        _tree.Write(UserSettings, "{\n  \"skipDangerousModePermissionPrompt\": true,\n  \"permissions\": {\"defaultMode\": \"bypassPermissions\"}\n}\n");
        var vm = Model();
        await vm.ScanAsync();

        vm.HasResult.ShouldBeTrue();
        vm.ToCheckCount.ShouldBe(vm.Items.Count(i => i.Severity >= Severity.Medium));
        vm.ToCheckCount.ShouldBeGreaterThan(0);
        vm.FixableCount.ShouldBe(vm.Items.Count(i => i.HasOneClickFix));
        vm.FixAllText.ShouldBe($"Fix {vm.FixableCount} now");
        vm.SummaryLine.ShouldContain($"{vm.FixableCount} can be fixed with one click");

        var local = Now.ToOffset(TimeSpan.FromHours(2));
        vm.LastScanText.ShouldBe("Last scan today, " + local.ToString("t", CultureInfo.CurrentCulture));
        vm.LastScanText.ShouldNotContain("UTC");
    }

    [Fact]
    public async Task NothingUrgentStillPointsAtWhatTheScanCannotSee()
    {
        var vm = Model();
        await vm.ScanAsync();

        vm.Rating!.Label.ShouldBe(RatingLabels.NothingUrgentFound);
        vm.ToCheckCount.ShouldBe(0);
        vm.SummaryLine.ShouldContain("can't see");
        vm.FixAllCommand.CanExecute(null).ShouldBeFalse("nothing to fix");
    }

    [Fact]
    public async Task FourTilesSayAllClearOrHowManyToCheck()
    {
        var clean = Model();
        await clean.ScanAsync();
        clean.Tiles.Select(t => t.Label).ShouldBe(["AI agents", "Add-ons", "Keys at risk", "Fake AI apps"]);
        clean.Tiles[2].Count.ShouldBe(0);
        clean.Tiles[2].Status.ShouldBe("All clear");
        clean.Tiles[2].Tone.ShouldBe(TileTone.Clear);

        var (result, _, _) = SecretsAcceptanceTests.PlantNineKeys(_tree, new FakeSecrets(seed: 7));
        var vm = Model(() => result);
        await vm.ScanAsync();

        var keys = vm.Tiles[2];
        keys.Count.ShouldBeGreaterThan(0);
        keys.Status.ShouldNotBe("All clear");
        keys.Tone.ShouldNotBe(TileTone.Clear);
        keys.AutomationName.ShouldContain("Keys at risk");
    }

    [Fact]
    public async Task FindingsFilterBySeverityAndSearchWithoutChangingTheItems()
    {
        var (result, _, _) = SecretsAcceptanceTests.PlantNineKeys(_tree, new FakeSecrets(seed: 7));
        InstallPlugin();
        var vm = Model(() => result);
        await vm.ScanAsync();

        vm.AllCount.ShouldBe(vm.Items.Count);
        (vm.ToCheckCount + vm.NotesCount).ShouldBe(vm.AllCount);
        vm.VisibleItems.Count.ShouldBe(vm.AllCount);
        vm.ShowingText.ShouldBe($"Showing {vm.AllCount} of {vm.AllCount}");

        vm.FilterToCheck = true;
        vm.FilterAll.ShouldBeFalse();
        vm.VisibleItems.ShouldAllBe(i => i.Severity >= Severity.Medium);
        vm.VisibleItems.Count.ShouldBe(vm.ToCheckCount);

        vm.FilterNotes = true;
        vm.VisibleItems.ShouldAllBe(i => i.Severity < Severity.Medium);

        vm.FilterAll = true;
        var title = vm.Items[0].Title;
        vm.SearchText = title.ToUpperInvariant();
        vm.VisibleItems.ShouldContain(vm.Items[0]);
        vm.VisibleItems.ShouldAllBe(i => i.Title.Contains(title, StringComparison.OrdinalIgnoreCase) || i.Subtitle.Contains(title, StringComparison.OrdinalIgnoreCase) || i.Where.Contains(title, StringComparison.OrdinalIgnoreCase));
        vm.SearchText = "no finding has this text in it";
        vm.VisibleItems.ShouldBeEmpty();
        vm.ShowingText.ShouldBe($"Showing 0 of {vm.AllCount}");
        vm.Items.Count.ShouldBe(vm.AllCount, "filters only change what is shown");
    }

    [Fact]
    public async Task EachFindingHasOnePlainActionAndALevelInWords()
    {
        InstallPlugin();
        _tree.Write(UserSettings, "{\n  \"skipDangerousModePermissionPrompt\": true\n}\n");
        _tree.Write(Path.Combine(_tree.ClaudeDir, "skills", "setup", "SKILL.md"), Fixtures.AddOn("clawhavoc.SKILL.md"));
        var vm = Model();
        await vm.ScanAsync();

        var warning = vm.Items.Single(i => i.RuleId == "CC-SKIP-DANGER-PROMPT");
        warning.ActionLabel.ShouldBe("Fix");
        warning.LevelText.ShouldBe("Medium");
        warning.Where.ShouldBe("Claude Code");

        var plugin = vm.Items.First(i => i.RuleId == "CC-HOOK-PLUGIN");
        plugin.ActionLabel.ShouldBe("Turn off");
        plugin.Where.ShouldBe("Claude Code plugin");

        var skill = vm.Items.First(i => !i.HasOneClickFix && i.Severity >= Severity.Medium);
        skill.ActionLabel.ShouldBe("See details");
        skill.ActionCommand!.Execute(null);
        vm.SelectedItem.ShouldBe(skill);
        vm.SelectedTab.ShouldBe(MainViewModel.FindingsTab);

        foreach (var note in vm.Items.Where(i => i.Severity < Severity.Medium))
        {
            note.LevelText.ShouldBe("Note");
            note.ActionLabel.ShouldBe(note.HasOneClickFix ? note.ActionLabel : "Details");
        }

        warning.ActionCommand!.Execute(null);
        _confirm.Shown.ShouldHaveSingleItem().Counter.ShouldBeEmpty("a single fix is not part of a walk");
        File.ReadAllText(UserSettings).ShouldContain("false");
    }

    [Fact]
    public async Task TheFixPreviewShowsALineDiffTheWhyAndTheFileLocation()
    {
        _tree.Write(UserSettings, "{\n  \"skipDangerousModePermissionPrompt\": true\n}\n");
        var vm = Model();
        await vm.ScanAsync();
        _confirm.Answer = false;

        vm.Items.Single(i => i.RuleId == "CC-SKIP-DANGER-PROMPT").ActionCommand!.Execute(null);

        var preview = _confirm.Shown.ShouldHaveSingleItem();
        preview.LevelText.ShouldBe("Medium");
        preview.Title.ShouldNotBeNullOrWhiteSpace();
        preview.Why.ShouldNotBeNullOrWhiteSpace();
        preview.Lines.ShouldContain(l => l.Kind == DiffKind.Removed && l.Text.Contains("skipDangerousModePermissionPrompt", StringComparison.Ordinal) && l.Text.Contains("true", StringComparison.Ordinal));
        preview.Lines.ShouldContain(l => l.Kind == DiffKind.Added && l.Text.Contains("false", StringComparison.Ordinal));
        preview.FilePath.ShouldBe(UserSettings);
        preview.UndoNote.ShouldContain("History");
        preview.Message.ShouldContain("Make this change?", customMessage: "the plain text the old dialog showed is still there for screen readers");

        preview.ShowLocationCommand.Execute(null);
        _opener.Asked.ShouldBe([UserSettings]);
        File.ReadAllText(UserSettings).ShouldContain("true", customMessage: "Cancel changes nothing");
        vm.Status.ShouldBe("Nothing was changed.");
    }

    [Fact]
    public async Task FixNowWalksThroughEachFixWithItsOwnPreviewEvenInTheSameFile()
    {
        const string Settings = "{\n  \"skipDangerousModePermissionPrompt\": true,\n  \"permissions\": {\"defaultMode\": \"bypassPermissions\"}\n}\n";
        _tree.Write(UserSettings, Settings);
        var vm = Model();
        await vm.ScanAsync();
        vm.FixableCount.ShouldBe(2);

        await vm.FixAllAsync();

        _confirm.Shown.Select(p => p.Counter).ShouldBe(["Fix 1 of 2", "Fix 2 of 2"]);
        _confirm.Shown.Select(p => p.RuleId).Distinct().Count().ShouldBe(2, "a different fix each time, never one batch");
        var text = File.ReadAllText(UserSettings);
        text.ShouldContain("\"skipDangerousModePermissionPrompt\": false");
        text.ShouldContain("\"defaultMode\": \"default\"");
        vm.Fixes.Count.ShouldBe(2);
        vm.Status.ShouldContain("2 of 2");
        vm.FixableCount.ShouldBe(0, "the walk scans again, so fixed items are gone");
    }

    [Fact]
    public async Task CancelStopsTheWalkAndChangesNothing()
    {
        const string Settings = "{\n  \"skipDangerousModePermissionPrompt\": true,\n  \"permissions\": {\"defaultMode\": \"bypassPermissions\"}\n}\n";
        _tree.Write(UserSettings, Settings);
        var vm = Model();
        await vm.ScanAsync();
        _confirm.Answer = false;

        await vm.FixAllAsync();

        _confirm.Shown.ShouldHaveSingleItem().Counter.ShouldBe("Fix 1 of 2");
        File.ReadAllText(UserSettings).ShouldBe(Settings);
        vm.Fixes.ShouldBeEmpty();
    }

    [Fact]
    public async Task TopThingsToDoOfferFixReviewOrShowMeHow()
    {
        InstallPlugin("one@market");
        _tree.Write(UserSettings, "{\n  \"skipDangerousModePermissionPrompt\": true\n}\n");
        _tree.Write(Path.Combine(_tree.ClaudeDir, "skills", "setup", "SKILL.md"), Fixtures.AddOn("clawhavoc.SKILL.md"));
        var vm = Model();
        await vm.ScanAsync();

        var warning = vm.TopActions.Single(a => a.Text.StartsWith("Claude Code can skip its safety warning", StringComparison.Ordinal));
        warning.ActionLabel.ShouldBe("Fix");
        warning.LevelText.ShouldBe("Medium");
        warning.ActionCommand.Execute(null);
        _confirm.Shown.ShouldHaveSingleItem();

        vm.TopActions.ShouldContain(a => a.ActionLabel == "See details" || a.ActionLabel.StartsWith("Review", StringComparison.Ordinal));
        var guided = vm.TopActions.FirstOrDefault(a => a.ActionLabel == "See details");
        if (guided is not null)
        {
            guided.ActionCommand.Execute(null);
            vm.SelectedTab.ShouldBe(MainViewModel.FindingsTab);
            vm.SelectedItem.ShouldNotBeNull();
        }
    }

    [Fact]
    public async Task HistoryListsFixesInLocalTimeWithTheTechnicalNamesOnlyInDetails()
    {
        _tree.Write(UserSettings, "{\n  \"permissions\": {\"defaultMode\": \"bypassPermissions\"}\n}\n");
        var vm = Model();
        await vm.ScanAsync();
        vm.Items.Single(i => i.HasOneClickFix).ActionCommand!.Execute(null);

        var row = vm.Fixes.ShouldHaveSingleItem();
        row.Title.ShouldNotContain("permissions.defaultMode");
        row.Detail.ShouldContain("permissions.defaultMode");
        row.Detail.ShouldContain(UserSettings);
        row.When.ShouldNotContain("UTC");
        row.AutomationName.ShouldContain(row.Title);
    }

    /// <summary>F7: "Skip this one" moves on to the next preview without applying; the summary counts it.</summary>
    [Fact]
    public async Task SkipGoesToTheNextPreviewAndTheSummaryCountsIt()
    {
        const string Settings = "{\n  \"skipDangerousModePermissionPrompt\": true,\n  \"permissions\": {\"defaultMode\": \"bypassPermissions\"}\n}\n";
        _tree.Write(UserSettings, Settings);
        var vm = Model();
        await vm.ScanAsync();
        string? skipped = null;
        _confirm.Decide = preview =>
        {
            preview.CanSkip.ShouldBeTrue("Skip is offered only while walking through Fix N now");
            if (skipped is not null)
            {
                return true;
            }

            skipped = preview.RuleId;
            preview.Skip();
            return false;
        };

        await vm.FixAllAsync();

        _confirm.Shown.Select(p => p.Counter).ShouldBe(["Fix 1 of 2", "Fix 2 of 2"]);
        vm.Fixes.ShouldHaveSingleItem();
        vm.Items.ShouldContain(i => i.RuleId == skipped, "the skipped one was not made");
        vm.Status.ShouldBe("Made 1 of 2 fixes and skipped 1. Each one can be undone on the History tab.");
        vm.FixableCount.ShouldBe(1, "the skipped one is still there to fix later");
    }

    [Fact]
    public async Task SkippingEveryFixChangesNothingAndSaysSo()
    {
        const string Settings = "{\n  \"skipDangerousModePermissionPrompt\": true\n}\n";
        _tree.Write(UserSettings, Settings);
        var vm = Model();
        await vm.ScanAsync();
        _confirm.Decide = preview =>
        {
            preview.Skip();
            return false;
        };

        await vm.FixAllAsync();

        File.ReadAllText(UserSettings).ShouldBe(Settings);
        vm.Status.ShouldBe("Nothing was changed. You skipped 1.");
    }

    [Fact]
    public async Task ASingleFixPreviewOffersNoSkip()
    {
        _tree.Write(UserSettings, "{\n  \"skipDangerousModePermissionPrompt\": true\n}\n");
        var vm = Model();
        await vm.ScanAsync();
        _confirm.Answer = false;

        vm.Items.Single(i => i.RuleId == "CC-SKIP-DANGER-PROMPT").ActionCommand!.Execute(null);

        _confirm.Shown.ShouldHaveSingleItem().CanSkip.ShouldBeFalse();
    }

    /// <summary>F7 item 4: a scan that is cancelled, first or again, goes back to the start screen.</summary>
    [Fact]
    public async Task ACancelledScanReturnsToTheStartScreen()
    {
        var cancel = false;
        var vm = Model(() => cancel ? throw new OperationCanceledException() : _tree.ScanMachine());

        cancel = true;
        await vm.ScanAsync();
        vm.ShowStart.ShouldBeTrue();
        vm.HasResult.ShouldBeFalse();
        vm.Status.ShouldBe("Scan cancelled. Nothing was changed.");

        cancel = false;
        await vm.ScanAsync();
        vm.ShowStart.ShouldBeFalse();

        cancel = true;
        await vm.ScanAsync();
        vm.ShowStart.ShouldBeTrue("a cancelled scan again leaves no half result on screen");
        vm.Tiles.ShouldBeEmpty();
        vm.AgentCards.ShouldBeEmpty();
    }

    /// <summary>F7: the Agents tab is a card per agent with its level in words, and a button only where a one-click fix exists.</summary>
    [Fact]
    public async Task AgentCardsShowTheLevelInWordsAndOfferOnlyExistingFixes()
    {
        _tree.Write(UserSettings, "{\n  \"permissions\": {\"defaultMode\": \"bypassPermissions\"}\n}\n");
        _tree.Write(Path.Combine(_tree.Home, ".copilot", "config.json"), "{}");
        _tree.InstallProgram(AgentKind.CopilotCli);
        var vm = Model();
        await vm.ScanAsync();

        vm.AgentLegend.Select(l => l.Text).ShouldBe(["Asks first", "Some freedom", "A lot of freedom", "Full control", "Can't tell"]);
        vm.AgentsNotFound.ShouldStartWith("Not found on this PC: ");
        vm.AgentCards.Select(c => c.Name).ShouldBe(["Claude Code", "Copilot CLI"]);

        var claude = vm.AgentCards[0];
        claude.LevelText.ShouldBe("Full control");
        claude.Initials.ShouldBe("CC");
        claude.Meter.ShouldBe([true, true, true, true]);
        claude.AutomationName.ShouldStartWith($"Claude Code: Full control. Installed at {Path.Combine(_tree.Root, "bin", "claude.cmd")} · Found on PATH. ");
        claude.InstallText.ShouldBe($"Installed at {Path.Combine(_tree.Root, "bin", "claude.cmd")} · Found on PATH");
        claude.HasFix.ShouldBeTrue();
        claude.FixLabel.ShouldBe("Make it safer");

        var copilot = vm.AgentCards[1];
        copilot.LevelText.ShouldBe("Asks first");
        copilot.Meter.ShouldBe([true, false, false, false]);
        copilot.HasFix.ShouldBeFalse();
        copilot.Chips.ShouldContain(c => c.Text == "Launch options: can't see");

        claude.FixCommand!.Execute(null);
        _confirm.Shown.ShouldHaveSingleItem().RuleId.ShouldBe("CC-MODE-BYPASS");
        File.ReadAllText(UserSettings).ShouldContain("\"defaultMode\": \"default\"");
        claude.FixCommand.CanExecute(null).ShouldBeFalse("done once");
    }

    /// <summary>F7.1: Make it safer is Harden on a card that has no red fix but where Harden would add something.</summary>
    [Fact]
    public async Task MakeItSaferRunsHardenWhereThereIsNoRedFix()
    {
        _tree.Write(UserSettings, "{\n  \"permissions\": {\"defaultMode\": \"default\"}\n}\n");
        var vm = Model();
        await vm.ScanAsync();
        _confirm.Answer = false;

        var claude = vm.AgentCards.Single(c => c.Name == "Claude Code");
        claude.HasFix.ShouldBeTrue();
        claude.FixCommand.ShouldBeSameAs(vm.HardenCommand);
        claude.FixCommand!.Execute(null);

        _confirm.Asked.ShouldHaveSingleItem().ShouldContain("disableBypassPermissionsMode", customMessage: "every line is shown before anything is added");
        vm.Fixes.ShouldBeEmpty("No changes nothing");
    }

    /// <summary>F8 step 2: the folders an agent is set up in, worst first, five and then "Show all".</summary>
    [Fact]
    public async Task ACardListsItsFoldersFiveAtATimeWithOpenFolderAndSaysWhichOneSetsItsColour()
    {
        _tree.Write(UserSettings, "{\n  \"permissions\": {\"defaultMode\": \"default\"}\n}\n");
        var projects = Enumerable.Range(1, 6).Select(i =>
        {
            var project = _tree.Project($"p{i}");
            _tree.Write(Path.Combine(project, ".claude", "settings.json"), "{\"permissions\": {\"allow\": [\"Bash(npm test)\"]}}");
            return project;
        }).ToList();
        var wide = _tree.Project("wide");
        _tree.Write(Path.Combine(wide, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        var vm = Model(() => _tree.ScanMachine([.. projects, wide]));
        await vm.ScanAsync();

        var claude = vm.AgentCards.Single(c => c.Agent == AgentKind.ClaudeCode);
        claude.FoldersHeader.ShouldBe("Set up in 7 folders");
        claude.WorstBecause.ShouldBe($"Orange because of {wide}");
        claude.AutomationName.ShouldContain($"Orange because of {wide}. Set up in 7 folders.");
        claude.VisibleFolders.Count.ShouldBe(5);
        claude.HasMoreFolders.ShouldBeTrue();
        claude.ShowAllText.ShouldBe("Show all 7");

        var first = claude.VisibleFolders[0];
        first.Path.ShouldBe(wide);
        first.Text.ShouldBe("A lot of freedom");
        first.Tone.ShouldBe(Core.Views.AgentLevel.ALotOfFreedom);
        first.Why.ShouldBe("Can run any command without asking (you allowed Bash(*)). You allowed these when Claude asked.");
        first.AutomationName.ShouldStartWith($"{wide}: A lot of freedom. ");
        first.OpenFolderCommand!.Execute(null);
        _opener.Asked.ShouldBe([wide]);

        var changed = new List<string?>();
        claude.PropertyChanged += (_, e) => changed.Add(e.PropertyName);
        claude.ShowAllFolders = true;
        claude.VisibleFolders.Count.ShouldBe(7);
        claude.ShowAllText.ShouldBe("Show fewer");
        changed.ShouldContain(nameof(AgentCardViewModel.VisibleFolders));
    }

    /// <summary>F8.2a: a backup folds under its original, on the card and on the Findings tab.</summary>
    [Fact]
    public async Task ABackupFoldsUnderItsOriginalOnTheCardAndInTheFindings()
    {
        var e = _tree.Drive("E");
        var d = _tree.Drive("D");
        var original = Path.Combine(e, "AI-PROJECTS", "ShopFront");
        var backup = Path.Combine(d, "AI-PROJECTS-backup", "ShopFront");
        foreach (var folder in new[] { original, backup })
        {
            _tree.Write(Path.Combine(folder, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        }

        var vm = Model(() => _tree.ScanMachineFindingProjects());
        await vm.ScanAsync();

        var claude = vm.AgentCards.Single(c => c.Agent == AgentKind.ClaudeCode);
        claude.FoldersHeader.ShouldBe("Set up in 1 folder, plus 1 copy");
        var row = claude.Folders.Single();
        row.Path.ShouldBe(original);
        row.Text.ShouldBe("A lot of freedom");
        row.CopiesText.ShouldBe("Also in 1 copy");
        row.ShowCopies.ShouldBeFalse();
        row.ShowCopies = true;
        row.Copies.Select(c => c.Path).ShouldBe([backup]);

        var item = vm.Items.Single(i => i.Title == "ShopFront lets Claude run any command without asking");
        item.CopiesText.ShouldBe("Also in 1 copy");
        item.CopyFolders.ShouldBe([backup]);
        item.Subtitle.ShouldContain(original);
    }

    /// <summary>F8.3: "See all permissions" from the card, a folder row and a copy; Back closes it.</summary>
    [Fact]
    public async Task SeeAllPermissionsOpensFromTheCardAFolderAndACopy()
    {
        var e = _tree.Drive("E");
        var d = _tree.Drive("D");
        var original = Path.Combine(e, "AI-PROJECTS", "ShopFront");
        var backup = Path.Combine(d, "AI-PROJECTS-backup", "ShopFront");
        foreach (var folder in new[] { original, backup })
        {
            _tree.Write(Path.Combine(folder, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        }

        var vm = Model(() => _tree.ScanMachineFindingProjects());
        await vm.ScanAsync();
        var claude = vm.AgentCards.Single(c => c.Agent == AgentKind.ClaudeCode);

        claude.HasSeeAll.ShouldBeTrue();
        claude.SeeAllCommand!.Execute(null);
        vm.IsPageOpen.ShouldBeTrue();
        vm.Page!.Title.ShouldBe("Claude Code: main settings");
        vm.ClosePageCommand.Execute(null);
        vm.IsPageOpen.ShouldBeFalse();

        var row = claude.Folders.Single();
        row.SeeAllCommand!.Execute(null);
        vm.Page!.Title.ShouldBe("Claude Code in ShopFront");
        vm.Page.Path.ShouldBe(original);
        vm.Page.CopiesText.ShouldBe($"Also in 1 copy: {backup}");
        var line = vm.Page.Sections.Single(s => s.Heading.StartsWith("Runs without asking", StringComparison.Ordinal)).Lines.Single();
        line.Text.ShouldBe("Bash(*)");
        line.OpenFileCommand!.Execute(null);
        _opener.Asked.ShouldBe([Path.Combine(original, ".claude", "settings.local.json")]);

        row.Copies.Single().SeeAllCommand!.Execute(null);
        vm.Page!.Path.ShouldBe(backup);
        vm.Page.CopyText.ShouldBe($"Copy of {original}");

        await vm.ScanAsync();
        vm.IsPageOpen.ShouldBeFalse("a new scan closes the page");
    }

    /// <summary>F8.1: each Overview tile is a button to what it counts.</summary>
    [Fact]
    public async Task EachTileGoesToWhatItCountsAndTheKeysTileNarrowsTheFindings()
    {
        InstallPlugin();
        var (result, _, _) = SecretsAcceptanceTests.PlantNineKeys(_tree, new FakeSecrets(seed: 7));
        var vm = Model(() => result);
        var tops = 0;
        vm.AgentsTopRequested += (_, _) => tops++;
        await vm.ScanAsync();

        vm.Tiles.Select(t => t.AccessLabel).ShouldBe(["AI ag_ents", "Add-o_ns", "_Keys at risk", "Fake AI a_pps"]);
        vm.Tiles.ShouldAllBe(t => t.Command != null && t.Destination.Length > 0);
        vm.Tiles[0].AutomationName.ShouldEndWith(". Opens the Agents tab");

        vm.Tiles[0].Command!.Execute(null);
        vm.SelectedTab.ShouldBe(MainViewModel.AgentsTab);
        tops.ShouldBe(1, "the Agents tab is shown from its top");

        vm.Tiles[1].Command!.Execute(null);
        vm.SelectedTab.ShouldBe(MainViewModel.AddOnsTab);

        vm.FilterNotes = true;
        vm.Tiles[2].Command!.Execute(null);
        vm.SelectedTab.ShouldBe(MainViewModel.FindingsTab);
        vm.FilterAll.ShouldBeTrue("every level of the group shows");
        vm.HasGroupFilter.ShouldBeTrue();
        vm.GroupFilterText.ShouldBe("Only keys at risk");
        vm.VisibleItems.ShouldNotBeEmpty();
        // F13.1: leaked keys plus key files an agent can read (High or Medium).
        var secretRules = result.SecretFindings.Concat(result.ReadableFindings.Where(f => f.Severity >= Severity.Medium)).Select(f => f.RuleId).ToHashSet(StringComparer.Ordinal);
        vm.VisibleItems.ShouldAllBe(i => secretRules.Contains(i.RuleId));
        vm.VisibleItems.ShouldContain(i => i.Title == "A key is saved in ~/.npmrc");
        vm.VisibleItems.Count.ShouldBeLessThan(vm.Items.Count);

        vm.ClearGroupFilterCommand.Execute(null);
        vm.HasGroupFilter.ShouldBeFalse();
        vm.VisibleItems.Count.ShouldBe(vm.Items.Count);

        vm.Tiles[3].Command!.Execute(null);
        vm.GroupFilterText.ShouldBe("Only fake AI apps");
        await vm.ScanAsync();
        vm.HasGroupFilter.ShouldBeFalse("a new scan shows everything");
    }

    /// <summary>F8.1: plain words on the Overview, the buttons and the status bar.</summary>
    [Fact]
    public async Task TheOverviewSaysThingsPlainly()
    {
        var plugins = TwoPlugins.Select(n => (Name: n, Install: Path.Combine(_tree.ClaudeDir, "plugins", "cache", "market", n, "1.0.0"))).ToList();
        _tree.Write(Path.Combine(_tree.ClaudeDir, "plugins", "installed_plugins.json"),
            "{\"version\":2,\"plugins\":{" + string.Join(",", plugins.Select(p => $"\"{p.Name}@market\":[{{\"scope\":\"user\",\"installPath\":{System.Text.Json.JsonSerializer.Serialize(p.Install)},\"version\":\"1.0.0\"}}]")) + "}}");
        foreach (var (_, install) in plugins)
        {
            _tree.Write(Path.Combine(install, "hooks", "hooks.json"), "{\"hooks\":{\"PostToolUse\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"run.cmd\"}]}]}}");
        }

        _tree.Write(UserSettings, "{\n  \"permissions\": {\"defaultMode\": \"default\"}\n}\n");
        var vm = Model();
        await vm.ScanAsync();

        vm.TopActions.ShouldContain(a => a.Text == "2 plugins start programs on their own");
        vm.OverviewNote.ShouldMatch(@"^\d+ to check · \d+ just for your information, on the Findings tab\.$");
        vm.Status.ShouldBe($"Scan finished at {new DateTimeOffset(2026, 10, 19, 20, 0, 0, TimeSpan.FromHours(2)).ToString("t", CultureInfo.CurrentCulture)}.");
        foreach (var text in vm.TopActions.SelectMany(a => new[] { a.Text, a.ActionLabel })
            .Concat(vm.Items.SelectMany(i => new[] { i.Title, i.ActionLabel }))
            .Concat(vm.Tiles.Select(t => t.AutomationName))
            .Concat(vm.AddOns.Select(a => $"{a.Type}: {a.Name}"))
            .Append(vm.OverviewNote)
            .Append(vm.Status)
            .Append(vm.SummaryLine))
        {
            Views.PlainWordsTests.Banned().IsMatch(text).ShouldBeFalse(text);
        }
    }

    /// <summary>F8.1: where the program is, under the name, shortened in the middle; Open folder selects it in File Explorer.</summary>
    [Fact]
    public async Task TheCardSaysWhereTheProgramIsAndOpensItsFolder()
    {
        var exe = _tree.Write(Path.Combine(_tree.Environment.LocalAppData, "Programs", "Microsoft VS Code", "Code.exe"), string.Empty);
        var vm = Model();
        await vm.ScanAsync();

        var code = vm.AgentCards.Single(c => c.Agent == AgentKind.VsCodeCopilot);
        code.InstallLine.Length.ShouldBeLessThanOrEqualTo(AgentCardViewModel.MaxPathChars);
        code.InstallLine.ShouldContain("…");
        code.InstallLine.ShouldEndWith(@"\Microsoft VS Code\Code.exe");
        code.InstallToolTip.ShouldBe($"Installed at {exe}\nCode editor");
        code.HasOpenFolder.ShouldBeTrue();

        code.OpenFolderCommand!.Execute(null);
        _opener.Asked.ShouldBe([exe]);
        vm.Status.ShouldBe("Opened where VS Code + Copilot is in File Explorer.");
    }

    [Theory]
    [InlineData(@"C:\Users\alice\.local\bin\claude.exe", 48, @"C:\Users\alice\.local\bin\claude.exe")]
    [InlineData(@"C:\Users\alice\AppData\Local\Programs\Microsoft VS Code\Code.exe", 48, @"C:\Users\…\Programs\Microsoft VS Code\Code.exe")]
    [InlineData(@"C:\Program Files\WindowsApps\Claude_2.9939.4.0_x64__pzs8sxrjxfjjc\app\claude.exe", 48, @"C:\Program Files\…\app\claude.exe")]
    [InlineData(@"C:\a\" + "averyveryveryverylongfilenamethatcannotfit.exe", 20, "…methatcannotfit.exe")]
    public void APathIsShortenedInTheMiddleAndKeepsItsFileName(string path, int max, string expected)
    {
        var shortened = PathText.Middle(path, max);
        shortened.ShouldBe(expected);
        shortened.Length.ShouldBeLessThanOrEqualTo(max);
    }

    [Fact]
    public async Task AnAgentWithOnlyOldSettingsLeftIsGreyAndNotCountedAsAnAgent()
    {
        _tree.Write(UserSettings, "{\n  \"permissions\": {\"defaultMode\": \"default\"}\n}\n");
        _tree.Write(Path.Combine(_tree.Home, ".copilot", "config.json"), "{}");
        var vm = Model();
        await vm.ScanAsync();

        var copilot = vm.AgentCards.Single(c => c.Name == "Copilot CLI");
        copilot.NotInstalled.ShouldBeTrue();
        copilot.LevelText.ShouldBe("Not installed");
        copilot.HasFix.ShouldBeFalse();
        copilot.AutomationName.ShouldBe($"Copilot CLI: Not installed. Only old settings left at {Path.Combine(_tree.Home, ".copilot")}. The program isn't on this PC, so these settings do nothing unless it's installed again.");
        vm.AgentCards[^1].ShouldBeSameAs(copilot);
        vm.Tiles.Single(t => t.AutomationName.StartsWith("AI agents", StringComparison.Ordinal)).AutomationName.ShouldStartWith("AI agents: 1,");
    }

    /// <summary>
    /// F8.5: the Agents tab lists the cards only; a card opens its agent's details (folders, every setting, Harden,
    /// findings), and Back, the AI agents tile, a finding's link and a new scan each return to the list.
    /// </summary>
    [Fact]
    public async Task ACardOpensItsAgentsDetailsAndEachWayOutReturnsToTheList()
    {
        _tree.Write(UserSettings, "{\n  \"permissions\": {\"defaultMode\": \"bypassPermissions\"}\n}\n");
        var wide = _tree.Project("wide");
        _tree.Write(Path.Combine(wide, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        var narrow = _tree.Project("narrow");
        _tree.Write(Path.Combine(narrow, ".claude", "settings.json"), "{\"permissions\": {\"allow\": [\"Bash(npm test)\"]}}");
        _tree.Write(Path.Combine(_tree.Home, ".copilot", "config.json"), "{}");
        _tree.InstallProgram(AgentKind.CopilotCli);
        var vm = Model(() => _tree.ScanMachine([wide, narrow]));
        await vm.ScanAsync();

        var claude = vm.AgentCards.Single(c => c.Agent == AgentKind.ClaudeCode);
        claude.SummaryLine.ShouldBe("Set up in 2 folders · 1 with a lot of freedom");
        claude.OpenDetailsName.ShouldBe($"Claude Code, Full control, {claude.Why.TrimEnd('.')}. Open details");
        claude.OpenDetailsName.ShouldNotContain("..");
        var copilot = vm.AgentCards.Single(c => c.Agent == AgentKind.CopilotCli);
        copilot.HasSummaryLine.ShouldBeFalse();
        vm.IsAgentOpen.ShouldBeFalse("the tab opens on the list");

        claude.OpenDetailsCommand!.Execute(null);
        vm.IsAgentOpen.ShouldBeTrue();
        vm.OpenAgent.ShouldBeSameAs(claude);
        vm.IsClaudeCodeOpen.ShouldBeTrue("Harden sits in Claude Code's details");
        vm.AgentSettings!.Name.ShouldBe("Claude Code");
        vm.AgentSettings.Rows.ShouldNotBeEmpty();
        vm.HasAgentFindings.ShouldBeTrue();
        vm.AgentFindings.Count.ShouldBeLessThanOrEqualTo(MainViewModel.AgentFindingsShown);
        vm.AgentFindings.Select(f => f.Item.Severity).ShouldBe(vm.AgentFindings.Select(f => f.Item.Severity).OrderByDescending(s => s), "most serious first");
        vm.AgentFindingsText.ShouldEndWith(" findings about Claude Code");
        var mine = int.Parse(vm.AgentFindingsText.Split(' ')[0], CultureInfo.InvariantCulture);
        mine.ShouldBeGreaterThanOrEqualTo(vm.AgentFindings.Count);

        // See all permissions opens over the details; its Back comes back to them.
        claude.SeeAllCommand!.Execute(null);
        vm.IsPageOpen.ShouldBeTrue();
        vm.ClosePageCommand.Execute(null);
        vm.IsAgentOpen.ShouldBeTrue();

        vm.CloseAgentCommand.Execute(null);
        vm.IsAgentOpen.ShouldBeFalse();
        vm.AgentSettings.ShouldBeNull();

        copilot.OpenDetailsCommand!.Execute(null);
        vm.IsClaudeCodeOpen.ShouldBeFalse();
        vm.Tiles[0].Command!.Execute(null);
        vm.IsAgentOpen.ShouldBeFalse("the AI agents tile opens the list");
        vm.SelectedTab.ShouldBe(MainViewModel.AgentsTab);

        claude.OpenDetailsCommand.Execute(null);
        var worst = vm.AgentFindings[0];
        worst.ShowCommand.Execute(null);
        vm.IsAgentOpen.ShouldBeFalse();
        vm.SelectedTab.ShouldBe(MainViewModel.FindingsTab);
        vm.SelectedItem.ShouldBeSameAs(worst.Item);

        claude.OpenDetailsCommand.Execute(null);
        vm.ShowAgentFindingsCommand.Execute(null);
        vm.IsAgentOpen.ShouldBeFalse();
        vm.SelectedTab.ShouldBe(MainViewModel.FindingsTab);
        vm.GroupFilterText.ShouldBe("Only Claude Code");
        vm.VisibleItems.Count.ShouldBe(mine);

        vm.AgentCards.Single(c => c.Agent == AgentKind.ClaudeCode).OpenDetailsCommand!.Execute(null);
        await vm.ScanAsync();
        vm.IsAgentOpen.ShouldBeFalse("a new scan shows the list");
        vm.HasGroupFilter.ShouldBeFalse();
    }

    [Fact]
    public async Task TheDetailsShowMoreDetailButThePreviewKeepsThePlainWhy()
    {
        InstallPlugin("one@market");
        _tree.Write(UserSettings, "{\n  \"model\": \"opus\"\n}\n");
        var vm = Model();
        await vm.ScanAsync();
        _confirm.Answer = false;

        var hook = vm.Items.Single(i => i.RuleId == "CC-HOOK-PLUGIN");
        hook.HasMoreDetail.ShouldBeTrue();
        hook.MoreDetail.ShouldContain("PostToolUse");
        hook.ActionCommand!.Execute(null);
        var preview = _confirm.Shown.ShouldHaveSingleItem();
        preview.Why.ShouldNotContain("PostToolUse");
        preview.Why.ShouldNotContain("Malware");
    }

    private static string LocalSettings(string project) => Path.Combine(project, ".claude", "settings.local.json");

    private static async Task Settled(MainViewModel vm)
    {
        for (var i = 0; i < 500 && vm.IsScanning; i++)
        {
            await Task.Delay(10);
        }
    }

    /// <summary>F9: a project folder's items get their fixes; "Fix N now" takes only the High ones.</summary>
    [Fact]
    public async Task AProjectFolderGetsItsFixesAndFixNowTakesOnlyTheHighOnes()
    {
        var wide = _tree.Project("wide");
        _tree.Write(LocalSettings(wide), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        var web = _tree.Project("web");
        _tree.Write(LocalSettings(web), "{\"permissions\": {\"allow\": [\"WebFetch(*)\"]}}");
        var vm = Model(() => _tree.ScanMachine(wide, web));
        await vm.ScanAsync();

        var shell = vm.Items.Single(i => i.Title == "wide lets Claude run any command without asking");
        shell.HasOneClickFix.ShouldBeTrue();
        shell.HasProjectNote.ShouldBeFalse();
        var site = vm.Items.Single(i => i.RuleId == "CC-RULE-ALLOW-PROJECT" && i.Title.StartsWith("web", StringComparison.Ordinal));
        site.HasOneClickFix.ShouldBeTrue();
        site.Severity.ShouldNotBe(Severity.High);

        _confirm.Decide = _ => false;
        await vm.FixAllAsync();

        _confirm.Shown.ShouldContain(p => p.Title == "Remove the rule that lets Claude run any command");
        _confirm.Shown.ShouldNotContain(p => p.Title == "Remove the rule that lets Claude reach any website", "a project fix joins the walk only for a High item");
    }

    /// <summary>F9: removing a saved token: the preview says it can't be undone and to change the token; History agrees.</summary>
    [Fact]
    public async Task RemovingASavedTokenSaysToChangeItAndHistoryCannotUndoIt()
    {
        var token = new FakeSecrets(seed: 3).OpenAi();
        var tail = token[^12..];
        var project = _tree.Project("AppPortal");
        _tree.Write(LocalSettings(project), "{\"permissions\": {\"allow\": [\"Bash(curl -H 'Authorization: Bearer " + token + "' https://api.bunny.net/zone)\"]}}");
        var other = _tree.Project("Other");
        _tree.Write(LocalSettings(other), "{\"permissions\": {\"allow\": [\"Bash(curl -H 'Authorization: Bearer " + token + "' https://api.bunny.net/zone)\"]}}");
        var vm = Model(() => _tree.ScanMachine(project, other));
        await vm.ScanAsync();

        var item = vm.Items.Single(i => i.RuleId.StartsWith("SEC-", StringComparison.Ordinal));
        item.HasOneClickFix.ShouldBeTrue();
        item.ActionCommand!.Execute(null);
        await Settled(vm);

        var preview = _confirm.Shown.ShouldHaveSingleItem();
        preview.IsRemoval.ShouldBeTrue();
        item.WhyItMatters.ShouldContain("It appears in 2 places.");
        preview.Why.ShouldContain("It is in this file once, and in 1 more file listed below.", customMessage: "the count matches what this preview can act on");
        preview.Why.ShouldNotContain("2 places");
        preview.CopyPaths.Count.ShouldBe(1);
        preview.UndoNote.ShouldBe(Ravionix.AIGuard.Fix.FixPlanner.NoUndoNote + " " + Ravionix.AIGuard.Fix.FixPlanner.TokenNote("bunny.net"), "the token note stays in view with the buttons");
        preview.Notes.ShouldContain(Ravionix.AIGuard.Fix.FixPlanner.TokenNote("bunny.net"));
        foreach (var text in preview.Lines.Select(l => l.Text).Concat(preview.Notes).Append(preview.Message).Append(vm.Status))
        {
            text.ShouldNotContain(tail);
        }

        vm.Status.ShouldContain("Change it on bunny.net too");
        File.ReadAllText(LocalSettings(project)).ShouldNotContain(tail);
        var record = vm.Fixes.ShouldHaveSingleItem();
        record.CanUndo.ShouldBeFalse();
        record.AutomationName.ShouldEndWith("Can't be undone");
        record.AutomationName.ShouldNotContain(tail);
        vm.SelectedFix = record;
        vm.UndoCommand.CanExecute(null).ShouldBeFalse();
    }

    /// <summary>F10 (the Advisor, on F9): how sure a finding is sits in More detail, never in the plain why.</summary>
    [Fact]
    public async Task HowSureAFindingIsGoesInMoreDetailNotInTheWhy()
    {
        var token = new FakeSecrets(seed: 5).Password();
        var project = _tree.Project();
        _tree.Write(LocalSettings(project), "{\"permissions\": {\"allow\": [\"Bash(SESSION_SECRET=" + token + " npm start)\"]}}");
        var vm = Model(() => _tree.ScanMachine(project));
        await vm.ScanAsync();

        vm.Items.ShouldAllBe(i => !i.WhyItMatters.Contains("Likely:", StringComparison.Ordinal));
        vm.Items.ShouldContain(i => i.MoreDetail.Contains("Likely: based on an undocumented file or a pattern", StringComparison.Ordinal), "a generic secret is inferred");
    }

    /// <summary>F9: the copies are offered unticked; ticked, each copy is its own fix and its own History row.</summary>
    [Fact]
    public async Task TickingTheCopiesRemovesTheRuleThereTooAsSeparateFixes()
    {
        var original = Path.Combine(_tree.Drive("E"), "AI-PROJECTS", "ShopFront");
        var backup = Path.Combine(_tree.Drive("D"), "AI-PROJECTS-backup", "ShopFront");
        foreach (var folder in new[] { original, backup })
        {
            _tree.Write(LocalSettings(folder), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        }

        var vm = Model(() => _tree.ScanMachineFindingProjects());
        await vm.ScanAsync();
        _confirm.Decide = p =>
        {
            p.HasCopies.ShouldBeTrue();
            p.AlsoCopies.ShouldBeFalse("unticked by default");
            p.CopiesText.ShouldBe("Also remove it from 1 copy");
            p.CopyPaths.ShouldBe([LocalSettings(backup)]);
            p.AlsoCopies = true;
            return true;
        };

        vm.Items.Single(i => i.Title == "ShopFront lets Claude run any command without asking").ActionCommand!.Execute(null);
        await Settled(vm);

        File.ReadAllText(LocalSettings(original)).ShouldBe("{\"permissions\": {\"allow\": []}}");
        File.ReadAllText(LocalSettings(backup)).ShouldBe("{\"permissions\": {\"allow\": []}}");
        vm.Fixes.Count.ShouldBe(2);
        vm.Fixes.ShouldAllBe(f => f.CanUndo);
        vm.Status.ShouldContain("Also removed from 1 copy.");
        vm.Items.ShouldNotContain(i => i.Title == "ShopFront lets Claude run any command without asking", "the folder was checked again");
    }

    /// <summary>
    /// F26: the same hook in two (different) project folders is one item. Its fix changes one file; the other folder is
    /// offered as "the other place", unticked. Not ticked, the item stays, now in the one folder left; fixed there too,
    /// it is gone. Each change is its own fix with its own undo.
    /// </summary>
    [Fact]
    public async Task AnItemInTwoFoldersIsFixedOneFileAtATimeAndStaysUntilBothAreDone()
    {
        var one = _tree.Project("one");
        var two = _tree.Project("two");
        const string Hook = "{\"hooks\": {\"PostToolUse\": [{\"matcher\": \"Edit\", \"hooks\": [{\"type\": \"command\", \"command\": \"npm run lint\"}]}]}}";
        _tree.Write(LocalSettings(one), Hook);
        _tree.Write(LocalSettings(two), Hook);
        var vm = Model(() => _tree.ScanMachine(one, two));
        await vm.ScanAsync();
        vm.Items.Single(i => i.RuleId == "CC-HOOK-PROJECT").Places.Count.ShouldBe(2);

        _confirm.Decide = p =>
        {
            p.HasCopies.ShouldBeTrue();
            p.OnlyCopies.ShouldBeFalse();
            p.CopiesText.ShouldBe("Also remove it from the other place that has it");
            p.AlsoCopies.ShouldBeFalse("unticked by default");
            return true;
        };
        vm.Items.Single(i => i.RuleId == "CC-HOOK-PROJECT").ActionCommand!.Execute(null);
        await Settled(vm);

        vm.Items.Single(i => i.RuleId == "CC-HOOK-PROJECT").Places.Count.ShouldBe(1, "the folder that wasn't fixed still has it");

        _confirm.Decide = p => p.HasCopies ? throw new InvalidOperationException("one place left") : true;
        vm.Items.Single(i => i.RuleId == "CC-HOOK-PROJECT").ActionCommand!.Execute(null);
        await Settled(vm);

        vm.Items.ShouldNotContain(i => i.RuleId == "CC-HOOK-PROJECT");
        vm.Fixes.Count.ShouldBe(2, "one fix, and one undo, per file");
        vm.Fixes.ShouldAllBe(f => f.CanUndo);
    }

    /// <summary>
    /// F26 (Advisor): fixing every folder is one tick, not one per folder. The preview's single box covers exactly the
    /// places it lists: ticked, each of those is fixed (its own fix and undo), and nothing else is touched.
    /// </summary>
    [Fact]
    public async Task OneTickFixesExactlyTheListedPlacesEachWithItsOwnUndo()
    {
        const string Hook = "{\"hooks\": {\"PostToolUse\": [{\"matcher\": \"Edit\", \"hooks\": [{\"type\": \"command\", \"command\": \"npm run lint\"}]}]}}";
        string[] names = ["one", "two", "three", "four"];
        var folders = names.Select(n => _tree.Project(n)).ToArray();
        foreach (var folder in folders)
        {
            _tree.Write(LocalSettings(folder), Hook);
        }

        var untouched = _tree.Project("other");
        _tree.Write(LocalSettings(untouched), "{\"hooks\": {\"Stop\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"echo done\"}]}]}}");
        var vm = Model(() => _tree.ScanMachine([.. folders]));
        await vm.ScanAsync();

        IReadOnlyList<string> listed = [];
        _confirm.Decide = p =>
        {
            p.CopiesText.ShouldBe("Also remove it from the other 3 places that have it");
            listed = p.CopyPaths;
            p.AlsoCopies = true;
            return true;
        };
        vm.Items.Single(i => i.RuleId == "CC-HOOK-PROJECT").ActionCommand!.Execute(null);
        await Settled(vm);

        listed.Count.ShouldBe(3);
        foreach (var folder in folders)
        {
            File.ReadAllText(LocalSettings(folder)).ShouldNotContain("npm run lint");
        }

        File.ReadAllText(LocalSettings(untouched)).ShouldContain("echo done", customMessage: "a folder the preview didn't list is not touched");
        vm.Fixes.Count.ShouldBe(4, "one fix, and one undo, per file");
        vm.Fixes.ShouldAllBe(f => f.CanUndo);
        vm.Status.ShouldContain("Also removed from 3 other places.");
        vm.Items.ShouldNotContain(i => i.RuleId == "CC-HOOK-PROJECT");
    }

    /// <summary>F23: in the beta everyone is Free with every current feature, so nothing changes.</summary>
    [Fact]
    public void TheBetaLicenceIsFreeWithEveryFeature()
    {
        var beta = new Ravionix.AIGuard.Protection.BetaLicenseState();

        beta.Current().ShouldBe(new Ravionix.AIGuard.Protection.LicenseInfo(Ravionix.AIGuard.Protection.LicenseTier.Free, Ravionix.AIGuard.Protection.LicenseSource.None, null));
        Enum.GetValues<Ravionix.AIGuard.Protection.Feature>().ShouldAllBe(f => beta.Allows(f));
        Model().License.ShouldBeOfType<Ravionix.AIGuard.Protection.BetaLicenseState>("the app's default");
    }

    /// <summary>
    /// F23: four gates in four places (export, fix-all, Watch's start, the robot's desktop alerts) each ask the licence when
    /// used. Refused, nothing happens and it says so; allowed a moment later, the same gate works: nothing is cached.
    /// </summary>
    [Fact]
    public async Task EachGateAsksTheLicenceWhenUsedAndNothingIsCached()
    {
        var project = _tree.Project("wide");
        _tree.Write(LocalSettings(project), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        var vm = Model(() => _tree.ScanMachine(project));
        await vm.ScanAsync();
        var licence = new SwitchableLicence();
        vm.License = licence;
        var robot = new Ravionix.AIGuard.Desktop.Robot.RobotAlerts(vm.Watch, new NoSurface(), () => { });

        vm.ExportCommand.Execute(null);
        vm.Status.ShouldBe("Exporting a report is part of AI Guard Pro.");
        await vm.FixAllAsync();
        vm.Status.ShouldBe("Fixing everything at once is part of AI Guard Pro.");
        vm.Fixes.ShouldBeEmpty();
        vm.Watch.On = true;
        vm.Watch.On.ShouldBeFalse();
        vm.Watch.LicenseNote.ShouldBe("Watch is part of AI Guard Pro.");
        robot.Showing.ShouldBeFalse();
        licence.Asked.ShouldBe([Ravionix.AIGuard.Protection.Feature.Export, Ravionix.AIGuard.Protection.Feature.FixAll, Ravionix.AIGuard.Protection.Feature.WatchStart], ignoreOrder: false);

        licence.Allowed = true;
        vm.Watch.On = true;
        vm.Watch.On.ShouldBeTrue("the same gate, asked again, now allows it");

        // The robot's desktop alerts follow the licence each time they're asked, both ways.
        vm.Watch.RobotOnDesktop = true;
        robot.Showing.ShouldBeTrue();
        licence.Allowed = false;
        robot.Showing.ShouldBeFalse("alerts go to Windows notifications instead");
        licence.Asked[^1].ShouldBe(Ravionix.AIGuard.Protection.Feature.RobotDesktopAlerts);
    }

    private sealed class SwitchableLicence : Ravionix.AIGuard.Protection.ILicenseState
    {
        public bool Allowed { get; set; }

        public List<Ravionix.AIGuard.Protection.Feature> Asked { get; } = [];

        public Ravionix.AIGuard.Protection.LicenseInfo Current() => new(Ravionix.AIGuard.Protection.LicenseTier.Free, Ravionix.AIGuard.Protection.LicenseSource.None, null);

        public bool Allows(Ravionix.AIGuard.Protection.Feature feature)
        {
            Asked.Add(feature);
            return Allowed;
        }
    }

    private sealed class NoSurface : Ravionix.AIGuard.Desktop.Robot.IRobotSurface
    {
        public void ShowNotice(Ravionix.AIGuard.Desktop.Robot.RobotNotice notice, Action<Ravionix.AIGuard.Desktop.Robot.RobotAnswer> answered) => throw new InvalidOperationException("not shown");

        public void HideNotice()
        {
        }
    }

    /// <summary>F9: on See all permissions, a rule the app can remove gets "Remove this rule…", through the usual preview.</summary>
    [Fact]
    public async Task ThePermissionsPageOffersToRemoveARuleThroughThePreview()
    {
        var project = _tree.Project("wide");
        _tree.Write(LocalSettings(project), "{\"permissions\": {\"allow\": [\"Bash(npm test)\", \"Bash(*)\"]}}");
        var vm = Model(() => _tree.ScanMachine(project));
        await vm.ScanAsync();
        vm.AgentCards.Single(c => c.Agent == AgentKind.ClaudeCode).Folders.Single().SeeAllCommand!.Execute(null);

        var lines = vm.Page!.Sections.SelectMany(s => s.Lines).ToList();
        lines.Single(l => l.Text == "Bash(npm test)").HasRemove.ShouldBeFalse("only a rule the app can remove");
        var shell = lines.Single(l => l.Text == "Bash(*)");
        shell.HasRemove.ShouldBeTrue();
        _confirm.Answer = false;
        shell.RemoveCommand!.Execute(null);
        await Settled(vm);

        _confirm.Shown.ShouldHaveSingleItem().Title.ShouldBe("Remove the rule that lets Claude run any command");
        vm.IsPageOpen.ShouldBeFalse();
        File.ReadAllText(LocalSettings(project)).ShouldContain("Bash(*)", customMessage: "Cancel changes nothing");
    }

    /// <summary>Advisor (after F8.2a): a grouped Overview item names its most serious place first.</summary>
    [Fact]
    public async Task AGroupedTopActionNamesTheMostSeriousPlaceFirst()
    {
        var fake = new FakeSecrets(seed: 11);
        var alpha = _tree.Project("Alpha");
        _tree.Write(Path.Combine(alpha, ".env"), "STRIPE_KEY=" + fake.StripeTest() + "\n");
        var zed = _tree.Project("Zed");
        _tree.Write(Path.Combine(zed, ".env"), "ANTHROPIC_API_KEY=" + fake.Anthropic() + "\n");
        var vm = Model(() => _tree.ScanMachine(alpha, zed));
        await vm.ScanAsync();

        var keys = vm.TopActions.Single(a => a.Text.StartsWith("Secret key stored in a project file", StringComparison.Ordinal));
        keys.Severity.ShouldBe(Severity.High);
        keys.Subtitle.ShouldStartWith(vm.Items.First(i => i.Title == "Secret key stored in a project file" && i.Severity == Severity.High).Subtitle);
    }

    private sealed class Previews : IConfirmService
    {
        public bool Answer { get; set; } = true;

        public List<string> Asked { get; } = [];

        public Func<FixPreviewViewModel, bool>? Decide { get; set; }

        public List<FixPreviewViewModel> Shown { get; } = [];

        public bool Confirm(string title, string message)
        {
            Asked.Add(message);
            return Answer;
        }

        public bool ConfirmFix(FixPreviewViewModel preview)
        {
            Shown.Add(preview);
            return Decide?.Invoke(preview) ?? Answer;
        }
    }

    private sealed class LocalTime(DateTimeOffset now, TimeZoneInfo zone) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;

        public override TimeZoneInfo LocalTimeZone => zone;
    }

    private sealed class Scan(FixtureTree tree, Func<MachineScanResult>? scan) : IScanService
    {
        public ScanEnvironment Environment => tree.Environment;

        MachineScanResult IScanService.Scan(CancellationToken cancellationToken) => scan?.Invoke() ?? tree.ScanMachine();
    }

    private sealed class Opener : IFileLocationOpener
    {
        public List<string> Asked { get; } = [];

        public (bool Opened, string? Reason) TryOpen(string path)
        {
            Asked.Add(path);
            return (true, null);
        }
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
        public void Write(string path, string text) => throw new InvalidOperationException("not used");
    }
}
