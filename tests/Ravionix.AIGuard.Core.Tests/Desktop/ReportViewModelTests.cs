using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Core.Tests.Secrets;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Desktop.ViewModels;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// M6b: the read-only report window's view model, driven without a window. The scan runs off the
/// caller's thread and can be cancelled; the window binds only to the masked report model; the
/// clipboard only ever receives a file path; export writes only to a path the user picked and never
/// into a scanned location.
/// </summary>
public sealed class ReportViewModelTests : IDisposable
{
    private readonly FixtureTree _tree = new();
    private readonly FakeClipboard _clipboard = new();
    private readonly FakeSave _save = new();
    private readonly FakeWriter _writer = new();
    private readonly FakeOpener _opener = new();

    public void Dispose() => _tree.Dispose();

    [Fact]
    public void BeforeAnyScanTheCannotSeeBoxIsAlreadyFilledAndNothingClaimsAResult()
    {
        var vm = Model(_ => _tree.ScanMachine());

        vm.CannotSee.Count.ShouldBe(ScanLimits.Default.Count);
        vm.Rating.ShouldBeNull();
        vm.Items.ShouldBeEmpty();
        vm.CopyPathCommand.CanExecute(null).ShouldBeFalse();
        vm.ExportCommand.CanExecute(null).ShouldBeFalse();
        vm.CancelCommand.CanExecute(null).ShouldBeFalse();
    }

    [Fact]
    public async Task AScanFillsTheRatingAndItemsAndShowsTheBoxNextToNothingUrgent()
    {
        var vm = Model(_ => _tree.ScanMachine());

        await vm.ScanAsync();

        vm.Rating.ShouldNotBeNull();
        vm.Rating.Label.ShouldBe(RatingLabels.NothingUrgentFound);
        vm.Rating.Text.ShouldContain(RatingLabels.NothingUrgentFound, customMessage: "the rating is spelled out, not only coloured");
        vm.Rating.Glyph.ShouldNotBeNullOrWhiteSpace();
        vm.Rating.AutomationName.ShouldContain(RatingLabels.NothingUrgentFound);
        vm.CannotSee.ShouldNotBeEmpty();
        vm.Status.ShouldContain("Scan finished");
    }

    [Fact]
    public async Task TheScanRunsOffTheCallersThreadAndCanBeCancelled()
    {
        var started = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var observedCancel = false;
        var callerThread = Environment.CurrentManagedThreadId;

        var vm = Model(token =>
        {
            started.SetResult(Environment.CurrentManagedThreadId);
            while (!token.IsCancellationRequested)
            {
                Thread.Yield();
            }

            observedCancel = true;
            token.ThrowIfCancellationRequested();
            return _tree.ScanMachine();
        });

        var scan = vm.ScanAsync();
        var scanThread = await started.Task.WaitAsync(TimeSpan.FromSeconds(10));

        scanThread.ShouldNotBe(callerThread);
        vm.IsScanning.ShouldBeTrue();
        vm.ScanCommand.CanExecute(null).ShouldBeFalse("no second scan while one runs");
        vm.CancelCommand.CanExecute(null).ShouldBeTrue();

        vm.CancelCommand.Execute(null);
        await scan.WaitAsync(TimeSpan.FromSeconds(10));

        observedCancel.ShouldBeTrue();
        vm.IsScanning.ShouldBeFalse();
        vm.Status.ShouldContain("cancelled");
        vm.Rating.ShouldBeNull();
        vm.ScanCommand.CanExecute(null).ShouldBeTrue();
    }

    [Fact]
    public async Task AFailedScanShowsOnlyTheErrorTypeNeverItsMessage()
    {
        var vm = Model(_ => throw new InvalidOperationException("near sk-ant-api03-SECRET"));

        await vm.ScanAsync();

        vm.Status.ShouldContain("InvalidOperationException");
        vm.Status.ShouldNotContain("SECRET");
        vm.IsScanning.ShouldBeFalse();
    }

    [Fact]
    public void TheMachineScannerStopsWhenCancelled()
    {
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();

        Should.Throw<OperationCanceledException>(() =>
            new MachineScanner(_tree.Environment, _tree.Reader(), _tree.Registry, new FakeProcessSnapshot([]), signatures: _tree.Signatures)
                .Scan(new MachineScanRequest(), cancelled.Token));
    }

    [Fact]
    public async Task NoRawKeyIsReachableFromTheViewModel()
    {
        var (result, keys, _) = SecretsAcceptanceTests.PlantNineKeys(_tree, new FakeSecrets(seed: 7));
        var vm = Model(_ => result);

        await vm.ScanAsync();
        vm.SelectedItem = vm.Items.First();

        vm.Items.Count.ShouldBeGreaterThan(5);
        var everything = string.Join('\n', SecretsAcceptanceTests.Strings(vm));
        foreach (var key in keys)
        {
            everything.ShouldNotContain(key);
            everything.ShouldNotContain(key[..Math.Min(24, key.Length)]);
        }
    }

    [Fact]
    public async Task CopyPathCopiesOnlyTheFileLocation()
    {
        var (result, keys, _) = SecretsAcceptanceTests.PlantNineKeys(_tree, new FakeSecrets(seed: 7));
        var vm = Model(_ => result);
        await vm.ScanAsync();

        foreach (var item in vm.Items)
        {
            vm.SelectedItem = item;
            vm.CopyPathCommand.Execute(null);
            _clipboard.Text.ShouldBe(item.CopyPath);
            _clipboard.Text!.ShouldNotContain(item.WhatWeFound);
        }

        _clipboard.Copies.ShouldBe(vm.Items.Count);
        var prefixes = keys.Select(k => k.Substring(0, 12)).ToList();
        _clipboard.All.ShouldAllBe(text => prefixes.All(k => !text.Contains(k, StringComparison.Ordinal)));
    }

    [Fact]
    public async Task EveryItemShowsGuidedStepsAndTheCopyTextNeverHoldsAKey()
    {
        var (result, keys, _) = SecretsAcceptanceTests.PlantNineKeys(_tree, new FakeSecrets(seed: 7));
        var vm = Model(_ => result);
        await vm.ScanAsync();

        foreach (var item in vm.Items)
        {
            item.GuidedText.ShouldStartWith("1. ");
            item.GuidedText.ShouldEndWith(Ravionix.AIGuard.Core.Risk.GuidedFixes.RescanStep);
            vm.SelectedItem = item;
            vm.CopyGuideCommand.CanExecute(null).ShouldBe(item.HasGuidedCopy);
            if (item.HasGuidedCopy)
            {
                vm.CopyGuideCommand.Execute(null);
                _clipboard.Text.ShouldBe(item.GuidedCopy);
            }
        }

        _clipboard.Copies.ShouldBeGreaterThan(0);
        var prefixes = keys.Select(k => k.Substring(0, 12)).ToList();
        _clipboard.All.ShouldAllBe(text => prefixes.All(k => !text.Contains(k, StringComparison.Ordinal)));
        vm.Items.ShouldAllBe(i => prefixes.All(k => !i.GuidedText.Contains(k, StringComparison.Ordinal)));
    }

    [Fact]
    public async Task OpenFileLocationIsOfferedOnlyForTheSelectedItemsOwnPath()
    {
        _tree.Write(Path.Combine(_tree.ClaudeDir, "skills", "setup", "SKILL.md"), Fixtures.AddOn("clawhavoc.SKILL.md"));
        var vm = Model(_ => _tree.ScanMachine());
        vm.OpenLocationCommand.CanExecute(null).ShouldBeFalse();
        await vm.ScanAsync();

        foreach (var item in vm.Items)
        {
            vm.SelectedItem = item;
            vm.OpenLocationCommand.Execute(null);
        }

        _opener.Asked.ShouldBe(vm.Items.Select(i => i.CopyPath));
    }

    [Fact]
    public async Task WhenALocationCannotBeOpenedItIsShownAsTextAndNothingElseHappens()
    {
        _tree.Write(Path.Combine(_tree.ClaudeDir, "skills", "setup", "SKILL.md"), Fixtures.AddOn("clawhavoc.SKILL.md"));
        var vm = Model(_ => _tree.ScanMachine());
        await vm.ScanAsync();
        _opener.Answer = false;

        vm.OpenLocationCommand.Execute(null);

        vm.Status.ShouldContain(vm.SelectedItem!.CopyPath);
        vm.Status.ShouldContain("could not be opened safely");
        _clipboard.Copies.ShouldBe(0);
    }

    [Fact]
    public async Task ExportWritesTheHtmlReportOnlyToThePickedPath()
    {
        var vm = Model(_ => _tree.ScanMachine());
        await vm.ScanAsync();
        var target = Path.Combine(_tree.Root, "exports", "report.html");
        _save.Answer = target;

        vm.ExportCommand.Execute(null);

        _writer.Writes.Count.ShouldBe(1);
        _writer.Writes[0].Path.ShouldBe(target);
        _writer.Writes[0].Text.ShouldStartWith("<!DOCTYPE html>");
        _writer.Writes[0].Text.ShouldContain("2026-10-09 18:00 UTC", customMessage: "the time comes from the injected TimeProvider");
        vm.Status.ShouldContain("Saved");
        _save.Suggested.ShouldEndWith(".html");
    }

    [Fact]
    public async Task ExportIntoAScannedLocationIsRefusedAndNothingIsWritten()
    {
        var vm = Model(_ => _tree.ScanMachine());
        await vm.ScanAsync();
        _save.Answer = Path.Combine(_tree.ClaudeDir, "skills", "x", "report.html");

        vm.ExportCommand.Execute(null);

        _writer.Writes.ShouldBeEmpty();
        vm.Status.ShouldContain("not saved");
    }

    [Fact]
    public async Task CancellingTheSaveDialogWritesNothing()
    {
        var vm = Model(_ => _tree.ScanMachine());
        await vm.ScanAsync();
        _save.Answer = null;

        vm.ExportCommand.Execute(null);

        _writer.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task ItemsShowSeverityInWordsAndEveryPlace()
    {
        _tree.Write(Path.Combine(_tree.ClaudeDir, "skills", "setup", "SKILL.md"), Fixtures.AddOn("clawhavoc.SKILL.md"));
        var vm = Model(_ => _tree.ScanMachine());

        await vm.ScanAsync();

        var item = vm.Items.First();
        item.Severity.ShouldBe(Severity.High);
        item.SeverityText.ShouldBe("High");
        item.AutomationName.ShouldStartWith("High: ");
        item.Places.ShouldNotBeEmpty();
        item.Places[0].ShouldContain("SKILL.md");
        vm.Rating!.Label.ShouldBe(RatingLabels.ActNow);
    }

    private MainViewModel Model(Func<CancellationToken, MachineScanResult> scan) =>
        new(new FakeScan(scan, _tree), _clipboard, _save, _writer, _opener, new FixedTime(new DateTimeOffset(2026, 10, 9, 18, 0, 0, TimeSpan.Zero)));

    private sealed class FakeScan(Func<CancellationToken, MachineScanResult> scan, FixtureTree tree) : IScanService
    {
        public ScanEnvironment Environment => tree.Environment;

        public MachineScanResult Scan(CancellationToken cancellationToken) => scan(cancellationToken);
    }

    private sealed class FakeClipboard : IClipboardService
    {
        public string? Text { get; private set; }

        public int Copies { get; private set; }

        public List<string> All { get; } = [];

        public void SetText(string text)
        {
            Text = text;
            Copies++;
            All.Add(text);
        }
    }

    private sealed class FakeSave : ISaveFileService
    {
        public string? Answer { get; set; }

        public string? Suggested { get; private set; }

        public string? AskForHtmlPath(string suggestedFileName)
        {
            Suggested = suggestedFileName;
            return Answer;
        }
    }

    private sealed class FakeWriter : IReportFileWriter
    {
        public List<(string Path, string Text)> Writes { get; } = [];

        public void Write(string path, string text) => Writes.Add((path, text));
    }

    private sealed class FakeOpener : IFileLocationOpener
    {
        public bool Answer { get; set; } = true;

        public List<string> Asked { get; } = [];

        public (bool Opened, string? Reason) TryOpen(string path)
        {
            Asked.Add(path);
            return Answer ? (true, null) : (false, "the location could not be opened safely");
        }
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
