using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Threading;
using Ravionix.AIGuard.Core.Tests.Secrets;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Desktop;
using Ravionix.AIGuard.Desktop.Agreement;
using Ravionix.AIGuard.Desktop.ViewModels;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F18 (accessibility, High): what a screen reader can reach. The window's automation tree is walked in-process (the
/// same peers UI Automation clients read): every page of the left menu exposes its content, the top bar's Scan again
/// and the menu's Watch line are reachable, the scan view and the first-run terms are too, and every button, box and
/// list item has a name a person can read (never a type name).
/// </summary>
public sealed partial class WindowLayoutTests
{
    /// <summary>A record's own text ("ScanLimit { Area = … }"): what a list item reads out when it has no name of its own.</summary>
    [System.Text.RegularExpressions.GeneratedRegex(@"^\w+ \{ \w+ = ", System.Text.RegularExpressions.RegexOptions.None, 100)]
    private static partial System.Text.RegularExpressions.Regex RecordText();

    /// <summary>Per page, names that must be reachable: its landmarks and its main controls.</summary>
    public static TheoryData<int, string[]> PageLandmarks => new()
    {
        { MainViewModel.OverviewTab, ["Live protection", "Top things to do", "See all findings", "Scan again"] },
        { MainViewModel.AgentsTab, ["AI agents and how much each can do without asking", "Scan again"] },
        { MainViewModel.FindingsTab, ["Search findings", "Scan again"] },
        { MainViewModel.AddOnsTab, ["Add-ons, grouped by agent", "Scan again"] },
        { MainViewModel.HistoryTab, ["Fixes you made, newest first", "Scan again"] },
        { MainViewModel.ProtectionTab, ["Watch for changes", "How AI Guard protects itself", "Scan again"] },
    };

    [Theory]
    [MemberData(nameof(PageLandmarks))]
    public void EveryPageIsReachableByAScreenReader(int tab, string[] landmarks)
    {
        SecretsAcceptanceTests.PlantNineKeys(_tree, new FakeSecrets(7));
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{\n  \"permissions\": {\"defaultMode\": \"bypassPermissions\"}\n}\n");

        var (names, unnamed) = OnSta(() =>
        {
            var vm = new MainViewModel(new Scan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System);
            vm.ScanAsync().GetAwaiter().GetResult();
            vm.SeeResultsCommand.Execute(null);
            var window = OffScreen(vm, 1240, 780);
            try
            {
                vm.SelectedTab = tab;
                window.UpdateLayout();
                return Reachable(window);
            }
            finally
            {
                window.Close();
            }
        });

        foreach (var landmark in landmarks)
        {
            names.ShouldContain(landmark, $"tab {tab}");
        }

        names.ShouldContain("Turn Watch mode on", "the menu's Watch line is reachable");
        names.ShouldContain("Terms", "F19: the terms, from the status bar");
        if (tab == MainViewModel.ProtectionTab)
        {
            names.ShouldContain("Read the terms");
            foreach (var line in Contacts.Lines)
            {
                names.ShouldContain(line, "F22a: the legal pages and contacts, as plain text");
            }
        }
        unnamed.ShouldBeEmpty();
    }

    [Fact]
    public void TheScanViewIsReachableByAScreenReader()
    {
        using var gate = new ManualResetEventSlim();
        var (names, unnamed) = OnSta(() =>
        {
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext());
            var vm = new MainViewModel(new Scan(_tree, gate), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System);
            var window = OffScreen(vm, 1240, 780);
            var scan = vm.ScanAsync();
            window.UpdateLayout();
            var found = Reachable(window);
            gate.Set();
            var frame = new DispatcherFrame();
            scan.ContinueWith(_ => frame.Continue = false, TaskScheduler.Default);
            Dispatcher.PushFrame(frame);
            window.Close();
            return found;
        });

        foreach (var landmark in new[] { "Scan in progress", "Scanning this PC", "Scan progress", "Cancel scan", "Checks", "AI tools found", "Terms" })
        {
            names.ShouldContain(landmark);
        }

        names.ShouldContain(n => n.StartsWith("Known project folders:", StringComparison.Ordinal), "each check row says its state");
        unnamed.ShouldBeEmpty();
    }

    [Fact]
    public void TheTermsAreReachableByAScreenReader()
    {
        var (names, unnamed) = OnSta(() =>
        {
            var store = new AgreementStore(Path.Combine(_tree.Root, "agreement.json"), _tree.Reader());
            var window = new AgreementWindow(new AgreementViewModel(store, TimeProvider.System))
            {
                WindowStartupLocation = WindowStartupLocation.Manual,
                Left = -32000,
                Top = -32000,
                ShowActivated = false,
                ShowInTaskbar = false,
            };
            window.Show();
            window.UpdateLayout();
            var found = Reachable(window);
            window.Close();
            return found;
        });

        names.ShouldContain(AgreementViewModel.CheckText);
        names.ShouldContain("Quit: nothing is saved");
        foreach (var line in Contacts.Lines)
        {
            names.ShouldContain(line);
        }

        names.ShouldContain("Agree and start, after ticking the box");
        names.ShouldContain("What it can't promise");
        unnamed.ShouldBeEmpty();
    }

    /// <summary>F19: the terms read again are reachable, with Close and without the box or Agree.</summary>
    [Fact]
    public void TheTermsReadAgainAreReachableAndOnlyClose()
    {
        var (names, unnamed) = OnSta(() =>
        {
            var store = new AgreementStore(Path.Combine(_tree.Root, "agreement.json"), _tree.Reader());
            var window = new AgreementWindow(AgreementViewModel.ForReading(store, TimeProvider.System))
            {
                WindowStartupLocation = WindowStartupLocation.Manual,
                Left = -32000,
                Top = -32000,
                ShowActivated = false,
                ShowInTaskbar = false,
            };
            window.Show();
            window.UpdateLayout();
            var found = Reachable(window);
            window.Close();
            return found;
        });

        names.ShouldContain("Close the terms");
        names.ShouldContain("Agreed on this PC");
        names.ShouldContain(Contacts.Security);
        names.ShouldContain("What it can't promise");
        names.ShouldNotContain(AgreementViewModel.CheckText);
        names.ShouldNotContain("Agree and start, after ticking the box");
        names.ShouldNotContain("Quit: nothing is saved");
        unnamed.ShouldBeEmpty();
    }

    /// <summary>
    /// Every name in the window's automation tree, and the controls a person acts on (buttons, boxes, list items, tabs)
    /// that have no readable name: empty, or a type name such as "Ravionix.AIGuard…ViewModel".
    /// </summary>
    private static (List<string> Names, List<string> Unnamed) Reachable(Window window)
    {
        var names = new List<string>();
        var unnamed = new List<string>();
        var root = UIElementAutomationPeer.CreatePeerForElement(window);
        foreach (var peer in Walk(root))
        {
            var name = peer.GetName();
            if (!string.IsNullOrWhiteSpace(name))
            {
                names.Add(name);
            }

            // Whatever it is, nothing reads out code: a type name or a record's own text.
            if (name.StartsWith("Ravionix.", StringComparison.Ordinal) || RecordText().IsMatch(name))
            {
                unnamed.Add($"{peer.GetAutomationControlType()} '{name[..Math.Min(name.Length, 80)]}' ({peer.GetClassName()})");
                continue;
            }

            // A scroll bar's own arrow buttons are skipped by screen readers; the scroll bar itself is the control.
            var type = peer.GetAutomationControlType();
            if (peer.GetClassName() != "RepeatButton" && type is AutomationControlType.Button or AutomationControlType.CheckBox or AutomationControlType.ListItem or AutomationControlType.TabItem
                    or AutomationControlType.Edit or AutomationControlType.ComboBox
                && (string.IsNullOrWhiteSpace(name) || name.StartsWith("Ravionix.", StringComparison.Ordinal) || RecordText().IsMatch(name)))
            {
                unnamed.Add($"{type} '{name}' ({peer.GetClassName()})");
            }
        }

        return (names, unnamed);
    }

    /// <summary>The peers a screen reader meets: hidden parts (and everything inside them) are left out, as UI Automation does.</summary>
    private static IEnumerable<AutomationPeer> Walk(AutomationPeer peer)
    {
        foreach (var child in peer.GetChildren() ?? [])
        {
            if (child is UIElementAutomationPeer { Owner: UIElement { IsVisible: false } })
            {
                continue;
            }

            yield return child;
            foreach (var deeper in Walk(child))
            {
                yield return deeper;
            }
        }
    }
}
