using System.Diagnostics;
using System.Windows.Threading;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Desktop.ViewModels;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F24 (owner bug): the Findings and Add-ons tabs were slow to open on a PC with many projects. An owner-sized fixture
/// (200 project folders, about 1,500 items, 100 add-ons) is scanned once; then the time from choosing a tab to its first
/// rendered frame is measured, off-screen. The CI thresholds are generous; the measured numbers are in design note §47.
/// </summary>
public sealed partial class WindowLayoutTests
{
    /// <summary>Plants the owner-sized fixture and returns its project folders.</summary>
    internal static List<string> PlantOwnerSizedPc(FixtureTree tree)
    {
        var projects = new List<string>();
        for (var i = 0; i < 200; i++)
        {
            var project = tree.Project($"app-{i:D3}");
            projects.Add(project);
            tree.Write(Path.Combine(project, ".claude", "settings.json"),
                $$"""
                {
                  "permissions": {
                    "allow": ["Bash(npm install:*)", "Bash(python:*)", "Bash(node:*)", "WebFetch(domain:github.com)", "Bash(git push:*)",
                              "Bash(curl:*)", "Bash(npx:*)", "Bash(pip install:*)", "Bash(node scripts/build-{{i}}.js)"]
                  },
                  "enabledPlugins": {"formatter@tools": true},
                  "hooks": {"PostToolUse": [{"matcher": "Edit", "hooks": [{"type": "command", "command": "npm run lint-{{i % 4}}"}]}]}
                }
                """);

            // F26 collapses what is the same in every folder, so each folder also has something of its own: a tool server.
            tree.Write(Path.Combine(project, ".mcp.json"), "{\"mcpServers\": {\"svc-" + i + "\": {\"command\": \"node\", \"args\": [\"server-" + i + ".js\"]}}}");
        }

        for (var i = 0; i < 100; i++)
        {
            tree.Write(Path.Combine(tree.ClaudeDir, "skills", $"helper-{i:D3}", "SKILL.md"),
                $"---\nname: helper-{i:D3}\ndescription: Formats files in style {i}.\n---\n\nRun the formatter on the changed files and report what changed.\n");
        }

        return projects;
    }

    [Fact]
    public void TheFindingsAndAddOnsTabsOpenQuicklyOnAnOwnerSizedPc()
    {
        var projects = PlantOwnerSizedPc(_tree);
        var result = _tree.ScanMachine([.. projects]);
        var items = result.AllFindings.Count();
        items.ShouldBeGreaterThan(1200, "owner-sized: about 1,500 items. " + string.Join(", ", result.AllFindings.GroupBy(f => (f.RuleId, f.Severity)).Select(g => $"{g.Key.RuleId}/{g.Key.Severity} {g.Count()}")));

        var listed = (Findings: 0, AddOns: 0);
        var timings = OnSta(() =>
        {
            var vm = new MainViewModel(new FixedScan(_tree, result), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System);
            vm.ScanAsync().GetAwaiter().GetResult();
            vm.SeeResultsCommand.Execute(null);
            var window = OffScreen(vm, 1240, 780);
            try
            {
                var measured = new List<(string Tab, double FirstPaintMs)>();
                foreach (var (name, act) in new (string, Action)[]
                {
                    ("Findings", () => vm.SelectedTab = MainViewModel.FindingsTab),
                    ("Add-ons", () => vm.SelectedTab = MainViewModel.AddOnsTab),
                    ("Overview", () => vm.SelectedTab = MainViewModel.OverviewTab),
                    ("Findings again", () => vm.SelectedTab = MainViewModel.FindingsTab),
                    ("search typed", () => vm.SearchText = "npm"),
                    ("search cleared", () => vm.SearchText = string.Empty),
                    ("row opened", () => vm.SelectedItem = vm.VisibleItems[0]),
                    ("Add-ons again", () => vm.SelectedTab = MainViewModel.AddOnsTab),
                })
                {
                    var clock = Stopwatch.StartNew();
                    act();
                    window.Dispatcher.Invoke(() => { }, DispatcherPriority.Render);
                    window.Dispatcher.Invoke(() => { }, DispatcherPriority.Loaded);
                    measured.Add((name, clock.Elapsed.TotalMilliseconds));
                }

                // Only the rows in view are made, and only the selected row has its details.
                vm.SelectedTab = MainViewModel.FindingsTab;
                window.UpdateLayout();
                var findings = Descendants(window).OfType<System.Windows.Controls.ListBox>().Single(l => System.Windows.Automation.AutomationProperties.GetName(l) == "Findings");
                System.Windows.Controls.VirtualizingPanel.GetIsVirtualizing(findings).ShouldBeTrue();
                var rows = Descendants(findings).OfType<System.Windows.Controls.ListBoxItem>().Count();
                rows.ShouldBeLessThan(vm.VisibleItems.Count / 4, $"{rows} rows made for {vm.VisibleItems.Count} findings");
                Descendants(findings).OfType<System.Windows.Controls.TextBox>().Count().ShouldBeLessThanOrEqualTo(3, "the details' boxes exist for the selected row only");

                listed = (vm.VisibleItems.Count, vm.AddOns.Count);
                return measured;
            }
            finally
            {
                window.Close();
            }
        });

        var report = $"{items} items ({listed.Findings} listed), {projects.Count} folders, {result.AddOns.Count} add-ons: " + string.Join(", ", timings.Select(t => $"{t.Tab} {t.FirstPaintMs:F0} ms"));
        var output = Environment.GetEnvironmentVariable("AIGUARD_TAB_SPEED_OUT");
        if (!string.IsNullOrEmpty(output))
        {
            File.AppendAllText(output, report + Environment.NewLine);
        }

        // About 10 times the developer-PC numbers, for slower CI machines; the target is under 150 ms (design note §47).
        // Before F24 the Findings tab took about 10 s here.
        timings.ShouldAllBe(t => t.FirstPaintMs < 750, report);
    }

    private sealed class FixedScan(FixtureTree tree, MachineScanResult result) : IScanService
    {
        public ScanEnvironment Environment => tree.Environment;

        MachineScanResult IScanService.Scan(CancellationToken cancellationToken) => result;
    }
}
