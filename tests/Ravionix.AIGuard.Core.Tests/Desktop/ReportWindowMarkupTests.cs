using System.Text.RegularExpressions;
using System.Xml.Linq;
using NetArchTest.Rules;
using Ravionix.AIGuard.Core.Tests.Architecture;
using Ravionix.AIGuard.Desktop.ViewModels;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// M6b markup rules (Advisor): plain text only (no browser, hyperlinks or rich text rendering machine
/// content), accessible names on every control, keyboard reachable. M6d: "Fix this" and Undo are the
/// only commands that change a setting, and each sits with the change it makes. M6e F5: tabs. F6: five
/// tabs in the top bar, a start screen, the fix preview and confirm dialogs in the app's own look, and the
/// way to "what this scan can't see" in the status bar under every screen.
/// </summary>
public sealed class ReportWindowMarkupTests
{
    private static readonly XNamespace Presentation = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";

    private static string Xaml => File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "MainWindow.xaml"));

    private static string FixDialog => File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "FixDialog.xaml"));

    private static string ConfirmDialog => File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "ConfirmDialog.xaml"));

    private static string ThemeXaml => File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "Theme.xaml"));

    private static string TypedConfirmDialog => File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "TypedConfirmDialog.xaml"));

    private static string AgreementWindow => File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "AgreementWindow.xaml"));

    private static string BatchFixDialog => File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "BatchFixDialog.xaml"));

    private static IEnumerable<string> Windows => [Xaml, FixDialog, ConfirmDialog, TypedConfirmDialog, AgreementWindow, BatchFixDialog];

    [Fact]
    public void TheWindowShowsTextOnly()
    {
        foreach (var banned in new[] { "WebBrowser", "WebView", "Hyperlink", "RichTextBox", "FlowDocument", "<Frame", "NavigationWindow", "NavigateUri", "Run Text=\"{Binding" })
        {
            foreach (var xaml in Windows.Append(ThemeXaml))
            {
                xaml.Contains(banned, StringComparison.Ordinal).ShouldBeFalse(banned);
            }
        }

        foreach (var file in Repo.SourceFiles("src", "Ravionix.AIGuard.Desktop"))
        {
            var text = File.ReadAllText(file);
            text.ShouldNotContain("WebView2", customMessage: file);
            text.ShouldNotContain("XamlReader", customMessage: file);
            text.ShouldNotContain("Process.Start", customMessage: file);
            text.ShouldNotContain("ProcessStartInfo", customMessage: file);
        }
    }

    /// <summary>
    /// Every control has an accessible name. Every button outside a list row has an access key, in its content
    /// or its AccessText; a row's button is reached with Tab and named from its row.
    /// </summary>
    [Fact]
    public void EveryInteractiveControlHasAnAccessibleNameAndButtonsHaveAccessKeys()
    {
        foreach (var xaml in Windows)
        {
            var doc = XDocument.Parse(xaml);
            var controls = doc.Descendants().Where(e => e.Name.Namespace == Presentation && e.Name.LocalName is "Button" or "ListBox" or "TextBox" or "ItemsControl" or "RadioButton" or "CheckBox").ToList();

            controls.Count.ShouldBeGreaterThanOrEqualTo(3);
            foreach (var control in controls)
            {
                control.Attributes().Any(a => a.Name.LocalName == "AutomationProperties.Name").ShouldBeTrue(control.ToString()[..Math.Min(120, control.ToString().Length)]);
            }

            foreach (var button in controls.Where(c => c.Name.LocalName is "Button" or "RadioButton" && !c.Ancestors().Any(a => a.Name.LocalName == "DataTemplate")))
            {
                var key = (string?)button.Attribute("Content") ?? (string?)button.Elements().FirstOrDefault(e => e.Name.LocalName == "AccessText")?.Attribute("Text") ?? string.Empty;
                key.ShouldContain("_", customMessage: "every button has an access key: " + button.ToString()[..Math.Min(120, button.ToString().Length)]);
            }
        }
    }

    [Fact]
    public void OpenFileLocationSitsNextToCopyPathWithAnAccessKeyAndName()
    {
        Xaml.ShouldContain("Content=\"_Open file location\"");
        Xaml.ShouldContain("OpenLocationCommand");
        Xaml.IndexOf("OpenLocationCommand", StringComparison.Ordinal).ShouldBeGreaterThan(Xaml.IndexOf("CopyPathCommand", StringComparison.Ordinal));
    }

    /// <summary>
    /// F6: the rating is spelled out on the Overview; "what this scan can't see" is one click away from every
    /// screen. Its way in is the status bar, which sits outside the start screen and the tabs and is never
    /// hidden, plus links on the start screen and the Overview. The panel lists every limit and is not collapsible.
    /// </summary>
    [Fact]
    public void TheRatingIsSpelledOutAndWhatTheScanCannotSeeIsReachableFromEveryScreen()
    {
        Xaml.ShouldContain("{Binding Rating.Label}");
        Xaml.ShouldContain("{Binding Rating.AutomationName}");
        Xaml.ShouldContain("ItemsSource=\"{Binding CannotSee}\"");
        Xaml.ShouldNotContain("Expander", customMessage: "the box is not collapsible");

        var statusBar = Xaml.IndexOf("Status bar, under every screen", StringComparison.Ordinal);
        var barEnd = Xaml.IndexOf("End of status bar.", StringComparison.Ordinal);
        statusBar.ShouldBeGreaterThan(Xaml.IndexOf("</TabControl>", StringComparison.Ordinal), "after the start screen and the tabs, so Tab reaches it last");
        barEnd.ShouldBeGreaterThan(statusBar);
        var bar = Xaml[statusBar..barEnd];
        bar.ShouldContain("ShowCannotSeeCommand");
        bar.ShouldNotContain("Visibility=", customMessage: "the status bar is never hidden");
        Regex.Count(Xaml, "Command=\"\\{Binding ShowCannotSeeCommand\\}\"").ShouldBe(3, "status bar, start screen and Overview");
        Xaml.ShouldContain("Command=\"{Binding CloseCannotSeeCommand}\" IsCancel=\"True\"");
    }

    [Fact]
    public void TheMenuHasSixSectionsWithAccessKeys()
    {
        var headers = Regex.Matches(Xaml, "<TabItem Header=\"([^\"]+)\"").Select(m => m.Groups[1].Value.Replace("_", string.Empty, StringComparison.Ordinal)).ToList();
        headers.ShouldBe(["Command center", "Agents", "Findings", "Add-ons", "History", "Protection"], "the F14 menu order");
        Regex.Matches(Xaml, "<TabItem Header=\"([^\"]+)\"").ShouldAllBe(m => m.Groups[1].Value.Contains('_'));
        Regex.Matches(Xaml, "<TabItem Header=\"([^\"]+)\"").Select(m => char.ToUpperInvariant(m.Groups[1].Value[m.Groups[1].Value.IndexOf('_', StringComparison.Ordinal) + 1])).Distinct().Count().ShouldBe(6, "each tab has its own access key");
    }

    /// <summary>
    /// The fix preview keeps the old confirm's safety: Cancel is the default and the Escape answer, Apply fix is
    /// neither, and the whole change is on screen (the diff, the file, the notes) before either is chosen.
    /// </summary>
    [Fact]
    public void TheFixPreviewDefaultsToCancelAndShowsTheWholeChange()
    {
        var doc = XDocument.Parse(FixDialog);
        var buttons = doc.Descendants().Where(e => e.Name.LocalName == "Button").ToList();
        var cancel = buttons.Single(b => (string?)b.Attribute("Content") == "_Cancel");
        ((string?)cancel.Attribute("IsCancel")).ShouldBe("True");
        ((string?)cancel.Attribute("IsDefault")).ShouldBe("True");
        var apply = buttons.Single(b => (string?)b.Attribute("Content") == "_Apply fix");
        apply.Attribute("IsDefault").ShouldBeNull();
        apply.Attribute("IsCancel").ShouldBeNull();
        foreach (var part in new[] { "{Binding Lines}", "{Binding FilePath, Mode=OneWay}", "{Binding Notes}", "{Binding UndoNote}", "{Binding ShowLocationCommand}", "{Binding Why}", "{Binding Counter}" })
        {
            FixDialog.ShouldContain(part);
        }

        var confirm = XDocument.Parse(ConfirmDialog).Descendants().Where(e => e.Name.LocalName == "Button").ToList();
        var no = confirm.Single(b => (string?)b.Attribute("Content") == "_No");
        ((string?)no.Attribute("IsDefault")).ShouldBe("True");
        ((string?)no.Attribute("IsCancel")).ShouldBe("True");
    }

    /// <summary>
    /// F6 look: dark brushes in Theme.xaml, used only through DynamicResource so High Contrast can replace
    /// every one; no colour is written into a window; and no UI package, so the licence review is unchanged.
    /// </summary>
    [Fact]
    public void ColoursComeOnlyFromTheThemeAndHighContrastReplacesEveryOne()
    {
        // F14: gradients and glows are theme brushes too, swapped like the rest.
        var keys = Regex.Matches(ThemeXaml, "<(?:SolidColorBrush|LinearGradientBrush|RadialGradientBrush) x:Key=\"([^\"]+)\"").Select(m => m.Groups[1].Value).ToList();
        keys.Count.ShouldBeGreaterThan(20);
        Ravionix.AIGuard.Desktop.Theme.HighContrastBrushes.Keys.ShouldBe(keys, ignoreOrder: true);
        Regex.IsMatch(ThemeXaml, "StaticResource Brush\\.").ShouldBeFalse("brushes are dynamic so they can be swapped");

        foreach (var xaml in Windows)
        {
            Regex.IsMatch(xaml, "\"#[0-9A-Fa-f]{3,8}\"").ShouldBeFalse("no colour is written into a window");
            Regex.IsMatch(xaml, "StaticResource Brush\\.").ShouldBeFalse("brushes are dynamic so they can be swapped");
            Regex.Matches(xaml, "\\{DynamicResource (Brush\\.[A-Za-z]+)\\}").Select(m => m.Groups[1].Value).ShouldAllBe(k => keys.Contains(k));
        }

        var project = File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "Ravionix.AIGuard.Desktop.csproj"));
        project.ShouldNotContain("PackageReference", customMessage: "the Fluent theme is built into WPF; no UI library");
        File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "App.xaml.cs")).ShouldContain("ThemeMode.Dark");
    }

    /// <summary>F8.1: the Overview tiles are real buttons, and no text in the windows uses a banned word.</summary>
    [Fact]
    public void TilesAreButtonsAndTheWindowsUseNoBannedWords()
    {
        Xaml.ShouldContain("<Button Style=\"{StaticResource TileButton}\" Command=\"{Binding Command}\"");
        Xaml.ShouldContain("<AccessText Text=\"{Binding AccessLabel}\"");
        Xaml.ShouldContain("Text=\"{Binding Count}\"", customMessage: "F14: the tile shows its count; the whole tile is the button, with no separate View link");
        Xaml.ShouldNotContain("Style=\"{StaticResource Tile}\"");
        foreach (var xaml in Windows)
        {
            foreach (Match text in Regex.Matches(xaml, "(?:Text|Content|ToolTip|AutomationProperties\\.Name)=\"([^\"{][^\"]*)\""))
            {
                Views.PlainWordsTests.Banned().IsMatch(text.Groups[1].Value).ShouldBeFalse(text.Value);
            }
        }
    }

    [Fact]
    public void FixAndUndoAreTheOnlyCommandsBeyondExportAndTheFixButtonSitsUnderItsPreview()
    {
        typeof(MainViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).Select(p => p.Name)
            .ShouldBe(["ScanCommand", "CancelCommand", "CopyPathCommand", "OpenLocationCommand", "ExportCommand", "FixCommand", "UndoCommand", "HardenCommand", "CopyGuideCommand", "FixAllCommand", "ShowCannotSeeCommand", "CloseCannotSeeCommand", "ClearGroupFilterCommand", "ClosePageCommand", "CloseAgentCommand", "ShowAgentFindingsCommand", "ShowAllFindingsCommand", "SeeResultsCommand", "ShowTermsCommand",
                // F25: only open or close the scan type panel, or start a Full scan (read-only, like Scan).
                "OpenSearchOptionsCommand", "CloseSearchOptionsCommand", "FullScanCommand",
                // F25c: only lets a scan paused on battery carry on.
                "ContinueOnBatteryCommand",
                // F25c2: a USB offer's Scan (a read-only Custom scan of that drive) and Not now / Got it.
                "UsbScanCommand", "UsbDismissCommand",
                // F27b: Live mode watch on and off, each through the Fix flow's preview (and Windows Hello).
                "TurnOnLiveModeCommand", "TurnOffLiveModeCommand",
                // F27c: replacing hooks that run another copy's helper with this copy's, through the same preview and Hello.
                "RepointLiveModeCommand",
                // F28: the robot's Scan now (read-only, like Scan); keeping a finding on purpose (Windows Hello first) and
                // stopping (it counts again). Neither keep command writes any file the scanner reads.
                "ScanNowCommand", "KeepCommand", "StopKeepingCommand"], ignoreOrder: true);

        // F5: a Permissions row offers the same one-click fix (its own FixCommand); an add-on's Turn off sits under its preview.
        // F7: an agent card's "Make it safer" is that same fix again, through the same preview.
        // F10: a Watch alert's "Make it safer" / "Remove" is that same fix again, through the same preview.
        // F14: the calm list row and the details header each show the card's "Make it safer".
        Regex.Count(Xaml, "FixCommand").ShouldBe(5);
        // F8.1: a card's "Open folder" only shows the program in File Explorer; a tile only moves between tabs.
        // F8.3: "See all permissions" only opens a read-only page; on it, a line can only be copied (masked) or its file shown.
        // F8.5: a list card only opens its agent's details; a finding there only goes to the Findings tab.
        typeof(AgentCardViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).Select(p => p.Name).ShouldBe(["FixCommand", "OpenFolderCommand", "SeeAllCommand", "OpenDetailsCommand"], ignoreOrder: true);
        typeof(AgentFindingViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).Select(p => p.Name).ShouldBe(["ShowCommand"]);
        typeof(AgentCopyViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).Select(p => p.Name).ShouldBe(["SeeAllCommand"]);
        // F9: a line can also be removed, through the same preview as every fix.
        typeof(PermissionLineViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).Select(p => p.Name).ShouldBe(["OpenFileCommand", "CopyCommand", "RemoveCommand"], ignoreOrder: true);
        typeof(PermissionPageViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).ShouldBeEmpty();
        typeof(TileViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).Select(p => p.Name).ShouldBe(["Command"]);
        // F8 step 2: a folder row only shows the folder in File Explorer.
        typeof(AgentFolderViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).Select(p => p.Name).ShouldBe(["OpenFolderCommand", "SeeAllCommand"], ignoreOrder: true);
        Xaml.ShouldContain("Text=\"{Binding ScanProgressText}\"");
        Regex.Count(Xaml, "TurnOffCommand").ShouldBe(1);
        Xaml.IndexOf("TurnOffCommand", StringComparison.Ordinal).ShouldBeGreaterThan(Xaml.IndexOf("Binding TurnOffText", StringComparison.Ordinal), "the change is shown above the button");
        typeof(PermissionRowViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).Select(p => p.Name).ShouldBe(["FixCommand", "ShowCommand"], ignoreOrder: true);
        typeof(AddOnViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).Select(p => p.Name).ShouldBe(["TurnOffCommand", "ShowCommand"], ignoreOrder: true);
        Regex.Count(Xaml, "UndoCommand").ShouldBe(1);
        typeof(ItemViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).Select(p => p.Name).ShouldBe(["ActionCommand"]);
        typeof(TopActionViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).Select(p => p.Name).ShouldBe(["ShowCommand", "ActionCommand"], ignoreOrder: true);
        typeof(FixPreviewViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).Select(p => p.Name).ShouldBe(["ShowLocationCommand"]);
        Xaml.IndexOf("DataContext.FixCommand", StringComparison.Ordinal).ShouldBeGreaterThan(Xaml.IndexOf("Binding FixText", StringComparison.Ordinal), "the change is shown above the button");
        Xaml.ShouldContain("Content=\"_Fix this...\"");
        Xaml.ShouldContain("Content=\"_Undo selected fix...\"");
    }

    /// <summary>
    /// F8.5: the Agents tab shows only the cards, each one button to its details; the folders, every setting and
    /// Harden are in the details panel, which sits over the window before the permissions page so that page's
    /// Back returns to it.
    /// </summary>
    [Fact]
    public void TheAgentsTabListsCardsAndTheRestIsInTheDetails()
    {
        var tabStart = Xaml.IndexOf("<TabItem Header=\"A_gents\"", StringComparison.Ordinal);
        var tabEnd = Xaml.IndexOf("</TabItem>", tabStart, StringComparison.Ordinal);
        var tab = Xaml[tabStart..tabEnd];
        tab.ShouldContain("<Button Style=\"{StaticResource CardButton}\" Command=\"{Binding OpenDetailsCommand}\" AutomationProperties.Name=\"{Binding OpenDetailsName}\"");
        tab.ShouldContain("Text=\"Details ›\"");
        foreach (var gone in new[] { "VisibleFolders", "PermissionGroups", "AgentSettings", "HardenCommand", "SeeAllCommand" })
        {
            tab.ShouldNotContain(gone, customMessage: gone);
        }

        var details = Xaml.IndexOf("<Grid x:Name=\"AgentPanel\"", StringComparison.Ordinal);
        var page = Xaml.IndexOf("<Grid x:Name=\"PagePanel\"", StringComparison.Ordinal);
        details.ShouldBeGreaterThan(Xaml.IndexOf("End of status bar.", StringComparison.Ordinal));
        page.ShouldBeGreaterThan(details, "the permissions page covers the details");
        var panel = Xaml[details..page];
        foreach (var part in new[] { "Command=\"{Binding CloseAgentCommand}\" IsCancel=\"True\"", "VisibleFolders", "ItemsSource=\"{Binding Rows}\"", "HardenCommand", "SeeAllCommand", "AgentFindings", "ShowAgentFindingsCommand" })
        {
            panel.ShouldContain(part, customMessage: part);
        }

        Regex.Count(Xaml, "HardenCommand").ShouldBe(1, "Harden lives in Claude Code's details only");
    }

    /// <summary>
    /// WPF data binding throws "Cannot find non-neutral culture" under invariant globalization, which the
    /// repository turns on for every project. Found by launching the window on the reference PC.
    /// </summary>
    [Fact]
    public void TheDesktopAppDoesNotRunWithInvariantGlobalization()
    {
        var project = File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "Ravionix.AIGuard.Desktop.csproj"));

        project.ShouldContain("<InvariantGlobalization>false</InvariantGlobalization>");
    }

    /// <summary>
    /// F10 (Advisor-approved): Windows Forms only for the notification-area icon, in TrayIcon.cs alone; Watch's view
    /// models only open panels and previews, and an alert's buttons are the usual ones.
    /// </summary>
    [Fact]
    public void OnlyTheTrayIconUsesWindowsFormsAndWatchOnlyOpensThings()
    {
        foreach (var file in Repo.SourceFiles("src", "Ravionix.AIGuard.Desktop"))
        {
            if (Path.GetFileName(file) != "TrayIcon.cs")
            {
                File.ReadAllText(file).ShouldNotContain("System.Windows.Forms", customMessage: file);
            }
        }

        typeof(WatchViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).Select(p => p.Name)
            .ShouldBe(["OpenCommand", "CloseCommand", "PauseCommand", "ResumeCommand", "TurnOnCommand"], ignoreOrder: true, customMessage: "F14: Turn on is the safer direction, so it never asks");
        typeof(WatchAlertViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).Select(p => p.Name)
            .ShouldBe(["SeeDetailsCommand", "FixCommand", "MuteCommand", "KeepCommand"], ignoreOrder: true);
        typeof(MutedViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).Select(p => p.Name).ShouldBe(["TellAgainCommand"]);
        Xaml.ShouldContain("<StackPanel x:Name=\"WatchPage\" DataContext=\"{Binding Watch}\">", customMessage: "F14: Watch is part of the Protection page");

        // F11: the Protection panel only opens, reviews (after Windows Hello) or explains; the typed fallback defaults to Cancel.
        typeof(ProtectionViewModel).GetProperties().Where(p => p.Name.EndsWith("Command", StringComparison.Ordinal)).Select(p => p.Name)
            .ShouldBe(["OpenCommand", "CloseCommand", "ReviewCommand", "DismissStoppedCommand", "DismissStartupCommand", "ScanNowCommand", "AccountHelpCommand"], ignoreOrder: true);
        Xaml.ShouldContain("<StackPanel x:Name=\"ProtectionPage\" DataContext=\"{Binding Protection}\">");
        var typed = XDocument.Parse(TypedConfirmDialog).Descendants().Where(e => e.Name.LocalName == "Button").ToList();
        var cancel = typed.Single(b => (string?)b.Attribute("Content") == "_Cancel");
        ((string?)cancel.Attribute("IsCancel")).ShouldBe("True");
        ((string?)cancel.Attribute("IsDefault")).ShouldBe("True");
        typed.Single(b => (string?)b.Attribute("Content") == "C_onfirm").Attribute("IsDefault").ShouldBeNull();
        Xaml.ShouldContain("<TabItem Header=\"_Protection\"", customMessage: "F14: Watch and Protection open as a page, not a panel to close");
    }

    /// <summary>
    /// F10.3: a panel that sets DataContext="{Binding Watch}" and also binds Visibility="{Binding Watch.IsOpen}" binds
    /// against its own new DataContext, the binding fails, and the panel never hides ("that window won't go away"). An
    /// element that sets its DataContext must not bind its other attributes through that path.
    /// </summary>
    [Fact]
    public void AnElementThatSetsItsDataContextBindsItsOwnAttributesFromIt()
    {
        foreach (var xaml in Windows)
        {
            foreach (var element in XDocument.Parse(xaml).Descendants())
            {
                var context = (string?)element.Attribute("DataContext");
                var path = context is null ? null : Regex.Match(context, @"^\{Binding (?<p>[A-Za-z.]+)\}$").Groups["p"].Value;
                if (string.IsNullOrEmpty(path))
                {
                    continue;
                }

                foreach (var attribute in element.Attributes().Where(a => a.Name.LocalName != "DataContext"))
                {
                    attribute.Value.ShouldNotContain("{Binding " + path + ".", customMessage: $"{element.Name.LocalName} {attribute.Name.LocalName}");
                }
            }
        }
    }

    [Fact]
    public void TheDesktopAssemblyStartsNoProcessAndUsesNoNetwork()
    {
        var result = Types.InAssembly(typeof(MainViewModel).Assembly)
            .ShouldNot()
            .HaveDependencyOnAny("System.Diagnostics.Process", "System.Diagnostics.ProcessStartInfo", "System.Net.Http", "System.Net.Sockets")
            .GetResult();

        result.IsSuccessful.ShouldBeTrue(string.Join(", ", result.FailingTypeNames ?? []));
    }

    /// <summary>
    /// F19 (owner chose option C): chips, tags, badges and the rating label are rounded squares (8 px), from one shared
    /// radius; nothing is a pill any more. Round things (icons, rings, dots, the switch) are not chips.
    /// </summary>
    [Fact]
    public void ChipsAreRoundedSquaresNotPills()
    {
        foreach (var xaml in Windows.Append(ThemeXaml))
        {
            xaml.ShouldNotContain("CornerRadius=\"999\"");
        }

        ThemeXaml.ShouldContain("<CornerRadius x:Key=\"Radius.Chip\">8</CornerRadius>");
        Windows.Append(ThemeXaml).Sum(x => Regex.Count(x, "Radius\\.Chip\\}")).ShouldBeGreaterThanOrEqualTo(7, "rating label, tool chips, level chips and pills, filter chips, menu badges, BETA");
    }

    /// <summary>F19 (owner): the terms can be read again from the status bar and the Protection page.</summary>
    [Fact]
    public void TheTermsCanBeReadAgainFromTheStatusBarAndProtection()
    {
        Regex.Count(Xaml, "ShowTermsCommand").ShouldBe(2);
        Xaml.ShouldContain("AutomationProperties.Name=\"Terms\"");
        Xaml.ShouldContain("AutomationProperties.Name=\"Read the terms\"");
    }

    /// <summary>
    /// F15.1 (Advisor), kept in F17: nothing behind the scan view shows through its text. The view has the window's
    /// solid ground, and its three panels are solid too.
    /// </summary>
    [Fact]
    public void TheScanViewIsOpaque()
    {
        Xaml.ShouldContain("<Grid x:Name=\"ScanView\" Background=\"{DynamicResource Brush.Ground}\"");
        Regex.Count(Xaml, Regex.Escape("<Border Style=\"{StaticResource Card}\" Background=\"{DynamicResource Brush.Surface}\" Padding=\"20,16\"")).ShouldBe(2, "Checks and AI tools found (F19: no findings feed)");
    }
}
