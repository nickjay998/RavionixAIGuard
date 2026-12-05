using System.Collections;
using System.Windows.Input;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Ravionix.AIGuard.Desktop.ViewModels;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Views;

/// <summary>
/// F8.3: "See all permissions": the effective result for a folder or the main settings, each line with its
/// source, what is ignored struck through, and no secret ever on the page.
/// </summary>
public sealed class PermissionPagesTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private string UserSettings => Path.Combine(_tree.ClaudeDir, "settings.json");

    private void InstallClaude(string version) =>
        _tree.Write(
            Path.Combine(_tree.Environment.AppData, "npm", "node_modules", "@anthropic-ai", "claude-code", "package.json"),
            $"{{\"name\": \"@anthropic-ai/claude-code\", \"version\": \"{version}\"}}");

    private static PermissionSection Section(PermissionPage page, string startsWith) =>
        page.Sections.Single(s => s.Heading.StartsWith(startsWith, StringComparison.Ordinal));

    [Fact]
    public void AFolderPageShowsTheEffectiveRulesWithTheirSourcesAndTheRiskiestFirst()
    {
        InstallClaude("2.1.303");
        _tree.Write(UserSettings, "{\"permissions\": {\"allow\": [\"Bash(git status)\"], \"deny\": [\"Read(~/.ssh/**)\"]}}");
        var app = _tree.Project("ShopFront");
        _tree.Write(Path.Combine(app, ".claude", "settings.json"), "{\"permissions\": {\"allow\": [\"Bash(npm test)\", \"Bash(git status)\"], \"ask\": [\"Bash(git push:*)\"], \"additionalDirectories\": [\"D:/shared\"]}}");
        _tree.Write(Path.Combine(app, ".claude", "settings.local.json"),
            "{\"permissions\": {\"allow\": [\"Bash(*)\", \"Edit\"]}, \"hooks\": {\"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"start.cmd\"}]}]}}");

        var page = PermissionPages.ClaudeFolder(_tree.ScanMachine(app), app);

        page.Title.ShouldBe("Claude Code in ShopFront");
        page.TrustNote.ShouldNotBeNull().ShouldStartWith("Applies once you trust this folder in Claude Code.");
        var allow = Section(page, "Runs without asking");
        allow.Heading.ShouldBe("Runs without asking (4)", "merged across files, the same rule once");
        allow.Lines[0].Text.ShouldBe("Bash(*)");
        allow.Lines[0].Source.ShouldBe(@"from .claude\settings.local.json in this folder");
        allow.Lines[0].FilePath.ShouldBe(Path.Combine(app, ".claude", "settings.local.json"));
        allow.Lines[0].Note.ShouldBe("Not used while Claude Code is in auto mode; it applies as soon as you leave auto mode");
        allow.Lines.Single(l => l.Text == "Bash(git status)").Source.ShouldBe("from this folder's own settings", "the strongest file's copy is kept");
        Section(page, "Always asks").Lines.Single().Text.ShouldBe("Bash(git push:*)");
        var blocked = Section(page, "Blocked");
        blocked.Lines.Single().Source.ShouldBe("from your main settings");
        blocked.Note.ShouldNotBeNull().ShouldStartWith("Deny beats allow");
        Section(page, "Programs that start on their own").Lines.Single().Text.ShouldBe("When a session starts: runs start.cmd");
        Section(page, "Extra folders").Lines.Single().Text.ShouldBe("D:/shared");
    }

    [Fact]
    public void AnIgnoredBypassIsStruckThroughAndBlockedSaysNoneWhenNothingIsBlocked()
    {
        InstallClaude("2.1.303");
        var app = _tree.Project("Ravionix");
        _tree.Write(Path.Combine(app, ".claude", "settings.json"), "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}");

        var page = PermissionPages.ClaudeFolder(_tree.ScanMachine(app), app);

        var mode = Section(page, "Starting mode").Lines;
        mode[0].Text.ShouldBe("Starts in Manual mode (asks first)");
        var ignored = mode.Single(l => l.Text == "Asks to start in bypass mode (never asks)");
        ignored.Struck.ShouldBeTrue();
        ignored.Note.ShouldBe("Claude Code ignores this here");
        var blocked = Section(page, "Blocked");
        blocked.Lines.ShouldBeEmpty();
        blocked.EmptyText.ShouldBe("None");
        page.Sections.ShouldNotContain(s => s.Heading == "Always asks", "an empty section with nothing to say is hidden");
    }

    [Fact]
    public void TheMainSettingsPageShowsTheBypassLockAndWhereItComesFrom()
    {
        InstallClaude("2.1.303");
        _tree.InstallProgram(AgentKind.ClaudeCode);
        _tree.Write(UserSettings, "{\"permissions\": {\"disableBypassPermissionsMode\": \"disable\", \"deny\": [\"Read(//**/.env)\"]}, \"skipDangerousModePermissionPrompt\": true}");

        var page = PermissionPages.ClaudeMain(_tree.ScanMachine());

        page.Title.ShouldBe("Claude Code: main settings");
        var mode = Section(page, "Starting mode").Lines;
        mode.Single(l => l.Text == "Bypass mode: locked off").Source.ShouldBe("from your main settings");
        var skip = mode.Single(l => l.Text == "Bypass mode's warning: skipped");
        skip.Struck.ShouldBeTrue();
        skip.Note.ShouldBe("No effect while bypass mode is locked off");
        Section(page, "Blocked").Lines.Single().Text.ShouldBe("Read(//**/.env)");
    }

    [Theory]
    [InlineData("Bash(az keyvault secret set --name Db --value Hq7Lm2Zp9Wx4Rt8Y)", "Bash(az keyvault secret set --name Db --value ••••)", true)]
    [InlineData("Bash(az keyvault secret set --name Db --value \"REPLACE_WITH_DB_PASSWORD\")", "Bash(az keyvault secret set --name Db --value \"REPLACE_WITH_DB_PASSWORD\")", false)]
    [InlineData("Bash(mysql --password=Hq7Lm2Zp9Wx4)", "Bash(mysql --password=••••)", true)]
    [InlineData("Bash(npm run build)", "Bash(npm run build)", false)]
    public void AValueAfterASecretFlagIsMaskedButAPlaceholderStaysReadable(string rule, string shown, bool masked)
    {
        PermissionText.Mask(rule, out var hid).ShouldBe(shown);
        hid.ShouldBe(masked);
    }

    [Fact]
    public void ANumberedForLoopTokenIsNotMistakenForASecret()
    {
        var shown = PermissionText.Mask("Bash(cmd /c \"for /f \\\"tokens=5\\\" %a in ('netstat -ano') do echo %a\")", out var masked);

        masked.ShouldBeFalse();
        shown.ShouldContain("tokens=5");
    }

    /// <summary>
    /// F22b, found by fuzzing: control characters are shown escaped ("\u0001", six characters), so a long line grows
    /// past the 4,000-character cut. A key that crossed the cut lost its end and was shown unmasked; a key ending just
    /// before it was followed by "…" and was missed too.
    /// </summary>
    [Fact]
    public void AKeyAtTheLengthCutIsStillMasked()
    {
        var key = new FakeSecrets(seed: 22).Anthropic();
        foreach (var at in new[] { 3990 - key.Length, 4000 - key.Length, 3960, 3990, 3999 })
        {
            // Controls escape to six characters each, so "at" shown characters come from at / 6 of them.
            var rule = "Bash(" + new string('\u0001', (at - 5) / 6) + new string('a', (at - 5) % 6) + " " + key + " x)";

            var shown = PermissionText.Mask(rule, out var masked);

            masked.ShouldBeTrue($"key at {at}");
            shown.ShouldNotContain(key[8..24], customMessage: $"key at {at}");
            shown.Length.ShouldBeLessThanOrEqualTo(4001);
        }
    }

    /// <summary>
    /// The F8.3 promise: plant a key of every kind the detector knows, and the shapes it does not (a bearer
    /// header, an access-key header, a password in a URL, NAME=value, a --token argument), into allow rules, hooks
    /// and helpers. None of them reaches the page, its view model, its automation names, tooltips or the clipboard.
    /// </summary>
    [Fact]
    public void NoSecretOfAnyKindReachesThePageItsViewModelOrTheClipboard()
    {
        var fakes = new FakeSecrets(11);
        var known = new[] { fakes.Anthropic(), fakes.OpenAi(), fakes.GitHub(), fakes.Aws(), fakes.Slack(), fakes.Stripe(), fakes.StripeTest(), fakes.Npm() };
        var shaped = new[] { "Zx9Qk2Lm7Pw4Rt8Yv3Bn6Hj1", "Pa55w0rdSuperSecret99", "Tk7Hq2Wm9Lp4Xz8Vn3Rb6Yc1" }; // gitleaks:allow (fake test values)
        var allows = known.Select((k, i) => $"Bash(curl -H 'Authorization: Bearer {k}' https://api.example.com/{i})")
            .Append($"Bash(curl -H 'AccessKey: {shaped[0]}' https://api.bunny.net/pullzone)")
            .Append($"Bash(psql postgres://admin:{shaped[1]}@db.example.com/app)")
            .Append($"Bash(DEPLOY_TOKEN={shaped[2]} npm run deploy)")
            .Append($"Bash(vercel deploy --token {shaped[2]})")
            .Append($"Bash(export OPENAI_API_KEY={known[1]})");
        var app = _tree.Project("AppPortal");
        _tree.Write(Path.Combine(app, ".claude", "settings.local.json"),
            "{\"permissions\": {\"allow\": " + System.Text.Json.JsonSerializer.Serialize(allows) + "}, "
            + "\"hooks\": {\"Stop\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"curl -H 'Authorization: Bearer " + known[2] + "' https://x.example\"}]}]}, "
            + "\"apiKeyHelper\": \"echo " + known[0] + "\"}");

        var page = PermissionPages.ClaudeFolder(_tree.ScanMachine(app), app);
        var clipboard = new List<string>();
        var vm = new PermissionPageViewModel(page, _ => new Run(() => { }), text => new Run(() => clipboard.Add(text)));
        foreach (var line in vm.Sections.SelectMany(s => s.Lines))
        {
            line.CopyCommand.Execute(null);
        }

        var texts = Strings(vm).Concat(clipboard).ToList();
        texts.Count.ShouldBeGreaterThan(20);
        foreach (var secret in known.Concat(shaped))
        {
            foreach (var text in texts)
            {
                text.ShouldNotContain(secret, customMessage: "a planted secret reached the page");
                text.ShouldNotContain(secret[^12..], customMessage: "the end of a planted secret reached the page");
            }
        }

        var lines = Section(page, "Runs without asking").Lines;
        lines.Count.ShouldBe(allows.Count());
        lines.ShouldAllBe(l => l.ContainsToken);
        lines.ShouldContain(l => l.Text == "Bash(curl -H 'AccessKey: ••••' https://api.bunny.net/pullzone)");
        vm.Sections.SelectMany(s => s.Lines).Where(l => l.ContainsToken).ShouldAllBe(l => l.AutomationName.Contains("Contains a saved token, hidden", StringComparison.Ordinal));
    }

    /// <summary>Every string the page's view models expose, through every property and list.</summary>
    private static IEnumerable<string> Strings(object root)
    {
        var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
        var pending = new Stack<object>();
        pending.Push(root);
        while (pending.Count > 0)
        {
            var current = pending.Pop();
            if (!seen.Add(current))
            {
                continue;
            }

            foreach (var property in current.GetType().GetProperties().Where(p => p.GetIndexParameters().Length == 0))
            {
                var value = property.GetValue(current);
                switch (value)
                {
                    case string text:
                        yield return text;
                        break;
                    case ICommand:
                        break;
                    case IEnumerable list:
                        foreach (var item in list)
                        {
                            if (item is string s)
                            {
                                yield return s;
                            }
                            else if (item is not null)
                            {
                                pending.Push(item);
                            }
                        }

                        break;
                    case not null when value.GetType().Namespace?.StartsWith("Ravionix", StringComparison.Ordinal) == true && !value.GetType().IsEnum:
                        pending.Push(value);
                        break;
                }
            }
        }
    }

    private sealed class Run(Action action) : ICommand
    {
        public event EventHandler? CanExecuteChanged
        {
            add { }
            remove { }
        }

        public bool CanExecute(object? parameter) => true;

        public void Execute(object? parameter) => action();
    }
}
