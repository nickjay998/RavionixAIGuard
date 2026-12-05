using System.Text;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Core.Secrets;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Fix;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Secrets;

/// <summary>
/// F13: keys an AI agent can read outside settings files: shell history, credential files and SSH keys without a
/// passphrase. Each finding gives the kind and how many, never a value, and whether Claude Code's deny rules stop
/// it reading the file. AI chat logs are existence only: they are never opened.
/// </summary>
public sealed class ReadableSecretsTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 10, 21, 9, 0, 0, TimeSpan.Zero);

    private readonly FixtureTree _tree = new();
    private readonly FakeSecrets _fake = new(seed: 13);

    public void Dispose() => _tree.Dispose();

    private string Home => _tree.Home;

    private string AppData => _tree.Environment.AppData;

    private string UserSettings => Path.Combine(_tree.ClaudeDir, "settings.json");

    private static string Fixture(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "Readable", name));

    /// <summary>Plants a fixture with its placeholder swapped for a fake token; returns the token.</summary>
    private string Plant(string fixture, string destination, string? token = null)
    {
        token ??= _fake.GitHub();
        _tree.Write(destination, Fixture(fixture).Replace("__FAKE_TOKEN__", token, StringComparison.Ordinal));
        return token;
    }

    private void PlantSsh(string fixture, string name) => _tree.Write(Path.Combine(Home, ".ssh", name), Fixture(fixture));

    private List<Finding> Readable() => [.. _tree.ScanMachine().ReadableFindings];

    [Fact]
    public void CredentialFilesAreCountedByKindWithNoValueAnywhere()
    {
        List<string> tokens =
        [
            Plant("git-credentials", Path.Combine(Home, ".git-credentials")),
            Plant("aws-credentials", Path.Combine(Home, ".aws", "credentials")),
            Plant("docker-plain.json", Path.Combine(Home, ".docker", "config.json")),
            Plant("gh-hosts-plain.yml", Path.Combine(AppData, "GitHub CLI", "hosts.yml")),
            Plant("kube-config", Path.Combine(Home, ".kube", "config")),
            Plant("wrangler-default.toml", Path.Combine(AppData, "xdg.config", ".wrangler", "config", "default.toml")),
            Plant("vercel-auth.json", Path.Combine(AppData, "xdg.data", "com.vercel.cli", "auth.json")),
            Plant("yarnrc.yml", Path.Combine(Home, ".yarnrc.yml")),
            Plant("netrc", Path.Combine(Home, "_netrc")),
            Plant("pypirc", Path.Combine(Home, ".pypirc")),
            Plant("npmrc", Path.Combine(Home, ".npmrc")),
        ];

        var found = Readable().ToDictionary(f => f.RuleId + "|" + Path.GetFileName(f.Location.Path));

        found["SEC-CREDFILE-GIT|.git-credentials"].Location.Key.ShouldBe("1 saved password");
        found["SEC-CREDFILE-AWS|credentials"].Location.Key.ShouldBe("2 secret keys");
        found["SEC-CREDFILE-DOCKER|config.json"].Location.Key.ShouldBe("1 login");
        found["SEC-CREDFILE-GH|hosts.yml"].Location.Key.ShouldBe("2 tokens");
        found["SEC-CREDFILE-KUBE|config"].Location.Key.ShouldBe("1 credential", "an exec plugin keeps no token in the file");
        found["SEC-CREDFILE-WRANGLER|default.toml"].Location.Key.ShouldBe("2 tokens");
        found["SEC-CREDFILE-VERCEL|auth.json"].Location.Key.ShouldBe("1 token");
        found["SEC-CREDFILE-YARN|.yarnrc.yml"].Location.Key.ShouldBe("1 token", "a ${VAR} reference is not a token");
        found["SEC-CREDFILE-NETRC|_netrc"].Location.Key.ShouldBe("1 password");
        found["SEC-CREDFILE-PYPI|.pypirc"].Location.Key.ShouldBe("1 password");
        found["SEC-CREDFILE-NPM|.npmrc"].Location.Key.ShouldBe("1 token", "a ${VAR} reference is not a token");

        found.Values.ShouldAllBe(f => f.Severity == Severity.High && f.Why.Contains("No deny rule stops Claude Code") && f.Guard != null);
        var text = string.Join("\n", found.Values.SelectMany(f => new[] { f.Title, f.Why, f.Fix, f.Location.ToString(), f.Evidence ?? string.Empty, f.Guard!.Rule }));
        tokens.ShouldAllBe(t => !text.Contains(t, StringComparison.Ordinal));
    }

    [Fact]
    public void ACredentialStoreOrDpapiIsANoteNotALeak()
    {
        Plant("docker-store.json", Path.Combine(Home, ".docker", "config.json"));
        Plant("gh-hosts-keyring.yml", Path.Combine(AppData, "GitHub CLI", "hosts.yml"));
        _tree.Write(Path.Combine(Home, ".azure", "msal_token_cache.bin"), "fake DPAPI blob");

        var found = Readable();

        found.Select(f => f.RuleId).Order(StringComparer.Ordinal).ShouldBe(["SEC-CREDFILE-AZURE", "SEC-CREDFILE-DOCKER", "SEC-CREDFILE-GH"]);
        found.ShouldAllBe(f => f.Severity == Severity.Info && f.Guard == null && f.Title.EndsWith(": no token in the file", StringComparison.Ordinal));
        found.Single(f => f.RuleId == "SEC-CREDFILE-AZURE").Location.Key.ShouldBe("encrypted with DPAPI for your Windows account");
    }

    [Fact]
    public void APlainAzureOrGcloudCacheIsFoundByNameAlone()
    {
        _tree.Write(Path.Combine(Home, ".azure", "msal_token_cache.json"), "{}");
        _tree.Write(Path.Combine(AppData, "gcloud", "credentials.db"), "fake sqlite");
        _tree.Write(Path.Combine(AppData, "gcloud", "application_default_credentials.json"), "{}");

        var found = Readable();

        found.Single(f => f.RuleId == "SEC-CREDFILE-AZURE").Severity.ShouldBe(Severity.High);
        var gcloud = found.Single(f => f.RuleId == "SEC-CREDFILE-GCLOUD");
        gcloud.Location.Key.ShouldBe("2 credential files");
        gcloud.Guard!.Rule.ShouldBe("Read(~/AppData/Roaming/gcloud/**)");
    }

    [Fact]
    public void AMalformedFileIsNotACrashAndNotAFinding()
    {
        Plant("docker-malformed.json", Path.Combine(Home, ".docker", "config.json"));
        PlantSsh("id_fake_garbage", "id_garbage");

        Readable().ShouldBeEmpty();
    }

    [Fact]
    public void ADenyRuleForClaudeCodeMakesItMediumAndSaysWhoElseCanRead()
    {
        _tree.InstallProgram(AgentKind.Codex);
        Plant("aws-credentials", Path.Combine(Home, ".aws", "credentials"));
        Plant("git-credentials", Path.Combine(Home, ".git-credentials"));
        _tree.Write(UserSettings, "{\"permissions\": {\"deny\": [\"Read(~/.aws/**)\"]}}");

        var found = Readable();

        var aws = found.Single(f => f.RuleId == "SEC-CREDFILE-AWS");
        aws.Severity.ShouldBe(Severity.Medium);
        aws.Title.ShouldBe("AWS keys (~/.aws/credentials) can be read by agents other than Claude Code");
        aws.Why.ShouldContain("Claude Code is blocked from reading it (Read(~/.aws/**)). Codex can read it.");
        var git = found.Single(f => f.RuleId == "SEC-CREDFILE-GIT");
        git.Severity.ShouldBe(Severity.High);
        git.Why.ShouldContain("Codex can read it.");
    }

    [Theory]
    [InlineData("Read(~/.aws/**)", "/c/Users/me/.aws/credentials", true)]
    [InlineData("Read(~/.aws)", "/c/Users/me/.aws/credentials", true)]
    [InlineData("Read(~/.aws/)", "/c/Users/me/.aws/credentials", true)]
    [InlineData("Read(~/.AWS/**)", "/c/Users/me/.aws/credentials", true)]
    [InlineData("Read(//c/Users/me/.git-credentials)", "/c/Users/me/.git-credentials", true)]
    [InlineData("Read(//**/.env)", "/c/Users/me/project/.env", true)]
    [InlineData("Read(~/.ssh/id_*)", "/c/Users/me/.ssh/id_ed25519", true)]
    [InlineData("Read(~/.ssh/id_*)", "/c/Users/me/.ssh/sub/id_ed25519", false)]
    [InlineData("Read", "/c/Users/me/.npmrc", true)]
    [InlineData("Read(~/.aws/**)", "/c/Users/me/.awsome/credentials", false)]
    [InlineData("Read(.env)", "/c/Users/me/.env", false)]
    [InlineData("Read(/secrets/**)", "/c/Users/me/secrets/a", false)]
    [InlineData("Edit(~/.aws/**)", "/c/Users/me/.aws/credentials", false)]
    public void ReadRulesMatchTheWayClaudeCodeDocumentsThem(string rule, string target, bool blocked)
    {
        var env = _tree.Environment with { UserProfile = @"C:\Users\me" };

        ClaudeReadRules.Matches(rule, target, env).ShouldBe(blocked);
    }

    [Fact]
    public void TheDenyRuleIsHomeRelativeOrAbsoluteInPosixForm()
    {
        var env = _tree.Environment with { UserProfile = @"C:\Users\me" };

        ClaudeReadRules.DenyRuleFor(@"C:\Users\me\.aws\credentials", env).ShouldBe("Read(~/.aws/credentials)");
        ClaudeReadRules.DenyRuleFor(@"D:\keys\a.txt", env).ShouldBe("Read(//d/keys/a.txt)");
        ReadableSecrets.DenyRuleFor("SEC-SSH-NOPASS", @"C:\Users\me\.ssh\id_ed25519", env).ShouldBe("Read(~/.ssh/**)");
    }

    [Fact]
    public void ShellHistoryIsSweptAndSaysHowManyKeysOfWhichKind()
    {
        var anthropic = _fake.Anthropic();
        var github = _fake.GitHub();
        var history = Path.Combine(AppData, "Microsoft", "Windows", "PowerShell", "PSReadLine");
        _tree.Write(Path.Combine(history, "ConsoleHost_history.txt"), $"git status\n$env:ANTHROPIC_API_KEY = \"{anthropic}\"\ngh auth login --with-token {github}\nls\n");
        _tree.Write(Path.Combine(history, "Visual Studio Code Host_history.txt"), "dotnet test\n");
        _tree.Write(Path.Combine(Home, ".bash_history"), $"export GITHUB_TOKEN={github}\n");

        var found = Readable();

        var ps = found.Single(f => f.RuleId == "SEC-HISTORY-POWERSHELL");
        ps.Title.ShouldBe("PowerShell history (ConsoleHost) can be read by AI agents");
        ps.Location.Key!.ShouldStartWith("2 keys (");
        ps.Guard.ShouldBeNull("history is advice only");
        ps.Fix.ShouldContain("change each key");
        found.Single(f => f.RuleId == "SEC-HISTORY-BASH").Location.Key!.ShouldStartWith("1 key (");
        found.ShouldNotContain(f => f.Location.Path.EndsWith("Visual Studio Code Host_history.txt", StringComparison.Ordinal));
        var text = string.Join("\n", found.SelectMany(f => new[] { f.Title, f.Why, f.Fix, f.Location.ToString() }));
        text.ShouldNotContain(anthropic);
        text.ShouldNotContain(github);
    }

    [Fact]
    public void AHugeHistoryIsReadOnlyUpToItsCap()
    {
        var path = Path.Combine(Home, ".zsh_history");
        Directory.CreateDirectory(Home);
        using (var file = File.Create(path))
        {
            file.SetLength(ReadableSecrets.MaxHistoryBytes + 1024);
            file.Seek(ReadableSecrets.MaxHistoryBytes + 10, SeekOrigin.Begin);
            file.Write(Encoding.UTF8.GetBytes($"\nexport TOKEN={_fake.GitHub()}\n"));
        }

        Readable().ShouldNotContain(f => f.RuleId == "SEC-HISTORY-ZSH", "the key lies past the cap");
    }

    [Fact]
    public void OnlySshKeysWithoutAPassphraseAreFoundByFileName()
    {
        PlantSsh("id_fake_nopass", "id_ed25519");
        PlantSsh("id_fake_encrypted", "id_work");
        PlantSsh("id_fake_pem_encrypted", "id_rsa_old");
        PlantSsh("id_fake_pem_plain", "id_rsa_plain");
        PlantSsh("fake_putty_none.ppk", "putty.ppk");
        PlantSsh("fake_putty_aes.ppk", "putty_safe.ppk");
        _tree.Write(Path.Combine(Home, ".ssh", "id_ed25519.pub"), "ssh-ed25519 AAAAfake fake@example.invalid\n");
        _tree.Write(Path.Combine(Home, ".ssh", "known_hosts"), "example.invalid ssh-ed25519 AAAAfake\n");

        var keys = Readable().Where(f => f.RuleId == "SEC-SSH-NOPASS").ToList();

        keys.Select(f => Path.GetFileName(f.Location.Path)).Order(StringComparer.Ordinal).ShouldBe(["id_ed25519", "id_rsa_plain", "putty.ppk"]);
        keys.ShouldAllBe(f => f.Severity == Severity.High && f.Guard!.Rule == "Read(~/.ssh/**)" && f.Fix.Contains("ssh-keygen -p"));
    }

    [Theory]
    [InlineData("id_fake_nopass", true)]
    [InlineData("id_fake_encrypted", false)]
    [InlineData("id_fake_pem_encrypted", false)]
    [InlineData("id_fake_pem_plain", true)]
    [InlineData("fake_putty_none.ppk", true)]
    [InlineData("fake_putty_aes.ppk", false)]
    [InlineData("id_fake_garbage", null)]
    public void TheKeyHeaderSaysWhetherThereIsAPassphrase(string fixture, bool? noPassphrase)
    {
        var bytes = Encoding.ASCII.GetBytes(Fixture(fixture));

        SshKeyHeader.HasNoPassphrase(bytes.AsSpan(0, Math.Min(200, bytes.Length))).ShouldBe(noPassphrase);
    }

    /// <summary>Hard rule 1: a chat log is never opened. The finding says the folder exists, and nothing more.</summary>
    [Fact]
    public void ChatLogsAreExistenceOnlyAndNeverOpened()
    {
        var key = _fake.Anthropic();
        var chat = Path.Combine(_tree.ClaudeDir, "projects", "C--work-fake", "session.jsonl");
        _tree.Write(chat, $"{{\"message\": \"my key is {key}\"}}\n");
        var codex = Path.Combine(_tree.Environment.CodexHome, "sessions", "2026", "10", "21", "rollout-fake.jsonl");
        _tree.Write(codex, $"{{\"key\": \"{key}\"}}\n");
        var reader = _tree.Reader();

        var result = _tree.ScanMachine(reader);

        var found = result.ReadableFindings.Where(f => f.RuleId.StartsWith("SEC-TRANSCRIPT-", StringComparison.Ordinal)).ToList();
        found.Select(f => f.RuleId).Order(StringComparer.Ordinal).ShouldBe(["SEC-TRANSCRIPT-CLAUDE", "SEC-TRANSCRIPT-CODEX"]);
        found.ShouldAllBe(f => f.Severity == Severity.Info && f.Location.Key == "chat history (not opened)" && f.Guard == null);
        reader.LookedAt.ShouldNotContain(p => p.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase));
        result.ReadableFilesChecked.ShouldNotContain(p => p.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase));
        SecretsAcceptanceTests.Strings(result).ShouldAllBe(s => !s.Contains(key, StringComparison.Ordinal));
    }

    [Fact]
    public void TheFixAddsOneDenyRuleToTheUserSettingsAndUndoGivesBackTheBytes()
    {
        Plant("aws-credentials", Path.Combine(Home, ".aws", "credentials"));
        var original = "{\n  \"model\": \"opus\"\n}\n";
        _tree.Write(UserSettings, original);
        var result = _tree.ScanMachine();
        var item = RiskEngine.Build(result).Items.Single(i => i.RuleId == "SEC-CREDFILE-AWS");

        var plan = FixPlanner.For(item, result.ClaudeCode.Model)!.Plan!;
        plan.Inserts.ShouldHaveSingleItem().ValueJson.ShouldBe("\"Read(~/.aws/credentials)\"");
        plan.FilePath.ShouldBe(UserSettings);

        var writer = new SettingsFixWriter(_tree.Environment, FixJournal.ForUser(_tree.Environment, _tree.Reader()), new Clock(Now));
        writer.Apply(plan).Status.ShouldBe(FixStatus.Applied);
        File.ReadAllText(Path.Combine(Home, ".aws", "credentials")).ShouldContain("aws_secret_access_key", customMessage: "the secret file itself is never touched");
        var after = Readable().Single(f => f.RuleId == "SEC-CREDFILE-AWS");
        after.Severity.ShouldBe(Severity.Medium);

        var rescanned = _tree.ScanMachine();
        FixPlanner.For(RiskEngine.Build(rescanned).Items.Single(i => i.RuleId == "SEC-CREDFILE-AWS"), rescanned.ClaudeCode.Model)!.Plan.ShouldBeNull("already blocked");

        writer.Undo(writer.Undoable().ShouldHaveSingleItem().Id).Status.ShouldBe(FixStatus.Undone);
        File.ReadAllText(UserSettings).ShouldBe(original);
    }

    /// <summary>F13.1 (Advisor): ~/.npmrc is one item, titled from the leak, with both actions and the fingerprint.</summary>
    [Fact]
    public void AKeyInNpmrcIsOneItemWithBothActionsAndItsFingerprint()
    {
        _tree.Write(UserSettings, "{}\n");
        var token = _fake.Npm();
        _tree.Write(Path.Combine(Home, ".npmrc"), $"//registry.npmjs.org/:_authToken={token}\n");
        var result = _tree.ScanMachine();

        var leak = result.SecretFindings.Single(f => f.RuleId == "SEC-npm-access-token");
        leak.Evidence!.ShouldContain("fingerprint", customMessage: "SecretFindings keep their contract");
        result.FoldedSecretFindings.ShouldHaveSingleItem().ShouldBe(leak);

        var items = RiskEngine.Build(result).Items.Where(i => i.Sources.Any(s => s.Location.Path.EndsWith(".npmrc", StringComparison.OrdinalIgnoreCase))).ToList();
        var item = items.ShouldHaveSingleItem();
        item.RuleId.ShouldBe("SEC-CREDFILE-NPM");
        item.Title.ShouldBe("A key is saved in ~/.npmrc");
        item.Severity.ShouldBe(Severity.High);
        item.WhatWeFound.ShouldContain(leak.Evidence!);
        item.WhatYouCanDo.ShouldStartWith("Change the key at its provider");
        item.WhatYouCanDo.ShouldContain("Read(~/.npmrc)");
        FixPlanner.For(item, result.ClaudeCode.Model)!.Plan!.Title.ShouldBe("Stop Claude Code reading this file");
        result.AllFindings.ShouldNotContain(f => f.RuleId == "SEC-npm-access-token");
        string.Join("\n", SecretsAcceptanceTests.Strings(result)).ShouldNotContain(token);
    }

    [Fact]
    public void AKeyAlsoFoundElsewhereIsNotFolded()
    {
        var token = _fake.Npm();
        _tree.Write(Path.Combine(Home, ".npmrc"), $"//registry.npmjs.org/:_authToken={token}\n");
        var project = _tree.Project();
        _tree.Write(Path.Combine(project, ".env"), $"NPM_TOKEN={token}\n");

        var result = _tree.ScanMachine(project);

        result.FoldedSecretFindings.ShouldBeEmpty("the same key in two places stays its own item");
        result.ReadableFindings.Single(f => f.RuleId == "SEC-CREDFILE-NPM").Title.ShouldBe("npm's sign-in token (~/.npmrc) can be read by AI agents");
    }

    [Fact]
    public void HistoryAndStoreBackedFilesGetNoOneClickFix()
    {
        _tree.Write(UserSettings, "{}\n");
        _tree.Write(Path.Combine(Home, ".bash_history"), $"export GITHUB_TOKEN={_fake.GitHub()}\n");
        Plant("docker-store.json", Path.Combine(Home, ".docker", "config.json"));
        var result = _tree.ScanMachine();
        var items = RiskEngine.Build(result).Items;

        FixPlanner.For(items.Single(i => i.RuleId == "SEC-HISTORY-BASH"), result.ClaudeCode.Model).ShouldBeNull();
        FixPlanner.For(items.Single(i => i.RuleId == "SEC-CREDFILE-DOCKER"), result.ClaudeCode.Model).ShouldBeNull();
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
