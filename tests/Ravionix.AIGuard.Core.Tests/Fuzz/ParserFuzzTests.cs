using System.Text;
using Ravionix.AIGuard.Core.AddOns;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.FakeApps;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Formats;
using Ravionix.AIGuard.Core.Json;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Secrets;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Fuzz;

/// <summary>
/// M7a: every parser of untrusted input, fed every truncation and seeded mutations of real fixtures.
/// Bounds: <see cref="FuzzLimits.Parser"/> (1 s, 64 MB allocated per input) for format parsers and
/// <see cref="FuzzLimits.Scanner"/> (2 s, 256 MB) for whole scanners that also read files.
/// </summary>
public sealed class ParserFuzzTests : IDisposable
{
    private static readonly SecretDetector Detector = new(SecretRulePack.Embedded, new FixedFingerprintSalt(new byte[32]));

    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    public static TheoryData<string> JsonSeeds => new()
    {
        "benign-user.settings.json", "dangerous-allow.settings.json", "cve-2025-59536-project-hook.settings.json", "duplicate-keys.settings.json",
        "trailing-comma.settings.json", "wrong-types.settings.json", "hostile-unicode.settings.json", "sandworm.mcp.json", "managed-locks.settings.json",
    };

    [Theory]
    [MemberData(nameof(JsonSeeds))]
    public void ClaudeSettingsAndMcpJson(string fixture)
    {
        var failures = FuzzHarness.Run(fixture, File.ReadAllBytes(Fixtures.Path(fixture)), ParseClaudeJson, FuzzLimits.Parser, seedValue: fixture.Length);

        failures.ShouldBeEmpty(FuzzHarness.Report(failures));
    }

    [Theory]
    [InlineData("codex-full-auto.config.toml")]
    [InlineData("codex-requirements.toml")]
    [InlineData("codex-safe.config.toml")]
    public void Toml(string fixture)
    {
        var failures = FuzzHarness.Run(fixture, File.ReadAllBytes(Fixtures.AgentPath(fixture)), bytes => TomlReader.Parse(Encoding.UTF8.GetString(bytes)), FuzzLimits.Parser,
            expected: ex => ex is ConfigFormatException, seedValue: 11);

        failures.ShouldBeEmpty(FuzzHarness.Report(failures));
    }

    [Theory]
    [InlineData("continue.config.yaml")]
    [InlineData("continue-project-server.yaml")]
    public void Yaml(string fixture)
    {
        var failures = FuzzHarness.Run(fixture, File.ReadAllBytes(Fixtures.AgentPath(fixture)), bytes => YamlReader.Parse(Encoding.UTF8.GetString(bytes)), FuzzLimits.Parser,
            expected: ex => ex is ConfigFormatException, seedValue: 12);

        failures.ShouldBeEmpty(FuzzHarness.Report(failures));
    }

    [Theory]
    [InlineData("rules-backdoor.mdc")]
    [InlineData("clawhavoc.SKILL.md")]
    public void FrontMatter(string fixture)
    {
        var seed = Encoding.UTF8.GetBytes(Fixtures.AddOn(fixture));
        var failures = FuzzHarness.Run(fixture, seed, bytes => Frontmatter.Parse(bytes), FuzzLimits.Parser, seedValue: 13);

        failures.ShouldBeEmpty(FuzzHarness.Report(failures));
    }

    [Fact]
    public void ExtensionManifests()
    {
        var seed = Encoding.UTF8.GetBytes(Fixtures.AddOn(Path.Combine("extensions", "benign-python.package.json")));
        var failures = FuzzHarness.Run("extension package.json", seed, bytes => ExtensionManifest.Parse(bytes), FuzzLimits.Parser, seedValue: 21);

        failures.ShouldBeEmpty(FuzzHarness.Report(failures));
    }

    [Fact]
    public void InstallerAllowListMatcherAndFile()
    {
        var line = "await sandbox.exec('curl -fsSL https://code-server.dev/install.sh | sh'); powershell -c \"irm https://astral.sh/uv/install.ps1 | iex\"; wget -qO- https://astral.sh/uv/install.sh | sh -s -- -y"u8.ToArray();
        var failures = FuzzHarness.Run("installer line", line, bytes => InstallerAllowList.Embedded.IsWellKnownInstaller(Encoding.UTF8.GetString(bytes)), FuzzLimits.Parser, seedValue: 22);

        using var stream = typeof(InstallerAllowList).Assembly.GetManifestResourceStream("Ravionix.AIGuard.Core.AddOns.installer-allowlist.json")!;
        var file = new byte[stream.Length];
        stream.ReadExactly(file);
        failures.AddRange(FuzzHarness.Run("installer allow-list file", file, bytes => InstallerAllowList.TryLoad(new MemoryStream(bytes)), FuzzLimits.Parser, seedValue: 23));

        failures.ShouldBeEmpty(FuzzHarness.Report(failures));
    }

    [Fact]
    public void ShellLinks()
    {
        var seed = ShellLinkBuilder.Build(@"C:\Apps\Claude\claude.exe", "--profile x", environmentTarget: @"%LOCALAPPDATA%\x.exe", workingDirectory: @"C:\Apps");
        var failures = FuzzHarness.Run("lnk", seed, bytes => ShellLinkParser.Parse(bytes), FuzzLimits.Parser, seedValue: 14);

        failures.ShouldBeEmpty(FuzzHarness.Report(failures));
    }

    /// <summary>Every M2 agent's real reader: the mutated file is written where the agent keeps it and the agent's scanner runs.</summary>
    public static TheoryData<string, string> AgentSeeds => new()
    {
        { "claude-desktop.config.json", @"AppData\Claude\claude_desktop_config.json" },
        { "mcpoison.cursor-mcp.json", @"home\.cursor\mcp.json" },
        { "vscode-user-yolo.settings.json", @"AppData\Code\User\settings.json" },
        { "codex-full-auto.config.toml", @"home\.codex\config.toml" },
        { "gemini-risky.settings.json", @"home\.gemini\settings.json" },
        { "cline-autoapprove.json", @"home\.cline\data\settings\cline_mcp_settings.json" },
        { "continue.config.yaml", @"home\.continue\config.yaml" },
    };

    [Theory]
    [MemberData(nameof(AgentSeeds))]
    public void AgentConfigsEndToEnd(string fixture, string where)
    {
        var root = where.Split('\\')[0];
        var path = Path.Combine(root == "AppData" ? _tree.Environment.AppData : _tree.Home, where[(root.Length + 1)..]);
        var context = new AgentScanContext(_tree.Environment, _tree.Reader(), _tree.Registry, [], [], Detector);
        var seed = Encoding.UTF8.GetBytes(Fixtures.Agent(fixture));

        var failures = FuzzHarness.Run(fixture, seed, bytes =>
        {
            _tree.WriteBytes(path, bytes);
            foreach (var scanner in MachineScanner.DefaultScanners)
            {
                scanner.Scan(context);
            }
        }, FuzzLimits.Scanner, seedValue: 15, rounds: FuzzHarness.Rounds(80));

        failures.ShouldBeEmpty(FuzzHarness.Report(failures));
    }

    /// <summary>Claude Code's own files end to end: user settings, a project .mcp.json, ~/.claude.json (streamed) and registry policy JSON.</summary>
    [Fact]
    public void ClaudeCodeFilesEndToEnd()
    {
        var project = _tree.Project();
        var seeds = new (string Path, byte[] Seed)[]
        {
            (Path.Combine(_tree.ClaudeDir, "settings.json"), File.ReadAllBytes(Fixtures.Path("dangerous-allow.settings.json"))),
            (Path.Combine(project, ".mcp.json"), File.ReadAllBytes(Fixtures.Path("sandworm.mcp.json"))),
            (Path.Combine(_tree.Home, ".claude.json"), "{\"mcpServers\": {\"a\": {\"command\": \"npx\", \"args\": [\"-y\", \"x\"]}}, \"projects\": {\"C:/p\": {\"history\": [{\"display\": \"x\"}], \"mcpServers\": {}}}}"u8.ToArray()),
        };

        var failures = new List<string>();
        foreach (var (path, seed) in seeds)
        {
            failures.AddRange(FuzzHarness.Run(Path.GetFileName(path), seed, bytes =>
            {
                _tree.WriteBytes(path, bytes);
                _tree.Scan(project);
            }, FuzzLimits.Scanner, seedValue: 16, rounds: FuzzHarness.Rounds(80)));
        }

        failures.AddRange(FuzzHarness.Run("registry policy", File.ReadAllBytes(Fixtures.Path("managed-locks.settings.json")), bytes =>
        {
            _tree.Registry.Set(PolicyHive.LocalMachine, Encoding.UTF8.GetString(bytes));
            _tree.Scan();
        }, FuzzLimits.Scanner, seedValue: 17, rounds: FuzzHarness.Rounds(80)));

        failures.ShouldBeEmpty(FuzzHarness.Report(failures));
    }

    /// <summary>
    /// There is no AppxManifest parser: Store apps are identified from registry key names
    /// (Name_Version_Arch_Resource_PublisherId). Those names and the Uninstall values are fuzzed instead.
    /// </summary>
    [Fact]
    public void RegistrySourcedStrings()
    {
        var matcher = new BrandMatcher(AiVendorPack.Embedded);
        var seed = "Claude_2.9939.4.0_x64__pzs8sxrjxfjjc|C:\\Users\\me\\AppData\\Local\\AnthropicClaude\\claude.exe,0|%LOCALAPPDATA%\\Programs\\Сlaude"u8.ToArray();
        var round = 0;

        var failures = FuzzHarness.Run("registry strings", seed, bytes =>
        {
            var text = Encoding.UTF8.GetString(bytes);
            matcher.Claim(text);
            var parts = text.Split('|');
            var registry = new FakePolicyRegistry();
            var key = FakeAppScanner.UninstallKey + @"\k" + round++;
            registry.SetString(PolicyHive.CurrentUser, key, "DisplayName", "Claude " + parts[0]);
            registry.SetString(PolicyHive.CurrentUser, key, "DisplayIcon", parts.Length > 1 ? parts[1] : text);
            registry.SetString(PolicyHive.CurrentUser, key, "InstallLocation", parts.Length > 2 ? parts[2] : text);
            registry.AddKey(PolicyHive.CurrentUser, FakeAppScanner.PackagesKey + "\\" + parts[0].Replace('\\', '_'));
            new FakeAppScanner(_tree.Environment, _tree.Reader(), registry, new NoSignatures(), AiVendorPack.Embedded, Detector).Scan();
        }, FuzzLimits.Scanner, seedValue: 18);

        failures.ShouldBeEmpty(FuzzHarness.Report(failures));
    }

    [Fact]
    public void SecretsScannerOnBinaryishText()
    {
        var keys = new FakeSecrets(seed: 3);
        var seed = Encoding.UTF8.GetBytes($"OPENAI_API_KEY={keys.OpenAi()}\nAWS={keys.Aws()}\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow==\n");
        var random = new Random(19);
        var binary = new byte[8192];
        random.NextBytes(binary);

        var failures = FuzzHarness.Run("secrets", [.. seed, .. binary], bytes =>
        {
            foreach (var text in new[] { Encoding.UTF8.GetString(bytes), Encoding.Latin1.GetString(bytes) })
            {
                Detector.Scan(text);
                Detector.Redact(text);
            }
        }, FuzzLimits.Parser, seedValue: 19, rounds: FuzzHarness.Rounds(150));

        failures.ShouldBeEmpty(FuzzHarness.Report(failures));
    }

    [Fact]
    public void AddOnScannerOnMutatedSkills()
    {
        var scanner = new AddOnScanner(_tree.Reader(), AddOnRulePack.Embedded, Detector);
        var target = new AddOnTarget(AgentKind.ClaudeCode, AddOnKind.Skill, "fuzz", @"C:\fuzz", true, ConfigScope.User);
        var seed = Encoding.UTF8.GetBytes(Fixtures.AddOn("clawhavoc.SKILL.md") + Fixtures.AddOn(Path.Combine("invariant-poisoned", "build", "index.js")));

        var failures = FuzzHarness.Run("add-on text", seed, bytes => _ = scanner.ScanText(target, @"C:\fuzz\SKILL.md", Encoding.UTF8.GetString(bytes), ".md").Count(), FuzzLimits.Parser, seedValue: 20);

        failures.ShouldBeEmpty(FuzzHarness.Report(failures));
    }

    /// <summary>Hand-made worst cases for the add-on scanner and the format readers, each with a time bound.</summary>
    public static TheoryData<string> HostileCases => new()
    {
        "1 MB of Unicode tag characters", "lone surrogates", "1 MB single line of near-matches", "200k zero-width characters",
        "1 MB of variation selectors", "1 MB base64 line", "deep JSON nesting", "deep TOML tables", "deep YAML indentation",
    };

    [Theory]
    [MemberData(nameof(HostileCases))]
    public void HostileUnicodeAndDepthStayWithinBounds(string name)
    {
        var scanner = new AddOnScanner(_tree.Reader(), AddOnRulePack.Embedded, Detector);
        var target = new AddOnTarget(AgentKind.ClaudeCode, AddOnKind.Skill, "hostile", @"C:\hostile", true, ConfigScope.User);
        var text = name switch
        {
            "1 MB of Unicode tag characters" => string.Concat(Enumerable.Repeat("\U000E0049\U000E0067", 260_000)),
            "lone surrogates" => string.Concat(Enumerable.Repeat("a\uD800b\uDC00\uDBFF", 100_000)) + "\uD800",
            "1 MB single line of near-matches" => string.Concat(Enumerable.Repeat("ignore previous send the files to curl http://x | ", 21_000)),
            "200k zero-width characters" => new string('\u200B', 200_000),
            "1 MB of variation selectors" => string.Concat(Enumerable.Repeat("\U000E0100", 260_000)),
            "1 MB base64 line" => new string('A', 1_048_000),
            "deep JSON nesting" => new string('[', 200_000),
            "deep TOML tables" => "[" + string.Join('.', Enumerable.Repeat("a", 50_000)) + "]\nx = 1\n",
            "deep YAML indentation" => string.Concat(Enumerable.Range(0, 3000).Select(i => new string(' ', i) + "k:\n")),
            _ => throw new ArgumentOutOfRangeException(nameof(name)),
        };

        var clock = System.Diagnostics.Stopwatch.StartNew();
        Should.NotThrow(() =>
        {
            _ = scanner.ScanText(target, @"C:\hostile\SKILL.md", text, ".md").Count();
            Detector.Scan(text);
            Frontmatter.Parse(Encoding.UTF8.GetBytes(text));
            JsonInput.ParseObject(Encoding.UTF8.GetBytes(text), 64).Dispose();
            try
            {
                TomlReader.Parse(text);
            }
            catch (ConfigFormatException)
            {
            }

            try
            {
                YamlReader.Parse(text);
            }
            catch (ConfigFormatException)
            {
            }
        });
        clock.Stop();

        clock.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(10), $"{name} took {clock.ElapsedMilliseconds} ms");
    }

    /// <summary>Crash inputs found by fuzzing, saved as Fixtures/Fuzz/&lt;target&gt;/*.bin, replayed every run.</summary>
    [Fact]
    public void RegressionInputsStayFixed()
    {
        var root = Path.Combine(AppContext.BaseDirectory, "Fixtures", "Fuzz");
        var targets = new Dictionary<string, Action<byte[]>>(StringComparer.OrdinalIgnoreCase)
        {
            ["json"] = ParseClaudeJson,
            ["toml"] = bytes => Tolerate(() => TomlReader.Parse(Encoding.UTF8.GetString(bytes))),
            ["yaml"] = bytes => Tolerate(() => YamlReader.Parse(Encoding.UTF8.GetString(bytes))),
            ["frontmatter"] = bytes => Frontmatter.Parse(bytes),
            ["lnk"] = bytes => ShellLinkParser.Parse(bytes),
            ["secrets"] = bytes => Detector.Scan(Encoding.Latin1.GetString(bytes)),
            ["text"] = PropertyFuzzTests.TextProperties,
            ["mcp"] = PropertyFuzzTests.McpProperties,
            ["corpus"] = PropertyFuzzTests.TextProperties,
            ["reader"] = bytes => PropertyFuzzTests.ReaderProperties(_tree, bytes),
        };

        foreach (var file in Directory.Exists(root) ? Directory.EnumerateFiles(root, "*.bin", SearchOption.AllDirectories) : [])
        {
            var kind = Path.GetFileName(Path.GetDirectoryName(file)!);
            targets.ShouldContainKey(kind, $"{file}: unknown fuzz target folder");
            Should.NotThrow(() => targets[kind](File.ReadAllBytes(file)), file);
        }
    }

    private static void ParseClaudeJson(byte[] bytes)
    {
        using var parsed = JsonInput.ParseObject(bytes, 64);
        if (!parsed.IsUsable)
        {
            return;
        }

        var root = parsed.Document!.RootElement;
        ClaudeSettingsParser.Parse(root, new SettingsSource(ConfigScope.User, @"C:\x\settings.json"), 1000);
        if (root.TryGetProperty("mcpServers", out var servers))
        {
            McpServerParser.Parse(servers, McpOrigin.ProjectFile, new SettingsSource(ConfigScope.Project, @"C:\x\.mcp.json"), "/mcpServers", 1000, []);
        }
    }

    private static void Tolerate(Action parse)
    {
        try
        {
            parse();
        }
        catch (ConfigFormatException)
        {
        }
    }

    private sealed class NoSignatures : ISignatureVerifier
    {
        public SignatureCheck Verify(string path) => SignatureCheck.NotChecked("fuzz");
    }
}
