using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Formats;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;
using Ravionix.AIGuard.Core.Secrets;
using Ravionix.AIGuard.Core.Tests.Memory;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Fuzz;

/// <summary>
/// F22b: properties on top of M7a's "no unexpected exception". A planted fake secret is never shown unmasked by the
/// secret detector, the redactor, <see cref="PermissionText.Mask"/> or the MCP parser. Output stays bounded
/// (<see cref="DisplayText.Sanitize"/>, <see cref="CommandPatterns.Analyze"/>, <see cref="JsonInput"/>, the TOML and
/// YAML readers). <see cref="SafeFileReader"/> never returns more than its limit. Every fixture in the repository is a
/// seed. A broken property throws <see cref="FuzzPropertyException"/>, which the harness reports with the input.
/// .env, INI and shell-profile files have no parser of their own: they are read as text by the secret detector, so the
/// "env-ini" seed covers them.
/// </summary>
[Collection(RuleCachesTests.Collection)]
public sealed class PropertyFuzzTests : IDisposable
{
    // Through RuleCaches, like the app's own detectors, so FuzzHarness can let its matcher caches go in a long run.
    private static readonly Core.Memory.ResettableLazy<SecretDetector> Detector = Core.Memory.RuleCaches.Lazy(() => new SecretDetector(SecretRulePack.Embedded, new FixedFingerprintSalt(new byte[32])));

    private static readonly string[] Before = ["\n", " ", "=", "=\"", ": ", "\t", "(", ",", "'"];

    private static readonly string[] After = ["\n", " ", "\"", ")", ",", "\r\n", "'", ";"];

    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    [Fact]
    public void EnvAndIniTextNeverShowsAPlantedSecret()
    {
        var keys = new FakeSecrets(seed: 41);
        var seed = Encoding.UTF8.GetBytes(
            "# comment\r\n[section]\nname = value\nexport OPENAI_API_KEY=\"" + keys.OpenAi() + "\"\n" +
            "set GITHUB_TOKEN=" + keys.GitHub() + "\r\n$env:ANTHROPIC_API_KEY = '" + keys.Anthropic() + "'\n" +
            "aws_access_key_id = " + keys.Aws() + "\n; ini comment\nNEXT_PUBLIC_X=" + keys.Publishable() + "\n//registry.npmjs.org/:_authToken=" + keys.Npm() + "\n");

        var failures = FuzzHarness.Run("text", seed, TextProperties, FuzzLimits.Parser, seedValue: 41);

        failures.ShouldBeEmpty(FuzzHarness.Report(failures));
    }

    [Fact]
    public void McpParserMasksPlantedSecretsAtTheirSource()
    {
        var failures = FuzzHarness.Run("mcp", McpSeed(), McpProperties, FuzzLimits.Parser, seedValue: 42);

        failures.ShouldBeEmpty(FuzzHarness.Report(failures));
    }

    [Fact]
    public void FailuresBeyondTheCapAreCountedNotKept()
    {
        var failures = FuzzHarness.Run("cap", [1, 2, 3], _ => throw new FuzzPropertyException("always"), FuzzLimits.Parser, rounds: FuzzHarness.MaxFailuresKept + 50, truncations: false);

        var dropped = FuzzHarness.Rounds(FuzzHarness.MaxFailuresKept + 50) - FuzzHarness.MaxFailuresKept;
        failures.Count.ShouldBe(FuzzHarness.MaxFailuresKept + 1);
        failures[^1].ShouldBe($"cap: {dropped} more failing input(s), saved under artifacts/fuzz-crashers but not listed.");
    }

    [Fact]
    public void SafeFileReaderNeverReturnsMoreThanItsLimit()
    {
        var seed = new byte[700];
        new Random(43).NextBytes(seed);

        var failures = FuzzHarness.Run("reader", seed, bytes => ReaderProperties(_tree, bytes), FuzzLimits.Scanner, seedValue: 43, rounds: FuzzHarness.Rounds(40));

        failures.ShouldBeEmpty(FuzzHarness.Report(failures));
    }

    /// <summary>Every fixture file is a seed (whole and mutated) for the text properties and for its own format's parser.</summary>
    [Fact]
    public void EveryFixtureIsASeed()
    {
        var root = Path.Combine(AppContext.BaseDirectory, "Fixtures");
        var files = Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).Order(StringComparer.Ordinal).ToList();
        files.Count.ShouldBeGreaterThan(50);

        var failures = new List<string>();
        foreach (var file in files)
        {
            var bytes = File.ReadAllBytes(file);
            var extension = Path.GetExtension(file).ToLowerInvariant();
            Action<byte[]> target = extension switch
            {
                ".json" => JsonSeed,
                ".toml" => TomlSeed,
                ".yaml" or ".yml" => YamlSeed,
                _ => TextProperties,
            };

            var name = Path.GetRelativePath(root, file);
            failures.AddRange(FuzzHarness.Run("corpus", bytes, target, FuzzLimits.Parser, seedValue: name.Length, rounds: FuzzHarness.Rounds(12), truncations: false)
                .Select(f => $"{name}: {f}"));
        }

        failures.ShouldBeEmpty(FuzzHarness.Report(failures));
    }

    private static void JsonSeed(byte[] input)
    {
        TextProperties(input);
        McpProperties(input);
    }

    private static void TomlSeed(byte[] input)
    {
        TextProperties(input);
        FormatProperties(input, text => TomlReader.Parse(text));
    }

    private static void YamlSeed(byte[] input)
    {
        TextProperties(input);
        FormatProperties(input, text => YamlReader.Parse(text));
    }

    /// <summary>
    /// The detector, the redactor and the permission-text masker never show a fake key that was planted whole. Each key is
    /// set between separators so it is a key and not part of a longer word. Sanitized display text and command analysis
    /// stay bounded.
    /// </summary>
    internal static void TextProperties(byte[] input)
    {
        var random = new Random(BitConverter.ToInt32(SHA256.HashData(input)));
        var keys = new FakeSecrets(random.Next());
        string[] secrets = [keys.Anthropic(), keys.OpenAi(), keys.GitHub(), keys.Aws(), keys.Slack(), keys.Stripe(), keys.Npm()];

        foreach (var decoded in new[] { Encoding.UTF8.GetString(input), Encoding.Latin1.GetString(input) })
        {
            var text = Plant(decoded, secrets, random);

            var redacted = Detector.Value.Redact(text);
            Holds(redacted.Length <= (2 * text.Length) + 1024, $"Redact grew the text from {text.Length} to {redacted.Length} characters");
            var hits = Detector.Value.Scan(text);
            Holds(hits.Count <= 200, $"Scan returned {hits.Count} hits");
            foreach (var secret in secrets)
            {
                NoLeak(redacted, secret, "Redact");
                foreach (var hit in hits)
                {
                    NoLeak(hit.Masked, secret, "Scan");
                }
            }

            // PermissionText reads at most 4,000 characters, so the keys are planted inside that window.
            var rule = decoded.Length > 3000 ? decoded[..3000] : decoded;
            if (rule.Length > 0 && char.IsHighSurrogate(rule[^1]))
            {
                rule = rule[..^1];
            }

            rule = Plant(rule, secrets, random);

            var masked = PermissionText.Mask(rule, out _);
            Holds(masked.Length <= 9000, $"Mask returned {masked.Length} characters");
            foreach (var secret in secrets)
            {
                NoLeak(masked, secret, "PermissionText.Mask");
            }

            foreach (var max in new[] { 1, 16, DisplayText.DefaultMaxLength, 4000 })
            {
                var shown = DisplayText.Sanitize(decoded, max);
                Holds(shown.Length <= max + 11, $"Sanitize({max}) returned {shown.Length} characters");
                Holds(!DisplayText.ContainsInvisible(shown), $"Sanitize({max}) left an invisible character");
                Holds(PairedSurrogates(shown), $"Sanitize({max}) left a lone surrogate");
            }

            var words = decoded.Split(' ', 64, StringSplitOptions.None);
            foreach (var analysis in new[] { CommandPatterns.Analyze(decoded), CommandPatterns.Analyze(words[0], words[1..]) })
            {
                foreach (var part in new[] { analysis.DownloadAndRunWhat, analysis.CredentialWhat, analysis.UnpinnedPackage })
                {
                    Holds((part?.Length ?? 0) <= decoded.Length + 256, $"Analyze returned a {part?.Length}-character part for {decoded.Length} characters");
                }
            }
        }
    }

    /// <summary>
    /// JSON through <see cref="JsonInput"/>, then the MCP parser in both dialects. A planted key still whole in the input
    /// is masked at the point of reading in every value the parser keeps. Every other string (server and variable names,
    /// diagnostics) is safe after <see cref="SecretDetector.Redact(string?)"/>, which all report text passes through.
    /// Only a key that every copy of stands apart in the input is checked: a mutation that glues key characters onto
    /// it ("IIIghp_…") makes something no detector calls a key, and a fragment of a key is not checked here.
    /// </summary>
    internal static void McpProperties(byte[] input)
    {
        using (var value = JsonInput.ParseObjectOrValue(input, 64))
        {
        }

        using var parsed = JsonInput.ParseObject(input, 64);
        Holds((parsed.Error?.Length ?? 0) <= 2048, "JsonInput's error text is unbounded");
        if (!parsed.IsUsable || parsed.Document!.RootElement.ValueKind != JsonValueKind.Object || !parsed.Document.RootElement.TryGetProperty("mcpServers", out var servers))
        {
            return;
        }

        var planted = McpKeys.Where(s => StandsApart(input, Encoding.UTF8.GetBytes(s))).ToList();
        foreach (var (dialect, agent) in new[] { (McpDialect.ClaudeCode, AgentKind.ClaudeCode), (McpDialect.Generic, AgentKind.Cursor) })
        {
            var diagnostics = new List<ParseDiagnostic>();
            var result = McpServerParser.Parse(servers, McpOrigin.ProjectFile, new SettingsSource(ConfigScope.Project, @"C:\x\.mcp.json"), "/mcpServers", 50, diagnostics, dialect, agent);
            Holds(result.Count <= 50, $"{result.Count} servers past the limit of 50");

            foreach (var server in result)
            {
                var values = new List<(string Field, string? Text)> { ("command", server.Command), ("url", server.Url), ("headersHelper", server.HeadersHelper) };
                values.AddRange(server.Args.Select(a => ("args", (string?)a)));
                values.AddRange(server.Env.SelectMany(e => new[] { ("env", (string?)e.DisplayValue), ("env", e.InspectableValue) }));
                var everything = new List<string?>(values.Select(v => v.Text)) { server.Name, server.Key, server.CommandLine };
                everything.AddRange(server.Env.Select(e => e.Name));
                everything.AddRange(server.HeaderNames);
                everything.AddRange(server.AutoApprovedTools);
                everything.AddRange(diagnostics.SelectMany(d => new[] { d.Key, d.Detail }));

                foreach (var secret in planted)
                {
                    foreach (var (field, text) in values)
                    {
                        NoLeak(text, secret, $"MCP {dialect} {field}", fragments: false);
                    }

                    foreach (var text in everything)
                    {
                        NoLeak(Detector.Value.Redact(text), secret, $"MCP {dialect} after Redact", fragments: false);
                    }
                }
            }
        }
    }

    /// <summary>TOML and YAML: only <see cref="ConfigFormatException"/>, and the JSON tree is no bigger than the text allows.</summary>
    internal static void FormatProperties(byte[] input, Func<string, System.Text.Json.Nodes.JsonNode?> parse)
    {
        var text = Encoding.UTF8.GetString(input);
        try
        {
            var tree = parse(text)?.ToJsonString() ?? string.Empty;
            Holds(tree.Length <= (8 * text.Length) + 256, $"{text.Length} characters became a {tree.Length}-character tree");
        }
        catch (ConfigFormatException)
        {
        }
    }

    /// <summary>
    /// The file reader at, just under and just over each limit: a whole read is the file or TooLarge with nothing, a
    /// prefix read is never longer than the limit and says when it stopped early, and a stream is refused past the limit.
    /// </summary>
    internal static void ReaderProperties(FixtureTree tree, byte[] input)
    {
        var path = tree.WriteBytes(Path.Combine("fuzz", "input.bin"), input);
        var reader = tree.Reader();
        foreach (var max in new[] { 1, Math.Max(1, input.Length - 1), Math.Max(1, input.Length), input.Length + 1, 4096 })
        {
            var whole = reader.ReadAll(path, max);
            if (input.Length <= max)
            {
                Holds(whole.Status == ReadStatus.Ok && whole.Content.Span.SequenceEqual(input), $"ReadAll({max}) of {input.Length} bytes: {whole.Status}");
            }
            else
            {
                Holds(whole.Status == ReadStatus.TooLarge && whole.Content.IsEmpty, $"ReadAll({max}) of {input.Length} bytes: {whole.Status}, {whole.Content.Length} bytes");
            }

            var prefix = reader.ReadPrefix(path, max);
            Holds(prefix.Status == ReadStatus.Ok && prefix.Content.Length <= max, $"ReadPrefix({max}): {prefix.Status}, {prefix.Content.Length} bytes");
            Holds(prefix.Content.Span.SequenceEqual(input.AsSpan(0, Math.Min(max, input.Length))), $"ReadPrefix({max}) changed the bytes");
            Holds(prefix.Truncated == input.Length > max, $"ReadPrefix({max}) of {input.Length} bytes: Truncated {prefix.Truncated}");

            using var stream = reader.OpenStream(path, max, out var opened);
            Holds(input.Length > max ? stream is null && opened.Status == ReadStatus.TooLarge : stream is not null && opened.Status == ReadStatus.Ok, $"OpenStream({max}) of {input.Length} bytes: {opened.Status}");
        }
    }

    private static readonly string[] McpKeys = NewMcpKeys();

    private static string[] NewMcpKeys()
    {
        var keys = new FakeSecrets(seed: 42);
        return [keys.Anthropic(), keys.OpenAi(), keys.GitHub(), keys.Aws(), keys.Slack(), keys.Stripe(), keys.Npm()];
    }

    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    private static byte[] McpSeed()
    {
        var k = McpKeys;
        var seed = new Dictionary<string, object>
        {
            ["mcpServers"] = new Dictionary<string, object>
            {
                ["stdio"] = new Dictionary<string, object>
                {
                    ["command"] = "npx",
                    ["args"] = new[] { "-y", "some-server@1.2.3", "--token", k[0], "--api-key=" + k[1], k[2] },
                    ["env"] = new Dictionary<string, string> { ["OPENAI_API_KEY"] = k[1], ["AWS_ACCESS_KEY_ID"] = k[3], ["PLAIN"] = "${HOME}" },
                },
                ["remote"] = new Dictionary<string, object>
                {
                    ["type"] = "http",
                    ["url"] = "https://user:" + k[4] + "@mcp.example/sse",
                    ["headers"] = new Dictionary<string, string> { ["Authorization"] = "Bearer " + k[5] },
                },
                ["wrapped"] = new Dictionary<string, object> { ["command"] = "cmd /c set NPM_TOKEN=" + k[6] + " && node server.js" },
                ["generic"] = new Dictionary<string, object> { ["url"] = "https://mcp.example/" + k[2] },
            },
        };

        return JsonSerializer.SerializeToUtf8Bytes(seed, Indented);
    }

    /// <summary>Sets each key between separators at its own place in the original text, so no key lands inside another.</summary>
    private static string Plant(string text, string[] secrets, Random random)
    {
        var places = secrets.Select(secret =>
        {
            var at = random.Next(text.Length + 1);
            if (at > 0 && at < text.Length && char.IsLowSurrogate(text[at]))
            {
                at--;
            }

            return (At: at, Text: Before[random.Next(Before.Length)] + secret + After[random.Next(After.Length)]);
        }).OrderByDescending(p => p.At).ToList();

        var builder = new StringBuilder(text);
        foreach (var (at, planted) in places)
        {
            builder.Insert(at, planted);
        }

        return builder.ToString();
    }

    /// <summary>
    /// A key is shown when the text holds it whole, or any 16 characters of it past the first 8 (the prefix the masked
    /// form keeps) that the masked form cannot hold.
    /// </summary>
    private static void NoLeak(string? text, string secret, string where, bool fragments = true)
    {
        if (string.IsNullOrEmpty(text))
        {
            return;
        }

        Holds(!text.Contains(secret, StringComparison.Ordinal), $"{where} showed a planted key whole ({secret[..8]}…)");
        for (var i = 8; fragments && i + 16 <= secret.Length - 4; i += 4)
        {
            Holds(!text.Contains(secret.AsSpan(i, 16), StringComparison.Ordinal), $"{where} showed 16 characters of a planted key ({secret[..8]}… at {i})");
        }
    }

    /// <summary>True when the key is in the input and no copy of it has a key character (letter, digit, "_" or "-") beside it.</summary>
    private static bool StandsApart(byte[] input, byte[] key)
    {
        var found = false;
        for (var from = 0; from < input.Length;)
        {
            var at = input.AsSpan(from).IndexOf(key);
            if (at < 0)
            {
                break;
            }

            at += from;
            if ((at > 0 && IsKeyByte(input[at - 1])) || (at + key.Length < input.Length && IsKeyByte(input[at + key.Length])))
            {
                return false;
            }

            found = true;
            from = at + 1;
        }

        return found;

        static bool IsKeyByte(byte b) => char.IsAsciiLetterOrDigit((char)b) || b is (byte)'_' or (byte)'-';
    }

    private static bool PairedSurrogates(string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            if (char.IsHighSurrogate(text[i]) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                i++;
            }
            else if (char.IsSurrogate(text[i]))
            {
                return false;
            }
        }

        return true;
    }

    private static void Holds(bool condition, string message)
    {
        if (!condition)
        {
            throw new FuzzPropertyException(message);
        }
    }
}

/// <summary>A fuzz property that did not hold. The message says which; the harness adds the input.</summary>
public sealed class FuzzPropertyException(string message) : Exception(message)
{
}
