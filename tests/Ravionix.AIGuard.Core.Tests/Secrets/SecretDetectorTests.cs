using Ravionix.AIGuard.Core.Secrets;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Secrets;

public sealed class SecretDetectorTests
{
    private static readonly FixedFingerprintSalt Salt = new(Enumerable.Range(0, 32).Select(i => (byte)i).ToArray());

    private readonly SecretDetector _detector = new(SecretRulePack.Embedded, Salt);
    private readonly FakeSecrets _fake = new(seed: 42);

    public static TheoryData<string, string> Providers() => new()
    {
        { "anthropic", "anthropic-api-key" },
        { "openai", "openai-api-key" },
        { "github", "github-pat" },
        { "aws", "aws-access-token" },
        { "slack", "slack-bot-token" },
        { "stripe", "stripe-access-token" },
        { "npm", "npm-access-token" },
    };

    private string Make(string kind) => kind switch
    {
        "anthropic" => _fake.Anthropic(),
        "openai" => _fake.OpenAi(),
        "github" => _fake.GitHub(),
        "aws" => _fake.Aws(),
        "slack" => _fake.Slack(),
        "stripe" => _fake.Stripe(),
        _ => _fake.Npm(),
    };

    [Theory]
    [MemberData(nameof(Providers))]
    public void FindsEachProviderAndNeverReturnsTheValue(string kind, string rule)
    {
        var secret = Make(kind);

        var hit = _detector.Scan($"export SOME_VALUE=\"{secret}\"\n").Single(h => h.RuleId == rule);

        hit.Masked.ShouldNotContain(secret);
        hit.Masked.ShouldEndWith(secret[^4..]);
        hit.Masked.Length.ShouldBeLessThan(secret.Length);
        hit.Fingerprint.Length.ShouldBe(16);
        hit.Fingerprint.ShouldNotContain(secret[..8]);
        hit.Line.ShouldBe(1);
        hit.ChecksumFailed.ShouldBeFalse();
    }

    [Fact]
    public void AProviderRuleWinsOverTheGenericRuleForTheSameValue()
    {
        // Regression: the generic rule matched first and hid the provider rule for the same value.
        var token = _fake.GitHub();

        var hits = _detector.Scan($"GITHUB_PERSONAL_ACCESS_TOKEN = \"{token}\"");

        hits.Single().RuleId.ShouldBe("github-pat");
    }

    [Fact]
    public void GenericPasswordsAreFoundByAssignmentContext()
    {
        var password = _fake.Password();

        var hit = _detector.Scan($"DB_PASSWORD={password}").Single();

        hit.RuleId.ShouldBe("generic-api-key");
        hit.Masked.ShouldNotContain(password);
    }

    [Theory]
    [InlineData("API_KEY=${OPENAI_API_KEY}")]
    [InlineData("api_key: {{ secrets.token }}")]
    [InlineData("password = <your-password-here>")]
    [InlineData("TOKEN=xxxxxxxxxxxxxxxxxxxxxx")]
    [InlineData("api_key = \"changeme\"")]
    [InlineData("secret: $env:MY_SECRET")]
    [InlineData("just some prose about keys and tokens")]
    public void PlaceholdersAndReferencesAreNotSecrets(string text)
    {
        _detector.Scan(text).ShouldBeEmpty();
    }

    [Fact]
    public void LowEntropyLookalikesFailTheEntropyFloor()
    {
        _detector.Scan("token: " + "gh" + "p_" + new string('a', 36)).ShouldBeEmpty();
    }

    [Fact]
    public void GitHubChecksumSeparatesTokensFromPlaceholders()
    {
        var good = _fake.GitHub();
        var bad = _fake.GitHubBadChecksum();

        SecretDetector.GitHubChecksumFails(good).ShouldBeFalse();
        SecretDetector.GitHubChecksumFails(bad).ShouldBeTrue();
        _detector.Scan($"t={bad}").Single(h => h.RuleId == "github-pat").ChecksumFailed.ShouldBeTrue();
    }

    [Fact]
    public void Crc32MatchesTheStandardCheckValue()
    {
        // The CRC-32/ISO-HDLC check value for "123456789".
        SecretDetector.Crc32("123456789"u8).ShouldBe(0xCBF43926u);
    }

    [Fact]
    public void FingerprintsAreStableForOneSaltAndDifferAcrossSalts()
    {
        var secret = _fake.Anthropic();
        var other = new SecretDetector(SecretRulePack.Embedded, new FixedFingerprintSalt(new byte[32]));

        var a = _detector.Scan(secret).Single().Fingerprint;
        _detector.Scan($"x {secret} y").Single().Fingerprint.ShouldBe(a);
        other.Scan(secret).Single().Fingerprint.ShouldNotBe(a);
    }

    [Fact]
    public void PrivateKeysShowOnlyTheirHeader()
    {
        var body = string.Concat(Enumerable.Range(0, 20).Select(_ => _fake.Password()));
        var pem = "-----BEGIN RSA " + "PRIVATE KEY-----\n" + body + "\n-----END RSA " + "PRIVATE KEY-----";

        var hit = _detector.Scan(pem).Single(h => h.RuleId == "private-key");

        hit.Masked.ShouldStartWith("-----BEGIN RSA PRIVATE KEY-----"); // gitleaks:allow (fake test value)
        hit.Masked.ShouldNotContain(body[..20]);
    }

    /// <summary>
    /// F22b (found by fuzzing): the header is shown only in a standard form. Anything else written into it (here a key)
    /// is hidden with the body, because the private-key span also covers any other key inside it.
    /// </summary>
    [Fact]
    public void APrivateKeyHeaderIsShownOnlyInAStandardForm()
    {
        var body = string.Concat(Enumerable.Range(0, 20).Select(_ => _fake.Password()));
        var aws = _fake.Aws();
        var pem = "-----BEGIN " + aws + " RSA " + "PRIVATE KEY-----\nProc-Type: 4\n" + body + "\n-----END RSA " + "PRIVATE KEY-----";

        _detector.Redact(pem).ShouldNotContain(aws);
        _detector.Redact(pem.Replace("BEGIN ", "BEGIN(", StringComparison.Ordinal)).ShouldNotContain(aws, Case.Sensitive, "the redactor reads '(' as a space");
        _detector.Scan(pem).Single(h => h.RuleId == "private-key").Masked.ShouldBe("private key (body hidden)");

        foreach (var kind in new[] { "", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED " })
        {
            var standard = "-----BEGIN " + kind + "PRIVATE KEY-----\n" + body + "\n-----END " + kind + "PRIVATE KEY-----";
            _detector.Scan(standard).Single(h => h.RuleId == "private-key").Masked.ShouldStartWith("-----BEGIN " + kind + "PRIVATE KEY-----");
        }
    }

    /// <summary>
    /// F22b (found by fuzzing): display text shows a newline as "\u000A". A key next to one must still be masked by the
    /// last redaction pass and by the permission-text masker, although the escape's last digit touches the key.
    /// </summary>
    [Fact]
    public void KeysNextToEscapedControlCharactersAreStillMasked()
    {
        foreach (var key in new[] { _fake.Anthropic(), _fake.GitHub(), _fake.Aws(), _fake.Stripe() })
        {
            var shown = Ravionix.AIGuard.Core.Findings.DisplayText.Sanitize($"Bash(curl -H x\n{key}\n)", 4000);
            shown.ShouldContain(@"\u000A");

            _detector.Redact(shown).ShouldNotContain(key);
            _detector.Redact($@"a\U000E0041{key}\u0009b").ShouldNotContain(key);
            Ravionix.AIGuard.Core.Views.PermissionText.Mask($"Bash(echo\n{key}\t)", out var masked).ShouldNotContain(key);
            masked.ShouldBeTrue();
        }
    }

    /// <summary>F22b (found by fuzzing): an OpenAI key whose last character is "-" is found (local fix to the gitleaks rule).</summary>
    [Fact]
    public void AnOpenAiKeyEndingInADashIsFound()
    {
        var key = _fake.OpenAi()[..^1] + "-";

        foreach (var text in new[] { $"OPENAI_API_KEY={key}\n", $"x=\"{key}\"", $"k: '{key}'" })
        {
            _detector.Scan(text).ShouldContain(h => h.RuleId == "openai-api-key", text.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
            _detector.Redact(text).ShouldNotContain(key);
        }

        // Report text puts keys next to brackets; the redactor reads those as spaces (upstream's terminators do not).
        _detector.Redact($"Bash(curl -H {key})").ShouldNotContain(key);
    }

    /// <summary>
    /// F22b (found by fuzzing): gitleaks' global allow-list "(?i)^true|false|null$" let through any key containing
    /// "false" or ending in "null". The local fix groups the words, so only a bare true, false or null is allowed.
    /// </summary>
    [Fact]
    public void AKeyContainingFalseOrEndingInNullIsFound()
    {
        var stripe = _fake.Stripe();
        foreach (var key in new[] { stripe[..12] + "FAlse" + stripe[17..], stripe[..^4] + "NULL", stripe[..^4] + "null" })
        {
            var text = $"STRIPE_KEY={key}\n";
            _detector.Scan(text).ShouldContain(h => h.RuleId == "stripe-access-token", key);
            _detector.Redact(text).ShouldNotContain(key);
        }
    }

    /// <summary>
    /// F22b.1 (Advisor decision): upstream's entropy floor of 3 missed about 1 in 5,000 random AWS access key IDs (the
    /// long fuzz run planted 377). The local floor of 2 finds them; filler placeholders and AWS's documented example
    /// key stay quiet.
    /// </summary>
    [Fact]
    public void AnAwsKeyIdThatRepeatsCharactersIsFound()
    {
        var low = new List<string>();
        for (var seed = 0; low.Count < 40; seed++)
        {
            var key = new FakeSecrets(seed).Aws();
            if (SecretDetector.ShannonEntropy(key) < 3)
            {
                low.Add(key);
            }
        }

        foreach (var key in low)
        {
            var text = $"aws_access_key_id = {key}\n";
            _detector.Scan(text).ShouldContain(h => h.RuleId == "aws-access-token", key);
            _detector.Redact(text).ShouldNotContain(key);
        }

        foreach (var quiet in new[] { "AKIA" + "IOSFODNN7" + "EXAMPLE", "AKIA" + new string('X', 16), "ASIA" + new string('X', 16), "AKIA" + new string('2', 16) })
        {
            _detector.Scan($"aws_access_key_id = {quiet}\n").ShouldNotContain(h => h.RuleId == "aws-access-token", quiet);
        }
    }

    /// <summary>
    /// F22b.1: the AWS floor is the only entropy change. The other 220 rules keep upstream's floors: the hash is of their
    /// sorted "id=floor" lines in the pack converted from gitleaks v8.30.1 before the change.
    /// </summary>
    [Fact]
    public void OnlyTheAwsRuleHasALocalEntropyFloor()
    {
        var rules = SecretRulePack.Embedded.Rules;
        rules.Single(r => r.Id == "aws-access-token").Entropy.ShouldBe(2.0);

        var lines = rules.Where(r => r.Id != "aws-access-token")
            .Select(r => r.Id + "=" + (r.Entropy?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "none"))
            .Order(StringComparer.Ordinal)
            .ToList();
        lines.Count.ShouldBe(220);
        Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(string.Join("\n", lines))))
            .ShouldBe("103044839dba342f06ae52e9450ec353e03b9dda9efd58b13921544c55600df8");
    }

    [Fact]
    public void LineNumbersPointAtTheSecret()
    {
        var secret = _fake.Stripe();
        _detector.Scan($"# config\nNAME=app\n\nSTRIPE={secret}\n").Single().Line.ShouldBe(4);
    }

    [Fact]
    public void HostileInputIsScannedInBoundedTime()
    {
        var hostile = "api_key=" + string.Concat(Enumerable.Repeat("a=", 200_000)) + new string('-', 100_000);
        var watch = System.Diagnostics.Stopwatch.StartNew();

        Should.NotThrow(() => _detector.Scan(hostile));

        watch.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(20));
    }
}
