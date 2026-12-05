using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Text;

namespace Ravionix.AIGuard.Core.Secrets;

/// <summary>
/// One secret found. It holds no secret: <see cref="Masked"/> is provider prefix + last four, and
/// <see cref="Fingerprint"/> is a salted HMAC that lets an "ignore this" list recognise the same value
/// later without storing it (promise 2).
/// </summary>
public sealed record SecretHit(
    string RuleId,
    string Provider,
    string Masked,
    string Fingerprint,
    int Line,
    bool ChecksumFailed)
{
    /// <summary>
    /// The name it is assigned to on its line ("CLERK_SECRET_KEY"), when there is one (F8.2a). A name, never
    /// a value.
    /// </summary>
    public string? Variable { get; init; }

    /// <summary>A public, documented key prefix such as "sk_test_", "sk_live_" or "sk-ant-"; never more of the value.</summary>
    public string? Prefix { get; init; }

    /// <summary>A test-mode key: real, but for a test instance.</summary>
    public bool TestMode => Prefix is "sk_test_" or "rk_test_";

    /// <summary>A live production key (Anthropic, or a live sk_/rk_ key).</summary>
    public bool Live => Prefix is "sk_live_" or "rk_live_" or "sk-ant-";
}

/// <summary>Supplies the per-install salt for fingerprints.</summary>
public interface IFingerprintSalt
{
    ReadOnlySpan<byte> Salt { get; }
}

/// <summary>A salt held in memory. Tests use it; the apps use <see cref="FileFingerprintSalt"/>.</summary>
public sealed class FixedFingerprintSalt(byte[] salt) : IFingerprintSalt
{
    private readonly byte[] _salt = salt ?? throw new ArgumentNullException(nameof(salt));

    public ReadOnlySpan<byte> Salt => _salt;

    public static FixedFingerprintSalt Random() => new(RandomNumberGenerator.GetBytes(32));
}

/// <summary>
/// The per-install salt, kept in the product's own folder under %LOCALAPPDATA% (never in a scanned
/// location). Created on first use from the OS random generator.
/// </summary>
public sealed class FileFingerprintSalt : IFingerprintSalt
{
    private readonly byte[] _salt;

    public FileFingerprintSalt(string folder)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(folder);
        var path = Path.Combine(folder, "fingerprint.salt");

        try
        {
            if (File.Exists(path) && new FileInfo(path).Length == 32)
            {
                _salt = File.ReadAllBytes(path);
                return;
            }

            _salt = RandomNumberGenerator.GetBytes(32);
            Directory.CreateDirectory(folder);
            File.WriteAllBytes(path, _salt);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Fingerprints then differ between runs, which only weakens "ignore" lists, never masking.
            _salt = RandomNumberGenerator.GetBytes(32);
        }
    }

    public ReadOnlySpan<byte> Salt => _salt;
}

/// <summary>
/// Finds secrets in text the way gitleaks does, minus the network: keyword prefilter, provider
/// pattern, entropy floor, allow-lists, plus GitHub's built-in token checksum checked offline.
/// <para>
/// The raw value exists only inside <see cref="Scan"/>: it is masked and fingerprinted where it is
/// found and never stored, returned, logged or put in an exception. A pattern that times out is
/// abandoned for that text, and the timeout exception (which carries the input) is not let out.
/// </para>
/// </summary>
public sealed class SecretDetector(SecretRulePack pack, IFingerprintSalt salt)
{
    private const int MaxHitsPerText = 200;

    private static readonly string[] GitHubChecksumPrefixes = ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"];

    /// <summary>The private-key headers shown as they are; any other header is hidden with the body.</summary>
    private static readonly HashSet<string> StandardKeyHeaders = new(
        new[] { "", "RSA ", "DSA ", "EC ", "OPENSSH ", "ENCRYPTED ", "PGP " }.SelectMany(kind => new[] { $"-----BEGIN {kind}PRIVATE KEY-----", $"-----BEGIN {kind}PRIVATE KEY BLOCK-----" }),
        StringComparer.Ordinal);

    private readonly SecretRulePack _pack = pack ?? throw new ArgumentNullException(nameof(pack));
    private readonly IFingerprintSalt _salt = salt ?? throw new ArgumentNullException(nameof(salt));

    /// <summary>Rules that timed out on some input during this scan. Reported, never thrown.</summary>
    public int Timeouts { get; private set; }

    public IReadOnlyList<SecretHit> Scan(string text)
    {
        var hits = Matches(text)
            .Select(m => (Match: m, Variable: VariableBefore(text, m.Secret.Index), Prefix: KnownPrefix(m.Secret.Value)))
            .Where(m => !Publishable(m.Variable, m.Prefix))
            .Select(m => new SecretHit(
                m.Match.Rule.Id,
                Provider(m.Match.Rule.Id),
                Mask(m.Match.Rule.Id, m.Match.Secret.Value),
                Fingerprint(m.Match.Rule.Id, m.Match.Secret.Value),
                LineOf(text, m.Match.Secret.Index),
                GitHubChecksumFails(m.Match.Secret.Value))
            {
                Variable = m.Variable,
                Prefix = m.Prefix,
            })
            .ToList();

        // A secret matched by a provider rule and by the generic rule is reported once, by the provider.
        return hits
            .GroupBy(h => (h.Line, Tail: h.Masked.Length >= 4 ? h.Masked[^4..] : h.Masked))
            .Select(g => g.OrderBy(h => h.RuleId == "generic-api-key" ? 1 : 0).First())
            .ToList();
    }

    private static readonly string[] KnownPrefixes = ["sk_test_", "sk_live_", "rk_test_", "rk_live_", "pk_test_", "pk_live_", "sk-ant-"];

    /// <summary>
    /// Publishable keys are public by design (F8.2a): Stripe and Clerk pk_ keys, and anything a front end
    /// exposes as NEXT_PUBLIC_*. They are not leaked keys.
    /// </summary>
    private static bool Publishable(string? variable, string? prefix) =>
        prefix is "pk_test_" or "pk_live_" || variable?.StartsWith("NEXT_PUBLIC_", StringComparison.OrdinalIgnoreCase) == true;

    private static string? KnownPrefix(string value) =>
        KnownPrefixes.FirstOrDefault(p => value.StartsWith(p, StringComparison.Ordinal));

    /// <summary>"NAME" from "NAME=", "export NAME=", "NAME: " or "NAME = \"" just before the value on its line.</summary>
    private static string? VariableBefore(string text, int index)
    {
        if (index <= 0)
        {
            return null;
        }

        var start = text.LastIndexOf('\n', index - 1) + 1;
        if (start >= index || index - start > 256)
        {
            return null;
        }

        try
        {
            var match = System.Text.RegularExpressions.Regex.Match(text[start..index], @"(?:^|\s)(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{0,63})\s*[=:]\s*[""']?\s*$", System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50));
            return match.Success ? match.Groups[1].Value : null;
        }
        catch (System.Text.RegularExpressions.RegexMatchTimeoutException)
        {
            // The exception carries the input; it is not let out (see the class remarks).
            return null;
        }
    }

    /// <summary>The length of a <see cref="DisplayText"/> escape (\uXXXX or \UXXXXXXXX) at <paramref name="i"/>, or 0.</summary>
    private static int EscapeLength(string text, int i)
    {
        var digits = i + 1 < text.Length ? text[i + 1] switch { 'u' => 4, 'U' => 8, _ => 0 } : 0;
        if (digits == 0 || i + 2 + digits > text.Length)
        {
            return 0;
        }

        for (var j = i + 2; j < i + 2 + digits; j++)
        {
            if (!char.IsAsciiHexDigit(text[j]))
            {
                return 0;
            }
        }

        return 2 + digits;
    }

    /// <summary>
    /// Returns <paramref name="text"/> with every secret replaced by its masked form. Used as a last
    /// pass over all report text, so a key that reaches a finding by any route (a permission rule, a
    /// command argument, a package name) is masked before anything is shown or written.
    /// </summary>
    public string Redact(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text ?? string.Empty;
        }

        // Provider patterns expect a key to end at a quote, a space or the end of the text. Report text
        // also puts keys next to ':', '(' or ',' ("name: command", "Bash(curl ...)"), so match against a
        // copy with that punctuation turned into spaces. Lengths are unchanged, so positions line up.
        // F22b (found by fuzzing): display text writes control and invisible characters as \uXXXX or \UXXXXXXXX, and the
        // escape's last hex digit would touch a key beside it. The whole escape becomes spaces in the copy too.
        var separated = string.Create(text.Length, text, static (span, source) =>
        {
            for (var i = 0; i < source.Length; i++)
            {
                var escape = source[i] == '\\' ? EscapeLength(source, i) : 0;
                if (escape > 0)
                {
                    span.Slice(i, escape).Fill(' ');
                    i += escape - 1;
                    continue;
                }

                span[i] = source[i] is ':' or ',' or '(' or ')' or '[' or ']' or '{' or '}' or '|' or '<' or '>' or '/' or '\\' or '@' ? ' ' : source[i];
            }
        });

        var spans = Matches(separated)
            .Concat(ReferenceEquals(separated, text) ? [] : Matches(text))
            .Select(m => (Start: m.Secret.Index, m.Secret.Length, Masked: Mask(m.Rule.Id, m.Secret.Value)))
            .OrderBy(s => s.Start)
            .ToList();

        if (spans.Count == 0)
        {
            return text;
        }

        var builder = new StringBuilder(text.Length);
        var position = 0;
        foreach (var (start, length, masked) in spans)
        {
            if (start < position)
            {
                continue; // overlaps a span already masked
            }

            builder.Append(text, position, start - position).Append(masked);
            position = start + length;
        }

        return builder.Append(text, position, text.Length - position).ToString();
    }

    private List<(SecretRule Rule, Group Secret)> Matches(string? text)
    {
        var found = new List<(SecretRule, Group)>();
        if (string.IsNullOrEmpty(text))
        {
            return found;
        }

        var lower = text.ToLowerInvariant();
        var seen = new HashSet<(string, string, int)>();

        foreach (var rule in _pack.Rules)
        {
            if (rule.Keywords.Count > 0 && !rule.Keywords.Any(k => lower.Contains(k, StringComparison.Ordinal)))
            {
                continue;
            }

            try
            {
                foreach (Match match in rule.Regex.Matches(text))
                {
                    if (found.Count >= MaxHitsPerText)
                    {
                        return found;
                    }

                    var secret = SecretOf(match, rule);
                    if (secret is null || !Passes(rule, secret, match, text))
                    {
                        continue;
                    }

                    // Keyed by rule too, so a generic match cannot hide a provider match on the same value.
                    if (seen.Add((rule.Id, secret.Value, secret.Index)))
                    {
                        found.Add((rule, secret));
                    }
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // The exception carries the input text; it must not escape.
                Timeouts++;
            }
        }

        return found;
    }

    /// <summary>A copy of the finding with every text field passed through <see cref="Redact"/>.</summary>
    public Finding Redact(Finding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);
        return finding with
        {
            Title = Redact(finding.Title),
            Evidence = finding.Evidence is null ? null : Redact(finding.Evidence),
            Why = Redact(finding.Why),
            Background = finding.Background is null ? null : Redact(finding.Background),
            Fix = Redact(finding.Fix),
            Location = finding.Location with { Key = finding.Location.Key is null ? null : Redact(finding.Location.Key) },
            RelatedLocations = finding.RelatedLocations.Select(l => l with { Key = l.Key is null ? null : Redact(l.Key) }).ToList(),
            Guard = finding.Guard is null ? null : finding.Guard with
            {
                Rule = Redact(finding.Guard.Rule),
                Where = finding.Guard.Where is null ? null : Redact(finding.Guard.Where),
            },
        };
    }

    private static Group? SecretOf(Match match, SecretRule rule)
    {
        if (rule.SecretGroup is { } index && index < match.Groups.Count && match.Groups[index].Success)
        {
            return match.Groups[index];
        }

        // gitleaks: the first capture group that matched, else the whole match.
        for (var i = 1; i < match.Groups.Count; i++)
        {
            if (match.Groups[i].Success && match.Groups[i].Length > 0)
            {
                return match.Groups[i];
            }
        }

        return match.Length > 0 ? match : null;
    }

    private bool Passes(SecretRule rule, Group secret, Match match, string text)
    {
        var value = secret.Value;

        if (rule.Entropy is { } floor && ShannonEntropy(value) < floor)
        {
            return false;
        }

        var lowerValue = value.ToLowerInvariant();
        if (_pack.GlobalStopwords.Any(s => lowerValue.Contains(s, StringComparison.Ordinal))
            || _pack.GlobalAllowRegexes.Any(r => SafeIsMatch(r, value)))
        {
            return false;
        }

        foreach (var allow in rule.Allowlists)
        {
            var target = allow.Target switch
            {
                AllowTarget.Match => match.Value,
                AllowTarget.Line => LineText(text, match.Index),
                _ => value,
            };

            if (allow.Regexes.Any(r => SafeIsMatch(r, target)) || allow.Stopwords.Any(s => lowerValue.Contains(s, StringComparison.Ordinal)))
            {
                return false;
            }
        }

        // Template references are not secrets: ${TOKEN}, {{ token }}, <your-key>, $env:KEY.
        return !(value.Contains("${", StringComparison.Ordinal) || value.Contains("{{", StringComparison.Ordinal)
            || value.StartsWith('<') || value.StartsWith("$env:", StringComparison.OrdinalIgnoreCase) || value.StartsWith('%'));
    }

    private bool SafeIsMatch(Regex regex, string input)
    {
        try
        {
            return regex.IsMatch(input);
        }
        catch (RegexMatchTimeoutException)
        {
            Timeouts++;
            return false;
        }
    }

    /// <summary>Shannon entropy over characters, as gitleaks computes it.</summary>
    internal static double ShannonEntropy(string value) => EntropyCalculator.Measure(Encoding.UTF8.GetBytes(value)).Value;

    /// <summary>
    /// GitHub classic tokens end in a 6-character base62 CRC32 checksum, so a value that fails it is a
    /// placeholder or test string, not a live token (github.blog, "Behind GitHub's new authentication
    /// token formats"). GitHub does not publish the exact input and alphabet order, so the token passes
    /// if any of the plausible variants matches; a random string matches one by chance with
    /// probability about 4 in 57 billion, so precision is kept and a real token is never downgraded.
    /// </summary>
    internal static bool GitHubChecksumFails(string token)
    {
        var prefix = GitHubChecksumPrefixes.FirstOrDefault(p => token.StartsWith(p, StringComparison.Ordinal));
        if (prefix is null || token.Length != 40)
        {
            return false;
        }

        var body = token[4..34];
        var checksum = token[34..];

        foreach (var data in new[] { body, token[..34] })
        {
            var crc = Crc32(Encoding.ASCII.GetBytes(data));
            foreach (var alphabet in new[] { "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ" })
            {
                if (string.Equals(Base62(crc, alphabet), checksum, StringComparison.Ordinal))
                {
                    return false;
                }
            }
        }

        return true;
    }

    /// <summary>CRC-32 (IEEE 802.3, reflected, polynomial 0xEDB88320), as zlib and Go's hash/crc32 compute it.</summary>
    internal static uint Crc32(ReadOnlySpan<byte> data)
    {
        var crc = 0xFFFFFFFFu;
        foreach (var b in data)
        {
            crc ^= b;
            for (var bit = 0; bit < 8; bit++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320u : crc >> 1;
            }
        }

        return ~crc;
    }

    internal static string Base62(uint value, string alphabet)
    {
        var chars = new char[6];
        for (var i = 5; i >= 0; i--)
        {
            chars[i] = alphabet[(int)(value % 62)];
            value /= 62;
        }

        return new string(chars);
    }

    private string Fingerprint(string ruleId, string secret)
    {
        var bytes = HMACSHA256.HashData(_salt.Salt, Encoding.UTF8.GetBytes(ruleId + "\u001f" + secret));
        return Convert.ToHexStringLower(bytes.AsSpan(0, 8));
    }

    private static string Mask(string ruleId, string secret)
    {
        if (ruleId == "private-key")
        {
            // F22b (found by fuzzing): only a standard header is shown. The header is file text, and the private-key span
            // hides any other key inside it from the redactor, so anything else written there is hidden with the body.
            var end = secret.IndexOf("-----", 5, StringComparison.Ordinal);
            var header = end > 0 ? secret[..(end + 5)] : string.Empty;
            return StandardKeyHeaders.Contains(header) ? header + " … (key body hidden)" : "private key (body hidden)";
        }

        return SecretMasker.Mask(secret);
    }

    private static int LineOf(string text, int index)
    {
        var line = 1;
        for (var i = 0; i < index && i < text.Length; i++)
        {
            if (text[i] == '\n')
            {
                line++;
            }
        }

        return line;
    }

    private static string LineText(string text, int index)
    {
        var start = text.LastIndexOf('\n', Math.Max(0, index - 1)) + 1;
        var end = text.IndexOf('\n', index);
        return text[start..(end < 0 ? text.Length : end)];
    }

    /// <summary>A readable provider name from the rule id ("anthropic-api-key" becomes "Anthropic API key").</summary>
    public static string Provider(string ruleId)
    {
        ArgumentNullException.ThrowIfNull(ruleId);
        return ruleId switch
        {
            "generic-api-key" => "Possible API key or password",
            "private-key" => "Private key",
            "jwt" => "JSON Web Token",
            _ => string.Join(' ', ruleId.Split('-').Select(Word)),
        };

        static string Word(string w) => w switch
        {
            "api" => "API",
            "pat" => "personal access token",
            "aws" => "AWS",
            "gcp" => "Google Cloud",
            "openai" => "OpenAI",
            "github" => "GitHub",
            "gitlab" => "GitLab",
            "npm" => "npm",
            "pypi" => "PyPI",
            "id" => "ID",
            "url" => "URL",
            "oauth" => "OAuth",
            _ when w.Length > 0 => char.ToUpperInvariant(w[0]) + w[1..],
            _ => w,
        };
    }
}
