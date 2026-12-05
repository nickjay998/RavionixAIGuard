using System.Text;
using Ravionix.AIGuard.Core.Secrets;

namespace Ravionix.AIGuard.Core.Tests.Support;

/// <summary>
/// Fake secrets in real provider formats, generated at test time from a seeded random source. None is
/// stored in the repository (so the repo's own secret scan stays clean and antivirus never sees one on
/// a command line), and none is a live credential: they are random strings in the right shape.
/// </summary>
public sealed class FakeSecrets(int seed)
{
    private const string Alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private const string UrlSafe = Alnum + "_-";

    private readonly Random _random = new(seed);

    public string Anthropic() => "sk-ant-" + "api03-" + Chars(UrlSafe, 93) + "AA";

    public string OpenAi() => "sk-" + "proj-" + Chars(UrlSafe, 74) + "T3Blbk" + "FJ" + Chars(UrlSafe, 74);

    /// <summary>A classic GitHub token with a correct built-in checksum.</summary>
    public string GitHub()
    {
        var body = Chars(Alnum, 30);
        var checksum = SecretDetector.Base62(SecretDetector.Crc32(Encoding.ASCII.GetBytes(body)), "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");
        return "gh" + "p_" + body + checksum;
    }

    /// <summary>GitHub-shaped, but the checksum is wrong: a placeholder, not a token.</summary>
    public string GitHubBadChecksum() => "gh" + "p_" + Chars(Alnum, 30) + "000000";

    public string Aws() => "AK" + "IA" + Chars("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16);

    public string Slack() => "xox" + "b-" + Chars("0123456789", 12) + "-" + Chars("0123456789", 12) + "-" + Chars(Alnum, 24);

    public string Stripe() => "sk" + "_live_" + Chars(Alnum, 32);

    /// <summary>A test-mode secret key, as Stripe and Clerk both write them (F8.2a).</summary>
    public string StripeTest() => "sk" + "_test_" + Chars(Alnum, 32);

    /// <summary>A publishable key: public by design, never a leaked key (F8.2a).</summary>
    public string Publishable() => "pk" + "_test_" + Chars(Alnum, 32);

    public string Npm() => "np" + "m_" + Chars("abcdefghijklmnopqrstuvwxyz0123456789", 36);

    /// <summary>A strong password-like value for the generic rule (no provider prefix).</summary>
    public string Password() => Chars(Alnum + "._-", 28);

    private string Chars(string alphabet, int length)
    {
        var builder = new StringBuilder(length);
        for (var i = 0; i < length; i++)
        {
            builder.Append(alphabet[_random.Next(alphabet.Length)]);
        }

        return builder.ToString();
    }
}
