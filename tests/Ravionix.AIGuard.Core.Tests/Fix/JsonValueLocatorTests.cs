using System.Text;
using Ravionix.AIGuard.Fix;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Fix;

/// <summary>
/// M6d: the splice that lets a fix change one value and leave every other byte of a settings file as it
/// was, including odd formatting, escaped names, a BOM and CRLF line endings. Anything ambiguous is refused.
/// </summary>
public sealed class JsonValueLocatorTests
{
    private static string FixtureText(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "Fix", name));

    private static byte[] Bytes(string text) => Encoding.UTF8.GetBytes(text);

    [Fact]
    public void FindsTheValueThroughEscapedNamesAndChangesOnlyItsBytes()
    {
        var text = FixtureText("user-bypass-odd.json");
        var file = Bytes(text);

        var span = JsonValueLocator.Find(file, "/permissions/defaultMode", out var refusal);

        refusal.ShouldBeNull();
        span.ShouldNotBeNull();
        Encoding.UTF8.GetString(file, span.Value.Start, span.Value.Length).ShouldBe("\"bypassPermissions\"");

        var updated = Encoding.UTF8.GetString(JsonValueLocator.Splice(file, span.Value, "\"default\""));
        updated.ShouldBe(text.Replace("\"bypassPermissions\"", "\"default\"", StringComparison.Ordinal));
        updated.ShouldContain("\"defaultMod\\u0065\"", customMessage: "the escaped name is kept as written");
        updated.ShouldContain("\"keep-me\"", customMessage: "a same-named key elsewhere is untouched");
    }

    [Fact]
    public void KeepsTheByteOrderMarkAndCrlfLineEndings()
    {
        var text = FixtureText("user-bypass-odd.json").ReplaceLineEndings("\r\n");
        var file = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(Bytes(text)).ToArray();

        var span = JsonValueLocator.Find(file, "/permissions/defaultMode", out _);
        var updated = JsonValueLocator.Splice(file, span!.Value, "\"default\"");

        updated.AsSpan(0, 3).ToArray().ShouldBe(new byte[] { 0xEF, 0xBB, 0xBF });
        Encoding.UTF8.GetString(updated, 3, updated.Length - 3).ShouldBe(text.Replace("\"bypassPermissions\"", "\"default\"", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("duplicate-mode.json", "appears more than once")]
    [InlineData("lenient-bypass.json", "not strict JSON")]
    [InlineData("trailing-document.json", "not strict JSON")]
    public void HostileOrAmbiguousFilesAreRefused(string fixture, string reason)
    {
        var span = JsonValueLocator.Find(Bytes(FixtureText(fixture)), "/permissions/defaultMode", out var refusal);

        span.ShouldBeNull();
        refusal.ShouldNotBeNull();
        refusal.ShouldContain(reason);
    }

    [Theory]
    [InlineData("{\"permissions\":{\"allow\":[\"Read\"]}}", "/permissions/allow", "a list or an object")]
    [InlineData("{\"permissions\":{}}", "/permissions/defaultMode", "no longer in the file")]
    [InlineData("{\"permissions\":\"text\"}", "/permissions/defaultMode", "no longer in the file")]
    [InlineData("[1,2]", "/permissions/defaultMode", "not a JSON object")]
    [InlineData("{\"a\":", "/a", "not strict JSON")]
    [InlineData("", "/a", "not")]
    [InlineData("{\"a\":1}", "a", "not valid")]
    public void MissingOrUnsuitableTargetsAreRefused(string json, string keyPath, string reason)
    {
        JsonValueLocator.Find(Bytes(json), keyPath, out var refusal).ShouldBeNull();
        refusal!.ShouldContain(reason);
    }

    [Fact]
    public void PointerEscapesAreDecoded()
    {
        var file = Bytes("{\"enabledPlugins\":{\"a/b~c@market\":true}}");

        var span = JsonValueLocator.Find(file, "/enabledPlugins/a~1b~0c@market", out _);

        span.ShouldNotBeNull();
        Encoding.UTF8.GetString(file, span.Value.Start, span.Value.Length).ShouldBe("true");
    }

    [Fact]
    public void DeepNestingIsRefusedNotCrashed()
    {
        var deep = new string('[', 200) + new string(']', 200);
        JsonValueLocator.Find(Bytes("{\"a\":" + deep + ",\"b\":1}"), "/b", out var refusal).ShouldBeNull();
        refusal.ShouldNotBeNull();
    }

    [Fact]
    public void RandomCorruptionNeverThrows()
    {
        var original = Bytes(FixtureText("user-bypass-odd.json"));
        var random = new Random(20261010);

        for (var i = 0; i < 2000; i++)
        {
            var file = (byte[])original.Clone();
            for (var j = random.Next(1, 4); j > 0; j--)
            {
                file[random.Next(file.Length)] = (byte)random.Next(256);
            }

            var span = JsonValueLocator.Find(file, "/permissions/defaultMode", out var refusal);
            if (span is { } found)
            {
                refusal.ShouldBeNull();
                found.Start.ShouldBeGreaterThanOrEqualTo(0);
                found.End.ShouldBeLessThanOrEqualTo(file.Length);
                JsonValueLocator.Splice(file, found, "\"default\"").Length.ShouldBe(file.Length - found.Length + 9);
            }
            else
            {
                refusal.ShouldNotBeNull();
            }
        }
    }

    [Theory]
    [InlineData("\"bypassPermissions\"", "\"bypassPermissions\"", true)]
    [InlineData("\"bypass\\u0050ermissions\"", "\"bypassPermissions\"", true)]
    [InlineData("true", "true", true)]
    [InlineData("true", "false", false)]
    [InlineData("\"true\"", "true", false)]
    public void ValuesAreComparedByMeaning(string raw, string expected, bool same)
    {
        JsonValueLocator.SameValue(Bytes(raw), expected).ShouldBe(same);
    }
}
