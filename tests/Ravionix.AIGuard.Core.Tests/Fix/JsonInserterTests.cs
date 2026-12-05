using System.Text;
using Ravionix.AIGuard.Core.Json;
using Ravionix.AIGuard.Fix;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Fix;

/// <summary>
/// F2: adding one member or one list item in the file's own style (indentation, separator, CRLF, BOM),
/// creating missing parents compactly, refusing anything ambiguous, and removing exactly what was added.
/// </summary>
public sealed class JsonInserterTests
{
    private static string FixtureText(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "Fix", name));

    private static byte[] Bytes(string text) => Encoding.UTF8.GetBytes(text);

    private static string Text(byte[] bytes) => Encoding.UTF8.GetString(bytes);

    private static string Member(string json, string path, string value)
    {
        var (result, done, refusal) = JsonInserter.AddMember(Bytes(json), path, value);
        refusal.ShouldBeNull();
        JsonInserter.Remove(result!, done!).Result.ShouldBe(Bytes(json), "removing the insertion gives back the original bytes");
        return Text(result!);
    }

    private static string Item(string json, string path, string value)
    {
        var (result, done, refusal) = JsonInserter.AddItem(Bytes(json), path, value);
        refusal.ShouldBeNull();
        JsonInserter.Remove(result!, done!).Result.ShouldBe(Bytes(json));
        return Text(result!);
    }

    [Fact]
    public void AMemberGoesAfterTheLastOneWithTheSameIndentation()
    {
        Member(FixtureText("plugins-user.json"), "/enabledPlugins/vercel@market", "false")
            .ShouldBe("{\n  \"enabledPlugins\": {\n    \"helper@market\": true,\n    \"other@market\": false,\n    \"vercel@market\": false\n  }\n}\n");
    }

    [Fact]
    public void CrlfTabsAndTheByteOrderMarkAreKept()
    {
        var text = "{\r\n\t\"enabledPlugins\": {\r\n\t\t\"helper@market\": true\r\n\t}\r\n}\r\n";
        var file = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(Bytes(text)).ToArray();

        var (result, done, refusal) = JsonInserter.AddMember(file, "/enabledPlugins/vercel@market", "false");

        refusal.ShouldBeNull();
        result!.AsSpan(0, 3).ToArray().ShouldBe(new byte[] { 0xEF, 0xBB, 0xBF });
        Encoding.UTF8.GetString(result!, 3, result!.Length - 3).ShouldBe("{\r\n\t\"enabledPlugins\": {\r\n\t\t\"helper@market\": true,\r\n\t\t\"vercel@market\": false\r\n\t}\r\n}\r\n");
        JsonInserter.Remove(result, done!).Result.ShouldBe(file);
    }

    [Theory]
    [InlineData("{\"a\":1}", "/b", "true", "{\"a\":1, \"b\":true}")]
    [InlineData("{\"a\" : 1}", "/b", "true", "{\"a\" : 1, \"b\" : true}")]
    [InlineData("{}", "/b", "true", "{\"b\": true}")]
    [InlineData("{ }", "/b", "true", "{\"b\": true }")]
    [InlineData("{\n}\n", "/b", "true", "{\n  \"b\": true\n}\n")]
    [InlineData("{\"model\": \"opus\"}", "/permissions/disableBypassPermissionsMode", "\"disable\"", "{\"model\": \"opus\", \"permissions\": {\"disableBypassPermissionsMode\": \"disable\"}}")]
    [InlineData("{\"permissions\": {}}", "/permissions/disableBypassPermissionsMode", "\"disable\"", "{\"permissions\": {\"disableBypassPermissionsMode\": \"disable\"}}")]
    public void MembersFollowTheFilesStyleAndMissingParentsAreCreated(string json, string path, string value, string expected)
    {
        Member(json, path, value).ShouldBe(expected);
    }

    [Theory]
    [InlineData("{\"permissions\": {\"deny\": [\"Read(./a)\"]}}", "\"Read(./b)\"", "{\"permissions\": {\"deny\": [\"Read(./a)\", \"Read(./b)\"]}}")]
    [InlineData("{\"permissions\": {\"deny\": []}}", "\"Read(./b)\"", "{\"permissions\": {\"deny\": [\"Read(./b)\"]}}")]
    [InlineData("{\"permissions\": {\"allow\": [\"Read\"]}}", "\"Read(./b)\"", "{\"permissions\": {\"allow\": [\"Read\"], \"deny\": [\"Read(./b)\"]}}")]
    [InlineData("{}", "\"Read(./b)\"", "{\"permissions\": {\"deny\": [\"Read(./b)\"]}}")]
    [InlineData("{\n  \"permissions\": {\n    \"deny\": [\n      \"Read(./a)\"\n    ]\n  }\n}", "\"Read(./b)\"", "{\n  \"permissions\": {\n    \"deny\": [\n      \"Read(./a)\",\n      \"Read(./b)\"\n    ]\n  }\n}")]
    public void ItemsAreAppendedAndAMissingListIsCreated(string json, string value, string expected)
    {
        Item(json, "/permissions/deny", value).ShouldBe(expected);
    }

    [Fact]
    public void EscapedNamesOnThePathAreFound()
    {
        Member("{\"enabled\\u0050lugins\": {\"a@m\": true}}", "/enabledPlugins/b@m", "false")
            .ShouldBe("{\"enabled\\u0050lugins\": {\"a@m\": true, \"b@m\": false}}");
    }

    [Theory]
    [InlineData("{\"enabledPlugins\": {\"a@m\": true}}", "/enabledPlugins/a@m", "already in the file")]
    [InlineData("{\"enabledPlugins\": \"text\"}", "/enabledPlugins/a@m", "not an object or a list")]
    [InlineData("{\"enabledPlugins\": [1]}", "/enabledPlugins/a@m", "is a list")]
    [InlineData("{\"enabledPlugins\": {}, \"enabledPlugins\": {}}", "/enabledPlugins/a@m", "more than once")]
    [InlineData("{\"enabledPlugins\": {},}", "/enabledPlugins/a@m", "not strict JSON")]
    [InlineData("{} {}", "/a", "not strict JSON")]
    [InlineData("[]", "/a", "not a JSON object")]
    public void AmbiguousOrUnsuitableTargetsAreRefusedForMembers(string json, string path, string reason)
    {
        var (result, done, refusal) = JsonInserter.AddMember(Bytes(json), path, "false");

        result.ShouldBeNull();
        done.ShouldBeNull();
        refusal!.ShouldContain(reason);
    }

    [Theory]
    [InlineData("{\"permissions\": {\"deny\": [\"Read(./b)\"]}}", "already in the list")]
    [InlineData("{\"permissions\": {\"deny\": [\"Read(./\\u0062)\"]}}", "already in the list")]
    [InlineData("{\"permissions\": {\"deny\": {}}}", "an object, not a list")]
    [InlineData("{\"permissions\": []}", "not an object or a list")]
    public void AmbiguousOrUnsuitableTargetsAreRefusedForItems(string json, string reason)
    {
        var (result, _, refusal) = JsonInserter.AddItem(Bytes(json), "/permissions/deny", "\"Read(./b)\"");

        result.ShouldBeNull();
        refusal!.ShouldContain(reason);
    }

    [Fact]
    public void RemoveRefusesBytesThatAreNotWhatWasAdded()
    {
        var file = Bytes("{\"a\":1, \"b\":true}");

        JsonInserter.Remove(file, new FixInsertion(7, ", \"c\":true")).Refusal.ShouldNotBeNull();
        JsonInserter.Remove(file, new FixInsertion(500, "x")).Refusal.ShouldNotBeNull();
        JsonInserter.Remove(file, new FixInsertion(-1, "x")).Refusal.ShouldNotBeNull();
    }

    [Fact]
    public void QuotedTextIsValidJson()
    {
        foreach (var text in new[] { "Read(~/.ssh/**)", "Read(//**/.env)", "a\"b\\c", "name@market" })
        {
            JsonValueLocator.SameValue(Bytes(JsonInserter.Quote(text)), System.Text.Json.JsonSerializer.Serialize(text)).ShouldBeTrue(text);
        }
    }

    [Fact]
    public void RandomCorruptionNeverThrowsAndEverySuccessParsesAndUndoesExactly()
    {
        var original = Bytes(FixtureText("plugins-user.json").Replace("}\n}", "},\n  \"permissions\": {\"deny\": [\"Read(./x)\"]}\n}", StringComparison.Ordinal));
        using (var check = JsonInput.ParseObject(original, 64))
        {
            check.Status.ShouldBe(JsonParseStatus.Ok);
        }

        var random = new Random(20261011);
        for (var i = 0; i < 2000; i++)
        {
            var file = (byte[])original.Clone();
            for (var j = random.Next(1, 4); j > 0; j--)
            {
                file[random.Next(file.Length)] = (byte)random.Next(256);
            }

            bool strictBefore;
            using (var before = JsonInput.ParseObject(file, 64))
            {
                strictBefore = before.Status == JsonParseStatus.Ok;
            }

            foreach (var (result, done, refusal) in new[]
            {
                JsonInserter.AddMember(file, "/enabledPlugins/new@market", "false"),
                JsonInserter.AddItem(file, "/permissions/deny", "\"Read(./y)\""),
            })
            {
                if (result is null)
                {
                    refusal.ShouldNotBeNull();
                    continue;
                }

                if (strictBefore)
                {
                    using var parsed = JsonInput.ParseObject(result, 64);
                    parsed.Status.ShouldBe(JsonParseStatus.Ok, "an insertion into a strict file gives a strict file");
                }

                JsonInserter.Remove(result, done!).Result.ShouldBe(file);
            }
        }
    }
}
