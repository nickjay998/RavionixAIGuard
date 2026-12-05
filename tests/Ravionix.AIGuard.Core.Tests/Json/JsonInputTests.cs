using System.Text;
using Ravionix.AIGuard.Core.Json;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Json;

public sealed class JsonInputTests
{
    private static JsonParseResult Parse(string json) => JsonInput.ParseObject(Encoding.UTF8.GetBytes(json), 64);

    [Fact]
    public void StrictJsonIsOk()
    {
        using var result = Parse("{\"a\": 1}");
        result.Status.ShouldBe(JsonParseStatus.Ok);
        result.IsUsable.ShouldBeTrue();
    }

    [Theory]
    [InlineData("{\"a\": 1,}")]
    [InlineData("{// c\n\"a\": 1}")]
    [InlineData("{/* c */\"a\": [1,2,],}")]
    public void CommentsAndTrailingCommasAreReadButFlaggedLenient(string json)
    {
        using var result = Parse(json);
        result.Status.ShouldBe(JsonParseStatus.Lenient);
        result.IsUsable.ShouldBeTrue();
    }

    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("{\"a\": }")]
    [InlineData("not json at all")]
    [InlineData("{\"a\": 1} trailing")]
    public void MalformedInputIsReportedWithoutQuotingIt(string json)
    {
        using var result = Parse(json);
        result.Status.ShouldBe(JsonParseStatus.Malformed);
        result.IsUsable.ShouldBeFalse();
        result.Error.ShouldNotBeNull();
        if (json.Length > 3)
        {
            result.Error.ShouldNotContain(json);
        }
    }

    [Fact]
    public void DeepNestingIsRefused()
    {
        var json = new string('[', 500) + new string(']', 500);
        using var result = JsonInput.ParseObject(Encoding.UTF8.GetBytes("{\"a\":" + json + "}"), 64);
        result.Status.ShouldBe(JsonParseStatus.TooDeep);
    }

    [Fact]
    public void AByteOrderMarkIsAccepted()
    {
        var bytes = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(Encoding.UTF8.GetBytes("{\"a\":1}")).ToArray();
        using var result = JsonInput.ParseObject(bytes, 64);
        result.Status.ShouldBe(JsonParseStatus.Ok);
        result.HadByteOrderMark.ShouldBeTrue();
    }

    [Fact]
    public void ANonObjectRootIsReported()
    {
        using var result = Parse("[1,2,3]");
        result.Status.ShouldBe(JsonParseStatus.NotAnObject);
    }

    [Fact]
    public void InvalidUtf8IsMalformedNotACrash()
    {
        var bytes = new byte[] { (byte)'{', (byte)'"', 0xC3, 0x28, (byte)'"', (byte)':', (byte)'1', (byte)'}' };
        using var result = JsonInput.ParseObject(bytes, 64);
        result.IsUsable.ShouldBeFalse();
    }
}
