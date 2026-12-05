using System.Text.Json.Nodes;
using Ravionix.AIGuard.Core.Formats;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Formats;

public sealed class TomlReaderTests
{
    [Fact]
    public void ReadsTheShapesCodexUses()
    {
        var root = TomlReader.Parse(""""
            # comment
            model = "gpt-5.5"   # trailing comment
            approval_policy = 'never'
            count = 1_000
            ratio = 0.5
            on = true
            when = 1979-05-27T07:32:00Z
            list = ["a", 'b', [1, 2], ]
            inline = { k = "v", n.m = 3 }
            path = 'C:\Users\me'
            escaped = "line\nnext \u00e9 \"q\""
            multi = """
            first
            second"""
            literal = '''raw \n text'''

            [mcp_servers.github]
            command = "npx"
            args = [
              "-y",   # inline comment
              "server",
            ]

            [projects."C:\\work\\app"]
            trust_level = "trusted"

            [[hooks]]
            name = "one"
            [[hooks]]
            name = "two"
            """");

        root["model"]!.GetValue<string>().ShouldBe("gpt-5.5");
        root["approval_policy"]!.GetValue<string>().ShouldBe("never");
        root["count"]!.GetValue<long>().ShouldBe(1000);
        root["ratio"]!.GetValue<string>().ShouldBe("0.5");
        root["on"]!.GetValue<bool>().ShouldBeTrue();
        root["when"]!.GetValue<string>().ShouldBe("1979-05-27T07:32:00Z");
        root["list"]!.AsArray().Count.ShouldBe(3);
        root["inline"]!["n"]!["m"]!.GetValue<long>().ShouldBe(3);
        root["path"]!.GetValue<string>().ShouldBe(@"C:\Users\me");
        root["escaped"]!.GetValue<string>().ShouldBe("line\nnext é \"q\"");
        root["multi"]!.GetValue<string>().ShouldBe("first\nsecond");
        root["literal"]!.GetValue<string>().ShouldBe(@"raw \n text");
        root["mcp_servers"]!["github"]!["args"]!.AsArray().Select(a => a!.GetValue<string>()).ShouldBe(["-y", "server"]);
        root["projects"]![@"C:\work\app"]!["trust_level"]!.GetValue<string>().ShouldBe("trusted");
        root["hooks"]!.AsArray().Count.ShouldBe(2);
    }

    [Theory]
    [InlineData("a = ")]
    [InlineData("a = \"unclosed")]
    [InlineData("a = 'unclosed")]
    [InlineData("a = \"\"\"never closed")]
    [InlineData("a = [1, 2")]
    [InlineData("a = { b = 1")]
    [InlineData("a = 1\na = 2")]
    [InlineData("[t]\nx = 1\n[t.x]\ny = 2")]
    [InlineData("a = \"bad \\q escape\"")]
    [InlineData("a = 1 junk")]
    [InlineData("= 1")]
    [InlineData("[unclosed\nx = 1")]
    [InlineData("a = \"\\uD800\"")]
    public void MalformedTomlFailsWithALineNumberAndNoContent(string toml)
    {
        var ex = Should.Throw<ConfigFormatException>(() => TomlReader.Parse(toml));
        ex.Message.ShouldContain("line");
        ex.Message.ShouldNotContain("junk");
    }

    [Fact]
    public void DeepNestingIsRefusedWithoutRecursingIntoAStackOverflow()
    {
        var hostile = "a = " + new string('[', 100_000) + new string(']', 100_000);
        Should.Throw<ConfigFormatException>(() => TomlReader.Parse(hostile, maxDepth: 32)).Message.ShouldContain("deeply");
    }

    [Fact]
    public void EmptyAndCommentOnlyFilesAreEmptyTables()
    {
        TomlReader.Parse(string.Empty).Count.ShouldBe(0);
        TomlReader.Parse("# only a comment\n\n").Count.ShouldBe(0);
    }
}

public sealed class YamlReaderTests
{
    [Fact]
    public void ReadsTheShapesContinueUses()
    {
        var root = YamlReader.Parse("""
            name: My Config
            version: 0.0.1
            mcpServers:
              - name: SQLite MCP
                command: npx
                args:
                  - "-y"
                  - 'mcp-sqlite'
                env:
                  KEY: value # comment
              - name: Remote
                type: sse
                url: http://x
            flow: [a, "b", {c: d}]
            map: {x: 1, y: [2, 3]}
            literal: |
              line one
              line two
            nothing: ~
            yes: true
            """)!.AsObject();

        root["name"]!.GetValue<string>().ShouldBe("My Config");
        var servers = root["mcpServers"]!.AsArray();
        servers.Count.ShouldBe(2);
        servers[0]!["args"]!.AsArray().Select(a => a!.GetValue<string>()).ShouldBe(["-y", "mcp-sqlite"]);
        servers[0]!["env"]!["KEY"]!.GetValue<string>().ShouldBe("value");
        servers[1]!["url"]!.GetValue<string>().ShouldBe("http://x");
        root["flow"]!.AsArray().Count.ShouldBe(3);
        root["map"]!["y"]!.AsArray().Count.ShouldBe(2);
        root["literal"]!.GetValue<string>().ShouldBe("line one\nline two");
        root["nothing"].ShouldBeNull();
        root["yes"]!.GetValue<bool>().ShouldBeTrue();
    }

    [Fact]
    public void AnchorsAliasesAndTagsAreKeptAsTextNeverExpanded()
    {
        // A billion-laughs document: expansion would explode; here each alias stays a short string.
        var yaml = "a: &a [x, x, x, x, x, x, x, x, x]\n" + string.Join('\n', Enumerable.Range(0, 30).Select(i => $"b{i}: [*a, *a, *a, *a, *a, *a, *a, *a, *a]")) + "\ntagged: !!python/object:os.system calc";
        var root = YamlReader.Parse(yaml)!.AsObject();

        root["b29"]!.AsArray().ShouldAllBe(n => n!.GetValue<string>() == "*a");
        root["tagged"]!.GetValue<string>().ShouldBe("!!python/object:os.system calc");
    }

    [Fact]
    public void OnlyTheFirstDocumentIsRead()
    {
        var root = YamlReader.Parse("a: 1\n---\nb: 2")!.AsObject();
        root.ContainsKey("b").ShouldBeFalse();
    }

    [Theory]
    [InlineData("a: 1\na: 2")]
    [InlineData("a:\n\tb: 1")]
    [InlineData("a: \"unclosed")]
    [InlineData("a: [1, 2")]
    [InlineData("just text")]
    [InlineData("a: 1\n    b: 2")]
    public void MalformedYamlFailsWithALineNumber(string yaml)
    {
        Should.Throw<ConfigFormatException>(() => YamlReader.Parse(yaml)).Message.ShouldContain("line");
    }

    [Fact]
    public void DeepNestingIsRefused()
    {
        var deep = string.Concat(Enumerable.Range(0, 200).Select(i => new string(' ', i * 2) + $"k{i}:\n")) + new string(' ', 400) + "v: 1";
        Should.Throw<ConfigFormatException>(() => YamlReader.Parse(deep, maxDepth: 32));

        var flow = "a: " + new string('[', 10_000) + new string(']', 10_000);
        Should.Throw<ConfigFormatException>(() => YamlReader.Parse(flow, maxDepth: 32));
    }

    [Fact]
    public void EmptyInputIsNull()
    {
        YamlReader.Parse(string.Empty).ShouldBeNull();
        YamlReader.Parse("# comment only").ShouldBeNull();
    }
}
