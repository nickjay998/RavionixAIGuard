using Ravionix.AIGuard.Core.FakeApps;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.FakeApps;

/// <summary>The shortcut reader on well-formed, odd and hostile input. It never throws.</summary>
public sealed class ShellLinkParserTests
{
    [Fact]
    public void ReadsTheLocalTargetArgumentsAndWorkingFolder()
    {
        var bytes = ShellLinkBuilder.Build(@"C:\Users\me\AppData\Local\Programs\cursor\Cursor.exe", "--profile work", workingDirectory: @"C:\Users\me");

        var link = ShellLinkParser.Parse(bytes).Link.ShouldNotBeNull();

        link.Target.ShouldBe(@"C:\Users\me\AppData\Local\Programs\cursor\Cursor.exe");
        link.Arguments.ShouldBe("--profile work");
        link.WorkingDirectory.ShouldBe(@"C:\Users\me");
        link.IsAdvertised.ShouldBeFalse();
    }

    [Fact]
    public void PrefersTheEnvironmentTargetWhenTheLinkHasOne()
    {
        var bytes = ShellLinkBuilder.Build(@"C:\Windows\System32\cmd.exe", "/c start", environmentTarget: @"%windir%\System32\cmd.exe");

        ShellLinkParser.Parse(bytes).Link!.Target.ShouldBe(@"%windir%\System32\cmd.exe");
    }

    [Fact]
    public void UnicodeTargetsSurvive()
    {
        var bytes = ShellLinkBuilder.Build(@"C:\Apps\Сlaude\Сlaude.exe");

        ShellLinkParser.Parse(bytes).Link!.Target.ShouldBe(@"C:\Apps\Сlaude\Сlaude.exe");
    }

    [Fact]
    public void AnAdvertisedShortcutHasNoTargetButIsMarked()
    {
        var link = ShellLinkParser.Parse(ShellLinkBuilder.Build(advertised: true)).Link.ShouldNotBeNull();

        link.Target.ShouldBeNull();
        link.IsAdvertised.ShouldBeTrue();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(10)]
    [InlineData(0x4C)]
    public void ShortOrEmptyInputIsAFailureNotACrash(int length)
    {
        ShellLinkParser.Parse(new byte[length]).IsOk.ShouldBeFalse();
    }

    [Fact]
    public void EveryTruncationOfAValidShortcutIsHandled()
    {
        var bytes = ShellLinkBuilder.Build(@"C:\Apps\x.exe", "-a b", environmentTarget: @"%LOCALAPPDATA%\x.exe", workingDirectory: @"C:\Apps");

        for (var length = 0; length < bytes.Length; length++)
        {
            Should.NotThrow(() => ShellLinkParser.Parse(bytes.AsSpan(0, length)));
        }
    }

    [Fact]
    public void RandomCorruptionNeverThrows()
    {
        var valid = ShellLinkBuilder.Build(@"C:\Apps\x.exe", "-a b", environmentTarget: @"%LOCALAPPDATA%\x.exe");
        var random = new Random(5);

        for (var round = 0; round < 2_000; round++)
        {
            var bytes = (byte[])valid.Clone();
            for (var flips = 0; flips < 4; flips++)
            {
                bytes[random.Next(20, bytes.Length)] = (byte)random.Next(256);
            }

            Should.NotThrow(() => ShellLinkParser.Parse(bytes));
        }
    }

    [Fact]
    public void HugeCountsAndOffsetsAreRejected()
    {
        var bytes = ShellLinkBuilder.Build(@"C:\Apps\x.exe", "args");
        BitConverter.GetBytes(int.MaxValue).CopyTo(bytes, 0x4C); // LinkInfoSize

        ShellLinkParser.Parse(bytes).Failure.ShouldNotBeNull();
    }
}
