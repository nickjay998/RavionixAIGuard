using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Native.Shell;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// M6c "Open file location": the shell call is made only for a path that exists, is local, absolute,
/// already fully resolved and passes through no link. Anything else is refused before any native
/// call, and the window shows the location as text instead. The native call itself is replaced by a
/// recorder here, so no Explorer window opens during tests.
/// </summary>
public sealed class OpenLocationTests : IDisposable
{
    private readonly FixtureTree _tree = new();
    private readonly List<string> _opened = [];

    public void Dispose() => _tree.Dispose();

    private ShellLocation Shell => new(path =>
    {
        _opened.Add(path);
        return true;
    });

    [Fact]
    public void AnExistingLocalFileIsOpened()
    {
        var file = _tree.Write(Path.Combine("data", "settings.json"), "{}");

        Shell.TryOpen(file).Opened.ShouldBeTrue();

        _opened.ShouldBe([file]);
    }

    [Fact]
    public void AnExistingFolderIsOpened()
    {
        var folder = Path.Combine(_tree.Root, "data");
        Directory.CreateDirectory(folder);

        Shell.TryOpen(folder).Opened.ShouldBeTrue();
    }

    [Theory]
    [InlineData("")]
    [InlineData("relative\\file.txt")]
    [InlineData(@"\\server\share\file.txt")]
    [InlineData(@"\\?\C:\Windows\win.ini")]
    [InlineData(@"\\.\PhysicalDrive0")]
    [InlineData(@"C:\Windows\win.ini:stream")]
    [InlineData(@"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\x")]
    [InlineData(@"C:\Windows\..\Windows\win.ini")]
    [InlineData(@"C:\Windows\.\win.ini")]
    [InlineData(@"C:/Windows/win.ini")]
    public void OddPathsAreRefusedWithoutANativeCall(string path)
    {
        var result = Shell.TryOpen(path);

        result.Opened.ShouldBeFalse();
        result.Reason.ShouldNotBeNullOrWhiteSpace();
        _opened.ShouldBeEmpty();
    }

    [Fact]
    public void AMissingPathIsRefused()
    {
        Shell.TryOpen(Path.Combine(_tree.Root, "gone", "x.json")).Opened.ShouldBeFalse();
        _opened.ShouldBeEmpty();
    }

    [Fact]
    public void APathThroughAJunctionIsRefused()
    {
        var target = Path.Combine(_tree.Root, "real");
        _tree.Write(Path.Combine("real", "settings.json"), "{}");
        var link = Path.Combine(_tree.Root, "linked");
        if (!Links.TryCreateJunction(link, target))
        {
            return;
        }

        Shell.TryOpen(Path.Combine(link, "settings.json")).Opened.ShouldBeFalse();
        Shell.TryOpen(link).Opened.ShouldBeFalse();
        _opened.ShouldBeEmpty();
    }

    [Fact]
    public void TheRealOpenerRefusesOffTheUiThread()
    {
        // Test threads are MTA. The shell call needs the STA UI thread, where the CLR has already
        // initialised COM; anywhere else it is refused rather than initialising COM itself.
        Thread.CurrentThread.GetApartmentState().ShouldNotBe(ApartmentState.STA);

        ShellLocation.OpenInExplorer(@"C:\Windows").ShouldBeFalse();
    }
}
