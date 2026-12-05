using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Reporting;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>Where the HTML export may be written: never into a place the scanner reads.</summary>
public sealed class ExportPathPolicyTests
{
    private static readonly ScanEnvironment Env = new()
    {
        UserProfile = @"C:\Users\me",
        AppData = @"C:\Users\me\AppData\Roaming",
        LocalAppData = @"C:\Users\me\AppData\Local",
        ProgramFiles = @"C:\Program Files",
        ProgramData = @"C:\ProgramData",
        DesktopOverride = @"C:\Users\me\OneDrive\Desktop",
        DocumentsOverride = @"C:\Users\me\OneDrive\Documents",
        PublicDesktop = @"C:\Users\Public\Desktop",
        WindowsDirectory = @"C:\Windows",
    };

    private static readonly string[] Projects = [@"D:\code\repo"];

    [Theory]
    [InlineData(@"C:\Users\me\OneDrive\Documents\AI Guard report.html")]
    [InlineData(@"C:\Users\me\Downloads\report.htm")]
    [InlineData(@"C:\Users\me\report.html")]
    [InlineData(@"E:\reports\2026-10-09.html")]
    [InlineData(@"C:\Users\me\OneDrive\Desktop\report.html")]
    [InlineData(@"C:\Users\Public\Desktop\report.html")]
    public void OrdinaryPlacesAreAllowed(string path)
    {
        ExportPathPolicy.Refusal(path, Env, Projects).ShouldBeNull();
    }

    [Theory]
    [InlineData(@"C:\Users\me\.claude\report.html")]
    [InlineData(@"C:\Users\me\.cursor\rules\report.html")]
    [InlineData(@"C:\Users\me\.codex\report.html")]
    [InlineData(@"C:\Users\me\.anything\report.html")]
    [InlineData(@"C:\Users\me\AppData\Roaming\Claude\report.html")]
    [InlineData(@"C:\Users\me\AppData\Local\Programs\cursor\report.html")]
    [InlineData(@"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\report.html")]
    [InlineData(@"C:\Program Files\x\report.html")]
    [InlineData(@"C:\Program Files (x86)\x\report.html")]
    [InlineData(@"C:\Windows\Temp\report.html")]
    [InlineData(@"C:\Users\me\OneDrive\Documents\PowerShell\report.html")]
    [InlineData(@"C:\Users\me\OneDrive\Documents\WindowsPowerShell\report.html")]
    [InlineData(@"D:\code\repo\report.html")]
    [InlineData(@"D:\CODE\REPO\docs\report.html")]
    public void ScannedLocationsAreRefused(string path)
    {
        ExportPathPolicy.Refusal(path, Env, Projects).ShouldNotBeNull();
    }

    [Theory]
    [InlineData(@"C:\Users\me\Documents\report.txt")]
    [InlineData(@"C:\Users\me\Documents\report.html.exe")]
    [InlineData(@"report.html")]
    [InlineData(@"\\server\share\report.html")]
    [InlineData(@"\\?\C:\Users\me\report.html")]
    [InlineData(@"C:\Users\me\Documents\..\.claude\report.html")]
    [InlineData(@"C:\Users\me\Documents\report.html:stream")]
    [InlineData("")]
    public void OddPathsAreRefused(string path)
    {
        ExportPathPolicy.Refusal(path, Env, Projects).ShouldNotBeNull();
    }

    /// <summary>
    /// The desktops are scanned only for shortcuts (.lnk, .url), so an .html file there cannot change
    /// what a scan sees (Advisor, M6c). Shortcut-type files stay refused, with the reason named.
    /// </summary>
    [Theory]
    [InlineData(@"C:\Users\me\OneDrive\Desktop\Claude.lnk")]
    [InlineData(@"C:\Users\me\OneDrive\Desktop\ChatGPT.url")]
    [InlineData(@"C:\Users\Public\Desktop\x.lnk")]
    public void ShortcutFilesOnTheDesktopAreStillRefused(string path)
    {
        var refusal = ExportPathPolicy.Refusal(path, Env, Projects);

        refusal.ShouldNotBeNull();
        refusal.ShouldContain(".html");
        ExportPathPolicy.DesktopRule.ShouldContain("shortcuts");
    }
}
