using System.Globalization;
using System.Runtime.CompilerServices;

namespace Ravionix.AIGuard.Core.Tests;

/// <summary>Sets the culture every test thread starts with, before any test runs.</summary>
internal static class CultureSetup
{
    public static CultureInfo Culture { get; } = CultureInfo.GetCultureInfo(Environment.GetEnvironmentVariable("AIGUARD_TEST_CULTURE") is { Length: > 0 } name ? name : "tr-TR");

#pragma warning disable CA2255 // A test assembly sets its process-wide culture once, before any test runs; that is the purpose here.
    [ModuleInitializer]
#pragma warning restore CA2255
    internal static void Apply()
    {
        CultureInfo.DefaultThreadCurrentCulture = Culture;
        CultureInfo.DefaultThreadCurrentUICulture = Culture;
        CultureInfo.CurrentCulture = Culture;
        CultureInfo.CurrentUICulture = Culture;
    }
}

/// <summary>Proves the run really is cultured: ICU data loaded and the chosen culture in force.</summary>
public sealed class CultureRunTests
{
    [Fact]
    public void TheRunUsesRealCultureData()
    {
        Assert.Equal(CultureSetup.Culture.Name, CultureInfo.CurrentCulture.Name);
        Assert.False(CultureInfo.CurrentCulture.Equals(CultureInfo.InvariantCulture));
        Assert.Equal("Claude", "Ｃｌａｕｄｅ".Normalize(System.Text.NormalizationForm.FormKC));
        if (CultureSetup.Culture.Name == "tr-TR")
        {
            Assert.Equal("ı", "I".ToLower(CultureInfo.CurrentCulture));
        }
    }
}
