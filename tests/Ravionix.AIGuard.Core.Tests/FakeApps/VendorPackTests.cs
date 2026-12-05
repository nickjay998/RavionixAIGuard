using Ravionix.AIGuard.Core.FakeApps;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.FakeApps;

/// <summary>The embedded vendor list and the brand matcher (Advisor conditions 1, 6 and 7).</summary>
public sealed class VendorPackTests
{
    private readonly BrandMatcher _matcher = new(AiVendorPack.Embedded);

    [Fact]
    public void EveryVendorCitesItsSourceAndDownloadPageAndHoldsNoRealUserPath()
    {
        var pack = AiVendorPack.Embedded;
        pack.Version.ShouldMatch(@"^\d+\.\d+\.\d+$");
        pack.Vendors.Select(v => v.Id).ShouldBeUnique();

        foreach (var vendor in pack.Vendors)
        {
            vendor.PublisherSource.ShouldNotBeNullOrWhiteSpace(vendor.Id);
            vendor.DownloadPage.ShouldStartWith("https://", Case.Sensitive, vendor.Id);
            vendor.Names.ShouldNotBeEmpty(vendor.Id);
            vendor.Publishers.ShouldAllBe(p => p.CommonName.Length > 0 && p.Organization.Length > 0);
            vendor.Msix.ShouldAllBe(m => m.PublisherId.Length == 13);
            vendor.InstallPaths.ShouldAllBe(p => p.StartsWith('%'), $"{vendor.Id}: install paths use %FOLDER% tokens, never a real user path");
        }

        using var stream = typeof(AiVendorPack).Assembly.GetManifestResourceStream("Ravionix.AIGuard.Core.FakeApps.ai-vendors.json")!;
        var text = new StreamReader(stream).ReadToEnd();
        text.ShouldNotContain(@"C:\\Users", Case.Insensitive);
        text.ShouldNotContain(Environment.UserName, Case.Insensitive);
    }

    [Fact]
    public void PublishersMatchOnlyAValidSignatureWithExactlyTheSameNames()
    {
        var anthropic = new Publisher("Anthropic, PBC", "Anthropic, PBC");

        anthropic.Matches(new SignatureCheck(SignatureStatus.Valid, "ok", "Anthropic, PBC", "Anthropic, PBC")).ShouldBeTrue();
        anthropic.Matches(new SignatureCheck(SignatureStatus.Valid, "ok", "Anthropic, PBC Ltd", "Anthropic, PBC")).ShouldBeFalse();
        anthropic.Matches(new SignatureCheck(SignatureStatus.Valid, "ok", "anthropic, pbc", "anthropic, pbc")).ShouldBeFalse();
        anthropic.Matches(new SignatureCheck(SignatureStatus.Valid, "ok", "Anthropic", "Anthropic, PBC")).ShouldBeFalse();
        anthropic.Matches(new SignatureCheck(SignatureStatus.NotVerifiableOffline, "self-signed", "Anthropic, PBC", "Anthropic, PBC")).ShouldBeFalse();
    }

    [Theory]
    [InlineData("Claude", "anthropic-claude", ClaimKind.ExactName, false)]
    [InlineData("Claude Desktop", "anthropic-claude", ClaimKind.ExactName, false)]
    [InlineData("CLAUDE", "anthropic-claude", ClaimKind.ExactName, false)]
    [InlineData("Claude Helper Pro", "anthropic-claude", ClaimKind.Keyword, false)]
    [InlineData("CIaude", "anthropic-claude", ClaimKind.ExactName, true)]
    [InlineData("Сlaude", "anthropic-claude", ClaimKind.ExactName, true)]
    [InlineData("Claudе", "anthropic-claude", ClaimKind.ExactName, true)]
    [InlineData("C1aude", "anthropic-claude", ClaimKind.ExactName, true)]
    [InlineData("Ｃｌａｕｄｅ", "anthropic-claude", ClaimKind.ExactName, false)]
    [InlineData("Cl\u200Baude", "anthropic-claude", ClaimKind.ExactName, false)]
    [InlineData("ChatGPT", "openai-chatgpt", ClaimKind.ExactName, false)]
    [InlineData("ChatGРТ", "openai-chatgpt", ClaimKind.ExactName, true)]
    [InlineData("OpenAI Codex", "openai-codex", ClaimKind.ExactName, false)]
    [InlineData("Cursor", "cursor", ClaimKind.ExactName, false)]
    [InlineData("Cursоr", "cursor", ClaimKind.ExactName, true)]
    [InlineData("Visual Studio Code", "microsoft-vscode", ClaimKind.ExactName, false)]
    [InlineData("Wlndsurf", "windsurf", ClaimKind.ExactName, true)]
    [InlineData("Microsoft 365 Copilot", "microsoft-copilot", ClaimKind.Keyword, false)]
    public void NamesClaimBrandsAndLookalikesAreSpotted(string name, string vendor, ClaimKind kind, bool lookalike)
    {
        var claim = _matcher.Claim(name).ShouldNotBeNull();

        claim.Vendor.Id.ShouldBe(vendor);
        claim.Kind.ShouldBe(kind);
        claim.Lookalike.ShouldBe(lookalike);
    }

    [Theory]
    [InlineData("Adobe Media Encoder 2025")]
    [InlineData("Mouse Cursor Settings")]
    [InlineData("Visual Studio 2022")]
    [InlineData("Codex Gigas Viewer")]
    [InlineData("Continue")]
    [InlineData("Notes")]
    [InlineData("")]
    public void OrdinaryNamesClaimNothing(string name)
    {
        _matcher.Claim(name).ShouldBeNull();
    }
}
