using System.Security.Cryptography.X509Certificates;
using Ravionix.AIGuard.Core.FakeApps;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Native;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.FakeApps;

/// <summary>
/// The offline Authenticode check on real files, and the result mapping that decides what counts as
/// evidence of a fake (Advisor condition 2: failing offline is not the same as fake).
/// </summary>
public sealed class SignatureVerifierTests : IDisposable
{
    private readonly FixtureTree _tree = new();
    private readonly WinTrustSignatureVerifier _verifier = new();

    public void Dispose() => _tree.Dispose();

    [Fact]
    public void ASignedProgramIsValidAndItsSignerIsReadExactly()
    {
        var copy = SignedBinaries.CopySigned(Path.Combine(_tree.Root, "signed", "host.exe"));

        var check = _verifier.Verify(copy);

        check.Status.ShouldBe(SignatureStatus.Valid);
        check.SubjectOrganization.ShouldBe("Microsoft Corporation");
        check.SubjectCommonName.ShouldNotBeNullOrWhiteSpace();
    }

    [Fact]
    public void AProgramWithItsSignatureRemovedIsUnsigned()
    {
        var copy = SignedBinaries.CopyUnsigned(Path.Combine(_tree.Root, "fake", "Claude.exe"));

        var check = _verifier.Verify(copy);

        check.Status.ShouldBe(SignatureStatus.NoSignature);
        check.SubjectOrganization.ShouldBeNull();
    }

    [Fact]
    public void AProgramChangedAfterSigningHasABadSignatureAndNoSubject()
    {
        var copy = SignedBinaries.CopyTampered(Path.Combine(_tree.Root, "tampered", "host.exe"));

        var check = _verifier.Verify(copy);

        check.Status.ShouldBe(SignatureStatus.BadSignature);
        check.SubjectOrganization.ShouldBeNull("a subject is only read for a valid signature");
    }

    [Fact]
    public void AFileThatIsNotAProgramIsNotChecked()
    {
        var path = _tree.Write(Path.Combine("notes", "readme.txt"), "plain text");

        _verifier.Verify(path).Status.ShouldBe(SignatureStatus.NotChecked);
    }

    [Fact]
    public void TheCopiedLeafCertificateIsStillUsableAfterTheTrustStateIsClosed()
    {
        var copy = SignedBinaries.CopySigned(Path.Combine(_tree.Root, "signed", "host.exe"));

        var (result, leaf) = WinTrustSignatureVerifier.VerifyAndCopyLeaf(copy);

        result.ShouldBe(0);
        leaf.ShouldNotBeNull();
        GC.Collect();
        using var certificate = X509CertificateLoader.LoadCertificate(leaf);
        WinTrustSignatureVerifier.SubjectNames(certificate.SubjectName).Organization.ShouldBe("Microsoft Corporation");
    }

    [Fact]
    public void QuotedOrganisationsWithCommasAreMatchedExactly()
    {
        var name = new X500DistinguishedName("CN=\"Anthropic, PBC\", O=\"Anthropic, PBC\", L=San Francisco, C=US");

        WinTrustSignatureVerifier.SubjectNames(name).ShouldBe(("Anthropic, PBC", "Anthropic, PBC"));
    }

    [Theory]
    [InlineData(0, SignatureStatus.Valid)]
    [InlineData(TrustResults.TrustENoSignature, SignatureStatus.NoSignature)]
    [InlineData(TrustResults.TrustEBadDigest, SignatureStatus.BadSignature)]
    [InlineData(TrustResults.TrustECertSignature, SignatureStatus.BadSignature)]
    [InlineData(TrustResults.TrustEExplicitDistrust, SignatureStatus.BadSignature)]
    [InlineData(TrustResults.CertEChaining, SignatureStatus.NotVerifiableOffline)]
    [InlineData(TrustResults.CertEUntrustedRoot, SignatureStatus.NotVerifiableOffline)]
    [InlineData(TrustResults.CertEUntrustedTestRoot, SignatureStatus.NotVerifiableOffline)]
    [InlineData(TrustResults.CertEExpired, SignatureStatus.NotVerifiableOffline)]
    [InlineData(TrustResults.CryptERevocationOffline, SignatureStatus.NotVerifiableOffline)]
    [InlineData(TrustResults.CryptENoRevocationCheck, SignatureStatus.NotVerifiableOffline)]
    [InlineData(TrustResults.TrustETimeStamp, SignatureStatus.NotVerifiableOffline)]
    [InlineData(TrustResults.TrustESubjectFormUnknown, SignatureStatus.NotChecked)]
    [InlineData(unchecked((int)0x80004005), SignatureStatus.NotChecked)]
    public void OnlyPositiveEvidenceMapsToAFailingStatus(int hresult, SignatureStatus expected)
    {
        TrustResults.Map(hresult).Status.ShouldBe(expected);
    }
}
