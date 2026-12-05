namespace Ravionix.AIGuard.Core.FakeApps;

/// <summary>What an offline Authenticode check can say about a file.</summary>
public enum SignatureStatus
{
    /// <summary>Signature and file hash check out, and the chain reaches a trusted root. Revocation is not checked.</summary>
    Valid = 0,

    /// <summary>The file carries no embedded signature.</summary>
    NoSignature = 1,

    /// <summary>Positive evidence of tampering or distrust: the file changed after signing, or the certificate is explicitly distrusted.</summary>
    BadSignature = 2,

    /// <summary>The signature could not be confirmed offline (missing intermediate, untrusted or self-signed root, expiry). Not proof of a fake.</summary>
    NotVerifiableOffline = 3,

    /// <summary>Not checked: unreadable, refused by the reader, too large, or an unexpected error.</summary>
    NotChecked = 4,
}

/// <summary>
/// The result of checking one file. The subject is read only for <see cref="SignatureStatus.Valid"/>
/// results, so a self-signed certificate claiming a vendor's name never yields a subject to compare.
/// </summary>
public sealed record SignatureCheck(SignatureStatus Status, string Detail, string? SubjectCommonName = null, string? SubjectOrganization = null, int HResult = 0)
{
    public static SignatureCheck NotChecked(string detail) => new(SignatureStatus.NotChecked, detail);
}

/// <summary>Checks a file's embedded Authenticode signature, in-process and offline. Faked in tests.</summary>
public interface ISignatureVerifier
{
    SignatureCheck Verify(string path);
}

/// <summary>
/// Maps a WinVerifyTrust result to a <see cref="SignatureStatus"/>. Kept apart from the native call so
/// the mapping is tested: only "no signature", "file changed after signing" and "explicitly
/// distrusted" are positive evidence; chain-building failures are "couldn't verify offline", because
/// the check never fetches missing intermediates or revocation data.
/// </summary>
public static class TrustResults
{
    public const int TrustENoSignature = unchecked((int)0x800B0100);
    public const int TrustEBadDigest = unchecked((int)0x80096010);
    public const int TrustECertSignature = unchecked((int)0x80096004);
    public const int TrustEExplicitDistrust = unchecked((int)0x800B0111);
    public const int CertEChaining = unchecked((int)0x800B010A);
    public const int CertEUntrustedRoot = unchecked((int)0x800B0109);
    public const int CertEExpired = unchecked((int)0x800B0101);
    public const int CertEUntrustedTestRoot = unchecked((int)0x800B010D);
    public const int CertEWrongUsage = unchecked((int)0x800B0110);
    public const int CryptERevocationOffline = unchecked((int)0x80092013);
    public const int CryptENoRevocationCheck = unchecked((int)0x80092012);
    public const int TrustETimeStamp = unchecked((int)0x80096005);
    public const int TrustESubjectFormUnknown = unchecked((int)0x800B0003);

    public static (SignatureStatus Status, string Detail) Map(int hresult) => hresult switch
    {
        0 => (SignatureStatus.Valid, "valid signature (revocation not checked offline)"),
        TrustENoSignature => (SignatureStatus.NoSignature, "no digital signature"),
        TrustEBadDigest => (SignatureStatus.BadSignature, "the file was changed after it was signed"),
        TrustECertSignature => (SignatureStatus.BadSignature, "the signature itself is invalid"),
        TrustEExplicitDistrust => (SignatureStatus.BadSignature, "the signing certificate is marked as distrusted on this PC"),
        CertEChaining => (SignatureStatus.NotVerifiableOffline, "the certificate chain could not be built offline"),
        CertEUntrustedRoot or CertEUntrustedTestRoot => (SignatureStatus.NotVerifiableOffline, "signed with a certificate this PC does not trust (possibly self-signed)"),
        CertEExpired => (SignatureStatus.NotVerifiableOffline, "the signing certificate has expired and the signature has no valid timestamp"),
        CertEWrongUsage => (SignatureStatus.NotVerifiableOffline, "the certificate is not meant for code signing"),
        CryptERevocationOffline or CryptENoRevocationCheck => (SignatureStatus.NotVerifiableOffline, "revocation could not be checked offline"),
        TrustETimeStamp => (SignatureStatus.NotVerifiableOffline, "the timestamp could not be verified"),
        TrustESubjectFormUnknown => (SignatureStatus.NotChecked, "not a file type that carries a signature"),
        _ => (SignatureStatus.NotChecked, $"signature check failed (0x{hresult:X8})"),
    };
}
