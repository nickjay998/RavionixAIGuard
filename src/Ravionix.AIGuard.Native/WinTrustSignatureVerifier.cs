using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Ravionix.AIGuard.Core.FakeApps;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security.WinTrust;

namespace Ravionix.AIGuard.Native;

/// <summary>
/// Offline Authenticode check of one file (design note section 16).
/// <para>
/// WinVerifyTrust VERIFY with revocation off and cache-only URL retrieval, so nothing is fetched (no
/// CRL, OCSP or missing intermediate) and no UI is shown. Only when that succeeds, the signer's leaf
/// certificate is read from the same verification state (WTHelper* functions) and copied into managed
/// memory. CLOSE runs in a finally block on every path, and no native pointer outlives it. Because the
/// subject comes from the certificate WinVerifyTrust just validated, there is no second file read.
/// Callers check the path with SafeFileReader first.
/// </para>
/// </summary>
public sealed class WinTrustSignatureVerifier : ISignatureVerifier
{
    /// <summary>WINTRUST_ACTION_GENERIC_VERIFY_V2.</summary>
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    public SignatureCheck Verify(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        var (hresult, leaf) = VerifyAndCopyLeaf(path);
        var (status, detail) = TrustResults.Map(hresult);
        if (status != SignatureStatus.Valid)
        {
            return new SignatureCheck(status, detail, HResult: hresult);
        }

        if (leaf is null)
        {
            return SignatureCheck.NotChecked("valid signature, but the signer could not be read");
        }

        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(leaf);
            var (commonName, organization) = SubjectNames(certificate.SubjectName);
            return new SignatureCheck(status, detail, commonName, organization, hresult);
        }
        catch (CryptographicException)
        {
            return SignatureCheck.NotChecked("valid signature, but the signer could not be read");
        }
    }

    /// <summary>CN (2.5.4.3) and O (2.5.4.10) exactly as signed, unquoted. Used for exact matching only.</summary>
    public static (string? CommonName, string? Organization) SubjectNames(X500DistinguishedName name)
    {
        ArgumentNullException.ThrowIfNull(name);
        string? Single(string oid) => name.EnumerateRelativeDistinguishedNames()
            .Where(r => !r.HasMultipleElements && r.GetSingleElementType().Value == oid)
            .Select(r => r.GetSingleElementValue())
            .FirstOrDefault();

        return (Single("2.5.4.3"), Single("2.5.4.10"));
    }

    /// <summary>The WinVerifyTrust result, and the signer's leaf certificate bytes when it succeeded.</summary>
    internal static unsafe (int Result, byte[]? Leaf) VerifyAndCopyLeaf(string path)
    {
        fixed (char* file = path)
        {
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)sizeof(WINTRUST_FILE_INFO),
                pcwszFilePath = file,
            };

            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)sizeof(WINTRUST_DATA),
                dwUIChoice = WINTRUST_DATA_UICHOICE.WTD_UI_NONE,
                fdwRevocationChecks = WINTRUST_DATA_REVOCATION_CHECKS.WTD_REVOKE_NONE,
                dwUnionChoice = WINTRUST_DATA_UNION_CHOICE.WTD_CHOICE_FILE,
                dwStateAction = WINTRUST_DATA_STATE_ACTION.WTD_STATEACTION_VERIFY,
                dwProvFlags = WINTRUST_DATA_PROVIDER_FLAGS.WTD_REVOCATION_CHECK_NONE | WINTRUST_DATA_PROVIDER_FLAGS.WTD_CACHE_ONLY_URL_RETRIEVAL,
            };
            data.Anonymous.pFile = &fileInfo;

            var action = GenericVerifyV2;
            try
            {
                var result = PInvoke.WinVerifyTrust(HWND.Null, &action, &data);
                return (result, result == 0 ? CopyLeaf(data.hWVTStateData) : null);
            }
            finally
            {
                data.dwStateAction = WINTRUST_DATA_STATE_ACTION.WTD_STATEACTION_CLOSE;
                _ = PInvoke.WinVerifyTrust(HWND.Null, &action, &data);
            }
        }
    }

    /// <summary>Signer 0 (not a countersigner), certificate 0 (the leaf), copied out before CLOSE frees it.</summary>
    private static unsafe byte[]? CopyLeaf(HANDLE state)
    {
        if (state.IsNull)
        {
            return null;
        }

        var provider = PInvoke.WTHelperProvDataFromStateData(state);
        if (provider is null)
        {
            return null;
        }

        // CsWin32 returns CRYPT_PROVIDER_DATA_unmanaged* but takes ref CRYPT_PROVIDER_DATA. The two
        // generated structs have the same fields (they differ only in the union's type name, a single
        // pointer either way), so the reinterpretation is exact; the size check guards a future change.
        if (sizeof(CRYPT_PROVIDER_DATA) != sizeof(CRYPT_PROVIDER_DATA_unmanaged))
        {
            return null;
        }

        var signer = PInvoke.WTHelperGetProvSignerFromChain(ref *(CRYPT_PROVIDER_DATA*)provider, 0, false, 0);
        if (signer is null)
        {
            return null;
        }

        var certificate = PInvoke.WTHelperGetProvCertFromChain(signer, 0);
        if (certificate is null || certificate->pCert is null)
        {
            return null;
        }

        var context = certificate->pCert;
        if (context->pbCertEncoded is null || context->cbCertEncoded is 0 or > 64 * 1024)
        {
            return null;
        }

        return new ReadOnlySpan<byte>(context->pbCertEncoded, (int)context->cbCertEncoded).ToArray();
    }
}
