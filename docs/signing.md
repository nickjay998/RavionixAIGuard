# Signing and publishing (F16)

One MSIX serves both ways of getting AI Guard. What differs is who signs it and the identity in its manifest.

| | Microsoft Store | Our own download |
|---|---|---|
| Identity (`-Name`, `-Publisher`) | Reserved in Partner Center (Product identity) | Ours; `-Publisher` must equal the Artifact Signing certificate's subject |
| Who signs | Microsoft, after upload | Us, with Azure Artifact Signing (`build/msix/sign.ps1`) |
| SmartScreen | No warning | Builds reputation over time |
| Cost | Free registration | About $9.99 a month |

Both packages declare `uap10:PackageIntegrity` with `Content Enforcement="on"`: before each launch Windows checks
every file against the signed block map and offers Repair if one was changed. The installed folder can only be
written by Windows itself. At start, AI Guard also checks itself (`Protection/SelfCheck.cs`): files unchanged
(`VerifyContentIntegrityAsync`), signed by the Store or by us, and a package family name on our list. Otherwise it
shows "AI Guard has been changed or damaged" and doesn't run.

Sources: https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options,
https://learn.microsoft.com/en-us/windows/msix/desktop/tamper-protection,
https://learn.microsoft.com/en-us/azure/artifact-signing/how-to-signing-integrations

## Owner actions

Nothing below has been done. No account exists and no secret is in this repository.

1. **Microsoft Store.** Register at https://storedeveloper.microsoft.com (free), reserve the app name, and copy the
   Package/Identity/Name, Package/Identity/Publisher and Package family name from Product identity.
2. **Our own download** (optional; individuals in the US or Canada, or a registered organisation in the US, Canada,
   EU or UK). Create an Artifact Signing account, pass identity validation, and create a certificate profile. Copy the
   certificate subject (it becomes `-Publisher`), the account name, the profile name and the region endpoint.
3. **Tell the developer the family names.** They go in `ExpectedPackage.FamilyNames`
   (`src/Ravionix.AIGuard.Desktop/Protection/WindowsPackageFacts.cs`). Until a name is listed, an installed copy
   with that name refuses to run: the check fails closed.

## Release checklist

- [ ] `ExpectedPackage.FamilyNames` filled from Partner Center (Package family name) and, for our own download, the
      family name the Artifact Signing subject produces. `package.ps1 -Name … -Publisher …` refuses to pack otherwise
      (it runs `AReleaseBuildListsOurFamilyNames` with `AIGUARD_RELEASE=1`).
- [ ] The first Artifact Signing install: note the signature kind Windows reports (the self-check names an unexpected
      one) and adjust the allowed list if it isn't Developer.
- [ ] Terms wording approved by the owner and reviewed by a lawyer.

## Building

```powershell
# Store: build with the reserved identity, then upload the .msix in Partner Center. Don't sign it.
pwsh build/msix/package.ps1 -Version 1.0.0.0 -Name "<reserved name>" -Publisher "<CN=reserved publisher>"

# Our own download: build with our identity, then sign.
pwsh build/msix/package.ps1 -Version 1.0.0.0 -Name "Ravionix.AIGuard" -Publisher "<certificate subject>"
az login                                                           # or a federated identity in CI
pwsh build/msix/sign.ps1 -Package artifacts/Ravionix.AIGuard_1.0.0.0_x64.msix -Metadata C:\signing\metadata.json
```

`sign.ps1` restores the packaging tools in locked mode and uses SignTool (`Microsoft.Windows.SDK.BuildTools`) and the
Artifact Signing dlib (`Microsoft.ArtifactSigning.Client`) from exact paths in that restore. Both packages are pinned in
`Directory.Packages.props`, and their content hashes are in `build/msix/packages.lock.json`. Nothing is searched for,
and a missing file stops the script (F22a.1). The signing PC also needs the .NET 8 runtime and the VC++ runtime.

`metadata.json` starts from `build/msix/artifact-signing.metadata.template.json` and lives outside the repository
(`sign.ps1` refuses one inside it). In CI, sign with the official action (https://github.com/azure/artifact-signing-action)
using a federated identity stored as repository secrets, never a client secret in a file.

## Testing

The owner declined Developer Mode and side-loading, so no self-signed certificate is installed on the owner's PC.
The self-check logic is unit-tested behind `IPackageFacts` (unchanged, changed, not ours, unsigned, no package,
Windows not answering). Installing for real waits for a properly signed build: an Artifact Signing build or a Store
private flight.

## Release workflow (F22a: prepared, not enabled)

`.github/workflows/release.yml` builds, signs and attests a release. It runs only by hand, only when the repository
variable `AIGUARD_RELEASE_ENABLED` is `true`, and only in the `release` environment. Nothing secret is in the repository:
Azure is reached through an OIDC federated credential, not a client secret.

Owner actions, once the Artifact Signing identity exists:

1. In Azure: an app registration (or user-assigned managed identity) with the **Artifact Signing Certificate Profile
   Signer** role on the certificate profile, and a **federated credential** for this GitHub repository with the subject
   `repo:<owner>/<repo>:environment:release`.
2. In GitHub, Settings → Environments → `release`: required reviewers (the owner), and deployments from `main` only.
3. Environment variables on `release` (not secrets: none of them is a credential): `AZURE_CLIENT_ID`,
   `AZURE_TENANT_ID`, `ARTIFACT_SIGNING_ENDPOINT`, `ARTIFACT_SIGNING_ACCOUNT`, `ARTIFACT_SIGNING_PROFILE`,
   `AIGUARD_PACKAGE_NAME`, `AIGUARD_PUBLISHER`.
4. Fill `ExpectedPackage.FamilyNames` (the release checklist above), then set `AIGUARD_RELEASE_ENABLED` to `true`.

The job adds the .NET 8 runtime that the dlib needs. It installs nothing else: SignTool and the dlib come from the
hash-locked restore inside `sign.ps1`, and a test keeps winget and any file search out of the workflow. It writes
`metadata.json` to the runner's temp folder
(outside the repository, as `sign.ps1` requires), signs with `sign.ps1`, and then records **build provenance** with
`actions/attest-build-provenance`. Only this job may request an OIDC token (`id-token: write`) and write attestations
(`attestations: write`); the workflow's default permissions are none. Anyone can then check a downloaded package with
`gh attestation verify <file.msix> --repo <owner>/<repo>`.

## SBOM

Every CI run makes a CycloneDX SBOM of the desktop app and what it ships with (the `CycloneDX` dotnet tool at 6.3.1,
pinned in the repository's tool manifest `.config/dotnet-tools.json`, with test and development-only packages left
out) and keeps it as the `sbom-cyclonedx` artifact.

