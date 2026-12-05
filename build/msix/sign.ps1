<#
  F16: signs a package built by package.ps1 for our own download, with Azure Artifact Signing through SignTool.
  The Store build is NOT signed here: it is uploaded to Partner Center unsigned and Microsoft signs it.

  Nothing secret is in this repository. The signing account, certificate profile and endpoint come from a
  metadata.json kept outside the repo (copy build/msix/artifact-signing.metadata.template.json and fill it in), and
  the sign-in comes from DefaultAzureCredential (az login on a PC, a federated identity in CI). See docs/signing.md.

  F22a.1: SignTool and the Artifact Signing dlib both come from NuGet packages pinned in Directory.Packages.props and
  hash-locked in packages.lock.json (Microsoft.Windows.SDK.BuildTools, Microsoft.ArtifactSigning.Client), at the exact
  paths below. Nothing is searched for, and a missing file stops the script. The dlib also needs the .NET 8 runtime and
  the VC++ runtime on the signing PC. A test keeps the versions here equal to Directory.Packages.props.
  https://learn.microsoft.com/en-us/azure/artifact-signing/how-to-signing-integrations

  Usage: pwsh build/msix/sign.ps1 -Package <file.msix> -Metadata <path\metadata.json>
#>
param(
    [Parameter(Mandatory = $true)][string]$Package,
    [Parameter(Mandatory = $true)][string]$Metadata
)

$BuildToolsVersion = "10.0.28000.2705"
$SignToolFolder = "10.0.28000.0"
$ArtifactSigningVersion = "1.0.128"

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")

foreach ($file in @($Package, $Metadata)) {
    if (-not (Test-Path $file -PathType Leaf)) { throw "Not found: $file" }
}

# The metadata must live outside the repository, so an account name or profile is never committed by mistake.
$metadataFull = (Resolve-Path $Metadata).Path
if ($metadataFull.StartsWith($root.Path, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Keep metadata.json outside the repository: $metadataFull"
}

$settings = Get-Content $metadataFull -Raw | ConvertFrom-Json
foreach ($key in @("Endpoint", "CodeSigningAccountName", "CertificateProfileName")) {
    $value = $settings.$key
    if ([string]::IsNullOrWhiteSpace($value) -or $value -like "<*>") { throw "metadata.json: fill in $key" }
}

dotnet restore (Join-Path $PSScriptRoot "Packaging.Tools.csproj") --locked-mode
if ($LASTEXITCODE -ne 0) { throw "restoring the packaging tools failed ($LASTEXITCODE)" }
$packages = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else { Join-Path $env:USERPROFILE ".nuget\packages" }
$signTool = Join-Path $packages "microsoft.windows.sdk.buildtools\$BuildToolsVersion\bin\$SignToolFolder\x64\signtool.exe"
$dlib = Join-Path $packages "microsoft.artifactsigning.client\$ArtifactSigningVersion\bin\x64\Azure.CodeSigning.Dlib.dll"
foreach ($file in @($signTool, $dlib)) {
    if (-not (Test-Path $file -PathType Leaf)) { throw "Not found after the locked restore: $file" }
}

# Artifact Signing certificates last three days, so the timestamp is what keeps the signature valid afterwards.
& $signTool sign /v /fd SHA256 /tr "http://timestamp.acs.microsoft.com" /td SHA256 /dlib $dlib /dmdf $metadataFull $Package
if ($LASTEXITCODE -ne 0) { throw "SignTool failed ($LASTEXITCODE)" }

& $signTool.FullName verify /pa /v $Package
if ($LASTEXITCODE -ne 0) { throw "The signature did not verify ($LASTEXITCODE)" }
Write-Host "Signed and verified: $Package"
