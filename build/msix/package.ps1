<#
  Unsigned MSIX packaging dry run (M7a). Local and CI only: nothing is signed, uploaded or published.

  1. Publishes the desktop app self-contained for win-x64 (no separate .NET runtime needed).
  2. Fills the manifest template (version, display name from src/Ravionix.AIGuard.Core/Product.cs).
  3. Draws plain placeholder logos (no image files are committed).
  4. Packs with MakeAppx from the Microsoft.Windows.SDK.BuildTools NuGet package (restored in locked
     mode by build/msix/Packaging.Tools.csproj), with full manifest validation.

  F16: -Name and -Publisher set the package identity for a real build: the Store's reserved name and publisher
  (Partner Center → Product identity), or our own download's publisher, which must equal the subject of the Artifact
  Signing certificate. Without them the package keeps the unsigned dry-run identity. Signing is build/msix/sign.ps1;
  see docs/signing.md.

  Usage: pwsh build/msix/package.ps1 [-Version 0.1.0.0] [-Out artifacts] [-Name <name> -Publisher "<CN=...>"]
  Output: <Out>/Ravionix.AIGuard_<Version>_x64_unsigned.msix, or <Out>/<Name>_<Version>_x64.msix with an identity
#>
param(
    [string]$Version = "0.1.0.0",
    [string]$Out = "artifacts",
    [string]$Name = "",
    [string]$Publisher = ""
)

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$work = Join-Path $root "artifacts\msix-layout"
$outDir = Join-Path $root $Out
Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $work, $outDir | Out-Null

# 1. Publish.
dotnet publish (Join-Path $root "src\Ravionix.AIGuard.Desktop\Ravionix.AIGuard.Desktop.csproj") -c Release -r win-x64 --self-contained true -p:PublishReadyToRun=false -o $work
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed ($LASTEXITCODE)" }

# 1a. F27b: Live mode watch's hook helper, self-contained in the same folder, so it runs on the app's own .NET (a PC
# need not have .NET installed). The manifest's App Execution Alias points at it.
dotnet publish (Join-Path $root "src\Ravionix.AIGuard.Hook\Ravionix.AIGuard.Hook.csproj") -c Release -r win-x64 --self-contained true -p:PublishReadyToRun=false -o $work
if ($LASTEXITCODE -ne 0) { throw "dotnet publish of the hook helper failed ($LASTEXITCODE)" }
if (-not (Test-Path (Join-Path $work "aiguard-hook.exe"))) { throw "aiguard-hook.exe is missing from the package folder" }
$hookConfig = Get-Content (Join-Path $work "aiguard-hook.runtimeconfig.json") -Raw
if ($hookConfig -notmatch '"includedFrameworks"') { throw "aiguard-hook.exe is not self-contained; it would need .NET installed on the PC" }

# 1b. F23: light obfuscation of the protection assembly only (build/obfuscate). Fails the package if it fails.
& (Join-Path $root "build\obfuscate\obfuscate.ps1") -Folder $work

# 2. Manifest.
$product = Get-Content (Join-Path $root "src\Ravionix.AIGuard.Core\Product.cs") -Raw
if ($product -notmatch 'DisplayName\s*=\s*"([^"]+)"') { throw "Product.DisplayName not found" }
$displayName = [System.Security.SecurityElement]::Escape($Matches[1])
$manifest = (Get-Content (Join-Path $PSScriptRoot "AppxManifest.xml") -Raw).Replace('$VERSION$', $Version).Replace('$DISPLAYNAME$', $displayName)
if (($Name -eq "") -ne ($Publisher -eq "")) { throw "Give both -Name and -Publisher, or neither (unsigned dry run)" }
if ($Name -ne "") {
    # F16 (Advisor): a release must list our package family names, or every installed copy refuses to run.
    $env:AIGUARD_RELEASE = "1"
    dotnet test (Join-Path $root "tests\Ravionix.AIGuard.Core.Tests\Ravionix.AIGuard.Core.Tests.csproj") --filter "FullyQualifiedName~AReleaseBuildListsOurFamilyNames"
    $failed = $LASTEXITCODE
    Remove-Item Env:AIGUARD_RELEASE
    if ($failed -ne 0) { throw "ExpectedPackage.FamilyNames is empty or wrong: fill it before a release (docs/signing.md)" }
}
if ($Name -ne "") {
    $xml = [xml]$manifest
    $xml.Package.Identity.Name = $Name
    $xml.Package.Identity.Publisher = $Publisher
    $manifest = $xml.OuterXml
}
Set-Content -Path (Join-Path $work "AppxManifest.xml") -Value $manifest -Encoding utf8

# 3. Placeholder logos.
Add-Type -AssemblyName System.Drawing
$assets = Join-Path $work "Assets"
New-Item -ItemType Directory -Force -Path $assets | Out-Null
foreach ($logo in @(@{ Name = "Square150x150Logo.png"; Size = 150 }, @{ Name = "Square44x44Logo.png"; Size = 44 }, @{ Name = "StoreLogo.png"; Size = 50 })) {
    $bitmap = New-Object System.Drawing.Bitmap $logo.Size, $logo.Size
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $graphics.Clear([System.Drawing.Color]::FromArgb(255, 47, 109, 179))
    $graphics.Dispose()
    $bitmap.Save((Join-Path $assets $logo.Name), [System.Drawing.Imaging.ImageFormat]::Png)
    $bitmap.Dispose()
}

# 4. Pack with MakeAppx from the restored build-tools package.
dotnet restore (Join-Path $PSScriptRoot "Packaging.Tools.csproj") --locked-mode
if ($LASTEXITCODE -ne 0) { throw "restoring the packaging tools failed ($LASTEXITCODE)" }
$packages = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else { Join-Path $env:USERPROFILE ".nuget\packages" }
$makeAppx = Get-ChildItem (Join-Path $packages "microsoft.windows.sdk.buildtools") -Recurse -Filter makeappx.exe |
    Where-Object { $_.FullName -match '\\x64\\' } | Sort-Object FullName | Select-Object -Last 1
if (-not $makeAppx) { throw "makeappx.exe not found in the Microsoft.Windows.SDK.BuildTools package" }

$package = if ($Name -ne "") { Join-Path $outDir "${Name}_${Version}_x64.msix" } else { Join-Path $outDir "Ravionix.AIGuard_${Version}_x64_unsigned.msix" }
& $makeAppx.FullName pack /d $work /p $package /o
if ($LASTEXITCODE -ne 0) { throw "MakeAppx failed ($LASTEXITCODE)" }
Write-Host "Package (not signed yet): $package"
