<#
  Free preview release: a portable, UNSIGNED zip of AI Guard (no installer, no signing, nothing uploaded here).
  The preview-release workflow runs it, then attests the zip and publishes it as a GitHub pre-release.

  - Desktop app + Live mode hook helper, self-contained (no .NET needed on the PC), in the zip's root.
  - The command-line host in cli\ (it targets a different Windows TFM, so it keeps its own copy of the shared files).
  - The protection assembly gets the same light obfuscation as the MSIX build (build/obfuscate).
  - LICENSE, NOTICE and THIRD-PARTY-NOTICES.md go in the zip, as Apache-2.0 asks.
  - Writes <zip>.sha256 next to the zip ("<hash>  <file name>", lower-case hex).

  Unsigned builds report themselves as a developer build on the Protection page, and SmartScreen may warn on first
  run. Code signing is the separate, disabled release.yml (docs/signing.md).

  Usage (PowerShell 7): build/portable/package-zip.ps1 -Version 0.1.0 [-Out artifacts]
#>
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$')][string]$Version,
    [string]$Out = "artifacts"
)

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$outDir = Join-Path $root $Out
$work = Join-Path $root "artifacts\portable\RavionixAIGuard"
Remove-Item (Join-Path $root "artifacts\portable") -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $work, $outDir | Out-Null

$common = @("-c", "Release", "-r", "win-x64", "--self-contained", "true", "-p:PublishReadyToRun=false", "-p:Version=$Version")

dotnet publish (Join-Path $root "src\Ravionix.AIGuard.Desktop\Ravionix.AIGuard.Desktop.csproj") @common -o $work
if ($LASTEXITCODE -ne 0) { throw "dotnet publish of the desktop app failed ($LASTEXITCODE)" }

dotnet publish (Join-Path $root "src\Ravionix.AIGuard.Hook\Ravionix.AIGuard.Hook.csproj") @common -o $work
if ($LASTEXITCODE -ne 0) { throw "dotnet publish of the hook helper failed ($LASTEXITCODE)" }
if (-not (Test-Path (Join-Path $work "aiguard-hook.exe"))) { throw "aiguard-hook.exe is missing" }

$cli = Join-Path $work "cli"
dotnet publish (Join-Path $root "src\Ravionix.AIGuard.Cli\Ravionix.AIGuard.Cli.csproj") @common -o $cli
if ($LASTEXITCODE -ne 0) { throw "dotnet publish of the command-line host failed ($LASTEXITCODE)" }
if (-not (Test-Path (Join-Path $cli "aiguard.exe"))) { throw "cli\aiguard.exe is missing" }

& (Join-Path $root "build\obfuscate\obfuscate.ps1") -Folder $work

# Symbols are not shipped. (-Filter, not -Include: Windows PowerShell ignores -Include with -LiteralPath and would
# match every file.)
Get-ChildItem -Path $work -Filter "*.pdb" -Recurse -File | Remove-Item -Force
foreach ($required in "Ravionix.AIGuard.Desktop.exe", "aiguard-hook.exe", "cli/aiguard.exe", "Ravionix.AIGuard.Protection.dll") {
    if (-not (Test-Path (Join-Path $work $required) -PathType Leaf)) { throw "$required is missing from the zip folder" }
}

foreach ($file in "LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.md") {
    Copy-Item (Join-Path $root $file) $work
}

$zipName = "RavionixAIGuard-$Version-win-x64-preview.zip"
$zip = Join-Path $outDir $zipName
Remove-Item $zip, "$zip.sha256" -Force -ErrorAction SilentlyContinue
Compress-Archive -Path (Join-Path $work "*") -DestinationPath $zip -CompressionLevel Optimal

$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -Path "$zip.sha256" -Value "$hash  $zipName" -Encoding ascii -NoNewline
Write-Host "Built $zipName"
Write-Host "SHA-256 $hash"
