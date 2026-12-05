<#
  F23 (Advisor, owner-approved 2026-10-28): light obfuscation of Ravionix.AIGuard.Protection.dll only, the assembly
  that holds AI Guard's self-check, package-identity check and licence seam. Nothing WPF reflects on, nothing
  serialised, and no public API is renamed (Desktop and the tests call it).

  - Obfuscar 2.2.50 comes from NuGet, restored in locked mode by Obfuscation.Tools.csproj (contentHash in
    packages.lock.json), and runs by its exact path; a missing file fails the build. It needs no network.
  - Settings: public names kept; private and internal names renamed; string literals hidden. No control-flow changes.
  - The obfuscated dll replaces the original in -Folder. Its .pdb is removed (it would map the names back), and the
    rename map is kept out of the shipped folder, under artifacts\obfuscation\.

  Usage (Windows PowerShell 5.1 or later): build/obfuscate/obfuscate.ps1 -Folder <publish or test output folder>
#>
param(
    [Parameter(Mandatory = $true)][string]$Folder
)

$ErrorActionPreference = "Stop"
$ObfuscarVersion = "2.2.50"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$folderPath = (Resolve-Path $Folder).Path
$dll = Join-Path $folderPath "Ravionix.AIGuard.Protection.dll"
if (-not (Test-Path $dll -PathType Leaf)) { throw "Not found: $dll" }

dotnet restore (Join-Path $PSScriptRoot "Obfuscation.Tools.csproj") --locked-mode
if ($LASTEXITCODE -ne 0) { throw "restoring the obfuscation tools failed ($LASTEXITCODE)" }
$packages = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else { Join-Path $env:USERPROFILE ".nuget\packages" }
$tool = Join-Path $packages "obfuscar\$ObfuscarVersion\tools\Obfuscar.Console.exe"
if (-not (Test-Path $tool -PathType Leaf)) { throw "Not found after the locked restore: $tool" }

# The .NET runtime the references resolve against: the folder itself for a self-contained publish, else the newest
# installed Microsoft.NETCore.App 10.
$runtime = $folderPath
if (-not (Test-Path (Join-Path $folderPath "System.Runtime.dll"))) {
    $shared = Join-Path ${env:ProgramFiles} "dotnet\shared\Microsoft.NETCore.App"
    $runtime = (Get-ChildItem $shared -Directory | Where-Object { $_.Name -like "10.*" } | Sort-Object { [version]$_.Name } | Select-Object -Last 1).FullName
    if (-not $runtime) { throw "No .NET 10 runtime found under $shared" }
}

$work = Join-Path $root "artifacts\obfuscation"
$out = Join-Path $work "out"
Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $out | Out-Null

$esc = { param($s) [System.Security.SecurityElement]::Escape($s) }
$config = @"
<?xml version="1.0"?>
<Obfuscator>
  <Var name="InPath" value="$(& $esc $folderPath)" />
  <Var name="OutPath" value="$(& $esc $out)" />
  <Var name="KeepPublicApi" value="true" />
  <Var name="HidePrivateApi" value="true" />
  <Var name="HideStrings" value="true" />
  <Var name="RenameProperties" value="true" />
  <Var name="RenameEvents" value="true" />
  <Var name="RenameFields" value="true" />
  <Var name="UseUnicodeNames" value="false" />
  <Var name="UseKoreanNames" value="false" />
  <AssemblySearchPath path="$(& $esc $folderPath)" />
  <AssemblySearchPath path="$(& $esc $runtime)" />
  <Module file="$(& $esc $dll)" />
</Obfuscator>
"@
$configFile = Join-Path $work "obfuscar.xml"
Set-Content -Path $configFile -Value $config -Encoding UTF8

& $tool $configFile
if ($LASTEXITCODE -ne 0) { throw "Obfuscar failed ($LASTEXITCODE)" }

$result = Join-Path $out "Ravionix.AIGuard.Protection.dll"
if (-not (Test-Path $result -PathType Leaf)) { throw "Obfuscar wrote no output: $result" }
Copy-Item $result $dll -Force
Remove-Item (Join-Path $folderPath "Ravionix.AIGuard.Protection.pdb") -Force -ErrorAction SilentlyContinue
Write-Output "Obfuscated: $dll (rename map: $(Join-Path $out 'Mapping.txt'))"
