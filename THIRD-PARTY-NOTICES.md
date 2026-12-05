# Third-party notices

Ravionix AI Guard includes material from the projects below. Each is used under the licence shown.

## NuGet packages (the complete shipping graph)

Every package the shipping projects resolve, from their committed `packages.lock.json` files. A test
(`SupplyChainTests`) fails if this table and the lock files disagree. No NuGet package's code ships as a
library: all of these run at build time only. Licences were read from each package's own `.nuspec`.

| Package | Version | Licence | Used for | Ships in the app |
|---|---|---|---|---|
| `Microsoft.CodeAnalysis.BannedApiAnalyzers` | 5.6.0 | MIT | Compile-time check that banned APIs (network, process start) are never used | No (analyzer) |
| `Microsoft.Windows.CsWin32` | 0.3.355 | MIT | Generates the Win32 P/Invoke declarations for the reviewed native allow-lists | No (source generator); its generated declarations are compiled into the two native assemblies |
| `Microsoft.Windows.SDK.Win32Metadata` | 71.0.28-preview | Microsoft Windows SDK licence (`sdk_license.txt` in the package) | Win32 API metadata read by CsWin32 at build time | No; the declarations generated from it are compiled in |
| `Microsoft.Windows.SDK.Win32Docs` | 0.1.42-alpha | Microsoft Windows SDK licence (https://aka.ms/WinSDKLicenseURL) | API documentation used by CsWin32 for generated comments | No |
| `Microsoft.Windows.WDK.Win32Metadata` | 0.13.25-experimental | Microsoft Windows SDK licence (`sdk_license.txt` in the package) | Driver-kit metadata, a CsWin32 dependency | No |

The .NET runtime and Windows Desktop runtime are Microsoft components installed separately (or bundled
with a self-contained build) under their own licences.

## Windows SDK projection (F10, ships in the app)

The desktop app targets `net10.0-windows10.0.22000.0` (Advisor-approved 2026-10-20) for Watch mode's Windows
notifications and "Start with Windows", and F11's Windows Hello prompt. The .NET SDK then references the Windows SDK
projection as a framework reference (not a PackageReference, so it is not in the lock files above), and a
self-contained build ships two assemblies from it:

- **Microsoft.Windows.SDK.NET.dll**, version 10.0.22000.55 (from the `Microsoft.Windows.SDK.NET.Ref` 10.0.22000.57
  targeting pack), by Microsoft. Licence: Microsoft Windows SDK licence (https://aka.ms/WinSDKLicenseURL); the
  package asks for licence acceptance.
- **WinRT.Runtime.dll**, version 2.2.0.48161, C#/WinRT, bundled in the same pack. Licence: MIT
  (https://github.com/microsoft/CsWinRT).

These are kept out of the package table above on purpose: that table is the lock-file graph, and a test pins it.

**For the owner:** like the Win32 metadata above, the Windows SDK licence should be confirmed in the licence review
before release.

## gitleaks (secret detection rules)

- Source: https://github.com/gitleaks/gitleaks, `config/gitleaks.toml`
- Version: v8.30.1 (commit 83d9cd684c87d95d656c1458ef04895a7f1cbd8e)
- Used as: the secret patterns, keywords, entropy floors and allow-lists in
  `src/Ravionix.AIGuard.Core/Secrets/gitleaks-rules.json`, converted by
  `tools/secret-rules/convert.py`. No gitleaks code is included; nothing is sent anywhere to verify
  a secret.
- Modified: patterns are as upstream except the entries in `LOCAL_FIXES` (listed in the pack's
  `localFixes` with reasons). Three so far:
  - `openai-api-key` without its trailing `\b` (F22b).
  - The global allow-list's `(?i)^true|false|null$` grouped as `(?i)^(?:true|false|null)$` (F22b).
  - `aws-access-token`'s entropy floor lowered from 3 to 2 (`LOCAL_ENTROPY`, F22b.1).
- Licence: MIT

```
MIT License

Copyright (c) 2019 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Obfuscar (build-time only, F23)

- Source: https://github.com/obfuscar/obfuscar, NuGet package `Obfuscar` 2.2.50 (published 2025-12-15), restored in
  locked mode by `build/obfuscate/Obfuscation.Tools.csproj` (content hash in its `packages.lock.json`).
- Used as: the release build's light obfuscation of `Ravionix.AIGuard.Protection.dll` (`build/obfuscate/obfuscate.ps1`).
  It changes names and hides strings inside our own assembly; no Obfuscar code is added to it, and the tool itself does
  not ship.
- Licence: MIT.

## RavionixGuard (same owner)

Code copied from the owner's RavionixGuard (SentinelGuard) repository is listed with source commits
in `docs/copied-code.md`. Same owner, no separate licence.

## RAVIONIX robot companion (owner asset)

`src/Ravionix.AIGuard.Desktop/Assets/Robot/*.png` (F21, replacing the F14 operator art) are frames of the owner's own
robot from the Ravionix website, as approved in the Advisor's `design/robot-wall-widget.html`. They are rendered once,
at development time, by `tools/robot-render` with three.js 0.160.0 (MIT) in the developer's installed browser; no
three.js code, browser or web engine ships with the app, only the PNG frames. Not third-party material; no separate
licence.

## RAVIONIX mark (owner asset)

The hexagon mark in the left menu is drawn in `Theme.xaml` from the paths of the owner's `apps/web/public/logo.svg`.
