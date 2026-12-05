# ADR 0001: WPF for the desktop UI

Status: accepted (M0, 2026-10-08)

## Context

The brief asks for a .NET 10 desktop UI, WPF or WinUI 3, with the choice justified. The app is
Windows-only. v1 is a scanner run as the signed-in user; v2 adds a LocalSystem service with a
named-pipe link to the UI.

## Decision

Use WPF (`net10.0-windows`, `UseWPF`), with all logic in `Ravionix.AIGuard.Core`.

## Why

- **Installer fit.** WinUI 3 apps are packaged by default and depend on the Windows App SDK runtime.
  Microsoft's packaging guidance says apps that need a SYSTEM service, as v2 will, are better served
  by a traditional installer
  ([Microsoft Learn](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/packaging/)).
  WPF ships in a plain MSI with no extra runtime.
- **Reuse.** RavionixGuard already ships a WPF desktop and a signed MSI pipeline. Screens,
  view-model patterns, styling and the signing setup carry over instead of being rebuilt.
- **Support.** Microsoft lists WPF and WinUI 3 as its two recommended native UI stacks. WPF is part
  of .NET 10, so it follows the .NET release cadence with no separate SDK to track.
- **Smaller attack surface for a security tool.** No WebView, no extra runtime installer and no
  package identity to manage.

## Costs we accept

- Fluent styling is less native out of the box than WinUI 3. If needed, the WPF-UI library that
  RavionixGuard uses can supply it later.
- WPF is Windows-only. That matches the product. If macOS or Linux ever becomes a goal, Avalonia is
  the migration path, and keeping Core UI-free keeps that door open.

## Enforced by

`Architecture/PromiseArchitectureTests.CoreHasNoUiDependency`.
