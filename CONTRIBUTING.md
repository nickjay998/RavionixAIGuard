# Contributing to Ravionix AI Guard

AI Guard is an open-source project, and fixes, tests, new checks and bug reports are welcome.

## Before you start

- **Security problems go to security@ravionix.com, not a public issue.** See [SECURITY.md](SECURITY.md).
- For anything bigger than a small fix, open an issue first so we can agree on the approach before you spend time on it.
- Read the six design principles in the [README](README.md). A change that weakens one of them is treated as a bug.
  In short: no conversation content, no full secrets shown or logged, no setting changed without approval, no network
  access, every finding explained, and all input treated as untrusted.

## Build and test

You need Windows and the .NET SDK pinned in `global.json`.

```
dotnet build RavionixAIGuard.slnx
dotnet test RavionixAIGuard.slnx
dotnet format RavionixAIGuard.slnx --verify-no-changes
```

All three must pass before a pull request is merged. CI runs the same checks.

## How we write code

- **Test first.** Every parser and rule gets tests, with fixture files under `tests/*/Fixtures/`, including malformed
  and hostile input. Fixture secrets must be obviously fake (`EXAMPLE`, `0000…`); never paste a real key, even a
  revoked one.
- **No network, no starting processes.** `BannedSymbols.txt` and the architecture tests enforce this. Please don't
  work around them.
- **Mask at the point of reading.** New scanners pass their output through `SecretDetector.Redact`.
- **Cite your sources.** Before relying on an agent's config path or key, check it against the vendor's current docs
  and add the link to `docs/design-note.md`.
- **The product name** comes only from `Core/Product.cs` (`Product.DisplayName`).
- **New Win32 functions** in `src/Ravionix.AIGuard.Native/NativeMethods.txt` need a design discussion in an issue
  first.
- Warnings are errors, so keep the build clean.

## Pull requests

1. Fork the repo and create a branch from `main`.
2. Keep the change small and focused, with tests.
3. Sign off every commit to confirm you wrote it and can share it under the project's license (the
   [Developer Certificate of Origin](https://developercertificate.org/)):

   ```
   git commit -s -m "Explain what changed"
   ```

4. Open the pull request and fill in the template. A maintainer reviews every pull request before it is merged.

## License

By contributing, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE), the same as
the rest of the project.
