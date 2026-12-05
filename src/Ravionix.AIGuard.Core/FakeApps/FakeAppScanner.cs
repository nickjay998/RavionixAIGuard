using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Secrets;

namespace Ravionix.AIGuard.Core.FakeApps;

/// <summary>Counts for the report, so "no fakes found" can be told apart from "nothing looked at".</summary>
public sealed record FakeAppScanStats(int Shortcuts, int Programs, int InstalledApps, int StorePackages, int NotInspected);

public sealed record FakeAppScanResult(IReadOnlyList<Finding> Findings, FakeAppScanStats Stats);

/// <summary>
/// The fake AI app check (research report M5; design note section 16). Finds shortcuts (Start menu,
/// desktops, taskbar pins), installed programs (Uninstall keys), Store packages and the vendors' own
/// install folders whose names claim an AI brand, then checks what they launch: the Authenticode
/// signer (offline), the Store publisher, and whether a shortcut runs a script or Windows tool instead
/// of the app. Only positive evidence is High: no signature, a broken signature, a valid signature
/// from the wrong publisher, a lookalike name, or a shortcut that runs a script host. "Couldn't verify
/// offline" is never High. Nothing under %WINDIR% is called a fake app. Nothing is run or resolved.
/// </summary>
/// <summary>
/// F23: the copy of AI Guard that is running, so the scan never reports it as a fake of itself. Its program folder, its
/// package family (installed app), whether it is a developer build, and the family names we publish under.
/// </summary>
public sealed record OwnCopy(string? ProgramFolder, string? PackageFamily, bool DeveloperBuild, IReadOnlyCollection<string> TrustedFamilies)
{
    public static OwnCopy None { get; } = new(null, null, false, []);
}

public sealed class FakeAppScanner(ScanEnvironment environment, SafeFileReader reader, IPolicyRegistry registry, ISignatureVerifier verifier, AiVendorPack pack, SecretDetector redactor, OwnCopy? own = null)
{
    /// <summary>F23: our own app's entry in the vendor pack.</summary>
    public const string OwnVendorId = "ravionix-aiguard";

    /// <summary>F23: findings that say a shortcut or program couldn't be checked; about our name, they stay as they are.</summary>
    private static readonly HashSet<string> NotACopy = new(StringComparer.Ordinal)
    {
        "FAKE-SHORTCUT-BROKEN", "FAKE-SHORTCUT-NO-PATH", "FAKE-SHORTCUT-UNREADABLE", "FAKE-NOT-CHECKED", "FAKE-NOT-VERIFIED",
    };

    public const int MaxShortcuts = 5_000;
    public const int MaxRegistryKeys = 5_000;
    public const long MaxProgramBytes = 1024L * 1024 * 1024;

    internal const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    internal const string Uninstall32Key = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
    internal const string PackagesKey = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    internal const string MachinePackagesKey = @"SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\PackageRepository\Packages";
    internal const string ProvisionedPackagesKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications";

    /// <summary>Script hosts and Windows tools that attackers use to launch payloads (living-off-the-land binaries).</summary>
    private static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "powershell_ise.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
        "msiexec.exe", "bitsadmin.exe", "certutil.exe", "conhost.exe", "forfiles.exe", "curl.exe", "wmic.exe", "schtasks.exe", "bash.exe", "wsl.exe",
        "python.exe", "pythonw.exe", "py.exe", "node.exe", "hh.exe", "installutil.exe", "msbuild.exe", "regasm.exe", "regsvcs.exe", "cmstp.exe",
        "odbcconf.exe", "pcalua.exe", "scriptrunner.exe", "finger.exe", "msdt.exe", "control.exe", "mavinject.exe",
    };

    private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".url", ".scr", ".pif", ".com", ".jar", ".py", ".msi",
    };

    private readonly ScanEnvironment _env = environment ?? throw new ArgumentNullException(nameof(environment));
    private readonly SafeFileReader _reader = reader ?? throw new ArgumentNullException(nameof(reader));
    private readonly IPolicyRegistry _registry = registry ?? throw new ArgumentNullException(nameof(registry));
    private readonly ISignatureVerifier _verifier = verifier ?? throw new ArgumentNullException(nameof(verifier));
    private readonly BrandMatcher _matcher = new(pack ?? throw new ArgumentNullException(nameof(pack)));
    private readonly AiVendorPack _pack = pack;
    private readonly SecretDetector _redactor = redactor ?? throw new ArgumentNullException(nameof(redactor));
    private readonly OwnCopy _own = own ?? OwnCopy.None;

    private readonly Dictionary<string, SignatureCheck> _checked = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<(string RuleId, string Path), Finding> _findings = [];
    private readonly HashSet<string> _programs = new(StringComparer.OrdinalIgnoreCase);
    private int _shortcuts, _apps, _packages, _notInspected;
    private CancellationToken _cancellation;

    /// <summary>Folders that hold shortcuts, with how the report names each.</summary>
    public IEnumerable<(string Folder, string Label)> ShortcutFolders()
    {
        yield return (Path.Combine(_env.AppData, "Microsoft", "Windows", "Start Menu", "Programs"), "Start menu");
        yield return (Path.Combine(_env.ProgramData, "Microsoft", "Windows", "Start Menu", "Programs"), "Start menu (all users)");
        yield return (_env.Desktop, "Desktop");
        if (!string.IsNullOrWhiteSpace(_env.PublicDesktop))
        {
            yield return (_env.PublicDesktop, "Public desktop");
        }

        yield return (Path.Combine(_env.AppData, "Microsoft", "Internet Explorer", "Quick Launch", "User Pinned", "TaskBar"), "Taskbar");
    }

    public FakeAppScanResult Scan(CancellationToken cancellationToken = default)
    {
        _cancellation = cancellationToken;
        ScanShortcuts();
        cancellationToken.ThrowIfCancellationRequested();
        ScanVendorFolders();
        cancellationToken.ThrowIfCancellationRequested();
        ScanInstalledApps();
        cancellationToken.ThrowIfCancellationRequested();
        ScanStorePackages();

        var findings = _findings.Values.Select(_redactor.Redact).OrderByDescending(f => f.Severity).ToList();
        return new FakeAppScanResult(findings, new FakeAppScanStats(_shortcuts, _programs.Count, _apps, _packages, _notInspected));
    }

    private void ScanShortcuts()
    {
        var lister = new SafeDirectoryLister(_reader);
        var seen = 0;
        foreach (var (folder, label) in ShortcutFolders().DistinctBy(f => f.Folder, StringComparer.OrdinalIgnoreCase))
        {
            foreach (var entry in lister.Walk(folder, maxDepth: 3).Entries.Where(e => !e.IsDirectory && e.Name.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)))
            {
                if (++seen > MaxShortcuts)
                {
                    return;
                }

                _cancellation.ThrowIfCancellationRequested();

                CheckShortcut(entry.FullPath, label);
            }
        }
    }

    private void CheckShortcut(string path, string label)
    {
        var name = Path.GetFileNameWithoutExtension(path);
        var read = _reader.ReadAll(path, ShellLinkParser.MaxBytes);
        var parse = read.IsOk ? ShellLinkParser.Parse(read.Content.Span) : null;
        var link = parse?.Link;
        var target = link?.Target is null ? null : Expand(link.Target);
        var claim = _matcher.Claim(name) ?? _matcher.Claim(target is null ? null : SafeFileName(target, withoutExtension: true));
        if (claim is null)
        {
            return;
        }

        _shortcuts++;
        var where = new FindingLocation(path);
        var title = $"{label} shortcut \"{DisplayText.Sanitize(name, 80)}\"";

        if (claim.Lookalike)
        {
            Add(Lookalike(claim, where, name, $"{title} uses a name made to look like {claim.Vendor.Brand}"));
        }

        if (link is null)
        {
            _notInspected++;
            Add(Make("FAKE-SHORTCUT-UNREADABLE", claim, Severity.Medium, $"{claim.Vendor.Brand} shortcut could not be read", where,
                parse?.Failure ?? "the file could not be opened",
                $"{title} could not be read, so we cannot say what it launches.",
                "Open the shortcut's properties and check where it points, or delete it and reinstall the app from " + claim.Vendor.DownloadPage + ".",
                Confidence.Inferred));
            return;
        }

        if (target is null)
        {
            _notInspected++;
            Add(Make("FAKE-SHORTCUT-NO-PATH", claim, Severity.Info, $"{claim.Vendor.Brand} shortcut target not checked", where,
                link.IsAdvertised ? "Windows Installer shortcut" : "target stored only as a shell item list",
                $"{title} does not store a plain file path, so the program it opens was not checked.",
                "No action needed unless you did not install this app.", Confidence.Certain));
            return;
        }

        var file = SafeFileName(target, withoutExtension: false);
        var command = DisplayText.Sanitize((target + " " + (link.Arguments ?? string.Empty)).Trim(), 200);

        if (ScriptHosts.Contains(file) || ScriptExtensions.Contains(Path.GetExtension(file)))
        {
            Add(Make("FAKE-SHORTCUT-SCRIPT", claim, Severity.High, $"{claim.Vendor.Brand} shortcut runs a script or Windows tool", where, command,
                $"{title} does not open {claim.Vendor.Brand}. It starts {file}, a program attackers use to run hidden commands. Fake AI app shortcuts that launch PowerShell or a script are a known way to install malware.",
                $"Do not open it. Delete the shortcut, and install {claim.Vendor.Brand} from {claim.Vendor.DownloadPage} if you want it. If you opened it, scan the PC and change your passwords.",
                Confidence.Certain));
            return;
        }

        if (file.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase) && link.Arguments?.Trim().StartsWith(@"shell:AppsFolder\", StringComparison.OrdinalIgnoreCase) == true)
        {
            var appId = link.Arguments.Trim()[@"shell:AppsFolder\".Length..];
            var familyName = appId.Split('!')[0];
            CheckPackage(claim, familyName, where, $"{title} opens the Store app {DisplayText.Sanitize(familyName, 120)}");
            return;
        }

        if (_pack.Browsers.FirstOrDefault(b => b.ExeNames.Contains(file, StringComparer.OrdinalIgnoreCase)) is { } browser
            && _reader.Probe(target).IsOk && browser.Publishers.Any(p => p.Matches(Verify(target))))
        {
            return; // A web app or page opened by a genuine, correctly signed browser.
        }

        if (UnderWindows(target))
        {
            Add(Make("FAKE-SHORTCUT-SYSTEM-PROGRAM", claim, Severity.Medium, $"{claim.Vendor.Brand} shortcut opens a Windows program", where, command,
                $"{title} opens {file} from the Windows folder rather than {claim.Vendor.Brand}. That is unusual for a real app shortcut.",
                "Check the shortcut's target. Delete it if you did not make it.", Confidence.Inferred));
            return;
        }

        CheckProgram(claim, target, where, title);
    }

    private void ScanVendorFolders()
    {
        foreach (var vendor in _pack.Vendors)
        {
            foreach (var folder in vendor.InstallPaths.Select(Expand).OfType<string>())
            {
                foreach (var exe in vendor.ExeNames)
                {
                    var path = Path.Combine(folder, exe);
                    if (_reader.Probe(path).Status is ReadStatus.NotFound or ReadStatus.AccessDenied) // A guessed path in a closed folder is not a finding.
                    {
                        continue;
                    }

                    var claim = new BrandClaim(vendor, ClaimKind.ExactName, Lookalike: false);
                    CheckProgram(claim, path, new FindingLocation(path), $"The {vendor.Brand} program in its usual install folder");
                }
            }
        }
    }

    private void ScanInstalledApps()
    {
        foreach (var (hive, key) in new[] { (PolicyHive.CurrentUser, UninstallKey), (PolicyHive.LocalMachine, UninstallKey), (PolicyHive.LocalMachine, Uninstall32Key) })
        {
            foreach (var subKey in _registry.SubKeyNames(hive, key, MaxRegistryKeys))
            {
                var path = key + "\\" + subKey;
                var displayName = Text(hive, path, "DisplayName");
                var claim = _matcher.Claim(displayName);
                if (claim is null)
                {
                    continue;
                }

                _apps++;
                var where = new FindingLocation($"{(hive == PolicyHive.LocalMachine ? "HKLM" : "HKCU")}\\{path}", "DisplayName");
                var title = $"Installed app \"{DisplayText.Sanitize(displayName!, 80)}\"";
                if (claim.Lookalike)
                {
                    Add(Lookalike(claim, where, displayName!, $"{title} uses a name made to look like {claim.Vendor.Brand}"));
                }

                var program = ProgramOf(Text(hive, path, "DisplayIcon"), Text(hive, path, "InstallLocation"), claim.Vendor);
                if (program is not null && !UnderWindows(program))
                {
                    CheckProgram(claim, program, where, title);
                }
            }
        }
    }

    private void ScanStorePackages()
    {
        // Machine-wide (installed for any user, and provisioned for new users) and this user's packages,
        // read-only. A package listed in several places is checked once, with the others as related (G1).
        var places = new Dictionary<string, List<FindingLocation>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (hive, key) in new[] { (PolicyHive.LocalMachine, MachinePackagesKey), (PolicyHive.LocalMachine, ProvisionedPackagesKey), (PolicyHive.CurrentUser, PackagesKey) })
        {
            foreach (var fullName in _registry.SubKeyNames(hive, key, MaxRegistryKeys))
            {
                if (!places.TryGetValue(fullName, out var list))
                {
                    places[fullName] = list = [];
                }

                list.Add(new FindingLocation($@"{(hive == PolicyHive.LocalMachine ? "HKLM" : "HKCU")}\{key}\{fullName}"));
            }
        }

        var claimed = 0;
        foreach (var (fullName, where) in places)
        {
            // Name_Version_Architecture_ResourceId_PublisherId
            var parts = fullName.Split('_');
            if (parts.Length < 5)
            {
                continue;
            }

            var claim = ClaimPackage(parts[0]);
            if (claim is null)
            {
                continue;
            }

            claimed++;
            CheckPackage(claim, parts[0] + "_" + parts[^1], where[0], $"Store app \"{DisplayText.Sanitize(parts[0], 80)}\"", where.Skip(1).ToList());
        }

        // Advisor condition 5: the WindowsApps folder is normally closed to non-admin users. Say so instead of skipping silently.
        var store = Path.Combine(_env.ProgramFiles, "WindowsApps");
        if (claimed > 0 && new SafeDirectoryLister(_reader).Walk(store, maxDepth: 0).Entries.Count == 0)
        {
            _notInspected++;
            Add(new Finding
            {
                RuleId = "FAKE-STORE-FILES-NOT-INSPECTED",
                Agent = AgentKind.Workstation,
                Severity = Severity.Info,
                Title = "Store app files were not inspected",
                Location = new FindingLocation(store),
                Evidence = $"{claimed} AI Store app(s); folder not readable without administrator rights",
                Why = "Windows keeps Store app files in a protected folder. Their package identity (who published them) was checked instead; the program files inside were not.",
                Fix = "No action needed. Install AI apps only from the Microsoft Store or the vendor's own site.",
                Confidence = Confidence.Certain,
            });
        }
    }

    /// <summary>A package name claims a brand by an exact vendor package name first, then by its words.</summary>
    private BrandClaim? ClaimPackage(string name)
    {
        var exact = _pack.Vendors.FirstOrDefault(v => v.Msix.Any(m => m.Name.Equals(name, StringComparison.OrdinalIgnoreCase)));
        return exact is not null ? new BrandClaim(exact, ClaimKind.ExactName, Lookalike: false) : _matcher.Claim(name.Replace('.', ' '));
    }

    private void CheckPackage(BrandClaim claim, string familyName, FindingLocation where, string title, IReadOnlyList<FindingLocation>? also = null)
    {
        _packages++;
        var at = familyName.LastIndexOf('_');
        var name = at > 0 ? familyName[..at] : familyName;
        var publisherId = at > 0 ? familyName[(at + 1)..] : string.Empty;
        var vendor = claim.Vendor;

        if (claim.Lookalike)
        {
            Add(Lookalike(claim, where, name, $"{title} uses a name made to look like {vendor.Brand}"));
            return;
        }

        // F23: a package using our name is ours only when it is the running one or one of the families we publish under.
        if (vendor.Id == OwnVendorId)
        {
            if (!Trusted(familyName))
            {
                Add(Make("FAKE-STORE-PUBLISHER", claim, Severity.High, $"{vendor.Brand} Store app from a different publisher", where,
                    $"package {DisplayText.Sanitize(name, 80)}, publisher ID {DisplayText.Sanitize(publisherId, 20)}",
                    $"{title} is not one of the packages we publish.", string.Empty, Confidence.Certain) is { } fake
                    ? fake with { RelatedLocations = also ?? [] }
                    : null);
            }

            return;
        }

        if (vendor.Msix.Count == 0)
        {
            return; // No verified Store identity for this brand yet; nothing to compare.
        }

        if (vendor.Msix.Any(m => m.PublisherId.Equals(publisherId, StringComparison.OrdinalIgnoreCase)))
        {
            return;
        }

        var exact = vendor.Msix.Any(m => m.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) || claim.Kind == ClaimKind.ExactName;
        Add(Generic("FAKE-STORE-PUBLISHER", claim, exact ? Severity.High : Severity.Medium, $"{vendor.Brand} Store app from a different publisher", (where, null),
            $"package {DisplayText.Sanitize(name, 80)}, publisher ID {DisplayText.Sanitize(publisherId, 20)}",
            $"{title} is not published by {vendor.Brand}'s maker. Windows ties a Store package's publisher ID to the certificate that signed it, so a package using this name with another publisher ID came from someone else.",
            $"Uninstall it from Settings > Apps, and get {vendor.Brand} from {vendor.DownloadPage}.",
            Confidence.Certain) with
        { RelatedLocations = also ?? [] });
    }

    private void CheckProgram(BrandClaim claim, string path, FindingLocation where, string title)
    {
        var vendor = claim.Vendor;
        var probe = _reader.Probe(path);
        if (probe.Status == ReadStatus.NotFound)
        {
            if (where.Path != path)
            {
                Add(Make("FAKE-SHORTCUT-BROKEN", claim, Severity.Info, $"{vendor.Brand} shortcut points to a missing program", where, DisplayText.Sanitize(path, 200),
                    $"{title} points to a program that is not there. Usually left over after an uninstall.",
                    "Delete the shortcut if you no longer use the app.", Confidence.Certain));
            }

            return;
        }

        _programs.Add(probe.Path);
        if (!probe.IsOk || probe.Length > MaxProgramBytes)
        {
            _notInspected++;
            Add(Make("FAKE-NOT-CHECKED", claim, Severity.Info, $"{vendor.Brand} program was not checked", At(path, where), DisplayText.Sanitize(probe.IsOk ? "larger than the size limit" : probe.Detail ?? probe.Status.ToString(), 160),
                $"{title}: the program file could not be checked.", "Check the publisher in the file's Properties > Digital Signatures tab.", Confidence.Certain));
            return;
        }

        var check = Verify(probe.Path);
        var inside = vendor.InstallPaths.Select(Expand).OfType<string>().Any(folder => IsUnder(probe.Path, folder));
        var place = inside ? string.Empty : $" It is also outside {vendor.Brand}'s usual install folders.";
        var signer = check.SubjectOrganization ?? check.SubjectCommonName ?? "an unnamed signer";

        switch (check.Status)
        {
            case SignatureStatus.Valid when vendor.Publishers.Any(p => p.Matches(check)):
                return;

            case SignatureStatus.Valid when !vendor.HasVerifiedPublisher:
                Add(Make("FAKE-PUBLISHER-UNVERIFIED", claim, Severity.Info, $"{vendor.Brand} program signed by {DisplayText.Sanitize(signer, 80)}", At(probe.Path, where),
                    $"signed by {DisplayText.Sanitize(signer, 120)}",
                    $"{title} has a valid signature, but we have not yet confirmed who signs genuine {vendor.Brand} programs, so we cannot say whether this signer is right.{place}",
                    $"If you got it from {vendor.DownloadPage}, no action is needed.", Confidence.Inferred));
                return;

            case SignatureStatus.Valid:
                Add(Make("FAKE-WRONG-SIGNER", claim, claim.Kind == ClaimKind.ExactName ? Severity.High : Severity.Medium, $"{vendor.Brand} program signed by someone else", At(probe.Path, where),
                    $"signed by {DisplayText.Sanitize(signer, 120)}",
                    $"{title} carries a valid signature, but from {DisplayText.Sanitize(signer, 120)}, not from {vendor.Brand}'s maker. Fake AI installers are often signed with a real but unrelated certificate.{place}",
                    $"Uninstall it and get {vendor.Brand} from {vendor.DownloadPage}.", Confidence.Certain));
                return;

            case SignatureStatus.NoSignature:
                Add(Make("FAKE-UNSIGNED", claim, Severity.High, $"Unsigned program using the {vendor.Brand} name", At(probe.Path, where), "no digital signature",
                    $"{title} is not digitally signed. Genuine AI apps are signed by their maker; an unsigned program using the name is how fake installers spread.{place}",
                    $"Do not run it. Delete it and get {vendor.Brand} from {vendor.DownloadPage}. If it already ran, scan the PC and change your passwords.", Confidence.Certain));
                return;

            case SignatureStatus.BadSignature:
                Add(Make("FAKE-BAD-SIGNATURE", claim, Severity.High, $"{vendor.Brand} program's signature is broken", At(probe.Path, where), check.Detail,
                    $"{title}: {check.Detail}. A genuine app's signature only breaks if the file was changed, which is what malware that patches real apps does.{place}",
                    $"Do not run it. Reinstall {vendor.Brand} from {vendor.DownloadPage}.", Confidence.Certain));
                return;

            case SignatureStatus.NotVerifiableOffline:
                _notInspected++;
                Add(Make("FAKE-NOT-VERIFIED", claim, inside ? Severity.Info : Severity.Medium, $"{vendor.Brand} program's signature couldn't be verified offline", At(probe.Path, where), check.Detail,
                    $"{title}: {check.Detail}. This scan never goes online, so it cannot fetch missing certificates; that alone does not mean the program is fake.{place}",
                    "Check Properties > Digital Signatures on the file, or reinstall from " + vendor.DownloadPage + ".", Confidence.Inferred));
                return;

            default:
                _notInspected++;
                Add(Make("FAKE-NOT-CHECKED", claim, Severity.Info, $"{vendor.Brand} program was not checked", At(probe.Path, where), check.Detail,
                    $"{title}: the signature check did not complete.", "Check the publisher in the file's Properties > Digital Signatures tab.", Confidence.Certain));
                return;
        }
    }

    private SignatureCheck Verify(string path)
    {
        if (!_checked.TryGetValue(path, out var check))
        {
            check = _verifier.Verify(path);
            _checked[path] = check;
        }

        return check;
    }

    /// <summary>The finding sits on the program; the shortcut or registry entry that led to it is related.</summary>
    private static (FindingLocation Location, FindingLocation? Related) At(string program, FindingLocation where) =>
        where.Path.Equals(program, StringComparison.OrdinalIgnoreCase) ? (new FindingLocation(program), null) : (new FindingLocation(program), where);

    /// <summary>F23: a package family that is the running copy's or one we publish under.</summary>
    private bool Trusted(string familyName) =>
        string.Equals(familyName, _own.PackageFamily, StringComparison.OrdinalIgnoreCase)
        || _own.TrustedFamilies.Contains(familyName, StringComparer.OrdinalIgnoreCase);

    /// <summary>F23: the running copy's own files, or files of a package we publish (WindowsApps folder Name_Version_Arch_Res_PublisherId).</summary>
    private bool Genuine(string path)
    {
        if (_own.ProgramFolder is { Length: > 0 } folder && IsUnder(path, folder))
        {
            return true;
        }

        var apps = Path.Combine(_env.ProgramFiles, "WindowsApps");
        if (!IsUnder(path, apps) || path.Length <= apps.Length + 1)
        {
            return false;
        }

        var package = path[(apps.Length + 1)..].Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)[0].Split('_');
        return package.Length >= 5 && Trusted($"{package[0]}_{package[^1]}");
    }

    /// <summary>
    /// F23 (Advisor): our own name on anything that isn't our own copy is one High finding. The running copy is never
    /// reported; as a developer build it gets an Info note. Findings that only say something couldn't be checked stay.
    /// The fix only ever says to remove the shortcut ("fake-shortcut" guided steps): AI Guard never deletes a program.
    /// </summary>
    private Finding? Ours(Finding finding)
    {
        if (NotACopy.Contains(finding.RuleId))
        {
            return finding;
        }

        if (Genuine(finding.Location.Path))
        {
            return _own.DeveloperBuild
                ? finding with
                {
                    RuleId = "FAKE-AIGUARD-DEV-BUILD",
                    Severity = Severity.Info,
                    Title = "A developer build of AI Guard",
                    Why = "This is the copy of AI Guard that is running. It wasn't installed from a signed package, so it can't check its own files.",
                    Fix = "No action needed on a developer's PC. For real protection, install AI Guard from the official GitHub releases (github.com/nickjay998/RavionixAIGuard) or ravionix.com.",
                    Confidence = Confidence.Certain,
                }
                : null;
        }

        return finding with
        {
            RuleId = "FAKE-AIGUARD-COPY",
            Severity = Severity.High,
            Title = "A copy of AI Guard from an unknown source",
            Why = $"{finding.Why} Genuine AI Guard comes only from the official GitHub releases (github.com/nickjay998/RavionixAIGuard) or ravionix.com. A fake security app is a common way to get malware onto a PC.",
            Fix = "Don't open it. Remove the shortcut to it (AI Guard never deletes a program for you), uninstall it from Settings > Apps if it is listed there, and install AI Guard from the official GitHub releases (github.com/nickjay998/RavionixAIGuard) or ravionix.com.",
        };
    }

    private Finding? Lookalike(BrandClaim claim, FindingLocation where, string name, string title) =>
        Make("FAKE-LOOKALIKE-NAME", claim, Severity.High, $"Name made to look like {claim.Vendor.Brand}", where, $"\"{DisplayText.Sanitize(name, 80)}\" reads as \"{claim.Vendor.Brand}\" only after lookalike letters are swapped",
            $"{title}, using letters or digits that look the same on screen (a capital I for an l, a Cyrillic letter for a Latin one). Genuine apps do not disguise their names.",
            $"Delete it, and get {claim.Vendor.Brand} from {claim.Vendor.DownloadPage}.", Confidence.Certain);

    private Finding? Make(string ruleId, BrandClaim claim, Severity severity, string title, FindingLocation where, string evidence, string why, string fix, Confidence confidence) =>
        Make(ruleId, claim, severity, title, (where, null), evidence, why, fix, confidence);

    private Finding? Make(string ruleId, BrandClaim claim, Severity severity, string title, (FindingLocation Location, FindingLocation? Related) where, string evidence, string why, string fix, Confidence confidence)
    {
        var finding = Generic(ruleId, claim, severity, title, where, evidence, why, fix, confidence);
        return claim.Vendor.Id == OwnVendorId ? Ours(finding) : finding;
    }

    private static Finding Generic(string ruleId, BrandClaim claim, Severity severity, string title, (FindingLocation Location, FindingLocation? Related) where, string evidence, string why, string fix, Confidence confidence) => new()
    {
        RuleId = ruleId,
        Agent = claim.Vendor.Agent ?? AgentKind.Workstation,
        Severity = severity,
        Title = title,
        Location = where.Location,
        Evidence = DisplayText.Sanitize(evidence, 200),
        Why = why,
        Fix = fix,
        Confidence = confidence,
        Scope = ConfigScope.Machine,
        RelatedLocations = where.Related is null ? [] : [where.Related],
    };

    /// <summary>One finding per rule and place; further routes to the same program are added as related locations.</summary>
    private void Add(Finding? finding)
    {
        if (finding is null)
        {
            return; // F23: the running copy of AI Guard itself.
        }

        var key = (finding.RuleId, finding.Location.Path.ToUpperInvariant());
        if (_findings.TryGetValue(key, out var existing))
        {
            var related = existing.RelatedLocations.Concat(finding.RelatedLocations).DistinctBy(l => l.ToString(), StringComparer.OrdinalIgnoreCase).Take(20).ToList();
            _findings[key] = existing with { RelatedLocations = related };
            return;
        }

        _findings[key] = finding;
    }

    private string? Text(PolicyHive hive, string path, string value)
    {
        var read = _registry.ReadString(hive, path, value, 1024);
        return read.Status == PolicyValueStatus.Ok && !string.IsNullOrWhiteSpace(read.Value) ? read.Value : null;
    }

    /// <summary>The program an Uninstall entry points at: DisplayIcon when it is an .exe, else a vendor exe in InstallLocation.</summary>
    private string? ProgramOf(string? displayIcon, string? installLocation, AiVendor vendor)
    {
        if (displayIcon is not null)
        {
            var icon = displayIcon.Trim();
            var comma = icon.LastIndexOf(',');
            if (comma > 0 && int.TryParse(icon[(comma + 1)..].Trim(), out _))
            {
                icon = icon[..comma];
            }

            icon = Expand(icon.Trim().Trim('"'));
            if (icon is not null && icon.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && Path.IsPathFullyQualified(icon))
            {
                return icon;
            }
        }

        var folder = installLocation is null ? null : Expand(installLocation.Trim().Trim('"'));
        if (folder is null || !Path.IsPathFullyQualified(folder))
        {
            return null;
        }

        return vendor.ExeNames.Select(e => Path.Combine(folder, e)).FirstOrDefault(p => _reader.Probe(p).Status != ReadStatus.NotFound);
    }

    private bool UnderWindows(string path) => IsUnder(path, _env.WindowsDirectory);

    private static bool IsUnder(string path, string folder)
    {
        var root = folder.TrimEnd('\\') + "\\";
        return path.StartsWith(root, StringComparison.OrdinalIgnoreCase);
    }

    private static string SafeFileName(string path, bool withoutExtension)
    {
        var name = path.Replace('/', '\\');
        name = name[(name.LastIndexOf('\\') + 1)..].Trim('"', ' ');
        if (!withoutExtension)
        {
            return name;
        }

        var dot = name.LastIndexOf('.');
        return dot > 0 ? name[..dot] : name;
    }

    /// <summary>Expands the folder variables shortcuts and vendor paths use, from the scan environment only. Unknown variables give null.</summary>
    internal string? Expand(string path)
    {
        var result = path.Trim();
        var programFilesX86 = _env.ProgramFiles + " (x86)";
        foreach (var (name, value) in new[]
        {
            ("%LOCALAPPDATA%", _env.LocalAppData), ("%APPDATA%", _env.AppData), ("%USERPROFILE%", _env.UserProfile), ("%ProgramFiles(x86)%", programFilesX86),
            ("%ProgramFiles%", _env.ProgramFiles), ("%ProgramW6432%", _env.ProgramFiles), ("%ProgramData%", _env.ProgramData), ("%ALLUSERSPROFILE%", _env.ProgramData),
            ("%windir%", _env.WindowsDirectory), ("%SystemRoot%", _env.WindowsDirectory), ("%HOMEDRIVE%%HOMEPATH%", _env.UserProfile),
        })
        {
            result = result.Replace(name, value, StringComparison.OrdinalIgnoreCase);
        }

        return result.Contains('%', StringComparison.Ordinal) ? null : result;
    }
}
