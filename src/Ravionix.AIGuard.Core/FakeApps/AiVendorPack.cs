using System.Reflection;
using System.Text.Json;
using Ravionix.AIGuard.Core.Findings;

namespace Ravionix.AIGuard.Core.FakeApps;

/// <summary>A code-signing subject, matched exactly on both CN and O.</summary>
public sealed record Publisher(string CommonName, string Organization)
{
    public bool Matches(SignatureCheck check) =>
        check.Status == SignatureStatus.Valid
        && string.Equals(check.SubjectCommonName, CommonName, StringComparison.Ordinal)
        && string.Equals(check.SubjectOrganization, Organization, StringComparison.Ordinal);
}

/// <summary>A Store (MSIX) package identity: name plus the publisher ID Windows derives from the signer.</summary>
public sealed record MsixIdentity(string Name, string PublisherId);

/// <summary>One AI product: the names it goes by, who signs it and where it installs.</summary>
public sealed record AiVendor(
    string Id,
    string Brand,
    AgentKind? Agent,
    IReadOnlyList<string> Names,
    IReadOnlyList<string> Keywords,
    IReadOnlyList<string> ExeNames,
    IReadOnlyList<Publisher> Publishers,
    IReadOnlyList<MsixIdentity> Msix,
    IReadOnlyList<string> InstallPaths,
    string PublisherSource,
    string DownloadPage)
{
    /// <summary>False when no signer has been read from a real install yet.</summary>
    public bool HasVerifiedPublisher => Publishers.Count > 0;
}

/// <summary>A browser that installs web-app shortcuts ("Claude" opening claude.ai in an app window).</summary>
public sealed record BrowserVendor(string Name, IReadOnlyList<string> ExeNames, IReadOnlyList<Publisher> Publishers);

/// <summary>
/// The versioned vendor list (FakeApps/ai-vendors.json), embedded so a signed pack can replace it.
/// Every publisher was read from a real signed file or package; see each entry's publisherSource.
/// </summary>
public sealed class AiVendorPack
{
    private static readonly Lazy<AiVendorPack> EmbeddedPack = new(() => Load(
        Assembly.GetExecutingAssembly().GetManifestResourceStream("Ravionix.AIGuard.Core.FakeApps.ai-vendors.json")
        ?? throw new InvalidOperationException("The embedded vendor list is missing.")));

    private AiVendorPack(string version, IReadOnlyList<AiVendor> vendors, IReadOnlyList<BrowserVendor> browsers)
    {
        Version = version;
        Vendors = vendors;
        Browsers = browsers;
    }

    public static AiVendorPack Embedded => EmbeddedPack.Value;

    public string Version { get; }

    public IReadOnlyList<AiVendor> Vendors { get; }

    public IReadOnlyList<BrowserVendor> Browsers { get; }

    public static AiVendorPack Load(Stream json)
    {
        ArgumentNullException.ThrowIfNull(json);
        using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 16 });
        var root = document.RootElement;

        static List<string> Strings(JsonElement e, string name) => e.GetProperty(name).EnumerateArray().Select(x => x.GetString()!).ToList();
        static List<Publisher> Publishers(JsonElement e) => e.GetProperty("publishers").EnumerateArray()
            .Select(p => new Publisher(p.GetProperty("cn").GetString()!, p.GetProperty("o").GetString()!)).ToList();

        var vendors = root.GetProperty("vendors").EnumerateArray().Select(v => new AiVendor(
            v.GetProperty("id").GetString()!,
            v.GetProperty("brand").GetString()!,
            v.GetProperty("agent").ValueKind == JsonValueKind.String ? Enum.Parse<AgentKind>(v.GetProperty("agent").GetString()!) : null,
            Strings(v, "names"),
            Strings(v, "keywords"),
            Strings(v, "exeNames"),
            Publishers(v),
            v.GetProperty("msix").EnumerateArray().Select(m => new MsixIdentity(m.GetProperty("name").GetString()!, m.GetProperty("publisherId").GetString()!)).ToList(),
            Strings(v, "installPaths"),
            v.GetProperty("publisherSource").GetString()!,
            v.GetProperty("downloadPage").GetString()!)).ToList();

        var browsers = root.GetProperty("browsers").EnumerateArray()
            .Select(b => new BrowserVendor(b.GetProperty("name").GetString()!, Strings(b, "exeNames"), Publishers(b))).ToList();

        return new AiVendorPack(root.GetProperty("version").GetString()!, vendors, browsers);
    }
}
