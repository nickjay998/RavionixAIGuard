using Ravionix.AIGuard.Core.Projects;

namespace Ravionix.AIGuard.Desktop.Watch;

/// <summary>F25c2: what the user said to an offer. <see cref="GotIt"/> answers one that only names a locked drive.</summary>
public enum UsbAnswer
{
    Scan,
    NotNow,
    GotIt,
}

/// <summary>
/// F25c2: one offer, naming every USB drive that arrived together: the ones that can be scanned, and the ones that are
/// locked (BitLocker) or not ready, which are only named ("plugged in but locked; nothing was read"). Never a prompt to
/// unlock. Not a risk alert: no red, no sound, no badge.
/// </summary>
public sealed record UsbOffer(IReadOnlyList<ScanDrive> ToScan, IReadOnlyList<ScanDrive> Locked)
{
    public bool CanScan => ToScan.Count > 0;

    public string Title => ToScan.Count + Locked.Count == 1 ? "USB drive plugged in" : "USB drives plugged in";

    public string Text
    {
        get
        {
            var scan = CanScan
                ? $"Scan {Names(ToScan)} for AI tool settings? It is only read; nothing on it is opened or run."
                : string.Empty;
            var locked = Locked.Count == 0 ? string.Empty
                : $"{Names(Locked)} {(Locked.Count == 1 ? "is" : "are")} plugged in but locked or not ready, so nothing was read.";
            return string.Join(" ", new[] { scan, locked }.Where(t => t.Length > 0));
        }
    }

    /// <summary>"USB drive E: (USB STICK)", for History.</summary>
    public string HistoryNames => string.Join(", ", ToScan.Concat(Locked).Select(d => "USB drive " + Name(d)));

    public static string Name(ScanDrive drive)
    {
        ArgumentNullException.ThrowIfNull(drive);
        var letter = drive.Root.Length > 2 ? drive.Root.TrimEnd('\\', '/') : drive.Root;
        return drive.Label is null ? letter : $"{letter} ({drive.Label})";
    }

    private static string Names(IReadOnlyList<ScanDrive> drives) =>
        drives.Count == 1 ? Name(drives[0]) : string.Join(", ", drives.Take(drives.Count - 1).Select(Name)) + " and " + Name(drives[^1]);
}

/// <summary>
/// F25c2 (Advisor, owner-approved 2026-10-29): "Offer to scan USB drives when they're plugged in" (off by default).
/// <list type="bullet">
/// <item>Windows' device message is only a trigger: the app re-reads the drive list (debounced) and passes it to
/// <see cref="Check"/>; nothing in the message is read.</item>
/// <item>A removable drive that wasn't there before is offered once per session, keyed on its letter and label (the
/// volume serial would need a native call, so it isn't used). A re-plug of the same drive isn't offered again.</item>
/// <item>Several drives arriving together get one offer naming them all; an unanswered offer is replaced by one naming
/// it and the new ones, so there is never more than one.</item>
/// <item>While a scan runs, offers wait; when it ends they are shown if the drive is still there, else dropped.</item>
/// <item>Offers are logged in History, and so is each answer. Scan is a one-off Custom scan of those drives only.</item>
/// </list>
/// Runs on the window's thread.
/// </summary>
public sealed class UsbOffers(Func<bool> enabled, Func<bool> scanning, Action<UsbOffer, Action<UsbAnswer>> show, Action<string> log, Action<IReadOnlyList<string>> scan)
{
    private readonly HashSet<string> _offered = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<ScanDrive> _waiting = [];
    private HashSet<string> _known = new(StringComparer.OrdinalIgnoreCase);
    private UsbOffer? _showing;
    private bool _started;

    /// <summary>An offer is held back until a scan ends.</summary>
    public bool HasWaiting => _waiting.Count > 0;

    /// <summary>The drives there when the app starts are not news: only drives plugged in later are offered.</summary>
    public void Start(IReadOnlyList<ScanDrive> drives)
    {
        ArgumentNullException.ThrowIfNull(drives);
        _known = new HashSet<string>(drives.Select(d => d.Root), StringComparer.OrdinalIgnoreCase);
        _started = true;
    }

    /// <summary>The drive list read again after a device message or after a scan ended.</summary>
    public void Check(IReadOnlyList<ScanDrive> drives)
    {
        ArgumentNullException.ThrowIfNull(drives);
        if (!_started)
        {
            Start(drives);
            return;
        }

        var arrived = drives.Where(d => d.Kind == DriveKind.Removable && !_known.Contains(d.Root) && !_offered.Contains(Key(d))).ToList();
        _known = new HashSet<string>(drives.Select(d => d.Root), StringComparer.OrdinalIgnoreCase);
        if (!enabled())
        {
            _waiting.Clear();
            return;
        }

        // Still waiting, or shown and not answered yet: kept only while still plugged in.
        bool Present(ScanDrive d) => drives.Any(p => Key(p) == Key(d));
        var keep = _waiting.Concat(_showing is null ? [] : _showing.ToScan.Concat(_showing.Locked)).Where(Present).ToList();
        _waiting.Clear();
        _waiting.AddRange(keep.Concat(arrived).DistinctBy(Key, StringComparer.OrdinalIgnoreCase));
        if (arrived.Count == 0 && _showing is not null)
        {
            return;
        }

        if (_waiting.Count == 0 || scanning())
        {
            return;
        }

        // Ready and responding drives as they are now; the rest are only named.
        var now = _waiting.Select(w => drives.First(d => Key(d) == Key(w))).ToList();
        var offer = new UsbOffer([.. now.Where(d => d.Ready && d.Responding)], [.. now.Where(d => !d.Ready || !d.Responding)]);
        _waiting.Clear();
        foreach (var drive in now)
        {
            _offered.Add(Key(drive));
        }

        _showing = offer;
        log($"Offered to scan {offer.HistoryNames}");
        show(offer, answer => Answered(offer, answer));
    }

    private void Answered(UsbOffer offer, UsbAnswer answer)
    {
        if (ReferenceEquals(_showing, offer))
        {
            _showing = null;
        }

        log(answer switch
        {
            UsbAnswer.Scan => $"Scan: {offer.HistoryNames}",
            UsbAnswer.NotNow => $"Not now: {offer.HistoryNames}",
            _ => $"Got it: {offer.HistoryNames}",
        });
        if (answer == UsbAnswer.Scan && offer.CanScan)
        {
            scan([.. offer.ToScan.Select(d => d.Root)]);
        }
    }

    private static string Key(ScanDrive drive) => $"{drive.Root}|{drive.Label}";
}
