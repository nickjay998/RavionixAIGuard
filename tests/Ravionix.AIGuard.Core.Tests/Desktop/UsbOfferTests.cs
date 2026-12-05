using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Desktop.Robot;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Desktop.Watch;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F25c2: "Offer to scan USB drives when they're plugged in". Only drives plugged in after start, once per session;
/// several at once in one offer; held while a scan runs; a locked drive is named, never unlocked; each offer and answer
/// in History; Scan is a one-off Custom scan of those drives only. An offer is a question, not a risk alert.
/// </summary>
public sealed class UsbOfferTests : IDisposable
{
    private static readonly ScanDrive C = new(@"C:\", DriveKind.Fixed, "Windows");
    private static readonly ScanDrive Usb = new(@"E:\", DriveKind.Removable, "USB STICK");
    private static readonly ScanDrive Card = new(@"F:\", DriveKind.Removable, "CARD");
    private static readonly ScanDrive Locked = new(@"G:\", DriveKind.Removable, Ready: false);

    private readonly FixtureTree _tree = new();
    private readonly List<(UsbOffer Offer, Action<UsbAnswer> Answer)> _shown = [];
    private readonly List<string> _log = [];
    private readonly List<IReadOnlyList<string>> _scans = [];
    private bool _enabled = true;
    private bool _scanning;

    public void Dispose() => _tree.Dispose();

    private UsbOffers Offers()
    {
        var offers = new UsbOffers(() => _enabled, () => _scanning, (o, a) => _shown.Add((o, a)), _log.Add, _scans.Add);
        offers.Start([C]);
        return offers;
    }

    [Fact]
    public void OnlyAUsbDrivePluggedInAfterStartIsOfferedAndOnlyOncePerSession()
    {
        var offers = new UsbOffers(() => _enabled, () => _scanning, (o, a) => _shown.Add((o, a)), _log.Add, _scans.Add);
        offers.Start([C, Card]);

        offers.Check([C, Card, Usb, new(@"Z:\", DriveKind.Network), new(@"D:\", DriveKind.Fixed)]);

        var offer = _shown.ShouldHaveSingleItem().Offer;
        offer.ToScan.ShouldBe([Usb], "the card was there at start; fixed and network drives are never offered");
        offer.Text.ShouldBe(@"Scan E: (USB STICK) for AI tool settings? It is only read; nothing on it is opened or run.");

        // Pulled out and plugged in again: not offered again this session.
        offers.Check([C, Card]);
        offers.Check([C, Card, Usb]);
        _shown.Count.ShouldBe(1);
    }

    [Fact]
    public void WithTheSettingOffNothingIsOffered()
    {
        _enabled = false;
        var offers = Offers();

        offers.Check([C, Usb]);

        _shown.ShouldBeEmpty();
        _log.ShouldBeEmpty();
    }

    [Fact]
    public void DrivesArrivingTogetherGetOneOfferAndALockedOneIsOnlyNamed()
    {
        var offers = Offers();

        offers.Check([C, Usb, Card, Locked]);

        var offer = _shown.ShouldHaveSingleItem().Offer;
        offer.ToScan.ShouldBe([Usb, Card]);
        offer.Locked.ShouldBe([Locked]);
        offer.Text.ShouldBe("Scan E: (USB STICK) and F: (CARD) for AI tool settings? It is only read; nothing on it is opened or run. G: is plugged in but locked or not ready, so nothing was read.");
        offer.Text.ShouldNotContain("unlock", Case.Insensitive);

        // A locked drive on its own: named, with "Got it", never Scan.
        var second = new UsbOffers(() => true, () => false, (o, a) => _shown.Add((o, a)), _log.Add, _scans.Add);
        second.Start([C]);
        second.Check([C, Locked]);
        _shown[^1].Offer.CanScan.ShouldBeFalse();
        RobotNotices.ForUsb(_shown[^1].Offer).Buttons.Select(b => b.Label).ShouldBe(["Got it"]);
    }

    [Fact]
    public void WhileAScanRunsTheOfferWaitsAndIsDroppedIfTheDriveIsGoneByThen()
    {
        _scanning = true;
        var offers = Offers();
        offers.Check([C, Usb, Card]);
        _shown.ShouldBeEmpty();
        offers.HasWaiting.ShouldBeTrue();

        _scanning = false;
        offers.Check([C, Card]); // the scan ended; E: was pulled out meanwhile

        _shown.ShouldHaveSingleItem().Offer.ToScan.ShouldBe([Card]);
    }

    [Fact]
    public void AnUnansweredOfferIsReplacedByOneNamingBothDrives()
    {
        var offers = Offers();
        offers.Check([C, Usb]);
        offers.Check([C, Usb, Card]);

        _shown.Count.ShouldBe(2);
        _shown[1].Offer.ToScan.ShouldBe([Usb, Card], "never two offers at once");
    }

    [Fact]
    public void OffersAndAnswersAreInHistoryAndScanReadsOnlyThoseDrives()
    {
        var offers = Offers();
        offers.Check([C, Usb, Locked]);
        _shown[0].Answer(UsbAnswer.Scan);
        offers.Check([C, Usb, Locked, Card]);
        _shown[1].Answer(UsbAnswer.NotNow);

        _log.ShouldBe(
        [
            "Offered to scan USB drive E: (USB STICK), USB drive G:",
            "Scan: USB drive E: (USB STICK), USB drive G:",
            "Offered to scan USB drive F: (CARD)",
            "Not now: USB drive F: (CARD)",
        ]);
        _scans.ShouldHaveSingleItem().ShouldBe([@"E:\"], "only the drive that could be read, and nothing else");
    }

    [Fact]
    public void FromTheRobotAnOfferIsAQuestionNotAnAlert()
    {
        var notice = RobotNotices.ForUsb(new UsbOffer([Usb], []));

        notice.TurnRed.ShouldBeFalse();
        notice.PlaySound.ShouldBeFalse();
        notice.Tier.ShouldBe(AlertTier.GoodToKnow);
        notice.StaysUntilAnswered.ShouldBeTrue();
        notice.Buttons.Select(b => (b.Label, b.Answer)).ShouldBe([("Scan", RobotAnswer.ScanUsb), ("Not now", RobotAnswer.NotNow)]);

        var surface = new Surface();
        var watch = new WatchViewModel(new MemoryWatchSettings(), TimeProvider.System);
        var answers = new List<UsbAnswer>();
        new RobotAlerts(watch, surface, () => throw new InvalidOperationException("an offer never plays a sound")).Offer(new UsbOffer([Usb], []), answers.Add);
        surface.Answer!(RobotAnswer.NotNow);

        answers.ShouldBe([UsbAnswer.NotNow]);
        surface.Hidden.ShouldBeTrue();
        watch.Alerts.ShouldBeEmpty("an offer is not one of Watch's alerts, so no badge or count");
    }

    [Fact]
    public async Task InTheWindowScanRunsAOneOffCustomScanOfThatDriveOnly()
    {
        var settings = new MemoryWatchSettings();
        settings.Save(WatchSettings.Default with { Search = new SearchSettings { Type = ScanType.Quick, SkipFolders = [@"E:\private"] } });
        var scanner = new Recorder(_tree);
        var vm = new MainViewModel(scanner, new Nop(), new Nop(), new Nop(), new Nop(), TimeProvider.System, watch: new WatchViewModel(settings, TimeProvider.System));
        var windowAsked = 0;
        vm.WindowRequested += (_, _) => windowAsked++;
        UsbAnswer? answered = null;

        vm.ShowUsbOffer(new UsbOffer([Usb], []), a => answered = a);
        vm.HasUsbOffer.ShouldBeTrue();
        vm.UsbOfferText.ShouldContain("E: (USB STICK)");
        windowAsked.ShouldBe(0, "the window comes forward only after the user chooses Scan");
        vm.UsbScanCommand.Execute(null);
        answered.ShouldBe(UsbAnswer.Scan);
        vm.HasUsbOffer.ShouldBeFalse();

        await vm.ScanDrivesAsync([@"E:\"]);

        windowAsked.ShouldBe(1);
        var scope = scanner.Scopes.ShouldHaveSingleItem();
        scope.Type.ShouldBe(ScanType.Custom);
        scope.Drives.ShouldBe([@"E:\"]);
        scope.Folders.ShouldBeEmpty();
        scope.SkipFolders.ShouldBe([@"E:\private"], "the saved folders to skip still apply");
        vm.Scope.Type.ShouldBe(ScanType.Quick, "the scan type picked for Start is not changed");
    }

    private sealed class Surface : IRobotSurface
    {
        public Action<RobotAnswer>? Answer { get; private set; }

        public bool Hidden { get; private set; }

        public void ShowNotice(RobotNotice notice, Action<RobotAnswer> answered) => Answer = answered;

        public void HideNotice() => Hidden = true;
    }

    private sealed class Recorder(FixtureTree tree) : IScanService
    {
        public List<ScanScope> Scopes { get; } = [];

        public ScanEnvironment Environment => tree.Environment;

        public MachineScanResult Scan(CancellationToken cancellationToken) => tree.ScanMachine();

        public MachineScanResult Scan(ScanScope scope, ScanPause? pause, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
        {
            Scopes.Add(scope);
            return tree.ScanMachine();
        }
    }

    private sealed class Nop : IClipboardService, ISaveFileService, IReportFileWriter, IFileLocationOpener
    {
        public void SetText(string text)
        {
        }

        public string? AskForHtmlPath(string suggestedFileName) => null;

        public void Write(string path, string text)
        {
        }

        public (bool Opened, string? Reason) TryOpen(string path) => (false, null);
    }
}
