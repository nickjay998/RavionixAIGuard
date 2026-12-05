using System.ComponentModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Windows.Input;

namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>
/// F11: the Protection panel and the banner over the window. It says whether Windows Hello guards the less safe
/// actions, whether AI Guard's own records still match what it wrote, whether Watch was stopped without the user closing
/// it, and whether "Start with Windows" was changed outside AI Guard. It is honest that this detects and does not
/// prevent: a program running as the user can still interfere, and the answer to that is a separate Windows account
/// for AI agents, explained here. Nothing in it changes Windows.
/// </summary>
public sealed class ProtectionViewModel : INotifyPropertyChanged
{
    public const string DetectNote = "AI Guard notices these changes, but it can't stop a program running as you from making them. "
        + "Real antivirus self-protection needs a Microsoft-signed driver, which AI Guard does not have. Running AI agents under a separate Windows account keeps them away from AI Guard and from your own files.";

    public const string AccountHelp = "AI agents run as the Windows user who starts them, so they can do whatever you can do: read your files, change AI Guard's records, or close it. "
        + "If you make a second, standard Windows account just for AI agents and run them there, they can't touch your own account's files or AI Guard. "
        + "Settings → Accounts → Other users → Add account creates one. AI Guard does not create accounts or change Windows settings.";

    private readonly IUserCheck _check;
    private readonly IFixService? _fixes;
    private readonly WatchViewModel _watch;
    private readonly TimeProvider _time;
    private readonly Action _refreshFixes;
    private readonly RelayCommand _review;
    private bool _isOpen;
    private bool _isAccountHelpOpen;
    private string _helloStatus = "Checking Windows Hello…";
    private string _bannerText = string.Empty;
    private string _stoppedText = string.Empty;
    private string _startupText = string.Empty;
    private string _liveModeProblem = string.Empty;
    private bool _recordsChanged;
    private bool _helloMissing;
    private AIGuard.Protection.SelfCheckResult _selfCheck = AIGuard.Protection.SelfCheckResult.DeveloperBuild;
    private IReadOnlyList<Native.HardeningStep> _hardening = [];

    public ProtectionViewModel(IUserCheck check, IFixService? fixes, WatchViewModel watch, TimeProvider time, Action scan, Action refreshFixes)
    {
        _check = check ?? throw new ArgumentNullException(nameof(check));
        _fixes = fixes;
        _watch = watch ?? throw new ArgumentNullException(nameof(watch));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        ArgumentNullException.ThrowIfNull(scan);
        _refreshFixes = refreshFixes ?? throw new ArgumentNullException(nameof(refreshFixes));
        OpenCommand = new RelayCommand(() => IsOpen = true, () => true);
        CloseCommand = new RelayCommand(() => IsOpen = false, () => true);
        _review = new RelayCommand(() => _ = ReviewAsync(), () => _recordsChanged);
        DismissStoppedCommand = new RelayCommand(() => StoppedText = string.Empty, () => true);
        DismissStartupCommand = new RelayCommand(() => StartupText = string.Empty, () => true);
        ScanNowCommand = new RelayCommand(
            () =>
            {
                StoppedText = string.Empty;
                scan();
            },
            () => true);
        AccountHelpCommand = new RelayCommand(() => IsAccountHelpOpen = !IsAccountHelpOpen, () => true);
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public bool IsOpen
    {
        get => _isOpen;
        set => Set(ref _isOpen, value);
    }

    public string HelloStatus
    {
        get => _helloStatus;
        private set => Set(ref _helloStatus, value);
    }

    /// <summary>
    /// F11.1: Windows Hello is not set up, so less safe changes fall back to a typed word, which a program driving the
    /// screen could type as well. The panel says so plainly and shows how to set Hello up.
    /// </summary>
    public bool HelloMissing
    {
        get => _helloMissing;
        private set
        {
            Set(ref _helloMissing, value);
            Raise(nameof(HelloShort), nameof(Layers));
        }
    }

    /// <summary>F14 Command center: how less safe actions are confirmed, in two words. Hello is always asked when set up.</summary>
    public string HelloShort => HelloMissing ? "Typed word" : "Windows Hello";

    public const string TypedWarning = "Typing a word stops mistakes, not other programs. Only Windows Hello stops an AI from confirming for you.";

    /// <summary>"AI Guard's records were changed outside the app at 10:14 AM." Empty when they match.</summary>
    public string BannerText
    {
        get => _bannerText;
        private set
        {
            Set(ref _bannerText, value);
            Raise(nameof(HasBanner), nameof(TamperStatus), nameof(HasNotice), nameof(Layers));
        }
    }

    public bool HasBanner => BannerText.Length > 0;

    public string TamperStatus => HasBanner ? BannerText : "AI Guard's records match what it wrote.";

    /// <summary>"Watch mode was stopped at 9:02 AM without you closing it."</summary>
    public string StoppedText
    {
        get => _stoppedText;
        private set
        {
            Set(ref _stoppedText, value);
            Raise(nameof(HasStopped), nameof(HasNotice));
        }
    }

    public bool HasStopped => StoppedText.Length > 0;

    public string StartupText
    {
        get => _startupText;
        private set
        {
            Set(ref _startupText, value);
            Raise(nameof(HasStartupNotice), nameof(HasNotice));
        }
    }

    public bool HasStartupNotice => StartupText.Length > 0;

    /// <summary>F27: Live mode watch is on but its connection couldn't be opened, said plainly rather than failing silently.</summary>
    public string LiveModeProblem
    {
        get => _liveModeProblem;
        set
        {
            Set(ref _liveModeProblem, value ?? string.Empty);
            Raise(nameof(HasLiveModeProblem), nameof(HasNotice));
        }
    }

    public bool HasLiveModeProblem => LiveModeProblem.Length > 0;

    /// <summary>Anything for the banner over the window.</summary>
    public bool HasNotice => HasBanner || HasStopped || HasStartupNotice || HasLiveModeProblem;

    public string Note { get; } = DetectNote;

    /// <summary>F16: the start-up self-check. Only a check that let the app run is ever shown here.</summary>
    public AIGuard.Protection.SelfCheckResult SelfCheck
    {
        get => _selfCheck;
        set
        {
            Set(ref _selfCheck, value ?? throw new ArgumentNullException(nameof(value)));
            Raise(nameof(IsDeveloperBuild), nameof(BuildNote), nameof(Layers));
        }
    }

    /// <summary>F16: not installed from a signed package, so nothing about its own files is checked. Shown on every screen.</summary>
    public bool IsDeveloperBuild => SelfCheck.State == AIGuard.Protection.SelfCheckState.DeveloperBuild;

    /// <summary>"Developer build: not protected" in the status bar, or empty in the installed app.</summary>
    public string BuildNote => IsDeveloperBuild ? AIGuard.Protection.SelfCheckResult.DeveloperBuild.Headline : string.Empty;

    public static string DeveloperBuildWhy => AIGuard.Protection.SelfCheckResult.DeveloperBuild.Why;

    /// <summary>
    /// F16 (Advisor): every layer of AI Guard's own protection, each with what it does in this copy, and last what none
    /// of them can stop. Honest: a layer that isn't there in a developer build says so.
    /// </summary>
    public IReadOnlyList<ProtectionLayer> Layers
    {
        get
        {
            var installed = SelfCheck.State == AIGuard.Protection.SelfCheckState.Protected;
            return
            [
                installed
                    ? new("App files", "Unchanged. Windows checked every file against the signed package when AI Guard started, and checks again before each start.", true)
                    : new("App files", "Not checked: this is a developer build, not the installed app.", false),
                installed
                    ? new("Install folder", "Locked by Windows. Not even an administrator can change the files in place; a changed copy is offered a repair.", true)
                    : new("Install folder", "An ordinary folder: anything running as you could change it.", false),
                SelfCheck.Signature switch
                {
                    AIGuard.Protection.PackageSignature.Store when installed => new("Who published it", "Signed by the Microsoft Store.", true),
                    AIGuard.Protection.PackageSignature.Developer when installed => new("Who published it", "Signed by Ravionix, and checked against our publisher name at start.", true),
                    _ => new("Who published it", "Not checked: a developer build is not signed.", false),
                },
                new("AI Guard's records", TamperStatus + " Each one carries a signature that only this Windows account can make.", !HasBanner),
                new("Watch being stopped", "A heartbeat every minute lets the next start tell you if Watch was stopped without you closing it.", true),
                new("Less safe changes", HelloMissing ? "Ask for a typed word. Set up Windows Hello so no program can confirm for you." : "Ask for Windows Hello first.", !HelloMissing),
                HardeningLayer(Hardening),
                new("What it can't stop", "A program running as you can still close AI Guard or change its records. AI Guard notices and tells you, but can't prevent it. "
                    + "Antivirus-grade self-protection needs a driver approved by Microsoft's antivirus programme, which AI Guard doesn't have.", false),
            ];
        }
    }

    /// <summary>F22c: what startup hardening did in this run (<see cref="Program.Hardening"/>); empty when it didn't run.</summary>
    public IReadOnlyList<Native.HardeningStep> Hardening
    {
        get => _hardening;
        set
        {
            Set(ref _hardening, value ?? throw new ArgumentNullException(nameof(value)));
            Raise(nameof(Layers));
        }
    }

    public static ProtectionLayer HardeningLayer(IReadOnlyList<Native.HardeningStep> steps)
    {
        if (steps.Count == 0)
        {
            return new("Code it loads", "Not set up in this run.", false);
        }

        var refused = steps.Where(s => !s.Applied).Select(s => s.Name.ToLowerInvariant()).ToList();
        return refused.Count == 0
            ? new("Code it loads", "Only from AI Guard's own folder and Windows. Windows refuses code from network shares, low-trust places and old-style add-ins, and an invalid handle stops AI Guard instead of reaching the wrong thing.", true)
            : new("Code it loads", $"Partly limited: Windows didn't accept \"{string.Join("\", \"", refused)}\". The rest is on.", false);
    }

    public string AccountText { get; } = "For stronger protection, run AI agents under a separate Windows account.";

    public string AccountHelpText { get; } = AccountHelp;

    public bool IsAccountHelpOpen
    {
        get => _isAccountHelpOpen;
        set => Set(ref _isAccountHelpOpen, value);
    }

    public ICommand OpenCommand { get; }

    public ICommand CloseCommand { get; }

    /// <summary>"Review": the user has seen the change; the changed records keep no Undo, and fixes can be made again.</summary>
    public ICommand ReviewCommand => _review;

    public ICommand DismissStoppedCommand { get; }

    public ICommand DismissStartupCommand { get; }

    public ICommand ScanNowCommand { get; }

    public ICommand AccountHelpCommand { get; }

    /// <summary>Checks the records again and says whether Windows Hello is set up.</summary>
    public async Task RefreshAsync()
    {
        HelloStatus = await _check.StatusAsync();
        HelloMissing = !await _check.HelloReadyAsync();
        CheckRecords();
    }

    /// <summary>The undo list and Watch's choices, against their signatures.</summary>
    public void CheckRecords()
    {
        var journal = _fixes?.Integrity() ?? JournalIntegrity.Ok;
        _recordsChanged = journal.Changed;
        var at = journal.Changed ? journal.At : _watch.ChangedOutsideAt;
        BannerText = journal.Changed || _watch.ChangedOutsideAt is not null
            ? "AI Guard's records were changed outside the app" + (at is { } when && when > DateTimeOffset.MinValue ? $" at {Local(when)}" : string.Empty) + "."
                + (journal.Changed ? " Undo is off for the changed fixes, and no fix is made until you review them." : " Its pause and \"don't tell me again\" list were not used.")
            : string.Empty;
        _review.Refresh();

        // History shows the changed records without Undo.
        _refreshFixes();
    }

    /// <summary>The heartbeat says Watch stopped without the user closing it.</summary>
    public void ShowStopped(DateTimeOffset at) => StoppedText = $"Watch mode was stopped at {Local(at)} without you closing it. Scan now to check nothing changed meanwhile.";

    /// <summary>"Start with Windows" is not what the user set in AI Guard.</summary>
    public void ShowStartupChanged(bool expected) => StartupText = expected
        ? "\"Start with Windows\" was turned off outside AI Guard (for example in Windows Settings), so Watch won't start when you sign in."
        : "\"Start with Windows\" was turned on outside AI Guard (for example in Windows Settings).";

    private async Task ReviewAsync()
    {
        if (_fixes is null || !await _watch.GateAsync("accept AI Guard's changed records"))
        {
            return;
        }

        _fixes.AcceptChanges();
        CheckRecords();
    }

    private string Local(DateTimeOffset at) => at.ToOffset(_time.LocalTimeZone.GetUtcOffset(at)).ToString("g", CultureInfo.CurrentCulture);

    private void Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return;
        }

        field = value;
        Raise(name!);
    }

    private void Raise(params string[] names)
    {
        foreach (var name in names)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }
    }
}

/// <summary>F16: one layer of AI Guard's own protection on the Protection page. <see cref="IsOn"/> picks the dot's colour; the words say it.</summary>
public sealed record ProtectionLayer(string Name, string Text, bool IsOn)
{
    /// <summary>F18: a list row is read out by its words, never by the record's own text.</summary>
    public override string ToString() => $"{Name}: {Text}";
}
