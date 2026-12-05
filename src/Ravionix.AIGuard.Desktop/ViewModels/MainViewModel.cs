using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using Ravionix.AIGuard.Core;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Reporting;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Core.Views;
using Ravionix.AIGuard.Fix;
using ScheduledScans = Ravionix.AIGuard.Desktop.Watch.ScheduledScans;
using ScheduleStep = Ravionix.AIGuard.Desktop.Watch.ScheduleStep;
using UsbAnswer = Ravionix.AIGuard.Desktop.Watch.UsbAnswer;
using UsbOffer = Ravionix.AIGuard.Desktop.Watch.UsbOffer;

namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>
/// The report window (M6b). Scan runs on a worker thread and can be cancelled; the window binds only to
/// the masked report model; Copy path puts a file location (never evidence) on the clipboard; Export
/// writes the HTML report only to the path the user picked, and only when <see cref="ExportPathPolicy"/>
/// allows it. "Fix this" (M6d) changes one setting, only after the user confirms the previewed change,
/// and every fix can be undone (promise 3). Nothing else here changes a setting. The window has four tabs
/// (M6e F5): Overview, Permissions, Add-ons and Problems. Fix buttons on the Permissions and Add-ons tabs
/// are the same one-click fixes as on Problems, through the same preview and confirmation. F6 (Option B)
/// adds a start screen before the first scan, the Overview's count, tiles and "Fix N now" (one preview per
/// fix, never a batch), filters and search on Findings (was Problems), and moves the undo list to History.
/// Times shown are local.
/// </summary>
public sealed class MainViewModel : INotifyPropertyChanged
{
    private readonly IScanService _scanner;
    private readonly IClipboardService _clipboard;
    private readonly ISaveFileService _save;
    private readonly IReportFileWriter _writer;
    private readonly IFileLocationOpener _opener;
    private readonly IFixService? _fixes;
    private readonly IConfirmService? _confirm;
    private readonly TimeProvider _time;
    private readonly RelayCommand _scanCommand;
    private readonly RelayCommand _cancelCommand;
    private readonly RelayCommand _copyPathCommand;
    private readonly RelayCommand _openLocationCommand;
    private readonly RelayCommand _exportCommand;
    private readonly RelayCommand _fixCommand;
    private readonly RelayCommand _undoCommand;
    private readonly RelayCommand _hardenCommand;
    private readonly RelayCommand _copyGuideCommand;
    private readonly RelayCommand _fixAllCommand;
    private readonly RelayCommand _showCannotSeeCommand;
    private readonly RelayCommand _closeCannotSeeCommand;
    private readonly RelayCommand _seeResultsCommand;
    private bool _holdScanView;
    private DateTimeOffset? _happyUntil;
    private HashSet<Core.Findings.AgentKind> _agentsToCheck = [];
    private RelayCommand? _showTermsCommand;
    private bool _behindHold;
    private readonly HashSet<ItemViewModel> _fixed = [];
    private readonly List<RelayCommand> _rowCommands = [];

    /// <summary>The one-click fixes a Permissions row may offer (A1, A2).</summary>
    private static readonly HashSet<string> PermissionFixes = new(StringComparer.Ordinal) { "CC-MODE-BYPASS", "CC-SKIP-DANGER-PROMPT" };

    /// <summary>The one-click fixes that turn an add-on off (A3 plugin, A4 project MCP server).</summary>
    private static readonly HashSet<string> TurnOffFixes = new(StringComparer.Ordinal) { "CC-HOOK-PLUGIN", "CC-PLUGIN-ENABLED-PROJECT", "CC-MCP-PROJECT", "CC-MCP-PROJECT-AUTO" };

    private CancellationTokenSource? _cancel;
    private MachineScanResult? _result;

    /// <summary>F10.1: the last folder search, kept when the rest of the scan is let go in the notification area.</summary>
    private Core.Projects.ProjectSearchResult? _lastSearch;

    /// <summary>F10.1: the scan was let go while the window was hidden; it is read again when the window opens.</summary>
    private bool _released;
    private RatingViewModel? _rating;
    private ItemViewModel? _selectedItem;
    private AddOnViewModel? _selectedAddOn;
    private int _selectedTab;
    private string _overviewNote = string.Empty;
    private FixRecordViewModel? _selectedFix;
    private bool _blockSkillShell;
    private bool _isScanning;
    private bool _isFixing;
    private bool _rescanning;
    private bool _isCannotSeeOpen;
    private bool _isSearchOptionsOpen;
    private ScanScope? _lastScope;
    private ScanScopeReport _coverage = ScanScopeReport.None;
    private readonly RelayCommand _fullScanCommand;
    private readonly RelayCommand _openSearchOptionsCommand;
    private readonly RelayCommand _closeSearchOptionsCommand;
    private readonly IPowerSource _power;
    private readonly RelayCommand _continueOnBatteryCommand;
    private ScanPause? _pause;
    private bool _continueOnBattery;
    private bool _isPausedOnBattery;
    private RelayCommand? _turnOnLiveModeCommand;
    private RelayCommand? _turnOffLiveModeCommand;
    private RelayCommand? _repointLiveModeCommand;
    private bool _liveModeListening;
    private UsbOffer? _usbOffer;
    private Action<UsbAnswer>? _usbAnswered;
    private readonly RelayCommand _usbScanCommand;
    private readonly RelayCommand _usbDismissCommand;
    private FindingsFilter _filter;
    private string _searchText = string.Empty;
    private DateTimeOffset? _scannedAt;
    private string _status = string.Empty;
    private string _agentsNotFound = string.Empty;
    private AgentCardViewModel? _openAgent;
    private readonly RelayCommand _closeAgentCommand;
    private readonly RelayCommand _showAgentFindingsCommand;
    private string _scanProgressText = string.Empty;
    private PermissionPageViewModel? _page;
    private readonly RelayCommand _closePageCommand;
    private string? _group;
    private Func<ItemViewModel, bool> _groupMatch = _ => true;
    private readonly RelayCommand _clearGroupCommand;

    public MainViewModel(IScanService scanner, IClipboardService clipboard, ISaveFileService save, IReportFileWriter writer, IFileLocationOpener opener, TimeProvider time, IFixService? fixes = null, IConfirmService? confirm = null, WatchViewModel? watch = null, IFolderPicker? folders = null, IPowerSource? power = null)
    {
        _power = power ?? new PluggedIn();
        _continueOnBatteryCommand = new RelayCommand(ContinueOnBattery, () => IsPausedOnBattery);
        _usbScanCommand = new RelayCommand(() => AnswerUsb(UsbAnswer.Scan), () => UsbOfferCanScan);
        _usbDismissCommand = new RelayCommand(() => AnswerUsb(UsbOfferCanScan ? UsbAnswer.NotNow : UsbAnswer.GotIt), () => true);
        Watch = watch ?? new WatchViewModel(new MemoryWatchSettings(), time ?? TimeProvider.System);
        ArgumentNullException.ThrowIfNull(scanner);
        Scope = new ScanScopeViewModel(() => Watch.Search, Watch.SaveSearch, scanner.Drives, folders, Watch.GateAsync);
        Scope.ScopeChanged += (_, _) => _scanCommand?.Refresh();
        Watch.KeepStopped += (_, _) => KeepsChanged(SelectedItem);
        Watch.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(WatchViewModel.SaveRefused) && Watch.SaveRefused.Length > 0)
            {
                Status = Watch.SaveRefused;
            }
        };
        Scheduler = new ScheduledScans(() => Watch.Schedule, Watch.SaveScheduleRun, time ?? TimeProvider.System);
        Protection = new ProtectionViewModel(Watch.Check, fixes, Watch, time ?? TimeProvider.System, () => ScanCommand.Execute(null), RefreshFixes);

        // F14: the Watch and Protection panels are the Protection page now. Asking to open either (the status bar, the
        // tray, a notification) goes to that page.
        Watch.PropertyChanged += (_, e) => OpenProtectionPage(e.PropertyName == nameof(WatchViewModel.IsOpen) && Watch.IsOpen, () => Watch.IsOpen = false);
        Watch.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(WatchViewModel.On) or nameof(WatchViewModel.HasAlerts) or nameof(WatchViewModel.HasSeriousAlert))
            {
                OnChanged(nameof(RobotMood));
            }
        };
        Watch.Alerts.CollectionChanged += (_, _) => OnChanged(nameof(RobotMood));
        Protection.PropertyChanged += (_, e) => OpenProtectionPage(e.PropertyName == nameof(ProtectionViewModel.IsOpen) && Protection.IsOpen, () => Protection.IsOpen = false);
        _scanner = scanner ?? throw new ArgumentNullException(nameof(scanner));
        _clipboard = clipboard ?? throw new ArgumentNullException(nameof(clipboard));
        ModeLock = new ModeLockViewModel(_clipboard, Watch, () => ScanAsync(reuseSearch: true), text => Status = text);
        _save = save ?? throw new ArgumentNullException(nameof(save));
        _writer = writer ?? throw new ArgumentNullException(nameof(writer));
        _opener = opener ?? throw new ArgumentNullException(nameof(opener));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _fixes = fixes;
        _confirm = confirm;
        if ((fixes is null) != (confirm is null))
        {
            throw new ArgumentException("Fixes need a confirmation dialog, and the other way round.", nameof(confirm));
        }

        _scanCommand = new RelayCommand(() => _ = ScanAsync(), () => !IsScanning && Scope.CanStart);
        _fullScanCommand = new RelayCommand(() =>
        {
            Scope.Type = ScanType.Full;
            _ = ScanAsync();
        }, () => !IsScanning);
        _openSearchOptionsCommand = new RelayCommand(() =>
        {
            IsSearchOptionsOpen = true;
            _ = Scope.LoadDrivesAsync();
        }, () => true);
        _closeSearchOptionsCommand = new RelayCommand(() => IsSearchOptionsOpen = false, () => true);
        _cancelCommand = new RelayCommand(() => _cancel?.Cancel(), () => IsScanning);
        _copyPathCommand = new RelayCommand(CopyPath, () => SelectedItem is not null);
        _openLocationCommand = new RelayCommand(OpenLocation, () => SelectedItem is not null);
        _exportCommand = new RelayCommand(Export, () => _result is not null && !IsScanning);
        _fixCommand = new RelayCommand(() => _ = FixAndCheckAsync(SelectedItem), () => !IsScanning && SelectedItem?.FixPlan is not null && !_fixed.Contains(SelectedItem));
        _fixAllCommand = new RelayCommand(() => _ = FixAllAsync(), () => !IsScanning && !_isFixing && FixableCount > 0);
        _showCannotSeeCommand = new RelayCommand(() => IsCannotSeeOpen = true, () => true);
        _closeCannotSeeCommand = new RelayCommand(() => IsCannotSeeOpen = false, () => true);
        _seeResultsCommand = new RelayCommand(() => HoldScanView = false, () => _holdScanView);
        ScanScreen = new ScanScreenViewModel(time ?? TimeProvider.System);
        _undoCommand = new RelayCommand(() => _ = UndoFixAsync(), () => !IsScanning && SelectedFix is { CanUndo: true });
        _hardenCommand = new RelayCommand(Harden, () => !IsScanning && _result is not null && _fixes is not null);
        _copyGuideCommand = new RelayCommand(CopyGuide, () => SelectedItem?.GuidedCopy is not null);
        _clearGroupCommand = new RelayCommand(() => SetGroup(null, _ => true), () => true);
        _closeAgentCommand = new RelayCommand(() => OpenAgent = null, () => true);
        _showAgentFindingsCommand = new RelayCommand(ShowAgentFindings, () => _openAgent is not null);
        _closePageCommand = new RelayCommand(() => Page = null, () => true);
        RefreshFixes();
    }

    public const int OverviewTab = 0;
    public const int AgentsTab = 1;
    public const int FindingsTab = 2;
    public const int AddOnsTab = 3;
    public const int HistoryTab = 4;
    public const int ProtectionTab = 5;

    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>F10: every finished scan, for Watch mode to watch what it read.</summary>
    public event EventHandler<MachineScanResult>? ScanFinished;

    /// <summary>F10: a notification or the tray asks for the window to come forward.</summary>
    public event EventHandler? WindowRequested;

    /// <summary>F19 (owner): the terms, read again (the app opens them read-only; nothing is written).</summary>
    public event EventHandler? TermsRequested;

    /// <summary>F19: "Terms" in the status bar and "Read the terms" on the Protection page.</summary>
    public ICommand ShowTermsCommand => _showTermsCommand ??= new RelayCommand(() => TermsRequested?.Invoke(this, EventArgs.Empty), () => true);

    /// <summary>F10: the Watch panel and Watch mode's choices.</summary>
    public WatchViewModel Watch { get; }

    /// <summary>F27d: the guided mode lock for Claude Code on the Protection page.</summary>
    public ModeLockViewModel ModeLock { get; }

    /// <summary>
    /// F23: the licence every gate asks when it is used (export and fix-all here; Watch's start and the robot's desktop
    /// alerts in Watch). The beta allows everything. Set once, before use; Watch is given the same one.
    /// </summary>
    public AIGuard.Protection.ILicenseState License
    {
        get => Watch.License;
        set => Watch.License = value ?? throw new ArgumentNullException(nameof(value));
    }

    /// <summary>F23: what a gate says when the licence doesn't include a feature.</summary>
    internal static string NeedsPro(string what) => $"{what} is part of AI Guard Pro.";

    /// <summary>F11: the Protection panel and the banner over the window.</summary>
    public ProtectionViewModel Protection { get; }

    public void RequestWindow() => WindowRequested?.Invoke(this, EventArgs.Empty);

    /// <summary>
    /// F10.1: the window went to the notification area. Everything the last scan built is let go (findings, add-ons,
    /// cards, pages); only the folder search is kept, so opening the window again reads the settings without walking
    /// the drives. Watch keeps its own snapshot and does not need any of it.
    /// </summary>
    public void ReleaseForTray()
    {
        if (_result is null || IsScanning)
        {
            return;
        }

        HoldScanView = false;

        _released = true;
        _result = null;
        _report = null;
        Page = null;
        OpenAgent = null;
        SelectedItem = null;
        SelectedAddOn = null;
        Items.Clear();
        VisibleItems.Clear();
        Tiles.Clear();
        TopActions.Clear();
        PermissionGroups.Clear();
        AgentCards.Clear();
        OtherTools.Clear();
        AddOns.Clear();
        _rowCommands.Clear();
        _fixed.Clear();
        OnCountsChanged();
    }

    /// <summary>The scan the window shows, or null before one or after it was let go in the notification area.</summary>
    public MachineScanResult? LastResult => _result;

    /// <summary>Whether the window lost its scan in the notification area and needs it again.</summary>
    public bool IsReleased => _released;

    /// <summary>F10.1: the window is shown again: if its scan was let go, the settings are read again (no drive walk).</summary>
    /// <remarks>F28: a light refresh: no scan view; the header says "Refreshing…".</remarks>
    public Task RestoreFromTrayAsync()
    {
        if (_released)
        {
            _restoring = ScanAsync(reuseSearch: true, quiet: RefreshingText);
        }

        return _restoring;
    }

    private Task _restoring = Task.CompletedTask;

    public const string RefreshingText = "Refreshing…";

    private RelayCommand? _scanNowCommand;

    /// <summary>
    /// F28: the robot's "Scan now": the window comes forward and the scan type the user chose runs (Quick unless they
    /// chose another; a Custom scan with nothing picked runs Quick). Not while a scan runs. Coming forward from the
    /// notification area starts a refresh; the scan waits for it.
    /// </summary>
    public ICommand ScanNowCommand => _scanNowCommand ??= new RelayCommand(() => _ = ScanNowAsync(), () => !IsScanning);

    private async Task ScanNowAsync()
    {
        RequestWindow();
        await _restoring;
        await (Scope.CanStart ? ScanAsync() : ScanAsync(reuseSearch: false, Watch.Search.Scope(ScanType.Quick)));
    }

    /// <summary>
    /// The words of an alert's fix button, or null when the alert has none: "Remove" for an entry a project fix
    /// removes, "Make it safer" for Claude Code's own settings. The button only ever opens the usual preview.
    /// </summary>
    public static string? FixLabelFor(Core.Watch.RiskRise rise)
    {
        ArgumentNullException.ThrowIfNull(rise);
        return rise.RuleId switch
        {
            "CC-RULE-ALLOW-PROJECT" or "CC-HOOK-PROJECT" or "CC-HOOK-SESSIONSTART-PROJECT" => "Remove",
            { } id when id.StartsWith("SEC-", StringComparison.Ordinal) => "Remove",
            "CC-MODE-BYPASS" or "CC-SKIP-DANGER-PROMPT" => "Make it safer",
            null when rise.Key == $"agent|{Core.Findings.AgentKind.ClaudeCode}" => "Make it safer",
            _ => null,
        };
    }

    /// <summary>
    /// F10: an alert's "See details", "Make it safer" or "Remove": the window comes forward, the settings are read again
    /// so the change is in the list, and then the finding, the agent's details or the fix's preview opens. Nothing is
    /// ever changed from a notification: a fix is only made when the user applies it in its preview.
    /// </summary>
    public async Task OpenAlertAsync(Core.Watch.RiskRise rise, bool fix)
    {
        ArgumentNullException.ThrowIfNull(rise);
        RequestWindow();

        // F27: a live mode alert is about a running session, not a setting: it is shown with Watch's alerts, no scan.
        if (rise.RuleId is Core.Watch.LiveModeTracker.AutoRule or Core.Watch.LiveModeTracker.BypassRule)
        {
            Watch.IsOpen = true;
            return;
        }

        Watch.IsOpen = false;
        Page = null;
        await ScanAsync(reuseSearch: _lastSearch is not null, quiet: _lastSearch is not null ? RefreshingText : null);
        if (_result is null)
        {
            return;
        }

        var item = rise.RuleId is null ? null : Items.FirstOrDefault(i => i.RuleId == rise.RuleId
            && (rise.File is null || i.Item.Sources.Any(s => string.Equals(s.Location.Path, rise.File, StringComparison.OrdinalIgnoreCase))));
        if (item is not null)
        {
            if (fix && item.HasOneClickFix)
            {
                item.ActionCommand!.Execute(null);
                return;
            }

            SelectedTab = FindingsTab;
            SelectedItem = item;
            if (fix)
            {
                Status = "There is no one-click fix for this one. The steps are under the finding.";
            }

            return;
        }

        // An agent's level, a folder's level or a launch: that agent's details.
        var kind = rise.Key.Split('|') is [_, var name, ..] && Enum.TryParse<Core.Findings.AgentKind>(name, out var agent) ? agent : (Core.Findings.AgentKind?)null;
        var card = AgentCards.FirstOrDefault(c => c.Agent == kind);
        SelectedTab = AgentsTab;
        OpenAgent = card;
        if (fix && card?.FixCommand is { } make)
        {
            make.Execute(null);
        }
    }

    /// <summary>What this scan can't see. Reachable before and after a scan, from every screen (F6: in a panel).</summary>
    public IReadOnlyList<ScanLimit> CannotSee { get; } = ScanLimits.Default;

    /// <summary>The link on the start screen to <see cref="CannotSee"/>.</summary>
    public string NeverLooksAtText { get; } = $"What {Product.DisplayName} never looks at";

    /// <summary>True when the "what this scan can't see" panel is open.</summary>
    public bool IsCannotSeeOpen
    {
        get => _isCannotSeeOpen;
        set => Set(ref _isCannotSeeOpen, value);
    }

    /// <summary>F25: the scan type and "Where to search".</summary>
    public ScanScopeViewModel Scope { get; }

    /// <summary>F25: true while the "Scan type and where to search" panel is open.</summary>
    public bool IsSearchOptionsOpen
    {
        get => _isSearchOptionsOpen;
        set => Set(ref _isSearchOptionsOpen, value);
    }

    public ICommand OpenSearchOptionsCommand => _openSearchOptionsCommand;

    public ICommand CloseSearchOptionsCommand => _closeSearchOptionsCommand;

    /// <summary>F27b: raised with true or false once Live mode watch was turned on or off (the app starts or stops its pipe).</summary>
    public event EventHandler<bool>? LiveModeChanged;

    public bool LiveModeIsOn => Watch.LiveMode != Desktop.Watch.LiveModeWatch.Off;

    public bool LiveModeIsOff => !LiveModeIsOn;

    /// <summary>F27c: set by the app: its pipe is open and listening for the hook.</summary>
    public bool LiveModeListening
    {
        get => _liveModeListening;
        set
        {
            _liveModeListening = value;
            RaiseLiveMode();
        }
    }

    /// <summary>F27c: the last scan saw AI Guard's own hook in the user's Claude Code settings.</summary>
    public bool LiveModeHookPresent => _result?.AllFindings.Any(f => f.RuleId == Core.ClaudeCode.ClaudeRules.OwnHookRule) == true;

    /// <summary>F27c: the last scan saw a hook running another copy's helper.</summary>
    public bool LiveModeStale => _result?.AllFindings.Any(f => f.RuleId == Core.ClaudeCode.ClaudeRules.LiveModeStaleRule) == true;

    /// <summary>Turn off is offered while it is on, and also while the hook is still in the settings with it off.</summary>
    public bool ShowTurnOffLiveMode => LiveModeIsOn || LiveModeHookPresent;

    public bool ShowRepointLiveMode => LiveModeIsOn && LiveModeStale;

    /// <summary>
    /// F27c (Advisor): what Live mode watch is really doing, so the user never thinks it watches when it doesn't: on but
    /// not listening, on but its hook gone, or off with the hook still in the settings.
    /// </summary>
    public string LiveModeText
    {
        get
        {
            var text = LiveModeIsOn
                ? !LiveModeListening
                    ? "On, but AI Guard isn't listening right now, so nothing is noticed. The note at the top of the window says why."
                    : _result is not null && !LiveModeHookPresent
                        ? "On, but its hook isn't in your Claude Code settings, so nothing is noticed. Turn it off and on again to add it back."
                        : Watch.LiveMode == Desktop.Watch.LiveModeWatch.AskFirst
                            ? "On, asking first: while a Claude Code session is in auto or bypass mode, Claude asks you before each action, and the robot tells you when a session switches."
                            : "On. When a Claude Code session switches to auto or bypass mode (Shift+Tab or the desktop app's mode picker), the robot turns red and tells you."
                : LiveModeHookPresent
                    ? "Off, but AI Guard's hook is still in your Claude Code settings: Claude Code runs the helper on each action and nothing listens. Turn it on, or turn it off to remove the hook."
                    : "Off. A Claude Code session switched to auto or bypass mode inside the session isn't noticed. Turning it on adds AI Guard's hook to your Claude Code settings; you see the exact lines first.";
            return LiveModeStale
                ? text + " A hook in your settings runs AI Guard's helper from another copy" + (LiveModeIsOn ? "; use Point it at this copy." : ", and is left as it is.")
                : text;
        }
    }

    /// <summary>F27c: "Tell me" (the robot tells you) while on.</summary>
    public bool LiveModeTellMe
    {
        get => Watch.LiveMode == Desktop.Watch.LiveModeWatch.TellMe;
        set
        {
            if (value && Watch.LiveMode == Desktop.Watch.LiveModeWatch.AskFirst)
            {
                _ = StopAskingFirstAsync();
            }
        }
    }

    /// <summary>F27c: "Ask me first": Claude asks before each action while a session is in auto or bypass. Covers more, so it never asks Hello.</summary>
    public bool LiveModeAskFirst
    {
        get => Watch.LiveMode == Desktop.Watch.LiveModeWatch.AskFirst;
        set
        {
            if (value && Watch.LiveMode == Desktop.Watch.LiveModeWatch.TellMe)
            {
                SetLiveMode(Desktop.Watch.LiveModeWatch.AskFirst);
            }
        }
    }

    /// <summary>Back to "Tell me" makes AI Guard less watchful, so the user confirms it's them first; a no leaves it asking.</summary>
    public async Task StopAskingFirstAsync()
    {
        if (await Watch.GateAsync("stop Claude Code asking first in auto or bypass mode"))
        {
            SetLiveMode(Desktop.Watch.LiveModeWatch.TellMe);
        }
        else
        {
            Status = "Not confirmed, so Claude Code still asks first.";
            RaiseLiveMode();
        }
    }

    public ICommand RepointLiveModeCommand => _repointLiveModeCommand ??= new RelayCommand(() => _ = RepointLiveModeAsync(), () => !IsScanning);

    /// <summary>
    /// F27c: "Point it at this copy": the hooks that run another copy's helper are removed and this copy's are added.
    /// Both halves are shown first, then Windows Hello; each is its own fix with its own Undo.
    /// </summary>
    public async Task RepointLiveModeAsync()
    {
        if (_result is null || _fixes is null || _confirm is null || _scanner.Environment.OwnHookCommand is not { } command)
        {
            return;
        }

        if (_fixes.LiveModeRepoint(_result, command).Plan is not { } remove)
        {
            Status = "No hook points to another copy of AI Guard.";
            return;
        }

        var add = _fixes.LiveModeOn(_result, command).Plan;
        var preview = remove.Preview + (add is null ? string.Empty : "\n\nThen:\n" + add.Preview);
        if (!_confirm.Confirm(remove.Title, preview + "\n\nMake this change?"))
        {
            Status = "Nothing was changed.";
            return;
        }

        if (!await Watch.GateAsync("point Live mode watch at this copy of AI Guard"))
        {
            Status = "Not confirmed, so nothing was changed.";
            return;
        }

        var removed = _fixes.Apply(remove);
        Status = removed.Message;
        RefreshFixes();
        if (removed.Status != FixStatus.Applied)
        {
            return;
        }

        // The file changed, so this copy's lines are planned again from a fresh read before they are added.
        await ScanAsync(reuseSearch: true);
        if (_result is not null && _fixes.LiveModeOn(_result, command).Plan is { } again)
        {
            var added = _fixes.Apply(again);
            Status = added.Message;
            RefreshFixes();
            await ScanAsync(reuseSearch: true);
        }

        RaiseLiveMode();
    }

    /// <summary>
    /// F28 (owner): the Claude Code sessions in auto or bypass now, for the Protection page: folder, mode and since when,
    /// from the tracker's memory only. Nothing is read or stored for this.
    /// </summary>
    public ObservableCollection<LiveSessionViewModel> LiveSessions { get; } = [];

    public bool HasLiveSessions => LiveSessions.Count > 0;

    public string LiveSessionsText => LiveSessions.Count switch
    {
        0 => "No Claude Code session is in auto or bypass mode right now.",
        1 => "1 Claude Code session is acting without asking you:",
        var n => $"{n} Claude Code sessions are acting without asking you:",
    };

    /// <param name="folder">A folder's short words and full path.</param>
    /// <param name="asks">Whether a session already asks first.</param>
    /// <param name="askHere">"Ask me first in this session" (null: not offered, as with Ask me first every such session asks).</param>
    public void ShowLiveSessions(IReadOnlyList<Core.Watch.LiveSession> sessions, Func<string, (string Short, string Full)> folder, Func<string, bool> asks, Action<string>? askHere)
    {
        ArgumentNullException.ThrowIfNull(sessions);
        ArgumentNullException.ThrowIfNull(folder);
        ArgumentNullException.ThrowIfNull(asks);
        LiveSessions.Clear();
        foreach (var session in sessions)
        {
            var (shortText, full) = session.Folder is { } f ? folder(f) : ("a session", "The folder wasn't sent.");
            var asking = asks(session.Session) || Watch.LiveMode == Desktop.Watch.LiveModeWatch.AskFirst;
            LiveSessionViewModel? row = null;
            row = new LiveSessionViewModel(
                shortText,
                full,
                session.Mode == "bypassPermissions" ? "Bypass mode" : "Auto mode",
                $"since {LocalTimeText(session.Since)}",
                asking,
                askHere is null || asking ? null : new RelayCommand(
                    () =>
                    {
                        askHere(session.Session);
                        Watch.LogAnswer($"Ask me first in this session: {shortText}");
                        row!.Asking = true;
                    },
                    () => true));
            LiveSessions.Add(row);
        }

        OnChanged(nameof(HasLiveSessions));
        OnChanged(nameof(LiveSessionsText));
    }

    private void RaiseLiveMode()
    {
        foreach (var name in new[] { nameof(LiveModeIsOn), nameof(LiveModeIsOff), nameof(LiveModeText), nameof(LiveModeTellMe), nameof(LiveModeAskFirst), nameof(LiveModeHookPresent), nameof(LiveModeStale), nameof(ShowTurnOffLiveMode), nameof(ShowRepointLiveMode) })
        {
            OnChanged(name);
        }
    }

    public ICommand TurnOnLiveModeCommand => _turnOnLiveModeCommand ??= new RelayCommand(() => _ = TurnOnLiveModeAsync(), () => !IsScanning);

    public ICommand TurnOffLiveModeCommand => _turnOffLiveModeCommand ??= new RelayCommand(() => _ = TurnOffLiveModeAsync(), () => !IsScanning);

    /// <summary>
    /// F27b: the hook is added through the Fix flow: the exact lines first, then Windows Hello, then it is in the list of
    /// fixes with Undo. Only once it is in the file is Live mode watch saved as on.
    /// </summary>
    public async Task TurnOnLiveModeAsync()
    {
        if (_result is null || _fixes is null || _confirm is null || _scanner.Environment.OwnHookCommand is not { } command)
        {
            Status = _result is null ? "Scan first, so AI Guard can read your Claude Code settings." : "Live mode watch isn't available in this window.";
            return;
        }

        var offer = _fixes.LiveModeOn(_result, command);
        if (offer.Plan is not { } plan)
        {
            Status = offer.WhyNot ?? "Nothing to add.";
            if (offer.WhyNot?.StartsWith("AI Guard's hook is already", StringComparison.Ordinal) == true)
            {
                SetLiveMode(Desktop.Watch.LiveModeWatch.TellMe);
            }

            return;
        }

        if (!_confirm.Confirm(plan.Title, plan.Preview + "\n\nAdd these lines?"))
        {
            Status = "Nothing was changed.";
            return;
        }

        if (!await Watch.GateAsync("add AI Guard's Live mode watch hook to your Claude Code settings"))
        {
            Status = "Not confirmed, so nothing was changed.";
            return;
        }

        var outcome = _fixes.Apply(plan);
        Status = outcome.Message;
        RefreshFixes();
        if (outcome.Status == FixStatus.Applied)
        {
            SetLiveMode(Desktop.Watch.LiveModeWatch.TellMe);
        }
    }

    /// <summary>
    /// F27b: turning it off makes AI Guard less watchful, so the user confirms it's them first; then AI Guard's own hook
    /// (and nothing else) is removed through the Fix flow. A hook already gone just turns the setting off.
    /// </summary>
    public async Task TurnOffLiveModeAsync()
    {
        if (!await Watch.GateAsync("turn off Live mode watch"))
        {
            Status = "Not confirmed, so Live mode watch stays on.";
            return;
        }

        if (_result is not null && _fixes is not null && _confirm is not null && _scanner.Environment.OwnHookCommand is { } command
            && _fixes.LiveModeOff(_result, command).Plan is { } plan)
        {
            if (!_confirm.Confirm(plan.Title, plan.Preview + "\n\nRemove these lines?"))
            {
                Status = "Nothing was changed. Live mode watch stays on.";
                return;
            }

            var outcome = _fixes.Apply(plan);
            Status = outcome.Message;
            RefreshFixes();
            if (outcome.Status != FixStatus.Applied)
            {
                return;
            }
        }

        SetLiveMode(Desktop.Watch.LiveModeWatch.Off);
    }

    private void SetLiveMode(Desktop.Watch.LiveModeWatch mode)
    {
        if (!Watch.SaveLiveMode(mode))
        {
            return;
        }

        RaiseLiveMode();
        LiveModeChanged?.Invoke(this, mode != Desktop.Watch.LiveModeWatch.Off);
    }

    /// <summary>F25c: the drive search is waiting because the PC is on battery ("Pause scans on battery").</summary>
    public bool IsPausedOnBattery
    {
        get => _isPausedOnBattery;
        private set
        {
            Set(ref _isPausedOnBattery, value);
            OnChanged(nameof(IsQuietlyPaused));
            _continueOnBatteryCommand.Refresh();
        }
    }

    /// <summary>
    /// F28 review: a scan behind results can be cancelled and they stay, and a scheduled scan always can. A refresh with
    /// nothing behind it, on the way back from the notification area, can't: it would leave an empty window.
    /// </summary>
    public bool CanCancelQuiet => IsRefreshing && (_quietText != RefreshingText || _result is not null);

    /// <summary>F28 review: a scan behind the results is waiting for power: the header says so, as there is no scan view.</summary>
    public bool IsQuietlyPaused => IsPausedOnBattery && _quietText is not null;

    /// <summary>F25c: "Carry on now, on battery": this scan doesn't pause again.</summary>
    public ICommand ContinueOnBatteryCommand => _continueOnBatteryCommand;

    private void ContinueOnBattery()
    {
        _continueOnBattery = true;
        _pause?.Resume();
    }

    /// <summary>
    /// F25c: a pause for a Full or Custom scan when "Pause scans on battery" is on, paused now if the PC is on battery and
    /// following the power source until the scan ends or the user carries on. Null when nothing can pause.
    /// </summary>
    private ScanPause? StartPause(ScanScope scope, out Action stop)
    {
        stop = () => { };
        if (scope.Type == ScanType.Quick || !Scope.PauseOnBattery)
        {
            return null;
        }

        var pause = new ScanPause(_time);
        var ui = SynchronizationContext.Current;
        void OnPause(object? sender, EventArgs e)
        {
            if (ui is null)
            {
                IsPausedOnBattery = pause.IsPaused;
            }
            else
            {
                ui.Post(_ => IsPausedOnBattery = pause.IsPaused && _pause == pause, null);
            }
        }

        void OnPower(object? sender, EventArgs e)
        {
            if (_continueOnBattery)
            {
                return;
            }

            if (_power.OnBattery)
            {
                pause.Pause();
            }
            else
            {
                pause.Resume();
            }
        }

        _continueOnBattery = false;
        _pause = pause;
        pause.Changed += OnPause;
        _power.Changed += OnPower;
        OnPower(null, EventArgs.Empty);
        stop = () =>
        {
            _power.Changed -= OnPower;
            pause.Changed -= OnPause;
            _pause = null;
            IsPausedOnBattery = false;
            pause.Dispose();
        };
        return pause;
    }

    /// <summary>F25: after a Quick scan, "Run a Full scan".</summary>
    public ICommand FullScanCommand => _fullScanCommand;

    /// <summary>F25: what the last scan covered; <see cref="ScanScopeReport.IsKnown"/> is false before one finishes.</summary>
    public ScanScopeReport Coverage
    {
        get => _coverage;
        private set
        {
            _coverage = value;
            foreach (var name in new[] { nameof(Coverage), nameof(HasCoverage), nameof(CoverageTitle), nameof(CoverageSearched), nameof(CoverageLeft), nameof(WasQuickScan), nameof(HasCoverageLeft), nameof(LastScanText) })
            {
                OnChanged(name);
            }
        }
    }

    public bool HasCoverage => _coverage.IsKnown;

    /// <summary>"Quick scan · 10:42 · took 4 seconds".</summary>
    public string CoverageTitle => _coverage.IsKnown ? $"{_coverage.TypeName} · {LocalTimeText(_coverage.Started)} · {_coverage.TookText}" : string.Empty;

    /// <summary>The profile folder is shown as %USERPROFILE% here, as in a saved report (Advisor), so a screenshot doesn't carry the user name.</summary>
    public string CoverageSearched => _coverage.IsKnown ? Fold("Searched: " + string.Join("; ", _coverage.Searched)) : string.Empty;

    public IReadOnlyList<string> CoverageLeft => [.. _coverage.Left.Select(l => Fold($"{l.What}: {l.Why}"))];

    public bool HasCoverageLeft => _coverage.Left.Count > 0;

    public bool WasQuickScan => _coverage.IsKnown && _coverage.Type == ScanType.Quick;

    private string Fold(string text) => Core.Reporting.ExportPaths.Rewrite(text, _scanner.Environment.UserProfile);

    public RatingViewModel? Rating
    {
        get => _rating;
        private set
        {
            Set(ref _rating, value);
            OnChanged(nameof(HasResult));
            OnChanged(nameof(ShowStart));
            OnChanged(nameof(ShowMenu));
        }
    }

    /// <summary>False until a scan finishes: the window shows only the start screen until then.</summary>
    public bool HasResult => _rating is not null;

    /// <summary>The start screen: before the first scan, and again after a scan that did not finish. A new scan of a shown result keeps the tabs.</summary>
    /// <summary>
    /// F21: the robot companion's mood, from what the window already knows: a scan running, serious findings open, a
    /// Watch alert, Watch on or off, and a clean scan in the last half minute.
    /// </summary>
    public Robot.RobotMood RobotMood => Robot.RobotMoods.For(
        IsScanning, HighCount > 0, Watch.HasSeriousAlert, Watch.On, _happyUntil is { } until && _time.GetUtcNow() < until);

    /// <summary>F21: asks for the mood again (the window does so as the robot's happy half-minute ends).</summary>
    public void RefreshRobot() => OnChanged(nameof(RobotMood));

    /// <summary>F17: the full-screen scan view, live while scanning.</summary>
    public ScanScreenViewModel ScanScreen { get; }

    /// <summary>
    /// F17: the full-screen scan view shows while a scan runs, and after a scan the user started it stays on "Scan
    /// complete" until See results. Reading the settings again (after a fix, an alert, or coming back from the
    /// notification area) goes straight back to the results.
    /// </summary>
    public bool IsScanViewOpen => (IsScanning && _quietText is null) || _holdScanView;

    /// <summary>
    /// F17.2: the scan view is live (Cancel shows, the radar turns): a scan is running and it isn't a re-read behind a
    /// finished "Scan complete".
    /// </summary>
    public bool IsScanLive => IsScanning && !_behindHold;

    /// <summary>F17: "See results →" on the finished scan view.</summary>
    public ICommand SeeResultsCommand => _seeResultsCommand;

    private bool HoldScanView
    {
        get => _holdScanView;
        set
        {
            if (_holdScanView != value)
            {
                _holdScanView = value;
                OnChanged(nameof(IsScanViewOpen));
                _seeResultsCommand.Refresh();
            }
        }
    }

    public bool ShowStart => !HasResult && !(IsScanning && _rescanning) && _selectedTab != ProtectionTab;

    /// <summary>F14: the menu and pages show after a scan, and for the Protection page before one (Watch is reachable any time).</summary>
    public bool ShowMenu => HasResult || _selectedTab == ProtectionTab;

    public ObservableCollection<ItemViewModel> Items { get; } = [];

    /// <summary>Findings at Medium or High: the number in the Overview's ring and the "To check" filter.</summary>
    public int ToCheckCount => Counted.Count(i => i.Severity >= Core.Findings.Severity.Medium);

    public int NotesCount => Items.Count(i => i.Severity < Core.Findings.Severity.Medium);

    public int AllCount => Items.Count;

    /// <summary>Items with a one-click fix not yet made in this scan: what "Fix N now" walks through.</summary>
    public int FixableCount => _fixes is null ? 0 : Counted.Count(i => i.FixPlan is not null && !_fixed.Contains(i) && InWalk(i));

    /// <summary>F9: "Fix N now" takes a project folder's fix only for a High item (a whole-shell rule, a saved token).</summary>
    private static bool InWalk(ItemViewModel item) => item.Item.Project is null || item.Severity == Core.Findings.Severity.High;

    public string FixAllText => $"Fix {FixableCount} now";

    public bool HasFixable => FixableCount > 0;

    /// <summary>One plain line under the rating.</summary>
    public string SummaryLine
    {
        get
        {
            if (_rating is null)
            {
                return string.Empty;
            }

            var fixable = FixableCount == 0 ? string.Empty : $" {FixableCount} can be fixed with one click.";
            var high = HighCount;
            return _rating.Level switch
            {
                MachineRating.ActNow => $"{high} serious {(high == 1 ? "finding needs" : "findings need")} you now.{fixable}",
                MachineRating.CheckSoon => $"Nothing urgent.{fixable}",
                _ => "Nothing needs doing now. That does not prove the PC is safe: see what this scan can't see.",
            };
        }
    }

    /// <summary>"Last scan today, 5:12 PM", in local time.</summary>
    public string LastScanText
    {
        get
        {
            if (_scannedAt is not { } at)
            {
                return string.Empty;
            }

            var zone = _time.LocalTimeZone;
            var now = _time.GetUtcNow();
            var local = at.ToOffset(zone.GetUtcOffset(at));
            var today = now.ToOffset(zone.GetUtcOffset(now)).Date;
            var day = local.Date == today ? "today" : local.ToString("d", CultureInfo.CurrentCulture);
            // F25: the header says which scan it was ("Quick scan today, 5:12 PM"); the details are on Command center.
            return $"{(_coverage.IsKnown ? _coverage.TypeName : "Last scan")} {day}, {LocalTimeText(at)}";
        }
    }

    /// <summary>"5:12 PM": a moment as the user's own clock shows it.</summary>
    private string LocalTimeText(DateTimeOffset at) =>
        at.ToOffset(_time.LocalTimeZone.GetUtcOffset(at)).ToString("t", CultureInfo.CurrentCulture);

    /// <summary>AI agents, Add-ons, Keys at risk and Fake AI apps, each with a count and a status.</summary>
    public ObservableCollection<TileViewModel> Tiles { get; } = [];

    /// <summary>The Findings list after the filter and the search.</summary>
    public ObservableCollection<ItemViewModel> VisibleItems { get; } = [];

    public string ShowingText => $"Showing {VisibleItems.Count} of {Items.Count}" + (KeptCount > 0 ? $" · {KeptCountText}" : string.Empty);

    /// <summary>The "See all permissions" page shown over the window (F8.3); null when closed.</summary>
    public PermissionPageViewModel? Page
    {
        get => _page;
        private set
        {
            Set(ref _page, value);
            OnChanged(nameof(IsPageOpen));
        }
    }

    public bool IsPageOpen => _page is not null;

    /// <summary>Back, from the permissions page.</summary>
    public ICommand ClosePageCommand => _closePageCommand;

    /// <summary>The scan screen's progress line: "Searching D:\… · 42 project folders found" (F8 step 2).</summary>
    public string ScanProgressText
    {
        get => _scanProgressText;
        private set => Set(ref _scanProgressText, value);
    }

    /// <summary>"Only keys at risk" while a tile has narrowed the Findings list (F8.1); empty otherwise.</summary>
    public string GroupFilterText => _group is null ? string.Empty : $"Only {_group}";

    public bool HasGroupFilter => _group is not null;

    /// <summary>"Show all" next to <see cref="GroupFilterText"/>.</summary>
    public ICommand ClearGroupFilterCommand => _clearGroupCommand;

    /// <summary>The AI agents tile asks the window to show the top of the Agents tab.</summary>
    public event EventHandler? AgentsTopRequested;

    public bool FilterAll
    {
        get => _filter == FindingsFilter.All;
        set => SetFilter(value, FindingsFilter.All);
    }

    public bool FilterToCheck
    {
        get => _filter == FindingsFilter.ToCheck;
        set => SetFilter(value, FindingsFilter.ToCheck);
    }

    public bool FilterNotes
    {
        get => _filter == FindingsFilter.Notes;
        set => SetFilter(value, FindingsFilter.Notes);
    }

    /// <summary>Matches a finding's title, the add-on it is about, or where it was found. Ordinal, so it is culture safe.</summary>
    public string SearchText
    {
        get => _searchText;
        set
        {
            Set(ref _searchText, value ?? string.Empty);
            RefreshVisible();
        }
    }

    /// <summary>The tab shown: <see cref="OverviewTab"/>, <see cref="AgentsTab"/>, <see cref="AddOnsTab"/>, <see cref="FindingsTab"/> or <see cref="HistoryTab"/>.</summary>
    public int SelectedTab
    {
        get => _selectedTab;
        set
        {
            if (_selectedTab != value)
            {
                // F14: details and permission pages sit in the content area; another menu section closes them.
                Page = null;
                OpenAgent = null;
            }

            Set(ref _selectedTab, value);
            OnChanged(nameof(PageTitle));
            OnChanged(nameof(ShowMenu));
            OnChanged(nameof(ShowStart));
        }
    }

    /// <summary>F14: the page's name in the top bar, the same words as its menu item.</summary>
    public string PageTitle => _selectedTab switch
    {
        AgentsTab => "Agents",
        FindingsTab => "Findings",
        AddOnsTab => "Add-ons",
        HistoryTab => "History",
        ProtectionTab => "Watch and protection",
        _ => "Command center",
    };

    private void OpenProtectionPage(bool asked, Action reset)
    {
        if (!asked)
        {
            return;
        }

        reset();
        SelectedTab = ProtectionTab;
    }

    /// <summary>F14: agents with full control; since F14.1, the red dot on the Agents menu item.</summary>
    public int FullControlCount => AgentCards.Count(c => c.Level == AgentLevel.FullControl && !c.NotInstalled && !c.IsAccount);

    /// <summary>F14.1 (owner): the Agents badge is every agent found that is installed (not the Windows account card).</summary>
    public int AgentCount => AgentCards.Count(c => !c.IsAccount && (!c.NotInstalled || IsLeftoverToCheck(c)));

    /// <summary>
    /// F20 (Advisor): uninstalled agents whose leftover settings have something to check. They count on the badge, the
    /// tile and the ring alike: a reinstall picks those settings up, and other tools read them. Leftovers with nothing to
    /// check still don't count as an agent on this PC (F8).
    /// </summary>
    public int LeftoverCount => AgentCards.Count(c => !c.IsAccount && IsLeftoverToCheck(c));

    private bool IsLeftoverToCheck(AgentCardViewModel card) => card.NotInstalled && _agentsToCheck.Contains(card.Agent);

    public bool HasFullControl => FullControlCount > 0;

    /// <summary>F14.1: the Agents badge in words: "9 agents, 1 with full control".</summary>
    public string AgentsBadgeText => (AgentCount == 1 ? "1 agent" : $"{AgentCount} agents") + (FullControlCount > 0 ? $", {FullControlCount} with full control" : string.Empty)
        + (LeftoverCount > 0 ? $", {LeftoverCount} uninstalled with leftover settings" : string.Empty);

    /// <summary>F14.1: the Findings badge in words: "10 serious findings".</summary>
    public string FindingsBadgeText => HighCount == 1 ? "1 serious finding" : $"{HighCount} serious findings";

    /// <summary>F14: the red badge on Findings: High findings.</summary>
    public int HighCount => Counted.Count(i => i.Severity == Core.Findings.Severity.High);

    /// <summary>F14 Command center: the line next to the ring.</summary>
    public string HeadlineText => _rating?.Level switch
    {
        null => string.Empty,
        MachineRating.ActNow => HighCount == 1 ? "1 serious risk needs you" : $"{HighCount} serious risks need you",
        MachineRating.CheckSoon => ToCheckCount == 1 ? "1 thing to check soon" : $"{ToCheckCount} things to check soon",
        _ => "Nothing needs doing now",
    };

    /// <summary>F14: under the headline: what one click can fix, or why "all clear" is not proof.</summary>
    public string HeadlineDetail => _rating?.Level switch
    {
        null => string.Empty,
        MachineRating.NothingUrgentFound => "That does not prove the PC is safe: see what this scan can't see.",
        _ => FixableCount == 0 ? "None of these has a one-click fix; each one says what to do." : $"{FixableCount} can be fixed with one click, each shown before it is made.",
    };

    /// <summary>F14 "See all": the Findings page, every level.</summary>
    public ICommand ShowAllFindingsCommand => _showAllFindingsCommand ??= new RelayCommand(
        () =>
        {
            OpenAgent = null;
            SetGroup(null, _ => true);
            SetFilter(true, FindingsFilter.All);
            SelectedTab = FindingsTab;
        },
        () => true);

    private RelayCommand? _showAllFindingsCommand;

    /// <summary>Up to three things to do first, most serious first.</summary>
    public ObservableCollection<TopActionViewModel> TopActions { get; } = [];

    /// <summary>A line under the top actions: what else is on the Findings tab.</summary>
    public string OverviewNote
    {
        get => _overviewNote;
        private set => Set(ref _overviewNote, value);
    }

    /// <summary>Permission rows per agent, Claude Code first.</summary>
    public ObservableCollection<AgentPermissionsViewModel> PermissionGroups { get; } = [];

    /// <summary>One card per agent found, most freedom first (F7).</summary>
    public ObservableCollection<AgentCardViewModel> AgentCards { get; } = [];

    /// <summary>The five levels, in words, for the legend on the Agents tab.</summary>
    public IReadOnlyList<LevelLegendViewModel> AgentLegend { get; } = [.. AgentLevels.Legend.Select(l => new LevelLegendViewModel(l))];

    /// <summary>
    /// F8.5: the agent whose details are shown over the window, from a click on its list card; null shows the
    /// list. Its folders, every setting, Harden (Claude Code) and its findings live there.
    /// </summary>
    public AgentCardViewModel? OpenAgent
    {
        get => _openAgent;
        private set
        {
            Set(ref _openAgent, value);
            foreach (var name in new[] { nameof(IsAgentOpen), nameof(AgentSettings), nameof(HasAgentSettings), nameof(AgentFindings), nameof(HasAgentFindings), nameof(AgentFindingsText), nameof(IsClaudeCodeOpen) })
            {
                OnChanged(name);
            }

            _showAgentFindingsCommand.Refresh();
        }
    }

    public bool IsAgentOpen => _openAgent is not null;

    /// <summary>Back, from an agent's details.</summary>
    public ICommand CloseAgentCommand => _closeAgentCommand;

    /// <summary>The open agent's "Every setting" rows.</summary>
    public AgentPermissionsViewModel? AgentSettings => _openAgent is null ? null : PermissionGroups.FirstOrDefault(g => g.Name == _openAgent.Name && g.Rows.Count > 0);

    public bool HasAgentSettings => AgentSettings is not null;

    /// <summary>Harden sits in Claude Code's details.</summary>
    public bool IsClaudeCodeOpen => _openAgent?.Agent == Core.Findings.AgentKind.ClaudeCode;

    /// <summary>The open agent's findings, most serious first; the details show the first few.</summary>
    public const int AgentFindingsShown = 5;

    public IReadOnlyList<AgentFindingViewModel> AgentFindings => [.. AgentItems().Take(AgentFindingsShown).Select(i => new AgentFindingViewModel(i, ShowProblem(i)))];

    public bool HasAgentFindings => AgentItems().Any();

    /// <summary>The heading over the open agent's findings: "12 findings about Claude Code".</summary>
    public string AgentFindingsText => _openAgent is null ? string.Empty : AgentItems().Count() switch
    {
        0 => $"No findings about {_openAgent.Name}",
        1 => $"1 finding about {_openAgent.Name}",
        var n => $"{n} findings about {_openAgent.Name}",
    };

    /// <summary>The Findings tab narrowed to the open agent.</summary>
    public ICommand ShowAgentFindingsCommand => _showAgentFindingsCommand;

    private IEnumerable<ItemViewModel> AgentItems() => _openAgent is not { } card
        ? []
        : Items.Where(i => i.Item.Sources.Any(s => s.Agent == card.Agent)).OrderByDescending(i => i.Severity);

    private void ShowAgentFindings()
    {
        if (_openAgent is not { } card)
        {
            return;
        }

        var agent = card.Agent;
        OpenAgent = null;
        SetGroup(card.Name, i => i.Item.Sources.Any(s => s.Agent == agent));
    }

    /// <summary>"Not found on this PC: ..." under the cards.</summary>
    public string AgentsNotFound
    {
        get => _agentsNotFound;
        private set => Set(ref _agentsNotFound, value);
    }

    /// <summary>"Other AI tools found, not checked yet": name and where (F8 step 3).</summary>
    public ObservableCollection<OtherAiToolViewModel> OtherTools { get; } = [];

    public bool HasOtherTools => OtherTools.Count > 0;

    /// <summary>Every add-on, Claude Code first; the window groups them by agent.</summary>
    public ObservableCollection<AddOnViewModel> AddOns { get; } = [];

    public AddOnViewModel? SelectedAddOn
    {
        get => _selectedAddOn;
        set => Set(ref _selectedAddOn, value);
    }

    public ItemViewModel? SelectedItem
    {
        get => _selectedItem;
        set
        {
            Set(ref _selectedItem, value);
            _copyPathCommand.Refresh();
            _openLocationCommand.Refresh();
            _fixCommand.Refresh();
            _copyGuideCommand.Refresh();
            _keepCommand?.Refresh();
            _stopKeepingCommand?.Refresh();
        }
    }

    /// <summary>Fixes made from this app that can still be undone, newest first.</summary>
    public ObservableCollection<FixRecordViewModel> Fixes { get; } = [];

    public FixRecordViewModel? SelectedFix
    {
        get => _selectedFix;
        set
        {
            Set(ref _selectedFix, value);
            _undoCommand.Refresh();
        }
    }

    public bool IsScanning
    {
        get => _isScanning;
        private set
        {
            Set(ref _isScanning, value);
            OnChanged(nameof(ShowStart));
            OnChanged(nameof(IsScanViewOpen));
            OnChanged(nameof(IsScanLive));
            OnChanged(nameof(RobotMood));
            _scanCommand.Refresh();
            _fullScanCommand.Refresh();
            _cancelCommand.Refresh();
            _exportCommand.Refresh();
            _fixCommand.Refresh();
            _undoCommand.Refresh();
            _hardenCommand.Refresh();
            _fixAllCommand.Refresh();
            _scanNowCommand?.Refresh();
            _keepCommand?.Refresh();
            OnChanged(nameof(RefreshText));
            OnChanged(nameof(IsRefreshing));
            OnChanged(nameof(CanCancelQuiet));
            RefreshRowCommands();
        }
    }

    /// <summary>Opt-in part of the hardening profile: also stop skills running inline shell commands.</summary>
    public bool BlockSkillShell
    {
        get => _blockSkillShell;
        set => Set(ref _blockSkillShell, value);
    }

    public string Status
    {
        get => _status;
        private set => Set(ref _status, value);
    }

    public ICommand ScanCommand => _scanCommand;

    public ICommand CancelCommand => _cancelCommand;

    public ICommand CopyPathCommand => _copyPathCommand;

    public ICommand OpenLocationCommand => _openLocationCommand;

    public ICommand ExportCommand => _exportCommand;

    public ICommand FixCommand => _fixCommand;

    public ICommand UndoCommand => _undoCommand;

    public ICommand HardenCommand => _hardenCommand;

    public ICommand CopyGuideCommand => _copyGuideCommand;

    /// <summary>Walks through every one-click fix, one preview at a time.</summary>
    public ICommand FixAllCommand => _fixAllCommand;

    public ICommand ShowCannotSeeCommand => _showCannotSeeCommand;

    public ICommand CloseCannotSeeCommand => _closeCannotSeeCommand;

    public Task ScanAsync() => ScanAsync(reuseSearch: false);

    /// <summary>F25d: the scan at start because Watch is on; the scan screen says that is why it is running.</summary>
    public Task ScanAtStartAsync() => ScanAsync(reuseSearch: false, reason: WatchStartReason);

    public const string WatchStartReason = "Watch is on, so AI Guard checks your PC when it starts.";

    /// <summary>
    /// F25c2: "Scan" on a USB offer. The window comes forward (only now, after the user chose Scan) and a one-off Custom
    /// scan reads those drives only, with the saved folders to skip and cloud choice. The scan type picked for Start is
    /// not changed.
    /// </summary>
    public Task ScanDrivesAsync(IReadOnlyList<string> roots)
    {
        ArgumentNullException.ThrowIfNull(roots);
        RequestWindow();
        return ScanAsync(reuseSearch: false, Watch.Search.Scope(ScanType.Custom, roots, []));
    }

    /// <summary>F25c2: a USB offer shown in the window (when it is open and the robot isn't on screen).</summary>
    public void ShowUsbOffer(UsbOffer offer, Action<UsbAnswer> answered)
    {
        ArgumentNullException.ThrowIfNull(offer);
        _usbOffer = offer;
        _usbAnswered = answered ?? throw new ArgumentNullException(nameof(answered));
        foreach (var name in new[] { nameof(HasUsbOffer), nameof(UsbOfferTitle), nameof(UsbOfferText), nameof(UsbOfferCanScan), nameof(UsbDismissText) })
        {
            OnChanged(name);
        }

        _usbScanCommand.Refresh();
    }

    public bool HasUsbOffer => _usbOffer is not null;

    public string UsbOfferTitle => _usbOffer?.Title ?? string.Empty;

    public string UsbOfferText => _usbOffer?.Text ?? string.Empty;

    public bool UsbOfferCanScan => _usbOffer?.CanScan == true;

    /// <summary>"Not now", or "Got it" when the offer only names a locked drive.</summary>
    public string UsbDismissText => UsbOfferCanScan ? "Not now" : "Got it";

    public ICommand UsbScanCommand => _usbScanCommand;

    public ICommand UsbDismissCommand => _usbDismissCommand;

    private void AnswerUsb(UsbAnswer answer)
    {
        var answered = _usbAnswered;
        _usbOffer = null;
        _usbAnswered = null;
        foreach (var name in new[] { nameof(HasUsbOffer), nameof(UsbOfferTitle), nameof(UsbOfferText), nameof(UsbOfferCanScan), nameof(UsbDismissText) })
        {
            OnChanged(name);
        }

        _usbScanCommand.Refresh();
        answered?.Invoke(answer);
    }

    /// <summary>
    /// F28: a light refresh (back from the notification area, an alert opened) or a scheduled scan while the window
    /// isn't in front: no full-screen scan view, the results stay until the new ones replace them, and the header says
    /// "Refreshing…" or "Scheduled scan…". Null for every other scan.
    /// </summary>
    private string? _quietText;

    /// <summary>F28: "Refreshing…" or "Scheduled scan…" in the header while a quiet scan runs; empty otherwise.</summary>
    public string RefreshText => IsScanning && _quietText is not null ? _quietText : string.Empty;

    public bool IsRefreshing => RefreshText.Length > 0;

    /// <summary>F28: the schedule as this window runs it.</summary>
    public ScheduledScans Scheduler { get; }

    /// <summary>
    /// F28: the app's minute timer asks whether a scheduled scan is due. It runs only inside the running app; a slot
    /// waits 30 minutes while a scan runs or the PC saves its battery. <paramref name="inFront"/>: the window is open and
    /// in front, so the scan shows its usual view.
    /// </summary>
    /// <param name="dialogOpen">A dialog of this app is waiting for the user: the slot waits too.</param>
    public async Task CheckScheduleAsync(bool inFront, bool dialogOpen = false)
    {
        var saving = _power.SaverOn || (_power.OnBattery && Scope.PauseOnBattery);
        var (step, _, _, text) = Scheduler.Check(IsScanning || _isFixing, saving, dialogOpen || Watch.IsAsking);
        Watch.ScheduleRetryAt = Scheduler.RetryAt;
        if (step == ScheduleStep.Skip)
        {
            Status = text;
            return;
        }

        if (step != ScheduleStep.Run)
        {
            return;
        }

        var scope = Watch.Search.Scope(Watch.Schedule.Type);
        var before = _result;
        await ScanAsync(reuseSearch: false, scope, reason: text, quiet: inFront ? null : "Scheduled scan…", scheduled: true);

        // A quiet scan that stops leaves the last results up: only new ones mean it finished.
        if (_result is not null && !ReferenceEquals(_result, before))
        {
            Status = text.Replace(", scanning now.", ": scanned.", StringComparison.Ordinal) + $" Finished at {LocalTimeText(_scannedAt!.Value)}.";
        }
    }

    /// <summary>F28 review: the scan that just finished is compared with Watch's baseline; a scan the user started replaces it.</summary>
    public bool ComparesWithWatch { get; private set; }

    /// <summary>
    /// F28 review: what a scheduled scan of <paramref name="scope"/> must not lose: the last search and the scope to
    /// report, when that search reaches somewhere this scan doesn't. Null when it reaches at least as far.
    /// </summary>
    private (ProjectSearchResult Search, ScanScope Scope)? WiderThan(ScanScope scope) =>
        _lastSearch is not { } search || _lastScope is not { Type: not ScanType.Quick } last || (scope.Type == ScanType.Full && last.Type == ScanType.Full)
            ? null
            : (search, scope.Type == ScanType.Full ? scope : last);

    /// <summary>F9: after a fix, every settings file is read again, but the drives are not searched again.</summary>
    private async Task ScanAsync(bool reuseSearch, ScanScope? oneOff = null, string? reason = null, string? quiet = null, bool scheduled = false)
    {
        if (IsScanning)
        {
            return;
        }

        var search = reuseSearch ? _lastSearch : null;
        Action stopPause = () => { };

        // F25: a re-read after a fix keeps the last scan's scope; a new scan takes what is chosen now.
        var scope = oneOff ?? (search is not null && _lastScope is not null ? _lastScope : Scope.Current());
        if (!scope.HasSomethingToSearch)
        {
            return;
        }

        using var cancel = new CancellationTokenSource();
        _cancel = cancel;
        _rescanning = HasResult;
        _quietText = quiet;
        var keepSelection = SelectedItem is { } chosen ? Key(chosen) : null;

        // F28 review: only a scan the user started gives up the results before it has new ones.
        var keepsResults = quiet is not null || scheduled;
        if (!keepsResults)
        {
            ClearResults();
        }

        IsSearchOptionsOpen = false;
        // F17.2 (owner): a re-read while "Scan complete" is up (a notification, a fix, coming back from the tray) only
        // refreshes the results behind it; the screen, its words and See results stay until the user leaves.
        // F28: a quiet scan never opens the scan view.
        var behindHold = quiet is not null || (reuseSearch && _holdScanView);
        _behindHold = behindHold;
        if (!behindHold)
        {
            HoldScanView = false;
            ScanScreen.Reset(scope.Type, reason);
            ScanProgressText = "Starting…";
        }

        var pause = search is null ? StartPause(scope, out stopPause) : null;
        var wider = scheduled ? WiderThan(scope) : null;
        IsScanning = true;
        Status = quiet == "Scheduled scan…" ? "Scheduled scan running. Only reading; nothing is changed or sent anywhere." : "Scanning this PC. Only reading; nothing is changed or sent anywhere.";

        try
        {
            var token = cancel.Token;
            // Created here, on the window's thread, so each progress line arrives back on it.
            var progress = new Progress<Core.Projects.ScanProgress>(p =>
            {
                if (!behindHold)
                {
                    ScanScreen.Apply(p);
                    ScanProgressText = ScanScreen.NowText;
                }
            });
            // F28 review: one pass. A scheduled Quick scan adds the folders the AI tools record to the wider search; a
            // scheduled Full scan's own walk says what was reached, and the wider search's folders join it.
            var result = await Task.Run(
                () => search is not null ? _scanner.Rescan(scope, search, progress, token)
                    : wider is not { } w ? _scanner.Scan(scope, pause, progress, token)
                    : scope.Type == ScanType.Full ? _scanner.ScanJoined(scope, w.Search, pause, progress, token)
                    : _scanner.RescanWithRecorded(w.Scope, w.Search, progress, token),
                token);
            _lastScope = wider?.Scope ?? scope;
            if (search is null)
            {
                // A re-read at a wider scope says nothing about how long that scope's walk takes.
                if (wider is null || scope.Type == ScanType.Full)
                {
                    Scope.Finished(result.Scope);
                }

                Scheduler.Covered(scope.Type);
            }

            if (keepsResults)
            {
                ClearResults();
            }

            _scannedAt = _time.GetUtcNow();
            Show(result);
            if (keepSelection is not null && Items.FirstOrDefault(i => Key(i) == keepSelection) is { } again)
            {
                SelectedItem = again;
            }

            Status = $"Scan finished at {LocalTimeText(_scannedAt.Value)}.";
            _happyUntil = HighCount == 0 ? _time.GetUtcNow() + Robot.RobotMoods.HappyFor : null;
            if (!behindHold)
            {
                ScanScreen.Complete();
                ScanProgressText = ScanScreen.NowText;
                HoldScanView = !reuseSearch;
            }
            ComparesWithWatch = keepsResults;
            ScanFinished?.Invoke(this, result);
            ComparesWithWatch = false;
        }
        catch (OperationCanceledException)
        {
            if (!behindHold)
            {
                ScanScreen.Cancelled();
                ScanProgressText = ScanScreen.NowText;
            }

            Status = "Scan cancelled. Nothing was changed.";
        }
#pragma warning disable CA1031 // Promise 2: an exception message can quote file content, so only its type is shown.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            Status = $"The scan stopped unexpectedly ({ex.GetType().Name}). Details are not shown because they could include file contents.";
        }
        finally
        {
            _cancel = null;
            _behindHold = false;
            stopPause();
            IsScanning = false;

            // F28 review: nothing came back and the results were let go: the start view, not a rating over an empty window.
            if (_result is null && _released)
            {
                Rating = null;
            }

            _quietText = null;
            OnChanged(nameof(RefreshText));
            OnChanged(nameof(IsRefreshing));
            OnChanged(nameof(CanCancelQuiet));
            OnCountsChanged();
        }
    }

    /// <summary>The same finding across scans: its rule, file and title.</summary>
    private static string Key(ItemViewModel i) => $"{i.RuleId}|{i.CopyPath}|{i.Title}";

    /// <summary>Everything the last scan built, let go before a new one is shown.</summary>
    private void ClearResults()
    {
        _result = null;
        _report = null;
        Rating = null;
        _scannedAt = null;
        Items.Clear();
        VisibleItems.Clear();
        Tiles.Clear();
        TopActions.Clear();
        PermissionGroups.Clear();
        AgentCards.Clear();
        AgentsNotFound = string.Empty;
        OtherTools.Clear();
        OnChanged(nameof(HasOtherTools));
        AddOns.Clear();
        _rowCommands.Clear();
        _fixed.Clear();
        SelectedItem = null;
        SelectedAddOn = null;
        SetGroup(null, _ => true);
        Page = null;
        OpenAgent = null;
        Coverage = ScanScopeReport.None;
    }

    private void Show(MachineScanResult result)
    {
        var report = RiskEngine.Build(result);
        _result = result;
        _report = report;
        var subtitles = ItemOrigin.Subtitles(report.Items);
        for (var i = 0; i < report.Items.Count; i++)
        {
            // F9: a project folder's own files get their fixes too.
            var offer = _fixes?.OfferFor(report.Items[i], result);
            Items.Add(new ItemViewModel(report.Items[i], offer, subtitles[i]));
        }

        MarkKept();
        PruneKeeps(result);
        SelectedItem = Items.FirstOrDefault();
        BuildPermissions(result);
        BuildAddOns(result);
        BuildTopActions();
        BuildItemActions();
        BuildAgentCards(result);
        BuildTiles(result);
        _lastSearch = result.ProjectSearch;
        Coverage = result.Scope;
        RaiseLiveMode();
        ModeLock.Update(result.ClaudeCode.Model);
        _released = false;
        LeaveEmptyKeptFilter();
        RefreshVisible();
    }

    private RiskReport? _report;

    /// <summary>
    /// F28: marks the findings the user keeps on purpose, whose evidence is unchanged since (a changed fingerprint ends
    /// the keep and the finding counts again), and rates the scan over the rest.
    /// </summary>
    private void MarkKept()
    {
        foreach (var item in Items)
        {
            var keep = item.Severity >= Core.Findings.Severity.Medium ? Watch.KeptFor(item.RuleId, item.Severity, item.KeepPlaces) : null;
            item.KeptText = keep is not null ? $"Kept on purpose on {Watch.DayText(keep.At)}" : string.Empty;
        }

        if (_report is not null)
        {
            var kept = Items.Where(i => i.IsKept).Select(i => (object)i.Item).ToHashSet(ReferenceEqualityComparer.Instance);
            Rating = new RatingViewModel(RiskEngine.Rerate(_report, i => !kept.Contains(i)));
        }
    }

    /// <summary>
    /// F28 review: a keep ends when this scan read and parsed every file it is about and no finding it holds for is left:
    /// what it kept changed or went away. A drive unplugged, a walk stopped early, a locked or malformed file: none of them
    /// proves anything, so the keep stays, and a keep outside Claude Code's settings stays until it is stopped on History.
    /// </summary>
    private void PruneKeeps(MachineScanResult result)
    {
        if (Watch.Kept.Count == 0)
        {
            return;
        }

        var parsed = Core.Watch.WatchTargets.ParsedSettings(result).Select(RiskEngine.FilePrint).ToHashSet(StringComparer.Ordinal);
        Watch.PruneKeeps(k => k.Files.Count > 0 && k.Files.All(parsed.Contains) && !Items.Any(i => i.Severity >= Core.Findings.Severity.Medium && k.Holds(i.RuleId, i.Severity, i.KeepPlaces)));
    }

    /// <summary>F28 review: the Kept filter has nothing left to show, and its chip is gone with it.</summary>
    private void LeaveEmptyKeptFilter()
    {
        if (_filter == FindingsFilter.Kept && KeptCount == 0)
        {
            SetFilter(true, FindingsFilter.All);
        }
    }

    /// <summary>F28: findings that count: everything except what the user keeps on purpose.</summary>
    private IEnumerable<ItemViewModel> Counted => Items.Where(i => !i.IsKept);

    /// <summary>F28: "2 kept on purpose" on the Findings tab.</summary>
    public int KeptCount => Items.Count(i => i.IsKept);

    public bool HasKept => KeptCount > 0;

    public string KeptCountText => KeptCount == 0 ? string.Empty : $"{KeptCount} kept on purpose";

    public bool FilterKept
    {
        get => _filter == FindingsFilter.Kept;
        set => SetFilter(value, FindingsFilter.Kept);
    }

    private RelayCommand? _keepCommand;
    private RelayCommand? _stopKeepingCommand;

    /// <summary>F28: "Keep this, I know the risk" on the selected High or Medium finding; Windows Hello first.</summary>
    public ICommand KeepCommand => _keepCommand ??= new RelayCommand(() => _ = KeepAsync(SelectedItem), () => !IsScanning && SelectedItem is { CanKeep: true });

    /// <summary>F28: "Stop keeping": the finding counts again. More watchful, so no check.</summary>
    public ICommand StopKeepingCommand => _stopKeepingCommand ??= new RelayCommand(() => StopKeeping(SelectedItem), () => SelectedItem is { IsKept: true });

    public async Task KeepAsync(ItemViewModel? item)
    {
        if (item is not { CanKeep: true })
        {
            return;
        }

        var keep = new Desktop.Watch.KeptItem(item.RuleId, item.CopyPath, item.Title, _time.GetUtcNow(), item.Severity, item.KeepCover) { Files = item.KeepFiles };
        if (Watch.WhyNotKeep(keep) is { } why)
        {
            Status = why;
            return;
        }

        if (!await Watch.KeepAsync(keep))
        {
            Status = Watch.SaveRefused.Length > 0 ? Watch.SaveRefused : "Not confirmed, so it still counts.";
            return;
        }

        KeepsChanged(item);
        Status = $"Kept on purpose: {item.Title}. It no longer counts. If what was found changes, it counts again.";
    }

    public void StopKeeping(ItemViewModel? item)
    {
        if (item is not { IsKept: true })
        {
            return;
        }

        Watch.StopKeeping(item.RuleId, item.Severity, item.KeepPlaces);
        KeepsChanged(item);
        Status = $"It counts again: {item.Title}.";
    }

    /// <summary>F28: a keep was added or ended: counts, rating, top actions and tiles again, from the scan already shown.</summary>
    private void KeepsChanged(ItemViewModel? item)
    {
        MarkKept();
        TopActions.Clear();
        BuildTopActions();
        Tiles.Clear();
        if (_result is not null)
        {
            BuildTiles(_result);
        }

        LeaveEmptyKeptFilter();
        RefreshVisible();
        SelectedItem = item;
        OnCountsChanged();
        _keepCommand?.Refresh();
        _stopKeepingCommand?.Refresh();
    }

    private ItemViewModel ViewOf(RiskItem item) => Items.First(i => ReferenceEquals(i.Item, item));

    private RelayCommand ShowProblem(ItemViewModel item) => new(
        () =>
        {
            OpenAgent = null;
            SelectedTab = FindingsTab;
            SelectedItem = item;
        },
        () => true);

    private RelayCommand RowFix(ItemViewModel item)
    {
        var command = new RelayCommand(() => _ = FixAndCheckAsync(item), () => !IsScanning && !_fixed.Contains(item));
        _rowCommands.Add(command);
        return command;
    }

    private void RefreshRowCommands()
    {
        foreach (var command in _rowCommands)
        {
            command.Refresh();
        }
    }

    private void BuildPermissions(MachineScanResult result)
    {
        var items = Items.Select(i => i.Item).ToList();
        foreach (var agent in PermissionSummary.Build(result))
        {
            var rows = agent.Rows.Select(row =>
            {
                var related = row.Findings(items).Select(ViewOf).ToList();
                var fix = _fixes is null ? null : related.FirstOrDefault(i => i.HasOneClickFix && PermissionFixes.Contains(i.RuleId));
                var problem = related.FirstOrDefault();
                return new PermissionRowViewModel(row, fix, problem, fix is null ? null : RowFix(fix), problem is null ? null : ShowProblem(problem));
            }).ToList();
            PermissionGroups.Add(new AgentPermissionsViewModel(agent.Name, agent.Note, rows));
        }
    }

    private void BuildAddOns(MachineScanResult result)
    {
        var items = Items.Select(i => i.Item).ToList();
        foreach (var entry in AddOnInventory.Build(result))
        {
            var problems = entry.Findings(items).Select(ViewOf).OrderByDescending(i => i.Severity).ToList();
            var turnOff = _fixes is not null && entry.Type is "Plugin" or "Tool server"
                ? problems.FirstOrDefault(i => i.HasOneClickFix && TurnOffFixes.Contains(i.RuleId))
                : null;
            AddOns.Add(new AddOnViewModel(entry, problems, turnOff, turnOff is null ? null : RowFix(turnOff), problems.Count == 0 ? new RelayCommand(() => { }, () => false) : ShowProblem(problems[0])));
        }
    }

    /// <summary>
    /// The three most serious things to deal with, a repeated title counted once: highest level first, then
    /// those this app can fix in one click, then the most repeated. Each goes to the add-on it is about, else
    /// the permission it is about, else the problem itself.
    /// </summary>
    private void BuildTopActions()
    {
        var top = Counted.Where(i => i.Severity >= Core.Findings.Severity.Medium)
            .GroupBy(i => i.Title, StringComparer.Ordinal)
            .OrderByDescending(g => g.Max(i => i.Severity))
            .ThenByDescending(g => g.Any(i => i.HasOneClickFix && _fixes is not null))
            .ThenByDescending(g => g.Count())
            .Take(3);
        foreach (var group in top)
        {
            var first = group.First();
            // F26: a rule shown as one item for every folder that has it counts those folders, not one.
            var count = group.Sum(i => Core.Risk.RiskEngine.OneItemPerRule.Contains(i.RuleId) ? Math.Max(1, i.Item.Sources.Count) : 1);
            var text = count > 1 ? Grouped(first.RuleId, group.Key, count) : group.Key;
            // F8 step 2: the folders that are not backups or copies are named first.
            var copies = _result?.ProjectSearch.CopyOf;
            var subtitle = string.Join(", ", group
                .OrderByDescending(i => i.Severity)
                .ThenBy(i => i.Item.Project is { } project && copies?.ContainsKey(project) == true)
                .ThenBy(i => i.Item.Project is { } project && Core.Projects.ProjectFinder.LooksLikeBackup(project))
                .Select(i => i.Subtitle).Distinct(StringComparer.Ordinal).Take(3));

            var addOn = AddOns.Where(a => a.Problems.Contains(first)).OrderBy(a => a.Type switch { "Plugin" => 0, "Extension" => 1, "Skill" => 2, "Tool server" => 3, _ => 4 }).FirstOrDefault();
            var row = PermissionGroups.SelectMany(g => g.Rows).FirstOrDefault(r => r.Problem == first);
            var rowAgent = row is null ? null : PermissionGroups.First(g => g.Rows.Contains(row)).Name;
            var account = first.RuleId.StartsWith("ACCOUNT-", StringComparison.Ordinal);
            var (where, command) = account
                ? ("Agents tab", new RelayCommand(
                    () =>
                    {
                        // F12.1: account findings are dealt with on the Your Windows account card.
                        SelectedTab = AgentsTab;
                        OpenAgent = AgentCards.FirstOrDefault(c => c.IsAccount);
                    },
                    () => true))
                : addOn is not null
                ? ("Add-ons tab", new RelayCommand(
                    () =>
                    {
                        SelectedTab = AddOnsTab;
                        SelectedAddOn = addOn;
                    },
                    () => true))
                : row is not null
                    ? ("Agents tab", new RelayCommand(
                        () =>
                        {
                            // F8.5: every setting is in the agent's details.
                            SelectedTab = AgentsTab;
                            OpenAgent = AgentCards.FirstOrDefault(c => c.Name == rowAgent);
                            Status = $"See \"{row.Label}\" under Every setting.";
                        },
                        () => true))
                    : ("Findings tab", ShowProblem(first));

            // F6: one fix gets its preview straight away; several go to where they can be reviewed; the rest show the steps.
            List<ItemViewModel> fixable = _fixes is null ? [] : [.. group.Where(i => i.FixPlan is not null)];
            var (label, action) = fixable.Count == 1 && group.Count() == 1
                ? ("Fix", RowFix(fixable[0]))
                : fixable.Count > 0 && where != "Findings tab"
                    ? (group.Count() > 1 ? $"Review {group.Count()}" : "Review", command)
                    : ("See details", ShowProblem(first));
            TopActions.Add(new TopActionViewModel(text, subtitle, where, command, group.Max(i => i.Severity), label, action));
        }

        var notes = Items.Count(i => i.Severity < Core.Findings.Severity.Medium);
        var serious = ToCheckCount;
        OverviewNote = serious == 0
            ? $"Nothing needs doing now. {notes} just for your information, on the Findings tab."
            : $"{serious} to check · {notes} just for your information, on the Findings tab.";
    }

    /// <summary>A repeated title said once with its count; plugins that start programs read as a sentence (F8.1).</summary>
    private static string Grouped(string ruleId, string title, int count) =>
        ruleId switch
        {
            "CC-HOOK-PLUGIN" => $"{count} plugins start programs on their own",
            "ACCOUNT-FOLDER-OPEN" => $"{count} folders any account can change",
            _ => $"{title} ({count})",
        };

    /// <summary>The one action on each Findings row: the fix preview where a one-click fix exists, else the steps.</summary>
    private void BuildItemActions()
    {
        foreach (var item in Items)
        {
            if (_fixes is not null && item.FixPlan is not null)
            {
                item.ActionLabel = TurnOffFixes.Contains(item.RuleId) ? "Turn off" : "Fix";
                item.ActionCommand = RowFix(item);
            }
            else
            {
                item.ActionLabel = item.Severity >= Core.Findings.Severity.Medium ? "See details" : "Details";
                item.ActionCommand = ShowProblem(item);
            }
        }
    }

    /// <summary>
    /// The agent cards. "Make it safer" is the existing one-click fix for the finding that makes the card red, if
    /// the app can make it; otherwise Harden, where it would add something (F7.1). No button points at a fix that
    /// does not exist.
    /// </summary>
    private void BuildAgentCards(MachineScanResult result)
    {
        var view = AgentLevels.Build(result);
        foreach (var card in view.Cards)
        {
            var fix = _fixes is null || card.FixRuleId is null ? null : Items.FirstOrDefault(i => i.RuleId == card.FixRuleId && i.FixPlan is not null);
            ICommand? command = fix is not null ? RowFix(fix) : _fixes is not null && card.CanHarden ? _hardenCommand : null;
            var agent = card.Agent;
            var vm = new AgentCardViewModel(
                card,
                command,
                path => new RelayCommand(() => OpenFolder(card.Name, path), () => true),
                root => new RelayCommand(() => OpenPage(agent, root), () => true));
            vm.OpenDetailsCommand = new RelayCommand(() => OpenAgent = vm, () => true);
            AgentCards.Add(vm);
        }

        AgentsNotFound = view.NotFoundText;
        foreach (var tool in view.OtherTools)
        {
            OtherTools.Add(new OtherAiToolViewModel(tool.Name, tool.Path));
        }

        OnChanged(nameof(HasOtherTools));
    }

    private void BuildTiles(MachineScanResult result)
    {
        // F20 (Advisor): the tile counts the same agents as the Agents badge (their cards), and "to check" is those of
        // them with something serious or worth checking, the same findings the ring counts. An uninstalled agent with
        // leftover settings to check is counted and said so; one with nothing to check is not counted (F8).
        _agentsToCheck = [.. Counted.Where(i => i.Severity >= Core.Findings.Severity.Medium).SelectMany(i => i.Item.Sources.Select(s => s.Agent))];
        var counted = AgentCards.Where(c => !c.IsAccount && (!c.NotInstalled || IsLeftoverToCheck(c))).ToList();
        var agentsToCheck = counted.Count(c => _agentsToCheck.Contains(c.Agent));
        var leftover = counted.Count(IsLeftoverToCheck);
        var agentsStatus = agentsToCheck == 0 ? "All clear"
            : $"{agentsToCheck} to check" + (leftover > 0 ? $" · {leftover} of them from an uninstalled agent's leftover settings" : string.Empty);

        // F8.1: each tile is a button to what it counts.
        Tiles.Add(new TileViewModel("AI agents", counted.Count, agentsStatus, agentsToCheck == 0 ? TileTone.Clear : TileTone.Check)
        {
            Kind = TileKind.Agents,
            AccessLabel = "AI ag_ents",
            Destination = "Opens the Agents tab",
            Command = new RelayCommand(
                () =>
                {
                    OpenAgent = null;
                    SelectedTab = AgentsTab;
                    AgentsTopRequested?.Invoke(this, EventArgs.Empty);
                },
                () => true),
        });

        var addOnsToCheck = AddOns.Count(a => a.Problems.Any(p => p.Severity >= Core.Findings.Severity.Medium && !p.IsKept));
        Tiles.Add(new TileViewModel("Add-ons", AddOns.Count, addOnsToCheck == 0 ? "All clear" : $"{addOnsToCheck} to check", addOnsToCheck == 0 ? TileTone.Clear : TileTone.Check)
        {
            Kind = TileKind.AddOns,
            AccessLabel = "Add-o_ns",
            Destination = "Opens the Add-ons tab",
            Command = new RelayCommand(() => SelectedTab = AddOnsTab, () => true),
        });

        var secretRules = result.SecretFindings.Select(f => f.RuleId).ToHashSet(StringComparer.Ordinal);
        // F13.1 (Advisor): leaked keys and key files an agent can read; a sign-in kept in a credential store doesn't count.
        secretRules.UnionWith(result.ReadableFindings.Where(f => f.Severity >= Core.Findings.Severity.Medium).Select(f => f.RuleId));
        var readableRules = result.ReadableFindings.Select(f => f.RuleId).ToHashSet(StringComparer.Ordinal);
        bool AtRisk(ItemViewModel i) => secretRules.Contains(i.RuleId) && !(readableRules.Contains(i.RuleId) && i.Severity < Core.Findings.Severity.Medium);
        var keys = TileViewModel.For("Keys at risk", [.. Counted.Where(AtRisk)]);
        keys.AccessLabel = "_Keys at risk";
        keys.Kind = TileKind.Keys;
        keys.Destination = "Shows the keys at risk on the Findings tab";
        keys.Command = new RelayCommand(() => SetGroup("keys at risk", AtRisk), () => true);
        Tiles.Add(keys);

        var fakeRules = result.FakeAppFindings.Select(f => f.RuleId).ToHashSet(StringComparer.Ordinal);
        var fakes = TileViewModel.For("Fake AI apps", [.. Counted.Where(i => fakeRules.Contains(i.RuleId))], result.FakeAppStats is not null);
        fakes.Kind = TileKind.Fakes;
        foreach (var name in new[] { nameof(FullControlCount), nameof(HighCount), nameof(HeadlineText), nameof(HeadlineDetail), nameof(AgentCount), nameof(LeftoverCount), nameof(HasFullControl), nameof(AgentsBadgeText), nameof(FindingsBadgeText) })
        {
            OnChanged(name);
        }

        fakes.AccessLabel = "Fake AI a_pps";
        fakes.Destination = "Shows the fake AI apps on the Findings tab";
        fakes.Command = new RelayCommand(() => SetGroup("fake AI apps", i => fakeRules.Contains(i.RuleId)), () => true);
        Tiles.Add(fakes);
    }

    /// <summary>
    /// Narrows the Findings list to one group from a tile or an agent's details, with every level showing, and
    /// goes there; null shows everything again. A new scan clears it.
    /// </summary>
    private void SetGroup(string? group, Func<ItemViewModel, bool> match)
    {
        _group = group;
        _groupMatch = match;
        OnChanged(nameof(GroupFilterText));
        OnChanged(nameof(HasGroupFilter));
        if (group is not null)
        {
            SetFilter(true, FindingsFilter.All);
            SelectedTab = FindingsTab;
        }

        RefreshVisible();
    }

    /// <summary>
    /// "See all permissions" (F8.3): the page for an agent's main settings (<paramref name="root"/> null) or one
    /// folder. Built from the scan already shown; nothing is read.
    /// </summary>
    private void OpenPage(Core.Findings.AgentKind agent, string? root)
    {
        if (_result is not { } result)
        {
            return;
        }

        var page = agent == Core.Findings.AgentKind.WindowsAccount ? Core.Account.AccountPages.Page(result, root)
            : agent == Core.Findings.AgentKind.ClaudeCode
            ? root is null ? PermissionPages.ClaudeMain(result) : PermissionPages.ClaudeFolder(result, root)
            : PermissionPages.Other(result, agent, root);
        Page = new PermissionPageViewModel(
            page,
            path => new RelayCommand(() => OpenFile(path), () => true),
            text => new RelayCommand(() => CopyMasked(text), () => true),
            RemoveCommandFor);
    }

    /// <summary>F9: the fix that removes this entry from this file, as the page's "Remove this rule…"; null when there is none.</summary>
    private RelayCommand? RemoveCommandFor(string path, string key)
    {
        var item = Items.FirstOrDefault(i => i.FixPlan is { } plan && !_fixed.Contains(i)
            && string.Equals(plan.FilePath, path, StringComparison.OrdinalIgnoreCase)
            && plan.Removals.Any(r => key == r.KeyPath || key.StartsWith(r.KeyPath + "/", StringComparison.Ordinal)));
        return item is null ? null : new RelayCommand(
            () =>
            {
                Page = null;
                _ = FixAndCheckAsync(item);
            },
            () => !IsScanning && !_fixed.Contains(item));
    }

    private void OpenFile(string path)
    {
        var (opened, reason) = _opener.TryOpen(path);
        Status = opened ? "Opened the file's folder in File Explorer, with the file selected." : $"The file was not opened ({reason}) It is: {path}";
    }

    /// <summary>Copies a line exactly as the page shows it: masked, so a saved token never reaches the clipboard.</summary>
    private void CopyMasked(string text)
    {
        _clipboard.SetText(text);
        Status = "Copied the rule as shown. Hidden tokens stay hidden.";
    }

    /// <summary>"Open folder" on an agent card: File Explorer with the program (or the settings folder) selected.</summary>
    private void OpenFolder(string name, string path)
    {
        var (opened, reason) = _opener.TryOpen(path);
        Status = opened
            ? $"Opened where {name} is in File Explorer."
            : $"The folder was not opened ({reason}) It is: {path}";
    }

    private void SetFilter(bool on, FindingsFilter filter)
    {
        if (!on || _filter == filter)
        {
            return;
        }

        _filter = filter;
        OnChanged(nameof(FilterAll));
        OnChanged(nameof(FilterToCheck));
        OnChanged(nameof(FilterNotes));
        OnChanged(nameof(FilterKept));
        RefreshVisible();
    }

    private void RefreshVisible()
    {
        VisibleItems.Clear();
        var search = _searchText.Trim();
        // F28: what is kept on purpose sits last, its own group.
        foreach (var item in Items.OrderBy(i => i.IsKept))
        {
            var level = _filter switch
            {
                FindingsFilter.ToCheck => item.Severity >= Core.Findings.Severity.Medium && !item.IsKept,
                FindingsFilter.Notes => item.Severity < Core.Findings.Severity.Medium,
                FindingsFilter.Kept => item.IsKept,
                _ => true,
            } && (_group is null || _groupMatch(item));
            var text = search.Length == 0
                || item.Title.Contains(search, StringComparison.OrdinalIgnoreCase)
                || item.Subtitle.Contains(search, StringComparison.OrdinalIgnoreCase)
                || item.Where.Contains(search, StringComparison.OrdinalIgnoreCase);
            if (level && text)
            {
                VisibleItems.Add(item);
            }
        }

        OnChanged(nameof(ShowingText));
    }

    private void OnCountsChanged()
    {
        OnChanged(nameof(RobotMood));
        foreach (var name in new[] { nameof(ToCheckCount), nameof(NotesCount), nameof(AllCount), nameof(FixableCount), nameof(FixAllText), nameof(HasFixable), nameof(SummaryLine), nameof(LastScanText), nameof(ShowingText), nameof(HighCount), nameof(HeadlineText), nameof(HeadlineDetail), nameof(FullControlCount), nameof(FindingsBadgeText), nameof(KeptCount), nameof(HasKept), nameof(KeptCountText) })
        {
            OnChanged(name);
        }

        _fixAllCommand.Refresh();
    }

    private void CopyPath()
    {
        if (SelectedItem is { } item)
        {
            _clipboard.SetText(item.CopyPath);
            Status = "File location copied.";
        }
    }

    /// <summary>The guided fix's copy text: a setting name, a command or ${VAR}, built from masked data only.</summary>
    private void CopyGuide()
    {
        if (SelectedItem?.GuidedCopy is { } text)
        {
            _clipboard.SetText(text);
            Status = "Copied: " + text;
        }
    }

    /// <summary>Only ever the selected item's own file location; when it cannot be opened safely, it is shown as text.</summary>
    private void OpenLocation()
    {
        if (SelectedItem is not { } item)
        {
            return;
        }

        var (opened, reason) = _opener.TryOpen(item.CopyPath);
        Status = opened
            ? "Opened the file location in File Explorer."
            : $"The location was not opened ({reason}) It is: {item.CopyPath}";
    }

    /// <summary>
    /// F9: one fix, then, for a project folder's file, the settings read again so every level and pill shows the
    /// result. The fix's own message stays on the status line.
    /// </summary>
    private async Task FixAndCheckAsync(ItemViewModel? item)
    {
        if (ApplyFix(item) != FixStep.Made || item?.FixPlan is not { Scope: not Core.Findings.ConfigScope.User })
        {
            return;
        }

        var message = Status;
        await ScanAsync(reuseSearch: true);
        if (_result is not null)
        {
            Status = message + " The folder was checked again.";
        }
    }

    /// <summary>One fix, for one item only, after the user has seen and confirmed the exact change.</summary>
    private FixStep ApplyFix(ItemViewModel? target, string counter = "", int rest = 0, HashSet<string>? changedFiles = null)
    {
        if (target is not { FixPlan: { } plan } item || _fixed.Contains(item) || _fixes is null || _confirm is null)
        {
            return FixStep.NotMade;
        }

        var preview = new FixPreviewViewModel(plan, item, counter, _opener.TryOpen) { RestCount = rest };
        if (!_confirm.ConfirmFix(preview))
        {
            Status = "Nothing was changed.";
            return preview.ApplyRest ? FixStep.ApplyRest : preview.Skipped ? FixStep.Skipped : FixStep.Cancelled;
        }

        var outcome = _fixes.Apply(plan);
        Status = Applied(plan, outcome, preview.AlsoCopies, preview.OnlyCopies, changedFiles);
        if (outcome.Changed)
        {
            _fixed.Add(item);
            _fixCommand.Refresh();
            RefreshRowCommands();
        }

        RefreshFixes();
        OnCountsChanged();
        return outcome.Changed ? FixStep.Made : FixStep.NotMade;
    }

    /// <summary>What a fix's outcome says, after the copies the user ticked and the warning that a removed token still works.</summary>
    private string Applied(FixPlan plan, FixOutcome outcome, bool alsoCopies, bool onlyCopies, HashSet<string>? changedFiles = null)
    {
        var message = outcome.Message;

        // F9: the same removal in the copies, only when the user ticked it; each is its own fix and undo record.
        if (outcome.Changed && alsoCopies && plan.Copies.Count > 0)
        {
            var copies = plan.Copies.Select(c => (Plan: c, Outcome: _fixes!.Apply(c))).ToList();
            var made = copies.Count(c => c.Outcome.Changed);
            foreach (var (copy, _) in copies.Where(c => c.Outcome.Changed))
            {
                changedFiles?.Add(copy.FilePath);
            }

            var noun = onlyCopies ? (one: "copy", many: "copies") : (one: "other place", many: "other places");
            message += made == copies.Count
                ? $" Also removed from {made} {(made == 1 ? noun.one : noun.many)}."
                : $" Also removed from {made} of {copies.Count} {noun.many}. {copies.First(c => !c.Outcome.Changed).Outcome.Message}";
        }

        // A removed token is still a working token: say so after the fix as well as before it.
        return outcome.Changed && StillValid(plan) is { } change ? $"{message} {change}" : message;
    }

    /// <summary>The warning for a removal that can't be undone because it held a token, or null.</summary>
    private static string? StillValid(FixPlan plan) =>
        plan.Undoable ? null : plan.Notes.FirstOrDefault(n => n.StartsWith("The token is still valid", StringComparison.Ordinal));

    /// <summary>
    /// "Fix N now": every one-click fix in turn, each with its own preview, never several at once. Cancel stops
    /// the walk; Skip this one (F7) moves on to the next without changing anything. A fix is planned against the file as the scan read it, so after a fix changes a file the walk
    /// scans again before it previews the next fix in that file; the fix's own check is never loosened.
    /// </summary>
    public async Task FixAllAsync()
    {
        if (_isFixing || IsScanning || _fixes is null)
        {
            return;
        }

        // F23 gate: asked now, not remembered from start.
        if (!License.Allows(AIGuard.Protection.Feature.FixAll))
        {
            Status = NeedsPro("Fixing everything at once");
            return;
        }

        _isFixing = true;
        _fixAllCommand.Refresh();
        var total = FixableCount;
        var shown = 0;
        var made = 0;
        var skipped = 0;
        var done = new HashSet<string>(StringComparer.Ordinal);
        var changedFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string? restSaid = null;
        string? stillValid = null;

        try
        {
            while (Walk(done).FirstOrDefault() is { } next)
            {
                if (changedFiles.Contains(next.FixPlan!.FilePath) || next.FixPlan.Copies.Any(c => changedFiles.Contains(c.FilePath)))
                {
                    changedFiles.Clear();
                    await ScanAsync(reuseSearch: true);
                    if (_result is null)
                    {
                        break;
                    }

                    continue;
                }

                shown++;
                done.Add(Key(next));
                var step = ApplyFix(next, $"Fix {shown} of {Math.Max(total, shown)}", 1 + Walk(done).Count(), changedFiles);
                if (step == FixStep.ApplyRest)
                {
                    // F28: this fix and every one after it, on one list.
                    done.Remove(Key(next));
                    var (rested, restSkipped, warning) = await ApplyRestAsync([.. Walk(done)], changedFiles, done);
                    made += rested;
                    skipped += restSkipped;
                    restSaid = rested == 0 ? Status : null;
                    stillValid ??= warning;
                    break;
                }

                if (step == FixStep.Cancelled)
                {
                    break;
                }

                if (step == FixStep.Skipped)
                {
                    skipped++;
                }

                if (step == FixStep.Made)
                {
                    made++;
                    changedFiles.Add(next.FixPlan.FilePath);
                    stillValid ??= StillValid(next.FixPlan);
                }
            }

            if (changedFiles.Count > 0)
            {
                await ScanAsync(reuseSearch: true);
            }

            var skips = skipped == 0 ? string.Empty : $" and skipped {skipped}";
            Status = made > 0 ? $"Made {made} of {total} fixes{skips}. {(stillValid is null ? "Each one can be undone on the History tab." : $"A removed token can't be undone. {stillValid}")}"
                : restSaid is not null ? restSaid
                : skipped > 0 ? $"Nothing was changed. You skipped {skipped}."
                : "Nothing was changed.";
        }
        finally
        {
            _isFixing = false;
            OnCountsChanged();
        }
    }

    /// <summary>The walk's fixes not yet shown, in order.</summary>
    private IEnumerable<ItemViewModel> Walk(HashSet<string> done) =>
        Counted.Where(i => i.FixPlan is not null && !_fixed.Contains(i) && InWalk(i) && !done.Contains(Key(i)));

    /// <summary>
    /// F28 "Apply all the rest": every remaining change on one list (file and exact change each, ticked by default, but
    /// for one that can't be undone), then Windows Hello, then the ticked ones in order. A fix is planned against the
    /// file as the scan read it, so after a change to a file the settings are read again before the next change there;
    /// a change that then looks different from the one listed, or a fix that is new, is not made but shown on a second
    /// short list (with its own Windows Hello). A fix passed over in the walk (<paramref name="done"/>) is not new. Nothing
    /// the user didn't see listed is ever applied. Returns how many were made, how many the user unticked, and the warning
    /// when a removed token still works. <paramref name="changedFiles"/> keeps files not read again yet: the caller reads them.
    /// </summary>
    private async Task<(int Made, int Unticked, string? StillValid)> ApplyRestAsync(List<ItemViewModel> rest, HashSet<string> changedFiles, HashSet<string> done)
    {
        var made = 0;
        var unticked = 0;
        string? stillValid = null;
        var offered = new HashSet<string>(StringComparer.Ordinal);
        var list = rest.Where(i => i.FixPlan is not null).Select(i => (Item: i, Plan: i.FixPlan!)).ToList();
        for (var round = 0; round < 2 && list.Count > 0 && _fixes is not null && _confirm is not null; round++)
        {
            var batch = round == 0
                ? new BatchFixViewModel($"Apply all the rest ({list.Count})", "Every change still to make, in the order they will be made. Untick any you don't want.", list)
                : new BatchFixViewModel($"{list.Count} more {(list.Count == 1 ? "change" : "changes")} after those", "Reading the files again after the changes found these. They were not on the first list, so nothing here is made unless you apply it.", list);
            foreach (var row in batch.Rows)
            {
                offered.Add(Key(row.Item));
            }

            if (!_confirm.ConfirmBatch(batch))
            {
                Status = "Nothing more was changed.";
                break;
            }

            var ticked = batch.Ticked;
            unticked += batch.Rows.Count - ticked.Count;
            if (ticked.Count == 0 || !await Watch.GateAsync($"apply {ticked.Count} {(ticked.Count == 1 ? "fix" : "fixes")} at once"))
            {
                Status = ticked.Count == 0 ? "Nothing was ticked, so nothing was changed." : "Not confirmed, so nothing more was changed.";
                break;
            }

            var later = new List<(ItemViewModel Item, FixPlan Plan)>();
            foreach (var row in ticked)
            {
                var (item, plan) = (row.Item, row.Plan);
                if (changedFiles.Contains(plan.FilePath) || (row.AlsoCopies && plan.Copies.Any(c => changedFiles.Contains(c.FilePath))))
                {
                    changedFiles.Clear();
                    await ScanAsync(reuseSearch: true);
                    if (_result is null)
                    {
                        return (made, unticked, stillValid);
                    }
                }

                // After a re-read the item is a new one: the same finding, planned again from the file as it is now.
                if (!Items.Contains(item))
                {
                    var again = Items.FirstOrDefault(i => Key(i) == Key(item));
                    if (again?.FixPlan is not { } replanned || _fixed.Contains(again))
                    {
                        continue;
                    }

                    if (row.IsDifferent(replanned))
                    {
                        later.Add((again, replanned));
                        continue;
                    }

                    (item, plan) = (again, replanned);
                }

                var outcome = _fixes.Apply(plan);
                if (outcome.Changed)
                {
                    made++;
                    _fixed.Add(item);
                    changedFiles.Add(plan.FilePath);
                    stillValid ??= StillValid(plan);
                }

                Status = Applied(plan, outcome, row.AlsoCopies, row.OnlyCopies, changedFiles);
            }

            if (changedFiles.Count > 0)
            {
                changedFiles.Clear();
                await ScanAsync(reuseSearch: true);
            }

            RefreshFixes();
            _fixCommand.Refresh();
            RefreshRowCommands();

            // The second list: changes that looked different after the re-read, and fixes that are new.
            var changedKeys = later.Select(l => Key(l.Item)).ToHashSet(StringComparer.Ordinal);
            list = [.. Walk(done).Where(i => changedKeys.Contains(Key(i)) || !offered.Contains(Key(i))).Select(i => (Item: i, Plan: i.FixPlan!))];
        }

        return (made, unticked, stillValid);
    }

    /// <summary>
    /// The hardening profile (B): every line it would add is shown first; nothing is added unless the user
    /// says yes. It needs a scan, so it adds to the file exactly as the scan saw it.
    /// </summary>
    private void Harden()
    {
        if (_result is null || _fixes is null || _confirm is null)
        {
            return;
        }

        var offer = _fixes.Hardening(_result, BlockSkillShell);
        if (offer.Plan is not { } plan)
        {
            Status = offer.WhyNot ?? "Nothing to add.";
            return;
        }

        if (!_confirm.Confirm(plan.Title, plan.Preview + "\n\nAdd these lines?"))
        {
            Status = "Nothing was changed.";
            return;
        }

        Status = _fixes.Apply(plan).Message;
        RefreshFixes();
    }

    /// <summary>F11: undoing a fix makes things less safe again, so the user first confirms it's them.</summary>
    private async Task UndoFixAsync()
    {
        if (SelectedFix is not { } fix || _fixes is null || _confirm is null)
        {
            return;
        }

        var record = fix.Record;
        if (!await Watch.GateAsync($"undo \"{record.Title}\""))
        {
            Status = "Not confirmed, so nothing was undone.";
            return;
        }

        if (!_confirm.Confirm("Undo this fix", $"{record.Title}\n\nFile: {record.FilePath}\nSetting: {record.SettingName}\nNow:   {record.NewJson}\nAfter: {record.OldJson}\n\nUndo this change?"))
        {
            Status = "Nothing was changed.";
            return;
        }

        var outcome = _fixes.Undo(record.Id);
        Status = outcome.Message;
        RefreshFixes();

        // F27b: undoing Live mode watch's hook turns it off; undoing its removal turns it back on.
        if (outcome.Status == FixStatus.Undone && record.RuleId is FixPlanner.LiveModeOnRule or FixPlanner.LiveModeOffRule)
        {
            SetLiveMode(record.RuleId == FixPlanner.LiveModeOnRule ? Desktop.Watch.LiveModeWatch.Off : Desktop.Watch.LiveModeWatch.TellMe);
        }
    }

    private void RefreshFixes()
    {
        Fixes.Clear();
        var untrusted = _fixes?.Integrity().Untrusted ?? new HashSet<Guid>();
        foreach (var record in _fixes?.Undoable() ?? [])
        {
            Fixes.Add(new FixRecordViewModel(record, _time.LocalTimeZone, untrusted.Contains(record.Id)));
        }

        SelectedFix = Fixes.FirstOrDefault();
    }

    private void Export()
    {
        if (_result is null)
        {
            return;
        }

        // F23 gate: asked now, not remembered from start.
        if (!License.Allows(AIGuard.Protection.Feature.Export))
        {
            Status = NeedsPro("Exporting a report");
            return;
        }

        var suggested = string.Create(CultureInfo.InvariantCulture, $"{Product.DisplayName} report {_time.GetUtcNow():yyyy-MM-dd}.html");
        var path = _save.AskForHtmlPath(suggested);
        if (path is null)
        {
            Status = "Export cancelled.";
            return;
        }

        var projects = _result.ClaudeCode.Model.Projects.Where(p => !p.IsUserHome).Select(p => p.Root);
        var refusal = ExportPathPolicy.Refusal(path, _scanner.Environment, projects);
        if (refusal is not null)
        {
            Status = "Report not saved: " + refusal;
            return;
        }

        try
        {
            using var html = new StringWriter(CultureInfo.InvariantCulture);
            HtmlReportWriter.Write(html, _result, _time.GetUtcNow());
            _writer.Write(path, html.ToString());
            Status = $"Saved the report to {path}.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Status = $"Report not saved: the file could not be written ({ex.GetType().Name}).";
        }
    }

    private void Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return;
        }

        field = value;
        OnChanged(name);
    }

    private void OnChanged(string? name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    private enum FixStep
    {
        Made = 0,
        NotMade = 1,
        Cancelled = 2,
        Skipped = 3,
        ApplyRest = 4,
    }
}

/// <summary>The filter chips on the Findings tab.</summary>
public enum FindingsFilter
{
    All = 0,
    ToCheck = 1,
    Notes = 2,

    /// <summary>F28: what the user keeps on purpose.</summary>
    Kept = 3,
}
