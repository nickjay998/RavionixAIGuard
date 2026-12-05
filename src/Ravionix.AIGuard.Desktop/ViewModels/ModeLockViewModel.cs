using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using Ravionix.AIGuard.Core.ClaudeCode;

namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>
/// F27d (Advisor, owner-approved 2026-10-29; design note section 51): the guided mode lock on the Protection page.
/// AI Guard shows the exact text and the steps to save it as an administrator, then checks (read-only, by scanning
/// again) whether the lock is in force. It never writes the file, elevates or starts a process. Where a policy is
/// already on the PC (perhaps an employer's), it shows only the two lines and says to ask the IT administrator.
/// "Watch the lock" makes the lock going away an alert; turning that off asks for Windows Hello.
/// </summary>
public sealed class ModeLockViewModel : INotifyPropertyChanged
{
    private readonly IClipboardService _clipboard;
    private readonly WatchViewModel _watch;
    private readonly Func<Task> _check;
    private readonly Action<string> _status;
    private ModeLockStatus? _lock;
    private string _programFiles = string.Empty;
    private bool _showSteps;

    public ModeLockViewModel(IClipboardService clipboard, WatchViewModel watch, Func<Task> check, Action<string> status)
    {
        _clipboard = clipboard;
        _watch = watch;
        _check = check;
        _status = status;
        ShowStepsCommand = new RelayCommand(() => ShowSteps = !ShowSteps, () => true);
        CopyCommand = new RelayCommand(Copy, () => _lock is not null);
        CheckCommand = new RelayCommand(() => _ = CheckAsync(), () => true);
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>Raised with the new value once "Watch the lock" was turned on or off (the scan then reports it).</summary>
    public event EventHandler<bool>? WatchChanged;

    public ICommand ShowStepsCommand { get; }

    public ICommand CopyCommand { get; }

    public ICommand CheckCommand { get; }

    public ModeLockState? State => _lock?.State;

    public bool IsOn => _lock?.State == ModeLockState.On;

    /// <summary>
    /// Steps to save the file while it isn't in force (not where a registry policy outranks the files); once it is, steps
    /// to undo it, only when it comes from that file.
    /// </summary>
    public bool HasSteps => IsOn ? FromOwnFile : _lock is { RegistryWins: false };

    private bool FromOwnFile => _lock?.Where is { } w && string.Equals(w.Path, FilePath, StringComparison.OrdinalIgnoreCase);

    /// <summary>Someone else's policy is here, so the two lines are shown for the IT administrator.</summary>
    public bool AskAdmin => _lock is { OtherPolicy: true } && !IsOn;

    public bool ShowSteps
    {
        get => _showSteps;
        set
        {
            _showSteps = value;
            Raise();
            Raise(nameof(ShowStepsLabel));
        }
    }

    public string ShowStepsLabel => ShowSteps ? "Hide the steps" : IsOn ? "How to undo it..." : "Show me how...";

    /// <summary>The exact text: the whole file for the own-file route, or just the two settings for an administrator.</summary>
    public string Text => AskAdmin && _lock is { RegistryWins: true } ? ModeLock.Lines : ModeLock.Json;

    public bool ShowText => !IsOn;

    public string Folder => ModeLock.Folder(_programFiles);

    public string FilePath => ModeLock.FilePath(_programFiles);

    public string StateText
    {
        get
        {
            if (_lock is not { } l)
            {
                return "Scan first, so AI Guard can read Claude Code's administrator settings.";
            }

            var unreadable = l.Unreadable.Count == 0
                ? string.Empty
                : $" Claude Code can't read {string.Join(" or ", l.Unreadable)}. If a managed settings file isn't valid JSON, Claude Code won't start at all, so fix or remove it now"
                    + (l.Unreadable.All(p => string.Equals(p, FilePath, StringComparison.OrdinalIgnoreCase)) ? " (the steps below show how)." : " (ask whoever set it up).");
            var text = l.State switch
            {
                ModeLockState.On => "On. Claude Code can't switch to bypass or auto mode on this PC, whatever a session, a launch flag or a project asks. "
                    + (FromOwnFile
                        ? "It comes from the file you saved."
                        : "It comes from a policy already on this PC."),
                ModeLockState.Partial => l.BypassLocked
                    ? "Half on: bypass mode is blocked, but auto mode isn't."
                    : "Half on: auto mode is blocked, but bypass mode isn't.",
                ModeLockState.Skipped => "Not in force. A lock is written in a file Claude Code passes over, because a registry policy on this PC outranks the files. Ask your IT administrator to add the two settings below to that policy.",
                _ when l.RegistryWins => "Off. This PC already has a Claude Code policy in the registry, perhaps your organisation's, and Claude Code reads only that one. Ask your IT administrator to add the two settings below to it.",
                _ when l.OtherPolicy => "Off. This PC already has a Claude Code policy file. If it's your organisation's, ask your IT administrator first. If you set it up yourself, the steps add the lock in a separate file and leave yours as it is.",
                _ => "Off. A Claude Code session can still be switched to bypass or auto mode. A lock in Claude Code's administrator settings stops that for every session on this PC. AI Guard shows you how; it never changes these files itself.",
            };
            return text + unreadable;
        }
    }

    public IReadOnlyList<string> Steps => IsOn
        ?
        [
            $"1. Open File Explorer and go to {Folder}",
            $"2. Delete {ModeLock.FileName}. Windows asks for administrator permission; choose Continue.",
            "3. Restart any open Claude Code sessions, then choose Check again here."
                + (Watched ? " Turn off Watch the lock first, or AI Guard will tell you the lock is gone." : string.Empty),
        ]
        :
        [
            .. (_lock is { OtherPolicy: true } ? ["Before you start: if this PC's Claude Code policy is your organisation's, ask your IT administrator first."] : Array.Empty<string>()),
            "1. Open Notepad and paste the text above (Copy puts it on the clipboard).",
            $"2. Choose File > Save as. Set Save as type to All files, name it {ModeLock.FileName}, and save it in your Documents folder.",
            $"3. Open File Explorer and go to {Path.GetDirectoryName(Path.GetDirectoryName(Folder))}. Create a folder named ClaudeCode if there isn't one, and inside it a folder named managed-settings.d. Windows asks for administrator permission; choose Continue.",
            $"4. Move {ModeLock.FileName} from Documents into {Folder}. Windows asks for administrator permission again.",
            "5. Come back here and choose Check again. AI Guard checks that Claude Code can read the file: Claude Code won't start while a file there isn't valid JSON.",
            "6. Restart any open Claude Code sessions.",
        ];

    /// <summary>Offered once the lock is in force, or while it is watched (so it can be turned off).</summary>
    public bool ShowWatch => IsOn || Watched;

    /// <summary>"Watch the lock". On at once; off asks for Windows Hello, since AI Guard then watches less.</summary>
    public bool Watched
    {
        get => _watch.ModeLockWatched;
        set
        {
            if (value == _watch.ModeLockWatched)
            {
                return;
            }

            if (value)
            {
                Save(true);
            }
            else
            {
                _ = StopWatchingAsync();
            }
        }
    }

    public async Task StopWatchingAsync()
    {
        if (await _watch.GateAsync("stop watching the Claude Code mode lock"))
        {
            Save(false);
        }
        else
        {
            _status("Not confirmed, so AI Guard still watches the lock.");
            Raise(nameof(Watched));
        }
    }

    /// <summary>After each scan: the lock as Claude Code's managed settings show it now.</summary>
    public void Update(ClaudeScanModel? model)
    {
        _lock = model is null ? null : ModeLock.Evaluate(model);
        _programFiles = model?.Environment.ProgramFiles ?? _programFiles;
        RaiseAll();
    }

    public async Task CheckAsync()
    {
        await _check();
        _status(_lock?.State switch
        {
            ModeLockState.On => "The mode lock is in force.",
            null => "AI Guard couldn't check the lock.",
            _ when _lock.Unreadable.Count > 0 => "Claude Code can't read a managed settings file. See the Protection page.",
            _ => "The mode lock isn't in force yet.",
        });
    }

    private void Copy()
    {
        _clipboard.SetText(Text);
        _status("Copied. Paste it into Notepad.");
    }

    private void Save(bool watched)
    {
        _watch.SaveModeLockWatched(watched);
        RaiseAll();
        WatchChanged?.Invoke(this, watched);
    }

    private void RaiseAll()
    {
        foreach (var name in new[] { nameof(State), nameof(IsOn), nameof(HasSteps), nameof(AskAdmin), nameof(ShowStepsLabel), nameof(Text), nameof(ShowText), nameof(Folder), nameof(FilePath), nameof(StateText), nameof(Steps), nameof(ShowWatch), nameof(Watched) })
        {
            Raise(name);
        }
    }

    private void Raise([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
