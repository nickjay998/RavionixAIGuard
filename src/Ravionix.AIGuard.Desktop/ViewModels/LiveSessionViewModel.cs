using System.ComponentModel;
using System.Windows.Input;

namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>
/// F28: one Claude Code session in auto or bypass now, on the Protection page: its folder (short, the full path in the
/// tooltip), its mode, since when, and "Ask me first in this session" while it doesn't ask yet.
/// </summary>
public sealed class LiveSessionViewModel(string folder, string fullFolder, string mode, string since, bool asking, ICommand? askFirst) : INotifyPropertyChanged
{
    private bool _asking = asking;

    public event PropertyChangedEventHandler? PropertyChanged;

    public string Folder { get; } = folder;

    public string FullFolder { get; } = fullFolder;

    public string Mode { get; } = mode;

    public string Since { get; } = since;

    /// <summary>"Auto mode since 10:42 AM" or, once asking, "Auto mode since 10:42 AM · Claude asks first here".</summary>
    public string Line => $"{Mode} {Since}" + (Asking ? " · Claude asks first here" : string.Empty);

    public bool Asking
    {
        get => _asking;
        internal set
        {
            _asking = value;
            foreach (var name in new[] { nameof(Asking), nameof(CanAskFirst), nameof(Line), nameof(AutomationName) })
            {
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
            }
        }
    }

    public ICommand? AskFirstCommand { get; } = askFirst;

    public bool CanAskFirst => AskFirstCommand is not null && !Asking;

    public string AutomationName => $"{FullFolder}: {Line}";

    /// <summary>F18: read out by its words.</summary>
    public override string ToString() => AutomationName;
}
