using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using Ravionix.AIGuard.Core;
using Ravionix.AIGuard.Desktop.Agreement;

namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>
/// F15 (owner): the first time the app starts, before it reads anything, the user is told plainly what it does, that it
/// is a beta that can miss things, and the terms they use it on. Nothing runs until they tick the box themselves (it
/// is never ticked for them) and choose Agree; Quit, Escape or closing the window ends the app and writes nothing.
/// Agreeing records only the text's version and the time, so a changed text is shown again.
/// </summary>
public sealed class AgreementViewModel : INotifyPropertyChanged
{
    /// <summary>Raise this when the text below changes in substance, so everyone sees the new text once.</summary>
    public const int CurrentVersion = 1;

    private readonly AgreementStore _store;
    private readonly TimeProvider _time;
    private readonly RelayCommand _agreeCommand;
    private bool _understood;

    public AgreementViewModel(AgreementStore store, TimeProvider time)
        : this(store, time, readOnly: false)
    {
    }

    private AgreementViewModel(AgreementStore store, TimeProvider time, bool readOnly)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        IsReadOnly = readOnly;
        _agreeCommand = new RelayCommand(Agree, () => Understood && !IsReadOnly);
        DeclineCommand = new RelayCommand(() => Declined?.Invoke(this, EventArgs.Empty), () => true);
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>The user agreed and it was recorded: the app may start.</summary>
    public event EventHandler? Agreed;

    /// <summary>The user chose not to agree: the app ends, with nothing written.</summary>
    public event EventHandler? Declined;

    /// <summary>
    /// F19 (owner): the terms again, after agreeing, from the status bar or the Protection page. The same text, with no
    /// box, Agree or Quit; it only reads the record and never writes or withdraws it.
    /// </summary>
    public static AgreementViewModel ForReading(AgreementStore store, TimeProvider time) => new(store, time, readOnly: true);

    public bool IsReadOnly { get; }

    /// <summary>The box, Agree and Quit: only on the first-run terms.</summary>
    public bool CanAgree => !IsReadOnly;

    /// <summary>"You agreed to version 1 on 27 October 2026", or "Agreed on this PC" when the record can't be read.</summary>
    public string AgreedText
    {
        get
        {
            if (_store.Load() is not { } record)
            {
                return "Agreed on this PC";
            }

            var local = TimeZoneInfo.ConvertTime(record.AcceptedAt, _time.LocalTimeZone);
            return $"You agreed to version {record.Version.ToString(System.Globalization.CultureInfo.CurrentCulture)} on {local.ToString("D", System.Globalization.CultureInfo.CurrentCulture)}";
        }
    }

    /// <summary>The window's title: the first-run terms, or the terms read again.</summary>
    public string WindowTitle => IsReadOnly ? $"{Product.DisplayName} terms" : Title;

    /// <summary>True when this version of the text (or a later one) was already agreed to on this PC.</summary>
    public bool AlreadyAgreed => _store.HasAgreed(CurrentVersion);

    public static string Title => $"Before you start {Product.DisplayName}";

    public static string Intro =>
        "This is a beta. Please read this once before the first scan; it takes about a minute.";

    public static IReadOnlyList<AgreementSection> Sections { get; } =
    [
        new("What it does",
        [
            "It reads the settings of the AI tools on this PC (Claude Code, Cursor, Copilot and others) and tells you, in plain English, what each one is allowed to do.",
            "It only reads. Nothing changes unless you pick a fix, see the exact change and say yes, and every fix can be undone from History.",
            "It never opens your AI conversations, never shows a full key or password, and never sends anything off this PC. There is no account and no tracking.",
        ]),
        new("What it can't promise",
        [
            "It can miss things. It only knows the AI tools and settings it was built for, an update can move a setting somewhere new, and some risks have no rule yet.",
            "It can also flag something that turns out to be fine. Check a finding before you act on it.",
            "A clean result does not prove the PC is safe. This is not antivirus and does not replace it.",
            "Watch mode notices changed settings and AI programs starting. It cannot see what an agent does inside a session.",
        ]),
        new("What we ask of you",
        [
            "Read a fix before you say yes to it, and keep backups of work you care about.",
            "If something here looks wrong, trust your own judgement over the app's.",
        ]),
        new("The terms",
        [
            "The software is provided \"as is\", without warranty of any kind, and you use it at your own risk.",
            "As far as the law allows, we are not liable for any loss or damage from using it, including anything it did not find.",
        ]),
    ];

    public static string CheckText =>
        "I understand this is a beta that can miss things, and I agree to use it on these terms.";

    public static string RecordNote =>
        "If you quit, nothing is saved. If you agree, only the date and the version of this text are kept, on this PC, so it isn't asked again.";

    /// <summary>The user's own tick. Never set for them.</summary>
    public bool Understood
    {
        get => _understood;
        set
        {
            if (_understood != value)
            {
                _understood = value;
                OnPropertyChanged();
                _agreeCommand.Refresh();
            }
        }
    }

    public ICommand AgreeCommand => _agreeCommand;

    public ICommand DeclineCommand { get; }

    private void Agree()
    {
        if (IsReadOnly)
        {
            return;
        }

        _store.Save(new AgreementRecord(CurrentVersion, _time.GetUtcNow()));
        Agreed?.Invoke(this, EventArgs.Empty);
    }

    private void OnPropertyChanged([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

/// <summary>One part of the first-run text: a heading and its points.</summary>
public sealed record AgreementSection(string Heading, IReadOnlyList<string> Points)
{
    /// <summary>F18: a list row is read out by its heading.</summary>
    public override string ToString() => Heading;
}
