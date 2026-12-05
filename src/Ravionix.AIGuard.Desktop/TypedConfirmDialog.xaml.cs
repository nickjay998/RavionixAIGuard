using System.Windows;

namespace Ravionix.AIGuard.Desktop;

/// <summary>F11: "Confirm it's you" by typing a word, when Windows Hello is not there. True only after the word and Confirm.</summary>
public partial class TypedConfirmDialog : Window
{
    /// <summary>The word to type. Plain, and the same every time: this stops a stray click, not a determined program.</summary>
    public const string Word = "CONFIRM";

    public TypedConfirmDialog(string reason)
    {
        InitializeComponent();
        Theme.Apply(this);
        Title = "Confirm it's you";
        Reason.Text = reason;
        Ask.Text = $"Type {Word} to go ahead.";
        Loaded += (_, _) => Typed.Focus();
    }

    private void OnTyped(object sender, System.Windows.Controls.TextChangedEventArgs e) =>
        ConfirmButton.IsEnabled = string.Equals(Typed.Text.Trim(), Word, StringComparison.Ordinal);

    private void OnConfirm(object sender, RoutedEventArgs e) => DialogResult = ConfirmButton.IsEnabled;
}
