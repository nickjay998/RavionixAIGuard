using System.Windows;

namespace Ravionix.AIGuard.Desktop;

/// <summary>A yes/no question. True only when the user chose Yes.</summary>
public partial class ConfirmDialog : Window
{
    public ConfirmDialog(string title, string message)
    {
        InitializeComponent();
        Theme.Apply(this);
        Title = title;
        Heading.Text = title;
        Body.Text = message;
        Loaded += (_, _) => NoButton.Focus();
    }

    private void OnYes(object sender, RoutedEventArgs e) => DialogResult = true;
}
