using System.Windows;
using Ravionix.AIGuard.Desktop.ViewModels;

namespace Ravionix.AIGuard.Desktop;

/// <summary>The fix preview. True only when the user chose Apply fix.</summary>
public partial class FixDialog : Window
{
    public FixDialog(FixPreviewViewModel preview)
    {
        InitializeComponent();
        Theme.Apply(this);
        DataContext = preview;
        Loaded += (_, _) => CancelButton.Focus();
    }

    private void OnApply(object sender, RoutedEventArgs e) => DialogResult = true;

    private void OnSkip(object sender, RoutedEventArgs e)
    {
        if (DataContext is FixPreviewViewModel preview)
        {
            preview.Skip();
        }

        DialogResult = false;
    }

    private void OnRest(object sender, RoutedEventArgs e)
    {
        if (DataContext is FixPreviewViewModel preview)
        {
            preview.ChooseRest();
        }

        DialogResult = false;
    }
}
