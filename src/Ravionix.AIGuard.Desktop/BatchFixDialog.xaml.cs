using System.Windows;
using Ravionix.AIGuard.Desktop.ViewModels;

namespace Ravionix.AIGuard.Desktop;

/// <summary>F28: the "Apply all the rest" list. True only when the user chose Apply; the ticks stay on the rows.</summary>
public partial class BatchFixDialog : Window
{
    public BatchFixDialog(BatchFixViewModel batch)
    {
        InitializeComponent();
        Theme.Apply(this);
        DataContext = batch;
        Loaded += (_, _) => CancelButton.Focus();
    }

    private void OnApply(object sender, RoutedEventArgs e) => DialogResult = true;
}
