using System.Windows;
using Ravionix.AIGuard.Protection;

namespace Ravionix.AIGuard.Desktop;

/// <summary>F16: the app failed its start-up self-check. Says why and how to repair it; Close ends the app.</summary>
public partial class ChangedAppWindow : Window
{
    public ChangedAppWindow(SelfCheckResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        InitializeComponent();
        Theme.Apply(this);
        Title = result.Headline;
        Heading.Text = result.Headline;
        Why.Text = result.Why;
        Repair.Text = result.HowToFix;
        Loaded += (_, _) => CloseButton.Focus();
    }

    private void OnClose(object sender, RoutedEventArgs e) => Close();
}
