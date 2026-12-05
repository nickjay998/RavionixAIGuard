using System.Windows;
using Ravionix.AIGuard.Desktop.ViewModels;

namespace Ravionix.AIGuard.Desktop;

/// <summary>F15: the first-run terms. True only when the user ticked the box and chose Agree.</summary>
public partial class AgreementWindow : Window
{
    public AgreementWindow(AgreementViewModel model)
    {
        ArgumentNullException.ThrowIfNull(model);
        InitializeComponent();
        Theme.Apply(this);
        DataContext = model;
        model.Agreed += (_, _) => DialogResult = true;
        model.Declined += (_, _) => DialogResult = false;
        Loaded += (_, _) => (model.IsReadOnly ? (IInputElement)CloseButton : Understood).Focus();
    }

    /// <summary>F19: the terms read again close with nothing changed.</summary>
    private void OnClose(object sender, RoutedEventArgs e) => Close();
}
