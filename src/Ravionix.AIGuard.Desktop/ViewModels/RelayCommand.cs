using System.Windows.Input;

namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>A command whose availability the view model refreshes explicitly.</summary>
public sealed class RelayCommand(Action execute, Func<bool> canExecute) : ICommand
{
    private readonly Action _execute = execute ?? throw new ArgumentNullException(nameof(execute));
    private readonly Func<bool> _canExecute = canExecute ?? throw new ArgumentNullException(nameof(canExecute));

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter) => _canExecute();

    public void Execute(object? parameter)
    {
        if (_canExecute())
        {
            _execute();
        }
    }

    public void Refresh() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}
