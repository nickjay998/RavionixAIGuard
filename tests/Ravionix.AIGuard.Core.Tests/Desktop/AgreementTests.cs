using System.Text.Json;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Desktop.Agreement;
using Ravionix.AIGuard.Desktop.ViewModels;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F15 (owner): the first-run terms. The box is never ticked for the user and Agree does nothing until they tick it;
/// agreeing keeps only the text's version and the time; quitting writes nothing; a missing, damaged, hostile or older
/// record shows the terms again. The text says plainly that this is a beta that can miss things.
/// </summary>
public sealed class AgreementTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 10, 27, 9, 0, 0, TimeSpan.Zero);

    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private string FilePath => Path.Combine(_tree.Environment.LocalAppData, "RavionixAIGuard", AgreementStore.FileName);

    private AgreementStore Store() => new(FilePath, _tree.Reader());

    private AgreementViewModel Model() => new(Store(), new Clock(T0));

    [Fact]
    public void TheFirstStartShowsTheTerms()
    {
        Model().AlreadyAgreed.ShouldBeFalse();
    }

    [Fact]
    public void TheBoxStartsUntickedAndAgreeDoesNothingUntilItIsTicked()
    {
        var model = Model();
        var agreed = false;
        model.Agreed += (_, _) => agreed = true;

        model.Understood.ShouldBeFalse();
        model.AgreeCommand.CanExecute(null).ShouldBeFalse();
        model.AgreeCommand.Execute(null);

        agreed.ShouldBeFalse();
        File.Exists(FilePath).ShouldBeFalse();
    }

    [Fact]
    public void AgreeingKeepsOnlyTheVersionAndTheTime()
    {
        var model = Model();
        var agreed = false;
        model.Agreed += (_, _) => agreed = true;

        model.Understood = true;
        model.AgreeCommand.CanExecute(null).ShouldBeTrue();
        model.AgreeCommand.Execute(null);

        agreed.ShouldBeTrue();
        Store().Load().ShouldBe(new AgreementRecord(AgreementViewModel.CurrentVersion, T0));
        using var json = JsonDocument.Parse(File.ReadAllText(FilePath));
        json.RootElement.EnumerateObject().Select(p => p.Name).ShouldBe(["version", "acceptedAt"]);
        Model().AlreadyAgreed.ShouldBeTrue("it isn't asked again");
    }

    [Fact]
    public void QuittingWritesNothing()
    {
        var model = Model();
        var declined = false;
        model.Declined += (_, _) => declined = true;

        model.Understood = true;
        model.DeclineCommand.Execute(null);

        declined.ShouldBeTrue();
        File.Exists(FilePath).ShouldBeFalse();
    }

    [Fact]
    public void ANewerTextIsShownAgain()
    {
        Store().Save(new AgreementRecord(AgreementViewModel.CurrentVersion, T0));

        Store().HasAgreed(AgreementViewModel.CurrentVersion).ShouldBeTrue();
        Store().HasAgreed(AgreementViewModel.CurrentVersion + 1).ShouldBeFalse();
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("{\"version\":\"1\",\"acceptedAt\":\"2026-10-27T09:00:00.0000000+00:00\"}")]
    [InlineData("{\"version\":0,\"acceptedAt\":\"2026-10-27T09:00:00.0000000+00:00\"}")]
    [InlineData("{\"version\":-5,\"acceptedAt\":\"2026-10-27T09:00:00.0000000+00:00\"}")]
    [InlineData("{\"version\":1e99,\"acceptedAt\":\"2026-10-27T09:00:00.0000000+00:00\"}")]
    [InlineData("{\"version\":1}")]
    [InlineData("{\"version\":1,\"acceptedAt\":\"soon\"}")]
    [InlineData("{\"version\":1,\"acceptedAt\":{\"nested\":[[[[1]]]]}}")]
    public void ADamagedRecordShowsTheTermsAgain(string content)
    {
        _tree.Write(FilePath, content);

        Model().AlreadyAgreed.ShouldBeFalse();
    }

    [Fact]
    public void AnOversizedRecordIsNotRead()
    {
        _tree.Write(FilePath, "{\"version\":1,\"acceptedAt\":\"2026-10-27T09:00:00.0000000+00:00\",\"pad\":\"" + new string('x', 8 * 1024) + "\"}");

        Model().AlreadyAgreed.ShouldBeFalse();
    }

    [Fact]
    public void TheTextIsHonestAboutTheBeta()
    {
        var text = string.Join(" ", AgreementViewModel.Sections.SelectMany(s => s.Points.Prepend(s.Heading)))
            + " " + AgreementViewModel.Intro + " " + AgreementViewModel.CheckText;

        AgreementViewModel.Title.ShouldContain(Product.DisplayName);
        foreach (var phrase in new[] { "beta", "can miss things", "flag something that turns out to be fine", "does not prove the PC is safe", "not antivirus", "\"as is\"", "own risk", "never sends anything off this PC" })
        {
            text.ShouldContain(phrase, Case.Insensitive);
        }
    }

    [Fact]
    public void TheWindowNeverTicksTheBoxOrAgreesOnEnter()
    {
        var xaml = File.ReadAllText(Architecture.Repo.At("src", "Ravionix.AIGuard.Desktop", "AgreementWindow.xaml"));

        xaml.ShouldNotContain("IsChecked=\"True\"");
        xaml.ShouldNotContain("IsDefault=\"True\"");
        xaml.ShouldContain("IsChecked=\"{Binding Understood, Mode=TwoWay}\"");
        xaml.ShouldContain("Command=\"{Binding AgreeCommand}\"");
        xaml.ShouldContain("Command=\"{Binding DeclineCommand}\" IsCancel=\"True\"");
    }

    /// <summary>F19 (owner): read again later, the terms have no box, no Agree and no Quit, and write nothing.</summary>
    [Fact]
    public void TheTermsReadAgainCanNotAgreeOrWrite()
    {
        Store().Save(new AgreementRecord(1, T0));
        var before = File.ReadAllText(FilePath);
        var stamp = File.GetLastWriteTimeUtc(FilePath);
        var model = AgreementViewModel.ForReading(Store(), new Clock(T0.AddDays(3)));

        model.IsReadOnly.ShouldBeTrue();
        model.CanAgree.ShouldBeFalse();
        model.Understood = true;
        model.AgreeCommand.CanExecute(null).ShouldBeFalse();
        model.AgreeCommand.Execute(null);

        File.ReadAllText(FilePath).ShouldBe(before);
        File.GetLastWriteTimeUtc(FilePath).ShouldBe(stamp);
        model.AgreedText.ShouldStartWith("You agreed to version 1 on ");
        model.AgreedText.ShouldContain("2026");
        model.WindowTitle.ShouldBe($"{Product.DisplayName} terms");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("not json")]
    public void TheTermsReadAgainWithoutARecordSayOnlyThatTheyWereAgreed(string? content)
    {
        if (content is not null)
        {
            _tree.Write(FilePath, content);
        }

        AgreementViewModel.ForReading(Store(), new Clock(T0)).AgreedText.ShouldBe("Agreed on this PC");
        File.Exists(FilePath).ShouldBe(content is not null, "reading never creates the record");
    }

    [Fact]
    public void TheWindowShowsTheAgreeControlsOnlyWhenAgreeing()
    {
        var xaml = File.ReadAllText(Architecture.Repo.At("src", "Ravionix.AIGuard.Desktop", "AgreementWindow.xaml"));

        xaml.ShouldContain("<StackPanel DockPanel.Dock=\"Bottom\" Margin=\"0,16,0,0\" Visibility=\"{Binding CanAgree, Converter={StaticResource ShowWhenTrue}}\">");
        xaml.ShouldContain("Visibility=\"{Binding IsReadOnly, Converter={StaticResource ShowWhenTrue}}\"");
        xaml.ShouldContain("AutomationProperties.Name=\"Close the terms\"");
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
