using GenGuardian.Api.Training;

namespace GenGuardian.Api.Tests;

public class TrainingTests
{
    private const string Header = "Flow ID, Packet Length Min,Fwd Segment Size Avg,Flow Bytes/s,URG Flag Count,Fwd Packets/s,Flow Duration, Label";

    [Fact]
    public void Analyzer_maps_both_column_styles_and_counts_removed_rows()
    {
        var csv = $"""
            {Header}
            a,375,375,2.5e8,0,666667,3,DrDoS_LDAP
            b,375,375,2.5e8,0,666667,9,DrDoS_LDAP
            c,6,6,Infinity,0,10,3,BENIGN
            d,6,6,100,0,10,3,No Label
            e,330,362,14000,0,38,3,UDP-lag
            """;

        var summary = CsvAnalyzer.Analyze(new StringReader(csv));

        Assert.Equal((5, 1, 1, 1, 2), (summary.TotalRows, summary.InvalidRows, summary.DuplicateRows, summary.UnlabeledRows, summary.ValidRows));
        Assert.Equal(["LDAP", "UDPLag"], summary.Classes.Select(c => c.Label));
        Assert.Equal("Packet Length Min", summary.Columns[0].Column);
        Assert.Equal(["Flow Duration"], summary.ExtraColumns);
    }

    [Fact]
    public void Analyzer_names_the_missing_columns()
    {
        var error = Assert.Throws<InvalidCsvException>(() => CsvAnalyzer.Analyze(new StringReader("a,b\n1,2")));

        Assert.Contains("Min Packet Length", error.Message);
        Assert.Contains("Label", error.Message);
    }

    [Fact]
    public void Simulated_run_advances_with_the_clock_and_can_be_cancelled()
    {
        var start = new DateTime(2026, 12, 16, 0, 0, 0, DateTimeKind.Utc);

        Assert.Equal("running", Simulation.State(start, null, start.AddSeconds(12)).Status);
        Assert.Equal("completed", Simulation.State(start, null, start.AddMinutes(1)).Status);

        var cancelled = Simulation.State(start, start.AddSeconds(12), start.AddMinutes(5));
        Assert.Equal("cancelled", cancelled.Status);
        Assert.Equal("cancelled", cancelled.Stages[3].Status);
        Assert.Equal("pending", cancelled.Stages[4].Status);
    }

    [Fact]
    public void Continuing_from_a_model_adds_a_stage_and_forgets_old_classes_without_replay()
    {
        var start = new DateTime(2026, 12, 16, 0, 0, 0, DateTimeKind.Utc);
        Assert.Equal(Simulation.State(start, null, start).Stages.Count + 1, Simulation.State(start, null, start, true).Stages.Count);

        RunConfig Config(int replay) => new(20, 1, ["Flow Bytes/s"], false, [new("BENIGN", 1000), new("LDAP", 50)],
            ["LDAP"], "Q4_K_M", Guid.NewGuid(), "anterior", replay);

        Assert.True(Simulation.Result(Config(0)).Classes[0].NewRecall < Simulation.Result(Config(40)).Classes[0].NewRecall);
    }

    [Fact]
    public void Only_the_chosen_classes_are_trained_and_two_are_required()
    {
        List<ClassCount> fromBase = [new("BENIGN", 10), new("Syn", 5)];
        List<ClassCount> fromFile = [new("BENIGN", 2), new("LDAP", 4)];

        var chosen = TrainingEndpoints.SelectClasses(fromBase, fromFile, ["BENIGN", "LDAP"]);

        Assert.Equal([new ClassCount("BENIGN", 12), new ClassCount("LDAP", 4)], chosen!);
        Assert.Null(TrainingEndpoints.SelectClasses(fromBase, fromFile, ["BENIGN"]));
        Assert.Null(TrainingEndpoints.SelectClasses(fromBase, fromFile, ["BENIGN", "NTP"]));
    }

    [Fact]
    public void Simulated_matrix_has_one_row_per_class_with_the_test_share()
    {
        var result = Simulation.Result(new RunConfig(20, 42, ["Flow Bytes/s"], false,
            [new("BENIGN", 100), new("LDAP", 50)], ["LDAP"]));

        Assert.Equal([20, 10], result.Matrix.Select(row => row.Sum()));
        Assert.Null(result.Classes[1].PreviousRecall);
    }
}
