using GenGuardian.Api;
using GenGuardian.Api.Domain;
using GenGuardian.Api.Import;

namespace GenGuardian.Api.Tests;

public class ParsingTests
{
    [Fact]
    public void Request_log_with_trailing_comma_reads_success_and_error_entries()
    {
        const string log = """
            {"id":"a","datetime":"2026-10-14T21:09:22.299168",
             "request":["- Min Packet Length: 375.0 bytes\n- Flow Bytes/s: 2.5e8"],
             "response":{"classification":"UDPLag","justification":"x"},
             "timings":{"total":"1.003 s"},"gpu":{"util_percent":6,"vram_used_MB":2578.5},"collector_version":2},
            {"id":"b","datetime":"2026-10-14T21:10:00","error":"boom","request":["x"]},
            """;

        var result = LogParsers.ParseRequestLog(log, "ldap");

        Assert.Equal(2, result.Count);
        Assert.Equal(375, result[0].MinPacketLength);
        Assert.Equal((2, 1), (result[0].CollectorVersion, result[1].CollectorVersion));
        Assert.Equal("mista", Resources.Summarize(result).Single().Collection);
        Assert.Equal(2.5e8, result[0].FlowBytesPerSecond);
        Assert.Equal(1.003, result[0].LatencySeconds);
        Assert.Equal("boom", result[1].Error);
        Assert.Null(result[1].Predicted);
        Assert.Null(result[1].LatencySeconds);
    }

    [Theory]
    [InlineData("multiclass_test_log_finetuned_ldap.json", "ldap")]
    [InlineData("multiclass_test_log_finetuned.json", "multiclass")]
    [InlineData("syn_test_log_finetuned.json", "syn")]
    public void Scenario_comes_from_prediction_file_name(string file, string expected) =>
        Assert.Equal(expected, Importer.ScenarioFromPredictionFile(file));

    [Fact]
    public void Resource_stats_ignore_missing_values_and_use_nearest_rank()
    {
        var stats = Stats.From([4, null, 1, 3, 2])!;

        Assert.Equal((4, 2.5, 2.0, 4.0, 4.0), (stats.Count, stats.Average, stats.Median, stats.P95, stats.Max));
        Assert.Null(Stats.From([null]));
    }

    [Theory]
    [InlineData("correct", "a")]
    [InlineData("flagged", "b")]
    [InlineData("wrong", "c,d")]
    public void Unknown_attack_is_only_wrong_when_it_passes_as_benign(string outcome, string expected)
    {
        Execution E(string id, string truth, string predicted) =>
            new() { Id = id, Scenario = "ldap", TrueLabel = truth, Predicted = predicted };

        var query = new[] { E("a", "UDP", "UDP"), E("b", "LDAP", "UDP"), E("c", "LDAP", "BENIGN"), E("d", "UDP", "Syn") };

        Assert.Equal(expected, string.Join(",", query.AsQueryable().WithOutcome(outcome).Select(e => e.Id)));
    }

    [Fact]
    public void Zero_day_leak_counts_anything_but_benign_as_flagged()
    {
        Prediction P(string truth, string predicted) =>
            new() { Scenario = "ldap", TrueLabel = truth, Predicted = predicted };

        var experiment = Experiments.Build("ldap",
            [P("BENIGN", "BENIGN"), P("UDPLag", "UDPLag"), P("LDAP", "BENIGN"), P("LDAP", "UDPLag")], []);

        Assert.Equal(["BENIGN", "UDPLag", "LDAP"], experiment.Labels);
        var leak = experiment.Models.Single().ZeroDay!;
        Assert.Equal((2, 1, 1, 50.0), (leak.Total, leak.ToBenign, leak.FlaggedAsAttack, leak.FlaggedPercent));
        Assert.Equal(0.5, experiment.Models.Single().Accuracy);
    }
}
