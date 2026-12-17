using GenGuardian.Api.Domain;

namespace GenGuardian.Api;

public record Stats(int Count, double Average, double Median, double P95, double Max)
{
    /// <summary>Percentis por posição (nearest rank); nulo quando não há medida.</summary>
    public static Stats? From(IEnumerable<double?> values)
    {
        var sorted = values.OfType<double>().Order().ToList();
        if (sorted.Count == 0) return null;
        double At(double fraction) => sorted[(int)Math.Ceiling(sorted.Count * fraction) - 1];
        return new Stats(sorted.Count, sorted.Average(), At(0.5), At(0.95), sorted[^1]);
    }
}

public record ScenarioResources(string Scenario, int Count, DateTime StartedAt, DateTime EndedAt, string Collection,
    Stats? Latency, Stats? CpuAvg, Stats? CpuPeak, Stats? Gpu, Stats? Vram, Stats? Ram);

public static class Resources
{
    public static List<ScenarioResources> Summarize(IEnumerable<Execution> executions) =>
        executions.GroupBy(e => e.Scenario).OrderBy(g => g.Key).Select(g => new ScenarioResources(
            g.Key, g.Count(), g.Min(e => e.At), g.Max(e => e.At),
            g.All(e => e.CollectorVersion >= 2) ? "nova" : g.All(e => e.CollectorVersion < 2) ? "antiga" : "mista",
            Stats.From(g.Select(e => e.LatencySeconds)),
            Stats.From(g.Select(e => e.CpuAvgPercent)),
            Stats.From(g.Select(e => e.CpuPeakPercent)),
            Stats.From(g.Select(e => e.GpuUtilPercent)),
            Stats.From(g.Select(e => e.VramUsedMb)),
            Stats.From(g.Select(e => e.OllamaRssMb)))).ToList();
}
