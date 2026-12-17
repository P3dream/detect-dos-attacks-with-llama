using System.Text.Json;
using GenGuardian.Api.Domain;

namespace GenGuardian.Api;

public record Leak(string Label, int Total, int ToBenign, int FlaggedAsAttack, double FlaggedPercent);
public record ModelResult(string Model, int[][] Matrix, int Total, double Accuracy, Leak? ZeroDay);
public record Experiment(string Scenario, string[] Labels, string? ZeroDayLabel, int ReusedPredictions, List<ModelResult> Models);

public static class Experiments
{
    public static readonly string[] Trained = ["BENIGN", "Syn", "UDP", "UDPLag"];

    public static Experiment Build(string scenario, IReadOnlyList<Prediction> predictions,
        IReadOnlyList<Baseline> baselines, int reused = 0)
    {
        var seen = predictions.SelectMany(p => new[] { p.TrueLabel, p.Predicted }).ToHashSet();
        var zeroDay = predictions.Select(p => p.TrueLabel).Distinct().FirstOrDefault(l => !Trained.Contains(l));
        // Mesma ordem das matrizes do pipeline: classes de treino e, por último, o zero-day.
        var labels = Trained.Where(seen.Contains).ToList();
        if (zeroDay is not null) labels.Add(zeroDay);

        var matrix = labels.Select(_ => new int[labels.Count]).ToArray();
        foreach (var p in predictions)
            matrix[labels.IndexOf(p.TrueLabel)][labels.IndexOf(p.Predicted)]++;

        var models = new List<ModelResult> { Summarize("llama", matrix, labels, zeroDay) };
        foreach (var b in baselines.OrderBy(b => b.Model))
        {
            var cm = JsonSerializer.Deserialize<int[][]>(b.MatrixJson)!;
            // Só compara quando a matriz tem o mesmo formato da do LLaMA.
            if (cm.Length == labels.Count) models.Add(Summarize(b.Model, cm, labels, zeroDay));
        }
        return new Experiment(scenario, [.. labels], zeroDay, reused, models);
    }

    private static ModelResult Summarize(string model, int[][] matrix, List<string> labels, string? zeroDay)
    {
        var total = matrix.Sum(row => row.Sum());
        var correct = matrix.Select((row, i) => row[i]).Sum();
        Leak? leak = null;
        if (zeroDay is not null)
        {
            var row = matrix[labels.IndexOf(zeroDay)];
            var count = row.Sum();
            var benign = labels.IndexOf("BENIGN") is var b and >= 0 ? row[b] : 0;
            leak = new Leak(zeroDay, count, benign, count - benign,
                count == 0 ? 0 : Math.Round(100.0 * (count - benign) / count, 1));
        }
        return new ModelResult(model, matrix, total, total == 0 ? 0 : (double)correct / total, leak);
    }
}
