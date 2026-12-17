using System.Text.Json;
using System.Text.RegularExpressions;
using GenGuardian.Api.Data;
using GenGuardian.Api.Domain;

namespace GenGuardian.Api.Import;

/// <summary>Carrega no banco os resultados que já existem no repositório (só leitura dos arquivos).</summary>
public class Importer(AppDbContext db, ILogger<Importer> logger)
{
    public async Task ImportAsync(string root)
    {
        var predictions = new List<Prediction>();
        foreach (var file in Files(Path.Combine(root, "logs"), "*_test_log_finetuned*.json"))
        {
            var scenario = ScenarioFromPredictionFile(Path.GetFileName(file));
            Try(file, () => predictions.AddRange(LogParsers.ParsePredictionLog(File.ReadAllText(file), scenario)));
        }

        var executions = new Dictionary<string, Execution>();
        foreach (var file in Files(root, "multiclass.requests*.log"))
        {
            var scenario = ScenarioFromRequestFile(Path.GetFileName(file));
            Try(file, () =>
            {
                foreach (var e in LogParsers.ParseRequestLog(File.ReadAllText(file), scenario))
                    executions.TryAdd(e.Id, e);
            });
        }

        foreach (var p in predictions)
            if (p.ExecutionId is not null && executions.TryGetValue(p.ExecutionId, out var e))
                e.TrueLabel = p.TrueLabel;

        var baselines = new List<Baseline>();
        foreach (var file in Files(Path.Combine(root, "ZeroDay", "results"), "baselines_*.json"))
        {
            var scenario = Path.GetFileNameWithoutExtension(file)["baselines_".Length..].ToLowerInvariant();
            Try(file, () =>
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(file));
                foreach (var model in new[] { "random_forest", "xgboost" })
                    baselines.Add(new Baseline
                    {
                        Scenario = scenario,
                        Model = model,
                        MatrixJson = doc.RootElement.GetProperty(model).GetProperty("cm").GetRawText(),
                    });
            });
        }

        db.Predictions.AddRange(predictions);
        db.Executions.AddRange(executions.Values);
        db.Baselines.AddRange(baselines);
        await db.SaveChangesAsync();
        logger.LogInformation("Importados {Executions} execuções, {Predictions} predições e {Baselines} baselines",
            executions.Count, predictions.Count, baselines.Count);
    }

    /// <summary>multiclass_test_log_finetuned_ldap.json → ldap; syn_test_log_finetuned.json → syn.</summary>
    public static string ScenarioFromPredictionFile(string name)
    {
        var match = Regex.Match(name, @"^(?<model>.+?)_test_log_finetuned(?:_(?<scenario>.+))?\.json$");
        return match.Groups["scenario"].Success ? match.Groups["scenario"].Value : match.Groups["model"].Value;
    }

    /// <summary>multiclass.requests.ldap.log → ldap; multiclass.requests.log → avulso.</summary>
    public static string ScenarioFromRequestFile(string name)
    {
        var match = Regex.Match(name, @"^multiclass\.requests\.(.+)\.log$");
        return match.Success ? match.Groups[1].Value : "avulso";
    }

    private static IEnumerable<string> Files(string dir, string pattern) =>
        Directory.Exists(dir) ? Directory.GetFiles(dir, pattern).Order() : [];

    private void Try(string file, Action read)
    {
        try { read(); }
        catch (Exception ex) when (ex is JsonException or IOException or KeyNotFoundException or FormatException or InvalidOperationException)
        {
            logger.LogWarning("Arquivo ignorado {File}: {Message}", file, ex.Message);
        }
    }
}
