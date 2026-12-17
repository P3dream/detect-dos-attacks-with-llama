namespace GenGuardian.Api.Training;

public record RunConfig(int TestPercent, int Seed, List<string> Features, bool Balance, List<ClassCount> Classes, List<string> NewClasses,
    string Quantization = "Q4_K_M", Guid? StartFrom = null, string? StartFromName = null, int ReplayPercent = 0);
public record StageState(string Name, string Status, int Percent);
public record ClassMetric(string Label, bool IsNew, double? PreviousRecall, double NewRecall, double RandomForestRecall, double XgboostRecall);
public record SimulatedResult(List<string> Labels, int[][] Matrix, List<ClassMetric> Classes);
public record RunState(string Status, List<StageState> Stages);

/// <summary>
/// Faz de conta que há um worker treinando: o andamento vem só do relógio e as métricas são inventadas.
/// Quando o treino for real, o worker reporta o mesmo formato e este arquivo sai.
/// </summary>
public static class Simulation
{
    private static (string Name, int Seconds)[] Stages(bool continuing) =>
        continuing ? [("Carregamento do modelo de partida", 3), .. FromBase] : FromBase;

    private static readonly (string Name, int Seconds)[] FromBase =
    [
        ("Limpeza dos dados", 4),
        ("Junção com as classes atuais", 3),
        ("Separação treino e teste", 3),
        ("Fine-tuning do LLaMA 3.2 1B", 18),
        ("Avaliação e comparação", 7),
        ("Geração do GGUF", 4),
        ("Registro no Ollama", 2),
    ];

    public static RunState State(DateTime createdAt, DateTime? cancelledAt, DateTime now, bool continuing = false)
    {
        var elapsed = Math.Max(0, ((cancelledAt ?? now) - createdAt).TotalSeconds);
        var plan = Stages(continuing);
        var finished = elapsed >= plan.Sum(s => s.Seconds);
        var cancelled = cancelledAt is not null && !finished;

        double start = 0;
        var stages = new List<StageState>();
        foreach (var (name, seconds) in plan)
        {
            var done = Math.Clamp((elapsed - start) / seconds, 0, 1);
            var status = done >= 1 ? "done" : elapsed < start ? "pending" : cancelled ? "cancelled" : "running";
            stages.Add(new StageState(name, status, (int)(done * 100)));
            start += seconds;
        }
        return new RunState(cancelled ? "cancelled" : finished ? "completed" : "running", stages);
    }

    public static SimulatedResult Result(RunConfig config)
    {
        var random = new Random(config.Seed);
        double Between(double low, double high) => Math.Round(low + random.NextDouble() * (high - low), 3);

        var labels = config.Classes.Select(c => c.Label).ToList();
        var matrix = labels.Select(_ => new int[labels.Count]).ToArray();
        var metrics = new List<ClassMetric>();

        for (var i = 0; i < labels.Count; i++)
        {
            var isNew = config.NewClasses.Contains(labels[i]);
            var tested = Math.Max(1, config.Classes[i].Rows * config.TestPercent / 100);
            // Ao continuar de um modelo, pouca mistura de exemplos antigos faz as classes antigas serem esquecidas.
            var forgetting = config.StartFrom is null || isNew ? 0 : Math.Max(0, 1 - config.ReplayPercent / 40.0);
            var recall = isNew ? Between(0.72, 0.97) : Between(0.90 - 0.45 * forgetting, 0.995 - 0.35 * forgetting);
            var hits = (int)Math.Round(tested * recall);
            matrix[i][i] = hits;
            for (var miss = 0; miss < tested - hits; miss++)
                matrix[i][labels.Count == 1 ? 0 : (i + 1 + random.Next(labels.Count - 1)) % labels.Count]++;

            metrics.Add(new ClassMetric(labels[i], isNew,
                // O modelo atual não conhece a classe nova, então não tem como acertá-la.
                isNew ? null : Between(0.91, 0.995),
                Math.Round((double)matrix[i][i] / tested, 3),
                Between(isNew ? 0.80 : 0.95, 0.999),
                Between(isNew ? 0.80 : 0.95, 0.999)));
        }
        return new SimulatedResult(labels, matrix, metrics);
    }
}
