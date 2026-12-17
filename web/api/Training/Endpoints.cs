using System.Text.Json;
using Microsoft.EntityFrameworkCore;

namespace GenGuardian.Api.Training;

public record CreateRun(Guid DatasetId, string ModelName, int TestPercent, int Seed, List<string> Features, bool Balance,
    List<string> Classes, string Quantization,
    Guid? StartFrom = null, int ReplayPercent = 0);

public static class TrainingEndpoints
{
    public const long MaxUploadBytes = 100 * 1024 * 1024;

    /// <summary>Formatos de exportação GGUF. O treino em si continua em 4 bits (QLoRA).</summary>
    public static readonly string[] Quantizations = ["Q4_K_M", "Q5_K_M", "Q8_0", "F16"];

    public static void MapTraining(this WebApplication app, string baseDatasetPath)
    {
        var api = app.MapGroup("/api/training").AddEndpointFilter(async (context, next) =>
        {
            // Um cabeçalho próprio obriga o navegador a fazer preflight, então outros sites não conseguem enviar.
            var request = context.HttpContext.Request;
            if (!HttpMethods.IsGet(request.Method) && !request.Headers.ContainsKey("X-GenGuardian"))
                return Results.BadRequest(new { error = "Requisição sem o cabeçalho X-GenGuardian." });
            return await next(context);
        });

        api.MapGet("/base-classes", () => BaseClasses(baseDatasetPath));

        api.MapPost("/datasets", async (IFormFile file, TrainingDbContext db) =>
        {
            DatasetSummary summary;
            try
            {
                using var reader = new StreamReader(file.OpenReadStream());
                summary = CsvAnalyzer.Analyze(reader);
            }
            catch (InvalidCsvException ex)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
            if (summary.ValidRows == 0)
                return Results.BadRequest(new { error = "Nenhuma linha válida com rótulo foi encontrada." });

            var dataset = new Dataset
            {
                Id = Guid.NewGuid(),
                FileName = Path.GetFileName(file.FileName),
                CreatedAt = DateTime.UtcNow,
                SummaryJson = JsonSerializer.Serialize(summary),
            };
            db.Datasets.Add(dataset);
            await db.SaveChangesAsync();
            return Results.Ok(new { dataset.Id, dataset.FileName, summary });
        }).DisableAntiforgery();

        api.MapPost("/runs", async (CreateRun body, TrainingDbContext db) =>
        {
            var dataset = await db.Datasets.FindAsync(body.DatasetId);
            if (dataset is null) return Results.NotFound(new { error = "Dataset não encontrado." });

            var summary = JsonSerializer.Deserialize<DatasetSummary>(dataset.SummaryJson)!;
            var known = summary.Columns.Select(c => c.Feature).Concat(summary.ExtraColumns).ToHashSet();
            var name = (body.ModelName ?? "").Trim();
            if (name.Length is 0 or > 60) return Invalid("Dê um nome ao modelo, com até 60 caracteres.");
            if (body.TestPercent is < 5 or > 50) return Invalid("A porcentagem de teste deve ficar entre 5 e 50.");
            if (body.Features is not { Count: > 0 } || !body.Features.All(known.Contains))
                return Invalid("Escolha ao menos uma feature presente no arquivo.");

            if (!Quantizations.Contains(body.Quantization)) return Invalid("Quantização desconhecida.");

            // Ao continuar, as classes de partida são as do modelo escolhido, e não as do dataset base.
            TrainingRun? parent = null;
            if (body.StartFrom is { } parentId)
            {
                parent = await db.Runs.FindAsync(parentId);
                if (parent is null || Status(parent) != "completed")
                    return Invalid("O modelo de partida precisa ser uma execução concluída.");
                if (body.ReplayPercent is < 0 or > 100) return Invalid("A mistura de exemplos antigos deve ficar entre 0 e 100.");
            }

            var baseClasses = parent is null
                ? BaseClasses(baseDatasetPath)
                : JsonSerializer.Deserialize<RunConfig>(parent.ConfigJson)!.Classes;
            var classes = SelectClasses(baseClasses, summary.Classes, body.Classes);
            if (classes is null) return Invalid("Escolha ao menos duas classes, entre as do arquivo e as atuais.");
            var newClasses = classes.Select(c => c.Label).Except(baseClasses.Select(c => c.Label)).ToList();
            if (body.Balance)
            {
                var smallest = classes.Min(c => c.Rows);
                classes = classes.Select(c => c with { Rows = smallest }).ToList();
            }

            var run = new TrainingRun
            {
                Id = Guid.NewGuid(),
                DatasetId = dataset.Id,
                ModelName = name,
                CreatedAt = DateTime.UtcNow,
                ConfigJson = JsonSerializer.Serialize(
                    new RunConfig(body.TestPercent, body.Seed, body.Features, body.Balance, classes, newClasses,
                    body.Quantization, parent?.Id, parent?.ModelName, parent is null ? 0 : body.ReplayPercent)),
            };
            db.Runs.Add(run);
            await db.SaveChangesAsync();
            return Results.Ok(new { run.Id });

            static IResult Invalid(string message) => Results.BadRequest(new { error = message });
        });

        api.MapGet("/runs", async (TrainingDbContext db) =>
            (await db.Runs.AsNoTracking().OrderByDescending(r => r.CreatedAt).Take(20).ToListAsync())
                .Select(View));

        api.MapGet("/runs/{id:guid}", async (Guid id, TrainingDbContext db) =>
            await db.Runs.FindAsync(id) is { } run ? Results.Ok(View(run)) : Results.NotFound());

        api.MapPost("/runs/{id:guid}/cancel", async (Guid id, TrainingDbContext db) =>
        {
            if (await db.Runs.FindAsync(id) is not { } run) return Results.NotFound();
            if (Status(run) == "running")
            {
                run.CancelledAt = DateTime.UtcNow;
                await db.SaveChangesAsync();
            }
            return Results.Ok(View(run));
        });
    }

    /// <summary>Soma base e arquivo e fica só com as escolhidas; nulo se a escolha não serve para treinar.</summary>
    public static List<ClassCount>? SelectClasses(List<ClassCount> fromBase, List<ClassCount> fromFile, List<string>? chosen)
    {
        var merged = fromBase.Concat(fromFile).GroupBy(c => c.Label)
            .Select(g => new ClassCount(g.Key, g.Sum(c => c.Rows))).ToList();
        var wanted = chosen?.ToHashSet() ?? [];
        if (wanted.Count < 2 || !wanted.IsSubsetOf(merged.Select(c => c.Label))) return null;
        return merged.Where(c => wanted.Contains(c.Label)).ToList();
    }

    private static string Status(TrainingRun run) =>
        Simulation.State(DateTime.SpecifyKind(run.CreatedAt, DateTimeKind.Utc), run.CancelledAt, DateTime.UtcNow,
            JsonSerializer.Deserialize<RunConfig>(run.ConfigJson)!.StartFrom is not null).Status;

    private static object View(TrainingRun run)
    {
        // O SQLite devolve a data sem fuso; as duas são gravadas em UTC.
        var createdAt = DateTime.SpecifyKind(run.CreatedAt, DateTimeKind.Utc);
        var config = JsonSerializer.Deserialize<RunConfig>(run.ConfigJson)!;
        var state = Simulation.State(createdAt, run.CancelledAt, DateTime.UtcNow, config.StartFrom is not null);
        return new
        {
            run.Id,
            run.ModelName,
            createdAt,
            simulated = true,
            state.Status,
            state.Stages,
            config,
            result = state.Status == "completed" ? Simulation.Result(config) : null,
        };
    }

    private static List<ClassCount> BaseClasses(string path)
    {
        if (!File.Exists(path)) return [];
        using var reader = new StreamReader(path);
        return CsvAnalyzer.Analyze(reader).Classes;
    }
}
