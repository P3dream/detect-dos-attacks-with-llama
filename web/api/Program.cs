using GenGuardian.Api;
using GenGuardian.Api.Data;
using GenGuardian.Api.Import;
using GenGuardian.Api.Training;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
var content = builder.Environment.ContentRootPath;
var dataRoot = Path.GetFullPath(builder.Configuration["DataRoot"] ?? "../..", content);
var dbPath = Path.GetFullPath(builder.Configuration["DatabasePath"] ?? "data/genguardian.db", content);
Directory.CreateDirectory(Path.GetDirectoryName(dbPath)!);

builder.Services.AddDbContext<AppDbContext>(o => o.UseSqlite($"Data Source={dbPath}"));
builder.Services.AddScoped<Importer>();

var trainingDbPath = Path.Combine(Path.GetDirectoryName(dbPath)!, "training.db");
builder.Services.AddDbContext<TrainingDbContext>(o => o.UseSqlite($"Data Source={trainingDbPath}"));
builder.WebHost.ConfigureKestrel(o => o.Limits.MaxRequestBodySize = TrainingEndpoints.MaxUploadBytes);

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    // O banco é só um cache dos arquivos: --reimport recria a partir deles.
    if (args.Contains("--reimport")) await db.Database.EnsureDeletedAsync();
    if (await db.Database.EnsureCreatedAsync())
        await scope.ServiceProvider.GetRequiredService<Importer>().ImportAsync(dataRoot);
}

using (var scope = app.Services.CreateScope())
    await scope.ServiceProvider.GetRequiredService<TrainingDbContext>().Database.EnsureCreatedAsync();

app.MapTraining(Path.Combine(dataRoot, "Multiclasses", "datasets", "UDPLag_balanced_1873_each.csv"));

app.MapGet("/api/experiments", async (AppDbContext db) =>
{
    var predictions = await db.Predictions.AsNoTracking().ToListAsync();
    var baselines = await db.Baselines.AsNoTracking().ToListAsync();
    var origin = await db.Executions.Select(e => new { e.Id, e.Scenario }).ToDictionaryAsync(e => e.Id, e => e.Scenario);

    return predictions.GroupBy(p => p.Scenario).OrderBy(g => g.Key).Select(g => Experiments.Build(
        g.Key, [.. g], [.. baselines.Where(b => b.Scenario == g.Key)],
        // Predições copiadas de outro cenário (opção --reuse-base do pipeline).
        g.Count(p => p.ExecutionId is not null && origin.TryGetValue(p.ExecutionId, out var s) && s != g.Key)));
});

app.MapGet("/api/executions", async (AppDbContext db, string? scenario, string? predicted, string? outcome,
    int page = 1, int pageSize = 25) =>
{
    var query = db.Executions.AsNoTracking();
    if (!string.IsNullOrEmpty(scenario)) query = query.Where(e => e.Scenario == scenario);
    if (!string.IsNullOrEmpty(predicted)) query = query.Where(e => e.Predicted == predicted);
    query = query.WithOutcome(outcome);

    page = Math.Max(page, 1);
    pageSize = Math.Clamp(pageSize, 1, 200);
    var total = await query.CountAsync();
    var latency = Stats.From(await query.Select(e => e.LatencySeconds).ToListAsync());
    var errors = await query.CountAsync(e => e.Error != null);
    var items = await query.OrderByDescending(e => e.At).ThenBy(e => e.Id)
        .Skip((int)Math.Min((long)(page - 1) * pageSize, int.MaxValue)).Take(pageSize).ToListAsync();

    return new
    {
        total,
        page,
        pageSize,
        errors,
        averageLatency = latency?.Average,
        p95Latency = latency?.P95,
        items,
    };
});

app.MapGet("/api/resources", async (AppDbContext db) =>
    Resources.Summarize(await db.Executions.AsNoTracking().ToListAsync()));

app.MapGet("/api/executions/filters", async (AppDbContext db) => new
{
    scenarios = await db.Executions.Select(e => e.Scenario).Distinct().OrderBy(s => s).ToListAsync(),
    predicted = await db.Executions.Where(e => e.Predicted != null).Select(e => e.Predicted!).Distinct().OrderBy(s => s).ToListAsync(),
});

app.Run();
