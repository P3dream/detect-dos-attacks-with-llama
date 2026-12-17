using Microsoft.EntityFrameworkCore;

namespace GenGuardian.Api.Training;

public class Dataset
{
    public Guid Id { get; set; }
    public required string FileName { get; set; }
    public DateTime CreatedAt { get; set; }
    public required string SummaryJson { get; set; }
}

public class TrainingRun
{
    public Guid Id { get; set; }
    public Guid DatasetId { get; set; }
    public required string ModelName { get; set; }
    public DateTime CreatedAt { get; set; }
    public DateTime? CancelledAt { get; set; }
    public required string ConfigJson { get; set; }
}

/// <summary>Banco separado: o outro é um cache dos logs e pode ser apagado com --reimport.</summary>
public class TrainingDbContext(DbContextOptions<TrainingDbContext> options) : DbContext(options)
{
    public DbSet<Dataset> Datasets => Set<Dataset>();
    public DbSet<TrainingRun> Runs => Set<TrainingRun>();
}
