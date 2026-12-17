using GenGuardian.Api.Domain;
using Microsoft.EntityFrameworkCore;

namespace GenGuardian.Api.Data;

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<Execution> Executions => Set<Execution>();
    public DbSet<Prediction> Predictions => Set<Prediction>();
    public DbSet<Baseline> Baselines => Set<Baseline>();

    protected override void OnModelCreating(ModelBuilder model)
    {
        model.Entity<Execution>().HasIndex(e => new { e.Scenario, e.At });
        model.Entity<Execution>().HasIndex(e => e.At);
        model.Entity<Prediction>().HasIndex(p => p.Scenario);
        model.Entity<Prediction>().HasIndex(p => p.ExecutionId);
    }
}
