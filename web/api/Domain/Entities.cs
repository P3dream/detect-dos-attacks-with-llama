namespace GenGuardian.Api.Domain;

/// <summary>Uma chamada ao modelo, lida de multiclass.requests*.log.</summary>
public class Execution
{
    public required string Id { get; set; }
    public required string Scenario { get; set; }
    public DateTime At { get; set; }
    public string Input { get; set; } = "";
    public double? MinPacketLength { get; set; }
    public double? AvgFwdSegmentSize { get; set; }
    public double? FlowBytesPerSecond { get; set; }
    public double? UrgFlagCount { get; set; }
    public double? FwdPacketsPerSecond { get; set; }
    public string? Predicted { get; set; }
    /// <summary>Texto gerado pelo modelo; não é uma explicação da decisão.</summary>
    public string? Justification { get; set; }
    /// <summary>Rótulo real, quando um log de avaliação aponta para esta execução.</summary>
    public string? TrueLabel { get; set; }
    public string? Error { get; set; }
    public double? LatencySeconds { get; set; }
    public double? CpuPeakPercent { get; set; }
    public double? CpuAvgPercent { get; set; }
    public double? GpuUtilPercent { get; set; }
    public double? VramUsedMb { get; set; }
    public double? OllamaRssMb { get; set; }
    /// <summary>1 = coleta antiga (um processo, GPU lida após a inferência); 2 = resource_monitor.py.</summary>
    public int CollectorVersion { get; set; } = 1;
}

/// <summary>Uma predição do LLaMA com rótulo real, lida de logs/*_test_log_*.json.</summary>
public class Prediction
{
    public int Id { get; set; }
    public required string Scenario { get; set; }
    public int FlowId { get; set; }
    public required string TrueLabel { get; set; }
    public required string Predicted { get; set; }
    public string? ExecutionId { get; set; }
}

/// <summary>Matriz de confusão de um modelo clássico, lida de ZeroDay/results.</summary>
public class Baseline
{
    public int Id { get; set; }
    public required string Scenario { get; set; }
    public required string Model { get; set; }
    public required string MatrixJson { get; set; }
}
