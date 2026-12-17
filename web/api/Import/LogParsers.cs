using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using GenGuardian.Api.Domain;

namespace GenGuardian.Api.Import;

/// <summary>Leitura dos formatos de arquivo gerados pelos scripts Python.</summary>
public static partial class LogParsers
{
    /// <summary>Iguala variações de caixa entre cenários (SYN e Syn).</summary>
    public static string NormalizeLabel(string label) =>
        label.Equals("SYN", StringComparison.OrdinalIgnoreCase) ? "Syn" : label;

    /// <summary>multiclass.requests*.log: objetos JSON separados por vírgula, sem colchetes.</summary>
    public static List<Execution> ParseRequestLog(string content, string scenario)
    {
        var body = content.Trim().TrimEnd(',');
        using var doc = JsonDocument.Parse($"[{body}]");
        return doc.RootElement.EnumerateArray().Select(r => ToExecution(r, scenario)).ToList();
    }

    /// <summary>logs/*_test_log_*.json: lista de {flow_id, true_label, predicted, raw_response}.</summary>
    public static List<Prediction> ParsePredictionLog(string content, string scenario)
    {
        using var doc = JsonDocument.Parse(content);
        return doc.RootElement.EnumerateArray().Select(r => new Prediction
        {
            Scenario = scenario,
            FlowId = r.GetProperty("flow_id").GetInt32(),
            TrueLabel = NormalizeLabel(r.GetProperty("true_label").GetString()!),
            Predicted = NormalizeLabel(r.GetProperty("predicted").GetString()!),
            ExecutionId = Child(r, "raw_response") is { } raw ? Text(raw, "exec_id") : null,
        }).ToList();
    }

    private static Execution ToExecution(JsonElement r, string scenario)
    {
        var input = Child(r, "request") switch
        {
            { ValueKind: JsonValueKind.Array } a => string.Join("\n", a.EnumerateArray().Select(x => x.ToString())),
            { } other => other.ToString(),
            null => "",
        };
        var response = Child(r, "response");
        var cpu = Child(r, "cpu_percent");
        var gpu = Child(r, "gpu");
        var memory = Child(r, "memory");
        var total = Child(r, "timings") is { } t ? Text(t, "total") : null;
        var predicted = response is { } p ? Text(p, "classification") : null;

        return new Execution
        {
            Id = r.GetProperty("id").GetString()!,
            Scenario = scenario,
            At = DateTime.Parse(r.GetProperty("datetime").GetString()!, CultureInfo.InvariantCulture),
            Input = input,
            MinPacketLength = Feature(input, "Min Packet Length"),
            AvgFwdSegmentSize = Feature(input, "Avg Fwd Segment Size"),
            FlowBytesPerSecond = Feature(input, "Flow Bytes/s"),
            UrgFlagCount = Feature(input, "URG Flag Count"),
            FwdPacketsPerSecond = Feature(input, "Fwd Packets/s"),
            Predicted = predicted is null ? null : NormalizeLabel(predicted),
            Justification = response is { } j ? Text(j, "justification") : null,
            Error = Text(r, "error"),
            LatencySeconds = double.TryParse(total?.Replace(" s", ""), CultureInfo.InvariantCulture, out var s) ? s : null,
            CpuPeakPercent = Number(cpu, "peak"),
            CpuAvgPercent = Number(cpu, "avg"),
            GpuUtilPercent = Number(gpu, "util_percent"),
            VramUsedMb = Number(gpu, "vram_used_MB"),
            OllamaRssMb = Number(memory, "ollama_rss_MB"),
            CollectorVersion = (int)(Number(r, "collector_version") ?? 1),
        };
    }

    private static JsonElement? Child(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) ? v : null;

    private static string? Text(JsonElement e, string name) => Child(e, name)?.ToString();

    private static double? Number(JsonElement? e, string name) =>
        e is { } obj && Child(obj, name) is { ValueKind: JsonValueKind.Number } v ? v.GetDouble() : null;

    private static double? Feature(string input, string name)
    {
        var match = Regex.Match(input, Regex.Escape(name) + @"\s*[:=]\s*" + NumberPattern, RegexOptions.IgnoreCase);
        return match.Success ? double.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture) : null;
    }

    private const string NumberPattern = @"([-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?)";
}
